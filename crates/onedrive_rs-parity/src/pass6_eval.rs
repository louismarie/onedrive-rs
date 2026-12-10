use onedrive_rs_core::{
    quickxorhash_base64, CasKey, ContentAddressedStore, CoreError, DiskSyncClient, DiskSyncConfig,
    DriveTarget, MultiDriveManager, OpenFlags, PlaceholderState, PosixErrno, SharedPermission,
    SyncDb, SyncRunOptions, TokenManager, VaultKey, VaultKeyRing, VfsConfig, VfsFileType,
    VfsProjection, DB_SCHEMA_VERSION, UPLOAD_CHUNK_ALIGNMENT, VFS_ROOT_INO,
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

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass6-parity-{label}-{}-{idx}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p)?;
        Ok(Self(p))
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

fn write_disk_file(root: &Path, rel: &str, bytes: &[u8]) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, bytes)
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

fn fast_vfs_config(base: &Path, base_url: &str) -> VfsConfig {
    let mut cfg = VfsConfig::new(base.join("vfs-state.db"), base.join("vfs-cache"), base_url);
    cfg.graph_config.initial_backoff_ms = 2;
    cfg.graph_config.max_backoff_ms = 15;
    cfg.graph_config.retry_after_cap_ms = Some(10);
    cfg
}

fn find_cli_binary() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let target_profile_dir = exe
        .parent()
        .ok_or("cannot determine cargo target directory")?;
    let bin_name = if cfg!(windows) {
        "onedrive-rs.exe"
    } else {
        "onedrive-rs"
    };
    let candidate = target_profile_dir.join(bin_name);
    if candidate.is_file() {
        return Ok(candidate);
    }
    let status = Command::new("cargo")
        .args(["build", "-p", "onedrive_rs-cli"])
        .status()?;
    if !status.success() {
        return Err("failed to build onedrive_rs-cli".into());
    }
    let debug_bin = PathBuf::from("target/debug").join(bin_name);
    if debug_bin.is_file() {
        return Ok(debug_bin);
    }
    Err(format!(
        "onedrive-rs CLI binary not found at {}",
        candidate.display()
    )
    .into())
}

pub fn eval_pass6_fixture(
    kind: &str,
    fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "vfs_lookup_getattr_readdir" => Some(eval_vfs_lookup_getattr_readdir(fixture)),
        "vfs_read_ondemand_hydration" => Some(eval_vfs_read_ondemand_hydration(fixture)),
        "vfs_create_write_truncate_roundtrip" => {
            Some(eval_vfs_create_write_truncate_roundtrip(fixture))
        }
        "vfs_rename_move_subtree" => Some(eval_vfs_rename_move_subtree(fixture)),
        "vfs_unlink_mkdir_rmdir_errnos" => Some(eval_vfs_unlink_mkdir_rmdir_errnos(fixture)),
        "vfs_illegal_names_einval" => Some(eval_vfs_illegal_names_einval(fixture)),
        "vfs_case_insensitive_eexist" => Some(eval_vfs_case_insensitive_eexist(fixture)),
        "vfs_dirty_survives_delta_refresh" => Some(eval_vfs_dirty_survives_delta_refresh(fixture)),
        "vfs_concurrent_multithreaded" => Some(eval_vfs_concurrent_multithreaded(fixture)),
        "vfs_dehydrate_rehydrate" => Some(eval_vfs_dehydrate_rehydrate(fixture)),
        "vfs_encrypted_vault_rw" => Some(eval_vfs_encrypted_vault_rw(fixture)),
        "vfs_sqlite_wal_restart" => Some(eval_vfs_sqlite_wal_restart(fixture)),
        "cas_dual_hash_dedup" => Some(eval_cas_dual_hash_dedup(fixture)),
        "cas_cross_drive_savings" => Some(eval_cas_cross_drive_savings(fixture)),
        "cas_cow_edit_isolation" => Some(eval_cas_cow_edit_isolation(fixture)),
        "cas_gc_refcount_orphan_safety" => Some(eval_cas_gc_refcount_orphan_safety(fixture)),
        "cas_bitrot_detection" => Some(eval_cas_bitrot_detection(fixture)),
        "vfs_cas_dedup_cow_gc" => Some(eval_vfs_cas_dedup_cow_gc(fixture)),
        "shared_with_me_discovery" => Some(eval_shared_with_me_discovery(fixture)),
        "shared_with_me_ro_vfs_eacces" => Some(eval_shared_with_me_ro_vfs_eacces(fixture)),
        "shared_with_me_rw_vfs_roundtrip" => Some(eval_shared_with_me_rw_vfs_roundtrip(fixture)),
        "shared_with_me_disk_sync" => Some(eval_shared_with_me_disk_sync(fixture)),
        "shared_with_me_folder_cas_dedup" => Some(eval_shared_with_me_folder_cas_dedup(fixture)),
        "office_423_upload_deferral" => Some(eval_office_423_upload_deferral(fixture)),
        "office_423_unlock_convergence" => Some(eval_office_423_unlock_convergence(fixture)),
        "office_423_rename_delete_deferral" => {
            Some(eval_office_423_rename_delete_deferral(fixture))
        }
        "office_423_unlock_then_412" => Some(eval_office_423_unlock_then_412(fixture)),
        "vfs_423_locked_writeback" => Some(eval_vfs_423_locked_writeback(fixture)),
        "cli_cas_shared_locked_v5" => Some(eval_cli_cas_shared_locked_v5(fixture)),
        "vfs_randomized_model_equiv" => Some(eval_vfs_randomized_model_equiv(fixture)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 73. VFS lookup, getattr, readdir projection & ENOENT/ENOTDIR
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsProjectionFixture {
    files: BTreeMap<String, String>,
    expected_root_entries: Vec<String>,
}

fn eval_vfs_lookup_getattr_readdir(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsProjectionFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    for (p, content) in &f.files {
        server.put_file_direct(p, content.as_bytes().to_vec());
    }
    let g = TempDirGuard::new("vfs-73")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
    let rep = vfs.sync_metadata()?;

    let root_entries = vfs.readdir(VFS_ROOT_INO, 0)?;
    let names: Vec<String> = root_entries.iter().map(|e| e.name.clone()).collect();
    // Pagination test: offset = 2 skips "." and ".."
    let after_dots = vfs.readdir(VFS_ROOT_INO, 2)?;
    let child_names: Vec<String> = after_dots.iter().map(|e| e.name.clone()).collect();

    let missing_enoent = vfs
        .lookup(VFS_ROOT_INO, "does-not-exist.txt")
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Enoent);

    let file_attr = vfs.resolve_path("notes.txt")?;
    let enotdir_on_file = vfs
        .readdir(file_attr.ino, 0)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Enotdir);
    let lookup_on_file = vfs
        .lookup(file_attr.ino, "child")
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Enotdir);
    let getattr_ok = vfs.getattr(file_attr.ino)?.size == f.files["notes.txt"].len() as u64
        && file_attr.placeholder_state == PlaceholderState::CLOUD_ONLY;

    let ok = names.starts_with(&[".".to_string(), "..".to_string()])
        && child_names == f.expected_root_entries
        && missing_enoent
        && enotdir_on_file
        && lookup_on_file
        && getattr_ok
        && server.content_get_count() == 0;
    Ok((
        ok,
        format!(
            "projected={} root_children={child_names:?} cloud_only_gets={} errnos_ok={}",
            rep.items_projected,
            server.content_get_count(),
            missing_enoent && enotdir_on_file && lookup_on_file
        ),
    ))
}

// ---------------------------------------------------------------------------
// 74. VFS transparent on-demand HTTP Graph hydration + byte-range slicing
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsHydrateReadFixture {
    path: String,
    payload: String,
    slice_offset: u64,
    slice_len: usize,
    expected_slice: String,
}

fn eval_vfs_read_ondemand_hydration(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsHydrateReadFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct(&f.path, f.payload.as_bytes().to_vec());
    let g = TempDirGuard::new("vfs-74")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
    vfs.sync_metadata()?;

    let attr_before = vfs.resolve_path(&f.path)?;
    let cloud_only_before = attr_before.placeholder_state == PlaceholderState::CLOUD_ONLY
        && server.content_get_count() == 0;

    let fh = vfs.open(attr_before.ino, OpenFlags::READ)?;
    let first_slice = vfs.read(attr_before.ino, fh, f.slice_offset, f.slice_len)?;
    let gets_after_first = server.content_get_count();

    let full_second = vfs.read(attr_before.ino, fh, 0, f.payload.len() + 64)?;
    let eof_read = vfs.read(attr_before.ino, fh, (f.payload.len() as u64) + 10, 32)?;
    let gets_after_second = server.content_get_count();
    vfs.release(attr_before.ino, fh)?;

    let attr_after = vfs.getattr(attr_before.ino)?;
    let hydrated_after = attr_after.placeholder_state == PlaceholderState::Hydrated;

    let ok = cloud_only_before
        && first_slice == f.expected_slice.as_bytes()
        && full_second == f.payload.as_bytes()
        && eof_read.is_empty()
        && gets_after_first == 1
        && gets_after_second == 1
        && hydrated_after;
    Ok((
        ok,
        format!(
            "cloud_only={cloud_only_before} slice_ok={} gets_1st={gets_after_first} gets_2nd={gets_after_second} hydrated={hydrated_after}",
            first_slice == f.expected_slice.as_bytes()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 75. VFS create + write (incl. sparse) + truncate + flush -> live Graph round-trip
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsWriteRoundtripFixture {
    dir_name: String,
    file_name: String,
    initial_data: String,
    patch_offset: u64,
    patch_data: String,
    truncate_len: u64,
    expected_final: String,
}

fn eval_vfs_create_write_truncate_roundtrip(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsWriteRoundtripFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vfs-75")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;

    let dir = vfs.mkdir(VFS_ROOT_INO, &f.dir_name, 0o755)?;
    let (file_attr, fh) = vfs.create(dir.ino, &f.file_name, 0o644)?;
    vfs.write(file_attr.ino, fh, 0, f.initial_data.as_bytes())?;
    vfs.write(file_attr.ino, fh, f.patch_offset, f.patch_data.as_bytes())?;
    vfs.flush(file_attr.ino, fh)?;
    vfs.release(file_attr.ino, fh)?;
    let trunc_attr = vfs.truncate(file_attr.ino, f.truncate_len)?;

    let flush_rep = vfs.flush_upload_queue()?;
    let rel = format!("{}/{}", f.dir_name, f.file_name);
    let server_files = server.active_files();
    let server_ok = server_files
        .get(&rel)
        .is_some_and(|b| b == f.expected_final.as_bytes());

    // Second real DiskSyncClient pulls from live Graph and verifies exact bytes!
    let dir_b = g.path().join("client-b");
    let mut cb = DiskSyncClient::open(fast_config(dir_b.clone(), "host-b", server.base_url()))?;
    cb.sync_once()?;
    let client_b_ok = fs::read(dir_b.join(&rel))? == f.expected_final.as_bytes();

    let ok = trunc_attr.size == f.truncate_len
        && flush_rep.uploaded == 1
        && flush_rep.mkdirs == 1
        && server_ok
        && client_b_ok
        && !vfs.getattr(file_attr.ino)?.dirty;
    Ok((
        ok,
        format!(
            "mkdirs={} uploaded={} server_ok={server_ok} client_b_ok={client_b_ok}",
            flush_rep.mkdirs, flush_rep.uploaded
        ),
    ))
}

// ---------------------------------------------------------------------------
// 76. VFS rename, cross-directory move, directory subtree rename & cycle guard
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsRenameFixture {
    seed_file: String,
    seed_content: String,
    renamed_file: String,
    moved_dir: String,
    moved_name: String,
}

fn eval_vfs_rename_move_subtree(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsRenameFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let orig_item = server
        .put_file_direct(&f.seed_file, f.seed_content.as_bytes().to_vec())
        .ok_or("seed failed")?;
    server.put_file_direct("tree/sub/leaf.txt", b"leaf-data".to_vec());

    let g = TempDirGuard::new("vfs-76")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
    vfs.sync_metadata()?;

    // 1. In-place rename then move into newly created dir
    vfs.rename(VFS_ROOT_INO, &f.seed_file, VFS_ROOT_INO, &f.renamed_file)?;
    let dst_dir = vfs.mkdir(VFS_ROOT_INO, &f.moved_dir, 0o755)?;
    vfs.rename(VFS_ROOT_INO, &f.renamed_file, dst_dir.ino, &f.moved_name)?;

    // 2. Reject moving directory into its own descendant (EINVAL)
    let tree_dir = vfs.lookup(VFS_ROOT_INO, "tree")?;
    let sub_dir = vfs.lookup(tree_dir.ino, "sub")?;
    let cycle_einval = vfs
        .rename(VFS_ROOT_INO, "tree", sub_dir.ino, "tree-loop")
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Einval);

    // 3. Rename directory with nested children
    vfs.rename(VFS_ROOT_INO, "tree", VFS_ROOT_INO, "tree_v2")?;
    let leaf_after = vfs.resolve_path("tree_v2/sub/leaf.txt")?;
    let fh = vfs.open(leaf_after.ino, OpenFlags::READ)?;
    let leaf_bytes = vfs.read(leaf_after.ino, fh, 0, 64)?;
    vfs.release(leaf_after.ino, fh)?;

    let flush = vfs.flush_upload_queue()?;
    let final_rel = format!("{}/{}", f.moved_dir, f.moved_name);
    let remote_item = server.active_item_by_path(&final_rel);
    let id_preserved = remote_item.as_ref().is_some_and(|i| i.id == orig_item.id);
    let remote_files = server.active_files();

    let ok = cycle_einval
        && id_preserved
        && leaf_bytes == b"leaf-data"
        && remote_files.get(&final_rel) == Some(&f.seed_content.as_bytes().to_vec())
        && remote_files.get("tree_v2/sub/leaf.txt") == Some(&b"leaf-data".to_vec());
    Ok((
        ok,
        format!(
            "id_preserved={id_preserved} cycle_einval={cycle_einval} renamed_ops={} subtree_ok={}",
            flush.renamed,
            remote_files.contains_key("tree_v2/sub/leaf.txt")
        ),
    ))
}

// ---------------------------------------------------------------------------
// 77. VFS unlink, mkdir, rmdir & ENOTEMPTY / EISDIR / ENOTDIR
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsUnlinkRmdirFixture {
    dir_name: String,
    child_file: String,
    child_body: String,
}

fn eval_vfs_unlink_mkdir_rmdir_errnos(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsUnlinkRmdirFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let full_rel = format!("{}/{}", f.dir_name, f.child_file);
    server.put_file_direct(&full_rel, f.child_body.as_bytes().to_vec());
    let g = TempDirGuard::new("vfs-77")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
    vfs.sync_metadata()?;

    let dir = vfs.lookup(VFS_ROOT_INO, &f.dir_name)?;
    let enotempty = vfs
        .rmdir(VFS_ROOT_INO, &f.dir_name)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Enotempty);
    let eisdir = vfs
        .unlink(VFS_ROOT_INO, &f.dir_name)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Eisdir);
    let enotdir = vfs
        .rmdir(dir.ino, &f.child_file)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Enotdir);

    vfs.unlink(dir.ino, &f.child_file)?;
    vfs.rmdir(VFS_ROOT_INO, &f.dir_name)?;
    let flush = vfs.flush_upload_queue()?;

    let server_empty = server.active_files().is_empty() && server.active_dirs().is_empty();
    let ok = enotempty && eisdir && enotdir && flush.deleted >= 2 && server_empty;
    Ok((
        ok,
        format!(
            "enotempty={enotempty} eisdir={eisdir} enotdir={enotdir} deleted={} server_empty={server_empty}",
            flush.deleted
        ),
    ))
}

// ---------------------------------------------------------------------------
// 78. VFS OneDrive-illegal filenames -> EINVAL on create/mkdir/rename
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsIllegalNamesFixture {
    illegal_names: Vec<String>,
}

fn eval_vfs_illegal_names_einval(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsIllegalNamesFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vfs-78")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;

    let (ok_file, fh) = vfs.create(VFS_ROOT_INO, "valid.txt", 0o644)?;
    vfs.release(ok_file.ino, fh)?;

    let mut rejected = 0usize;
    for bad in &f.illegal_names {
        let c_err = vfs
            .create(VFS_ROOT_INO, bad, 0o644)
            .err()
            .is_some_and(|e| e.errno == PosixErrno::Einval);
        let m_err = vfs
            .mkdir(VFS_ROOT_INO, bad, 0o755)
            .err()
            .is_some_and(|e| e.errno == PosixErrno::Einval);
        let r_err = vfs
            .rename(VFS_ROOT_INO, "valid.txt", VFS_ROOT_INO, bad)
            .err()
            .is_some_and(|e| e.errno == PosixErrno::Einval);
        if c_err && m_err && r_err {
            rejected += 1;
        }
    }

    let ok = rejected == f.illegal_names.len() && !f.illegal_names.is_empty();
    Ok((
        ok,
        format!("rejected_einval={rejected}/{}", f.illegal_names.len()),
    ))
}

// ---------------------------------------------------------------------------
// 79. VFS case-insensitive EEXIST & lookup parity
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsCaseFixture {
    original_name: String,
    colliding_name: String,
    folder_name: String,
    colliding_folder: String,
}

fn eval_vfs_case_insensitive_eexist(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsCaseFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vfs-79")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;

    let (a, fh) = vfs.create(VFS_ROOT_INO, &f.original_name, 0o644)?;
    vfs.release(a.ino, fh)?;
    let file_eexist = vfs
        .create(VFS_ROOT_INO, &f.colliding_name, 0o644)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Eexist);
    let lookup_same = vfs.lookup(VFS_ROOT_INO, &f.colliding_name)?.ino == a.ino;

    let d = vfs.mkdir(VFS_ROOT_INO, &f.folder_name, 0o755)?;
    let dir_eexist = vfs
        .mkdir(VFS_ROOT_INO, &f.colliding_folder, 0o755)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Eexist);
    let dir_lookup = vfs.lookup(VFS_ROOT_INO, &f.colliding_folder)?.ino == d.ino;

    let ok = file_eexist && lookup_same && dir_eexist && dir_lookup;
    Ok((
        ok,
        format!("file_eexist={file_eexist} dir_eexist={dir_eexist} case_lookup_ok={lookup_same}"),
    ))
}

// ---------------------------------------------------------------------------
// 80. VFS dirty writeback survives concurrent remote delta refresh
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsDirtyRefreshFixture {
    dirty_path: String,
    dirty_content: String,
    remote_new_path: String,
    remote_new_content: String,
}

fn eval_vfs_dirty_survives_delta_refresh(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsDirtyRefreshFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct(&f.dirty_path, b"base-v1".to_vec());
    let g = TempDirGuard::new("vfs-80")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
    vfs.sync_metadata()?;

    let attr = vfs.resolve_path(&f.dirty_path)?;
    let fh = vfs.open(attr.ino, OpenFlags::RDWR.union(OpenFlags::TRUNC))?;
    vfs.write(attr.ino, fh, 0, f.dirty_content.as_bytes())?;
    vfs.flush(attr.ino, fh)?;

    // Remote adds an unrelated file while our dirty buffer is unflushed to Graph.
    server.put_file_direct(&f.remote_new_path, f.remote_new_content.as_bytes().to_vec());
    let refresh = vfs.sync_metadata()?;

    let read_dirty = vfs.read(attr.ino, fh, 0, 256)?;
    vfs.release(attr.ino, fh)?;

    let new_attr = vfs.resolve_path(&f.remote_new_path)?;
    let fh2 = vfs.open(new_attr.ino, OpenFlags::READ)?;
    let read_new = vfs.read(new_attr.ino, fh2, 0, 256)?;
    vfs.release(new_attr.ino, fh2)?;

    let flush = vfs.flush_upload_queue()?;
    let server_dirty_ok =
        server.active_files().get(&f.dirty_path) == Some(&f.dirty_content.as_bytes().to_vec());

    let ok = refresh.dirty_preserved >= 1
        && read_dirty == f.dirty_content.as_bytes()
        && read_new == f.remote_new_content.as_bytes()
        && flush.uploaded == 1
        && server_dirty_ok;
    Ok((
        ok,
        format!(
            "dirty_preserved={} remote_new_ok={} uploaded_ok={server_dirty_ok}",
            refresh.dirty_preserved,
            read_new == f.remote_new_content.as_bytes()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 81. VFS thread-safe concurrent readers & writers
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsConcurrentFixture {
    worker_count: usize,
    payload_bytes: usize,
}

fn eval_vfs_concurrent_multithreaded(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsConcurrentFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let shared_payload: Vec<u8> = (0..f.payload_bytes)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    server.put_file_direct("shared_read.bin", shared_payload.clone());

    let g = TempDirGuard::new("vfs-81")?;
    let vfs = Arc::new(VfsProjection::mount(fast_vfs_config(
        g.path(),
        server.base_url(),
    ))?);
    vfs.sync_metadata()?;

    let mut handles = Vec::new();
    for tid in 0..f.worker_count {
        let v = Arc::clone(&vfs);
        let expected = shared_payload.clone();
        handles.push(thread::spawn(move || -> Result<bool, String> {
            // Concurrent transparent hydration read
            let shared_attr = v
                .resolve_path("shared_read.bin")
                .map_err(|e| e.to_string())?;
            let fh = v
                .open(shared_attr.ino, OpenFlags::READ)
                .map_err(|e| e.to_string())?;
            let got = v
                .read(shared_attr.ino, fh, 0, expected.len() + 16)
                .map_err(|e| e.to_string())?;
            v.release(shared_attr.ino, fh).map_err(|e| e.to_string())?;
            if got != expected {
                return Ok(false);
            }

            // Concurrent independent file create/write/flush
            let fname = format!("worker_{tid}.txt");
            let body = format!("written-by-thread-{tid}");
            let (attr, wfh) = v
                .create(VFS_ROOT_INO, &fname, 0o644)
                .map_err(|e| e.to_string())?;
            v.write(attr.ino, wfh, 0, body.as_bytes())
                .map_err(|e| e.to_string())?;
            v.flush(attr.ino, wfh).map_err(|e| e.to_string())?;
            v.release(attr.ino, wfh).map_err(|e| e.to_string())?;
            Ok(true)
        }));
    }

    let mut all_workers_ok = true;
    for h in handles {
        match h.join() {
            Ok(Ok(true)) => {}
            _ => all_workers_ok = false,
        }
    }

    let flush = vfs.flush_upload_queue()?;
    let active = server.active_files();
    let all_uploaded = (0..f.worker_count).all(|tid| {
        active.get(&format!("worker_{tid}.txt"))
            == Some(&format!("written-by-thread-{tid}").into_bytes())
    });

    let ok = all_workers_ok && all_uploaded && flush.uploaded == f.worker_count;
    Ok((
        ok,
        format!(
            "workers={} all_ok={all_workers_ok} uploaded={} server_match={all_uploaded}",
            f.worker_count, flush.uploaded
        ),
    ))
}

// ---------------------------------------------------------------------------
// 82. VFS dehydrate / dirty guard / re-hydrate cycle
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsDehydrateFixture {
    path: String,
    content: String,
}

fn eval_vfs_dehydrate_rehydrate(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsDehydrateFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct(&f.path, f.content.as_bytes().to_vec());
    let g = TempDirGuard::new("vfs-82")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
    vfs.sync_metadata()?;

    let attr = vfs.resolve_path(&f.path)?;
    let fh = vfs.open(attr.ino, OpenFlags::READ)?;
    let b1 = vfs.read(attr.ino, fh, 0, 256)?;
    vfs.release(attr.ino, fh)?;
    let hydrated_1 = vfs.getattr(attr.ino)?.placeholder_state == PlaceholderState::Hydrated;

    // Dehydrate clean file -> CloudOnly
    vfs.dehydrate_inode(attr.ino)?;
    let cloud_again = vfs.getattr(attr.ino)?.placeholder_state == PlaceholderState::CLOUD_ONLY;

    // Transparently re-hydrate on read
    let fh2 = vfs.open(attr.ino, OpenFlags::READ)?;
    let b2 = vfs.read(attr.ino, fh2, 0, 256)?;
    vfs.release(attr.ino, fh2)?;

    // Dirty file refuses dehydration (EACCES)
    let wfh = vfs.open(attr.ino, OpenFlags::RDWR)?;
    vfs.write(attr.ino, wfh, 0, b"dirty!")?;
    let dirty_refused = vfs
        .dehydrate_inode(attr.ino)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Eacces);
    vfs.release(attr.ino, wfh)?;

    let ok = hydrated_1
        && cloud_again
        && b1 == f.content.as_bytes()
        && b2 == f.content.as_bytes()
        && dirty_refused
        && server.content_get_count() == 2;
    Ok((
        ok,
        format!(
            "dehydrated={cloud_again} rehydrated_ok={} dirty_refused={dirty_refused} gets={}",
            b2 == f.content.as_bytes(),
            server.content_get_count()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 83. VFS transparent encrypted vault read/write
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsVaultFixture {
    vault_key_hex: String,
    vault_folder: String,
    file_name: String,
    secret_content: String,
}

fn eval_vfs_encrypted_vault_rw(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsVaultFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vfs-83")?;
    let key = VaultKey::from_hex(&f.vault_key_hex)?;
    let ring = VaultKeyRing::new(key, Some(f.vault_folder.clone()));

    let cfg_a = fast_vfs_config(&g.path().join("a"), server.base_url()).with_vault(ring.clone());
    let vfs_a = VfsProjection::mount(cfg_a)?;
    let vdir = vfs_a.mkdir(VFS_ROOT_INO, &f.vault_folder, 0o755)?;
    let (vfile, fh) = vfs_a.create(vdir.ino, &f.file_name, 0o644)?;
    vfs_a.write(vfile.ino, fh, 0, f.secret_content.as_bytes())?;
    vfs_a.flush(vfile.ino, fh)?;
    vfs_a.release(vfile.ino, fh)?;
    vfs_a.flush_upload_queue()?;

    // Verify server NEVER sees plaintext filename or plaintext bytes!
    let remote_files = server.active_files();
    let zero_knowledge = !remote_files.is_empty()
        && remote_files.keys().all(|k| !k.contains(&f.file_name))
        && remote_files.values().all(|v| {
            !String::from_utf8_lossy(v).contains(&f.secret_content) && v.starts_with(b"ODV1")
        });

    // Second VFS mount with the same VaultKeyRing syncs metadata and transparently decrypts on read!
    let cfg_b = fast_vfs_config(&g.path().join("b"), server.base_url()).with_vault(ring);
    let vfs_b = VfsProjection::mount(cfg_b)?;
    vfs_b.sync_metadata()?;
    let rel = format!("{}/{}", f.vault_folder, f.file_name);
    let attr_b = vfs_b.resolve_path(&rel)?;
    let fh_b = vfs_b.open(attr_b.ino, OpenFlags::READ)?;
    let decrypted = vfs_b.read(attr_b.ino, fh_b, 0, 512)?;
    vfs_b.release(attr_b.ino, fh_b)?;

    let ok = zero_knowledge && decrypted == f.secret_content.as_bytes();
    Ok((
        ok,
        format!(
            "zero_knowledge={zero_knowledge} decrypted_ok={}",
            decrypted == f.secret_content.as_bytes()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 84. VFS SQLite WAL restart persistence
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsRestartFixture {
    path: String,
    payload: String,
}

fn eval_vfs_sqlite_wal_restart(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsRestartFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vfs-84")?;

    let saved_ino = {
        let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
        let (attr, fh) = vfs.create(VFS_ROOT_INO, &f.path, 0o644)?;
        vfs.write(attr.ino, fh, 0, f.payload.as_bytes())?;
        vfs.flush(attr.ino, fh)?;
        vfs.release(attr.ino, fh)?;
        attr.ino
    };

    // Reopen fresh VfsProjection over the same SQLite WAL DB & cache dir without flushing yet!
    let vfs2 = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
    let restored = vfs2.resolve_path(&f.path)?;
    let ino_preserved = restored.ino == saved_ino && restored.dirty;
    let fh = vfs2.open(restored.ino, OpenFlags::READ)?;
    let read_before_flush = vfs2.read(restored.ino, fh, 0, 512)?;
    vfs2.release(restored.ino, fh)?;

    let flush = vfs2.flush_upload_queue()?;
    let server_ok = server.active_files().get(&f.path) == Some(&f.payload.as_bytes().to_vec());

    let ok = ino_preserved
        && read_before_flush == f.payload.as_bytes()
        && flush.uploaded == 1
        && server_ok;
    Ok((
        ok,
        format!(
            "ino_preserved={ino_preserved} dirty_restored_ok={} flushed_after_restart={server_ok}",
            read_before_flush == f.payload.as_bytes()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 85. CAS dual-hash (QuickXorHash, SHA-256) dedup & range read basics
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CasBasicFixture {
    payload_a: String,
    payload_b: String,
}

fn eval_cas_dual_hash_dedup(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CasBasicFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("cas-85")?;
    let cas = ContentAddressedStore::open_standalone(g.path().join("cas"))?;

    let i1 = cas.put_and_attach("me", "docs/a.txt", f.payload_a.as_bytes())?;
    let i2 = cas.put_and_attach("sp-1", "shared/a_copy.txt", f.payload_a.as_bytes())?;
    let i3 = cas.put_and_attach("sp-2", "archive/b.txt", f.payload_b.as_bytes())?;

    let got_a = cas.get_bytes(&i1.key)?;
    let range_a = cas.get_range(&i1.key, 2, 5)?;
    let stats = cas.stats()?;
    let verify = cas.verify_integrity()?;

    let ok = !i1.deduplicated
        && i2.deduplicated
        && i1.key == i2.key
        && i2.ref_count == 2
        && !i3.deduplicated
        && got_a == f.payload_a.as_bytes()
        && range_a == f.payload_a.as_bytes()[2..7.min(f.payload_a.len())]
        && stats.unique_blobs == 2
        && stats.logical_refs == 3
        && verify.valid_blobs == 2
        && verify.corrupted_blobs.is_empty();
    Ok((
        ok,
        format!(
            "unique_blobs={} refs={} rc_a={} savings={:.1}% verified={}",
            stats.unique_blobs,
            stats.logical_refs,
            i2.ref_count,
            stats.dedup_savings_pct,
            verify.valid_blobs
        ),
    ))
}

// ---------------------------------------------------------------------------
// 86. CAS >50% cache space savings across Personal OneDrive + SharePoint libraries
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CasCrossDriveFixture {
    file_count: usize,
    file_size_bytes: usize,
    min_savings_pct: f64,
}

fn eval_cas_cross_drive_savings(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CasCrossDriveFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.create_drive("sp-eng", Some("site-corp"), "Engineering");
    server.create_drive("sp-ops", Some("site-corp"), "Operations");

    // Seed identical file trees across Personal OneDrive + 2 SharePoint libraries!
    for i in 0..f.file_count {
        let path = format!("library/file_{i:02}.bin");
        let payload: Vec<u8> = (0..f.file_size_bytes)
            .map(|b| ((b.wrapping_mul(17) + i * 13) & 0xFF) as u8)
            .collect();
        server.put_file_direct_in_drive("me", &path, payload.clone());
        server.put_file_direct_in_drive("sp-eng", &path, payload.clone());
        server.put_file_direct_in_drive("sp-ops", &path, payload);
    }

    let g = TempDirGuard::new("cas-86")?;
    let db_path = g.path().join("shared.db");
    let cas_dir = g.path().join("cas");
    let tm = Arc::new(TokenManager::new(None, None));
    let mut mgr = MultiDriveManager::new(&db_path, tm, None, None).with_cas_dir(&cas_dir)?;

    mgr.add_drive(DiskSyncConfig::for_drive(
        g.path().join("me"),
        &db_path,
        "host",
        server.base_url(),
        DriveTarget::Me,
    ))?;
    mgr.add_drive(DiskSyncConfig::for_drive(
        g.path().join("sp-eng"),
        &db_path,
        "host",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "site-corp".into(),
            drive_id: "sp-eng".into(),
        },
    ))?;
    mgr.add_drive(DiskSyncConfig::for_drive(
        g.path().join("sp-ops"),
        &db_path,
        "host",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "site-corp".into(),
            drive_id: "sp-ops".into(),
        },
    ))?;

    mgr.sync_all()?;
    let stats = mgr.cas_store().ok_or("cas missing")?.stats()?;

    let ok = stats.unique_blobs == f.file_count
        && stats.logical_refs == f.file_count * 3
        && stats.dedup_savings_pct > f.min_savings_pct;
    Ok((
        ok,
        format!(
            "drives=3 refs={} unique_blobs={} logical={}B physical={}B savings={:.1}%",
            stats.logical_refs,
            stats.unique_blobs,
            stats.logical_bytes,
            stats.physical_bytes,
            stats.dedup_savings_pct
        ),
    ))
}

// ---------------------------------------------------------------------------
// 87. CAS Copy-on-Write edit isolation
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CasCowFixture {
    original: String,
    edited: String,
}

fn eval_cas_cow_edit_isolation(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CasCowFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("cas-87")?;
    let cas = ContentAddressedStore::open_standalone(g.path().join("cas"))?;

    let orig_a = cas.put_and_attach("me", "doc.txt", f.original.as_bytes())?;
    let orig_b = cas.put_and_attach("sp-1", "doc.txt", f.original.as_bytes())?;
    let mat_b = g.path().join("mat_b.txt");
    cas.materialize_copy(&orig_b.key, &mat_b)?;

    // Copy-on-write edit on drive "me"
    let edited_a = cas.copy_on_write_edit("me", "doc.txt", f.edited.as_bytes())?;

    let key_b_after = cas
        .lookup_ref("sp-1", "doc.txt")?
        .ok_or("missing sp-1 ref")?;
    let bytes_b = cas.get_bytes(&key_b_after)?;
    let bytes_a = cas.get_bytes(&edited_a.key)?;
    let mat_b_bytes = fs::read(&mat_b)?;

    let ok = orig_a.key == orig_b.key
        && edited_a.key != orig_a.key
        && cas.ref_count(&orig_a.key)? == 1
        && cas.ref_count(&edited_a.key)? == 1
        && bytes_a == f.edited.as_bytes()
        && bytes_b == f.original.as_bytes()
        && mat_b_bytes == f.original.as_bytes();
    Ok((
        ok,
        format!(
            "cow_isolated={} orig_rc={} edited_rc={}",
            bytes_b == f.original.as_bytes(),
            cas.ref_count(&orig_a.key)?,
            cas.ref_count(&edited_a.key)?
        ),
    ))
}

// ---------------------------------------------------------------------------
// 88. CAS GC refcount=0 & crash-orphan safety (live blobs never deleted!)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CasGcFixture {
    live_data: String,
    dead_data: String,
    orphan_data: String,
}

fn eval_cas_gc_refcount_orphan_safety(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CasGcFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("cas-88")?;
    let cas = ContentAddressedStore::open_standalone(g.path().join("cas"))?;

    let live = cas.put_and_attach("me", "live.txt", f.live_data.as_bytes())?;
    let dead = cas.put_and_attach("me", "dead.txt", f.dead_data.as_bytes())?;
    let _ = cas.detach_ref("me", "dead.txt")?;

    // Inject an unindexed crash-orphan blob on disk under objects/zz/
    let orphan_path = cas.root_dir().join("objects/zz/orphan-crash.blob");
    fs::create_dir_all(orphan_path.parent().ok_or("parent")?)?;
    fs::write(&orphan_path, f.orphan_data.as_bytes())?;

    let gc = cas.gc()?;
    let live_intact =
        cas.blob_exists(&live.key)? && cas.get_bytes(&live.key)? == f.live_data.as_bytes();
    let dead_gone = !cas.blob_exists(&dead.key)?;
    let orphan_gone = !orphan_path.exists();

    let ok = gc.blobs_removed == 1
        && gc.orphan_files_removed == 1
        && gc.live_blobs_remaining == 1
        && live_intact
        && dead_gone
        && orphan_gone;
    Ok((
        ok,
        format!(
            "blobs_removed={} orphans_removed={} reclaimed={}B live_intact={live_intact}",
            gc.blobs_removed, gc.orphan_files_removed, gc.bytes_reclaimed
        ),
    ))
}

// ---------------------------------------------------------------------------
// 89. CAS dual-hash bitrot corruption detection
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CasBitrotFixture {
    payload: String,
}

fn eval_cas_bitrot_detection(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CasBitrotFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("cas-89")?;
    let cas = ContentAddressedStore::open_standalone(g.path().join("cas"))?;

    let info = cas.put_and_attach("me", "data.bin", f.payload.as_bytes())?;
    let mut corrupted = fs::read(&info.physical_path)?;
    if let Some(first) = corrupted.first_mut() {
        *first ^= 0xFF;
    }
    fs::write(&info.physical_path, &corrupted)?;

    let read_rejected = matches!(
        cas.get_bytes(&info.key),
        Err(CoreError::HashMismatch { .. })
    );
    let verify = cas.verify_integrity()?;
    let verify_flagged = verify.corrupted_blobs == vec![info.key];

    let ok = read_rejected && verify_flagged;
    Ok((
        ok,
        format!("read_rejected={read_rejected} verify_flagged={verify_flagged}"),
    ))
}

// ---------------------------------------------------------------------------
// 90. End-to-end VFS + CAS dedup + CoW write + unlink + GC
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsCasCowFixture {
    shared_body: String,
    edited_body: String,
}

fn eval_vfs_cas_dedup_cow_gc(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsCasCowFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct("a.txt", f.shared_body.as_bytes().to_vec());
    server.put_file_direct("b.txt", f.shared_body.as_bytes().to_vec());

    let g = TempDirGuard::new("vfs-90")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
    vfs.sync_metadata()?;

    // Hydrate both identical files via VFS -> 1 physical CAS blob!
    let a = vfs.resolve_path("a.txt")?;
    let b = vfs.resolve_path("b.txt")?;
    let fha = vfs.open(a.ino, OpenFlags::READ)?;
    let _ = vfs.read(a.ino, fha, 0, 512)?;
    vfs.release(a.ino, fha)?;
    let fhb = vfs.open(b.ino, OpenFlags::READ)?;
    let _ = vfs.read(b.ino, fhb, 0, 512)?;
    vfs.release(b.ino, fhb)?;

    let cas = vfs.cas_store().ok_or("cas missing")?;
    let stats_dedup = cas.stats()?;
    let dedup_ok = stats_dedup.unique_blobs == 1 && stats_dedup.logical_refs == 2;

    // CoW write on a.txt -> b.txt untouched!
    let wfha = vfs.open(a.ino, OpenFlags::RDWR.union(OpenFlags::TRUNC))?;
    vfs.write(a.ino, wfha, 0, f.edited_body.as_bytes())?;
    vfs.flush(a.ino, wfha)?;
    vfs.release(a.ino, wfha)?;
    vfs.flush_upload_queue()?;

    let fhb2 = vfs.open(b.ino, OpenFlags::READ)?;
    let b_after = vfs.read(b.ino, fhb2, 0, 512)?;
    vfs.release(b.ino, fhb2)?;

    // Unlink b.txt -> original CAS blob becomes refcount=0 and GC reclaims it!
    vfs.unlink(VFS_ROOT_INO, "b.txt")?;
    let gc = cas.gc()?;

    let ok = dedup_ok
        && b_after == f.shared_body.as_bytes()
        && gc.blobs_removed == 1
        && gc.live_blobs_remaining == 1;
    Ok((
        ok,
        format!(
            "dedup_1blob={dedup_ok} b_intact={} gc_removed={} gc_live={}",
            b_after == f.shared_body.as_bytes(),
            gc.blobs_removed,
            gc.live_blobs_remaining
        ),
    ))
}

// ---------------------------------------------------------------------------
// 91. /me/drive/sharedWithMe discovery & permissions parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SharedDiscoveryFixture {
    ro_file: String,
    rw_file: String,
    ro_owner: String,
    rw_owner: String,
}

fn eval_shared_with_me_discovery(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SharedDiscoveryFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.create_drive("drive-alice", None, "Alice OneDrive");
    server.create_drive("drive-bob", None, "Bob OneDrive");
    server.put_file_direct_in_drive("drive-alice", &f.ro_file, b"alice-ro-doc".to_vec());
    server.put_file_direct_in_drive("drive-bob", &f.rw_file, b"bob-rw-doc".to_vec());
    server.share_item_with_me("drive-alice", &f.ro_file, true, &f.ro_owner);
    server.share_item_with_me("drive-bob", &f.rw_file, false, &f.rw_owner);

    let g = TempDirGuard::new("shared-91")?;
    let client = DiskSyncClient::open(fast_config(g.path().join("me"), "host", server.base_url()))?;
    let discovered = client.discover_shared_with_me()?;

    let ro = discovered.iter().find(|i| i.name == f.ro_file);
    let rw = discovered.iter().find(|i| i.name == f.rw_file);

    let ok = discovered.len() == 2
        && ro.is_some_and(|i| {
            i.permission == SharedPermission::ReadOnly
                && i.remote_drive_id == "drive-alice"
                && i.owner_display_name.as_deref() == Some(f.ro_owner.as_str())
        })
        && rw.is_some_and(|i| {
            i.permission == SharedPermission::ReadWrite
                && i.remote_drive_id == "drive-bob"
                && i.owner_display_name.as_deref() == Some(f.rw_owner.as_str())
        });
    Ok((
        ok,
        format!(
            "discovered={} ro_ok={} rw_ok={}",
            discovered.len(),
            ro.is_some(),
            rw.is_some()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 92. Read-only sharedWithMe VFS mount strictly enforces PosixErrno::EACCES
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SharedRoVfsFixture {
    folder_name: String,
    file_name: String,
    content: String,
}

fn eval_shared_with_me_ro_vfs_eacces(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SharedRoVfsFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.create_drive("drive-alice", None, "Alice");
    let full = format!("{}/{}", f.folder_name, f.file_name);
    server.put_file_direct_in_drive("drive-alice", &full, f.content.as_bytes().to_vec());
    server.share_item_with_me("drive-alice", &f.folder_name, true, "Alice");

    let g = TempDirGuard::new("shared-92")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
    let mounts = vfs.mount_shared_with_me()?;

    let dir_attr = vfs.resolve_path(&format!("SharedWithMe/{}", f.folder_name))?;
    let file_attr = vfs.lookup(dir_attr.ino, &f.file_name)?;
    let fh = vfs.open(file_attr.ino, OpenFlags::READ)?;
    let read_ok = vfs.read(file_attr.ino, fh, 0, 256)? == f.content.as_bytes();
    vfs.release(file_attr.ino, fh)?;

    // Every single mutating POSIX op MUST return EACCES!
    let e1 = vfs
        .open(file_attr.ino, OpenFlags::RDWR)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Eacces);
    let e2 = vfs
        .truncate(file_attr.ino, 0)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Eacces);
    let e3 = vfs
        .create(dir_attr.ino, "evil.txt", 0o644)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Eacces);
    let e4 = vfs
        .mkdir(dir_attr.ino, "evil_dir", 0o755)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Eacces);
    let e5 = vfs
        .unlink(dir_attr.ino, &f.file_name)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Eacces);
    let e6 = vfs
        .rename(dir_attr.ino, &f.file_name, dir_attr.ino, "renamed.txt")
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Eacces);
    let e7 = vfs
        .rmdir(vfs.resolve_path("SharedWithMe")?.ino, &f.folder_name)
        .err()
        .is_some_and(|e| e.errno == PosixErrno::Eacces);

    let owner_intact = server.active_files_in_drive("drive-alice").get(&full)
        == Some(&f.content.as_bytes().to_vec());
    let ok = mounts.len() == 1 && read_ok && e1 && e2 && e3 && e4 && e5 && e6 && e7 && owner_intact;
    Ok((
        ok,
        format!(
            "read_ok={read_ok} all_7_eacces={} owner_intact={owner_intact}",
            e1 && e2 && e3 && e4 && e5 && e6 && e7
        ),
    ))
}

// ---------------------------------------------------------------------------
// 93. Read-write sharedWithMe VFS round-trip back to owner's drive
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SharedRwVfsFixture {
    folder_name: String,
    existing_file: String,
    initial_body: String,
    updated_body: String,
    created_file: String,
    created_body: String,
}

fn eval_shared_with_me_rw_vfs_roundtrip(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SharedRwVfsFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.create_drive("drive-team", None, "Teams Channel");
    let existing_rel = format!("{}/{}", f.folder_name, f.existing_file);
    server.put_file_direct_in_drive(
        "drive-team",
        &existing_rel,
        f.initial_body.as_bytes().to_vec(),
    );
    server.share_item_with_me("drive-team", &f.folder_name, false, "Team Lead");

    let g = TempDirGuard::new("shared-93")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
    vfs.mount_shared_with_me()?;

    let dir_attr = vfs.resolve_path(&format!("SharedWithMe/{}", f.folder_name))?;
    let file_attr = vfs.lookup(dir_attr.ino, &f.existing_file)?;
    let fh = vfs.open(file_attr.ino, OpenFlags::RDWR.union(OpenFlags::TRUNC))?;
    vfs.write(file_attr.ino, fh, 0, f.updated_body.as_bytes())?;
    vfs.flush(file_attr.ino, fh)?;
    vfs.release(file_attr.ino, fh)?;

    let (new_attr, nfh) = vfs.create(dir_attr.ino, &f.created_file, 0o644)?;
    vfs.write(new_attr.ino, nfh, 0, f.created_body.as_bytes())?;
    vfs.flush(new_attr.ino, nfh)?;
    vfs.release(new_attr.ino, nfh)?;

    let flush = vfs.flush_upload_queue()?;
    let owner_files = server.active_files_in_drive("drive-team");
    let created_rel = format!("{}/{}", f.folder_name, f.created_file);
    let updated_ok = owner_files.get(&existing_rel) == Some(&f.updated_body.as_bytes().to_vec());
    let created_ok = owner_files.get(&created_rel) == Some(&f.created_body.as_bytes().to_vec());

    let ok = flush.uploaded == 2 && updated_ok && created_ok;
    Ok((
        ok,
        format!(
            "uploaded={} updated_ok={updated_ok} created_ok={created_ok}",
            flush.uploaded
        ),
    ))
}

// ---------------------------------------------------------------------------
// 94. DiskSyncClient sharedWithMe RO & RW mount sync
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SharedDiskSyncFixture {
    ro_file: String,
    rw_file: String,
    ro_v1: String,
    rw_v1: String,
    rw_v2_local: String,
}

fn eval_shared_with_me_disk_sync(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SharedDiskSyncFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.create_drive("drive-ro", None, "RO Owner");
    server.create_drive("drive-rw", None, "RW Owner");
    server.put_file_direct_in_drive("drive-ro", &f.ro_file, f.ro_v1.as_bytes().to_vec());
    server.put_file_direct_in_drive("drive-rw", &f.rw_file, f.rw_v1.as_bytes().to_vec());
    server.share_item_with_me("drive-ro", &f.ro_file, true, "RO Owner");
    server.share_item_with_me("drive-rw", &f.rw_file, false, "RW Owner");

    let g = TempDirGuard::new("shared-94")?;
    let local_root = g.path().join("me");
    let mut client =
        DiskSyncClient::open(fast_config(local_root.clone(), "host", server.base_url()))?;
    for item in client.discover_shared_with_me()? {
        client.mount_shared_item(&item, None)?;
    }

    let r1 = client.sync_shared_mounts()?;
    // Locally modify BOTH the read-only mount and the read-write mount
    write_disk_file(
        &local_root,
        &format!("SharedWithMe/{}", f.ro_file),
        b"unauthorized-local-edit",
    )?;
    write_disk_file(
        &local_root,
        &format!("SharedWithMe/{}", f.rw_file),
        f.rw_v2_local.as_bytes(),
    )?;
    let r2 = client.sync_shared_mounts()?;

    let ro_remote_intact = server.active_files_in_drive("drive-ro").get(&f.ro_file)
        == Some(&f.ro_v1.as_bytes().to_vec());
    let rw_remote_updated = server.active_files_in_drive("drive-rw").get(&f.rw_file)
        == Some(&f.rw_v2_local.as_bytes().to_vec());

    let ok = r1.files_downloaded == 2
        && r2.read_only_writes_blocked == 1
        && r2.files_uploaded == 1
        && ro_remote_intact
        && rw_remote_updated;
    Ok((
        ok,
        format!(
            "dl={} ro_blocked={} rw_up={} ro_intact={ro_remote_intact} rw_updated={rw_remote_updated}",
            r1.files_downloaded, r2.read_only_writes_blocked, r2.files_uploaded
        ),
    ))
}

// ---------------------------------------------------------------------------
// 95. Shared Teams folder deduplicates with personal OneDrive via shared CAS
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct SharedFolderCasFixture {
    folder_name: String,
    file_count: usize,
    file_size_bytes: usize,
}

fn eval_shared_with_me_folder_cas_dedup(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SharedFolderCasFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.create_drive("drive-teams", None, "Teams");
    for i in 0..f.file_count {
        let payload: Vec<u8> = (0..f.file_size_bytes)
            .map(|b| ((b + i * 23) & 0xFF) as u8)
            .collect();
        server.put_file_direct(&format!("personal/f{i}.bin"), payload.clone());
        server.put_file_direct_in_drive(
            "drive-teams",
            &format!("{}/f{i}.bin", f.folder_name),
            payload,
        );
    }
    server.share_item_with_me("drive-teams", &f.folder_name, true, "Teams");

    let g = TempDirGuard::new("shared-95")?;
    let mut cfg = fast_config(g.path().join("me"), "host", server.base_url())
        .with_cas_dir(g.path().join("cas"));
    cfg.db_path = g.path().join("shared.db");
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    for item in client.discover_shared_with_me()? {
        client.mount_shared_item(&item, None)?;
    }
    let srep = client.sync_shared_mounts()?;
    let stats = client.cas_store().ok_or("cas missing")?.stats()?;

    let ok = srep.cas_dedup_hits == f.file_count
        && stats.unique_blobs == f.file_count
        && stats.logical_refs == f.file_count * 2
        && stats.dedup_savings_pct >= 50.0;
    Ok((
        ok,
        format!(
            "dedup_hits={} unique_blobs={} refs={} savings={:.1}%",
            srep.cas_dedup_hits, stats.unique_blobs, stats.logical_refs, stats.dedup_savings_pct
        ),
    ))
}

// ---------------------------------------------------------------------------
// 96. Office HTTP 423 Locked upload deferral (0 conflict copies, local intact)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Office423DeferFixture {
    locked_file: String,
    unlocked_file: String,
    local_edit: String,
    unlocked_edit: String,
    retry_after_secs: u64,
}

fn eval_office_423_upload_deferral(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Office423DeferFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct(&f.locked_file, b"base-docx".to_vec());
    server.put_file_direct(&f.unlocked_file, b"base-txt".to_vec());

    let g = TempDirGuard::new("lock-96")?;
    let dir_a = g.path().join("a");
    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    ca.sync_once()?;

    // Office opens locked_file for co-authoring!
    server.lock_item(&f.locked_file, Some(f.retry_after_secs));
    write_disk_file(&dir_a, &f.locked_file, f.local_edit.as_bytes())?;
    write_disk_file(&dir_a, &f.unlocked_file, f.unlocked_edit.as_bytes())?;

    let rep = ca.sync_once()?;
    let locked_rows = ca.list_locked_items()?;
    let conflicts = ca.list_conflicts()?;
    let local_intact = fs::read(dir_a.join(&f.locked_file))? == f.local_edit.as_bytes();
    let unlocked_synced =
        server.active_files().get(&f.unlocked_file) == Some(&f.unlocked_edit.as_bytes().to_vec());
    let zero_conflict_copies = server.active_files().keys().all(|k| !k.contains("host-a"));

    let ok = rep.deferred_423_locked == 1
        && locked_rows.len() == 1
        && locked_rows[0].path == f.locked_file
        && locked_rows[0].retry_after_secs == Some(f.retry_after_secs)
        && conflicts.is_empty()
        && zero_conflict_copies
        && local_intact
        && unlocked_synced
        && server.locked_423_count() >= 1;
    Ok((
        ok,
        format!(
            "deferred={} conflicts={} local_intact={local_intact} unlocked_ok={unlocked_synced} 423_count={}",
            rep.deferred_423_locked,
            conflicts.len(),
            server.locked_423_count()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 97. Office HTTP 423 Locked -> repeated deferrals -> unlock -> clean convergence
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Office423ConvergeFixture {
    path: String,
    base_content: String,
    edited_content: String,
    locked_cycles: usize,
}

fn eval_office_423_unlock_convergence(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Office423ConvergeFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct(&f.path, f.base_content.as_bytes().to_vec());

    let g = TempDirGuard::new("lock-97")?;
    let dir_a = g.path().join("a");
    let dir_b = g.path().join("b");
    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    let mut cb = DiskSyncClient::open(fast_config(dir_b.clone(), "host-b", server.base_url()))?;
    ca.sync_once()?;
    cb.sync_once()?;

    server.lock_item(&f.path, Some(2));
    write_disk_file(&dir_a, &f.path, f.edited_content.as_bytes())?;

    for _ in 0..f.locked_cycles {
        let r = ca.sync_once()?;
        if r.deferred_423_locked != 1 {
            return Ok((false, "expected 423 deferral during locked cycle".into()));
        }
    }
    let retry_count_while_locked = ca
        .list_locked_items()?
        .first()
        .map(|l| l.retry_count)
        .unwrap_or(0);

    // Office closes document -> lock released!
    server.unlock_item(&f.path);
    let retry_rep = ca.retry_locked_items()?;
    cb.sync_once()?;

    let locked_after = ca.list_locked_items()?;
    let conflicts_after = ca.list_conflicts()?;
    let converged = fs::read(dir_a.join(&f.path))? == f.edited_content.as_bytes()
        && fs::read(dir_b.join(&f.path))? == f.edited_content.as_bytes()
        && server.active_files().len() == 1;

    let ok = retry_count_while_locked >= f.locked_cycles as u32
        && retry_rep.recovered == 1
        && locked_after.is_empty()
        && conflicts_after.is_empty()
        && converged;
    Ok((
        ok,
        format!(
            "locked_retries={retry_count_while_locked} recovered={} conflicts=0 converged={converged}",
            retry_rep.recovered
        ),
    ))
}

// ---------------------------------------------------------------------------
// 98. Office HTTP 423 Locked rename & delete deferral + unlock completion
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Office423RenameDeleteFixture {
    rename_from: String,
    rename_to: String,
    delete_path: String,
}

fn eval_office_423_rename_delete_deferral(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Office423RenameDeleteFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct(&f.rename_from, b"rename-body-423".to_vec());
    server.put_file_direct(&f.delete_path, b"delete-body-423".to_vec());

    let g = TempDirGuard::new("lock-98")?;
    let dir_a = g.path().join("a");
    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    ca.sync_once()?;

    server.lock_item(&f.rename_from, Some(3));
    server.lock_item(&f.delete_path, Some(3));
    fs::rename(dir_a.join(&f.rename_from), dir_a.join(&f.rename_to))?;
    fs::remove_file(dir_a.join(&f.delete_path))?;

    let r1 = ca.sync_once()?;
    let locked_mid = ca.list_locked_items()?.len();

    server.unlock_item(&f.rename_from);
    server.unlock_item(&f.delete_path);
    let r2 = ca.sync_once()?;

    let srv = server.active_files();
    let ok = r1.deferred_423_locked == 2
        && locked_mid == 2
        && r2.locked_items_recovered == 2
        && ca.list_locked_items()?.is_empty()
        && srv.contains_key(&f.rename_to)
        && !srv.contains_key(&f.rename_from)
        && !srv.contains_key(&f.delete_path);
    Ok((
        ok,
        format!(
            "deferred={} recovered={} renamed_ok={} deleted_ok={}",
            r1.deferred_423_locked,
            r2.locked_items_recovered,
            srv.contains_key(&f.rename_to),
            !srv.contains_key(&f.delete_path)
        ),
    ))
}

// ---------------------------------------------------------------------------
// 99. Office 423 unlock after remote co-author edit -> clean 412 preservation
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Office423Then412Fixture {
    path: String,
    local_edit: String,
    coauthor_edit: String,
}

fn eval_office_423_unlock_then_412(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Office423Then412Fixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct(&f.path, b"v1-shared".to_vec());

    let g = TempDirGuard::new("lock-99")?;
    let dir_a = g.path().join("a");
    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    ca.sync_once()?;

    server.lock_item(&f.path, Some(1));
    write_disk_file(&dir_a, &f.path, f.local_edit.as_bytes())?;
    let r1 = ca.sync_once()?;

    // Remote co-author saves a new version AND unlocks the file!
    server.put_file_direct(&f.path, f.coauthor_edit.as_bytes().to_vec());
    server.unlock_item(&f.path);

    let _r2 = ca.sync_once()?;
    let srv = server.active_files();
    let has_coauthor = srv.values().any(|v| v == f.coauthor_edit.as_bytes());
    let has_local = srv.values().any(|v| v == f.local_edit.as_bytes());

    let ok = r1.deferred_423_locked == 1 && srv.len() == 2 && has_coauthor && has_local;
    Ok((
        ok,
        format!(
            "deferred={} files_after={} coauthor_kept={has_coauthor} local_kept={has_local}",
            r1.deferred_423_locked,
            srv.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 100. VFS writeback deferral on HTTP 423 Locked + unlock recovery
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Vfs423Fixture {
    path: String,
    base_content: String,
    vfs_edit: String,
}

fn eval_vfs_423_locked_writeback(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Vfs423Fixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct(&f.path, f.base_content.as_bytes().to_vec());

    let g = TempDirGuard::new("vfs-100")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;
    vfs.sync_metadata()?;

    server.lock_item(&f.path, Some(5));
    let attr = vfs.resolve_path(&f.path)?;
    let fh = vfs.open(attr.ino, OpenFlags::RDWR.union(OpenFlags::TRUNC))?;
    vfs.write(attr.ino, fh, 0, f.vfs_edit.as_bytes())?;
    vfs.flush(attr.ino, fh)?;
    vfs.release(attr.ino, fh)?;

    let f1 = vfs.flush_upload_queue()?;
    let locked_mid = vfs.list_locked_items()?.len();
    // VFS read STILL returns our local dirty edit while locked!
    let rfh = vfs.open(attr.ino, OpenFlags::READ)?;
    let read_while_locked = vfs.read(attr.ino, rfh, 0, 256)?;
    vfs.release(attr.ino, rfh)?;

    server.unlock_item(&f.path);
    let f2 = vfs.flush_upload_queue()?;
    let server_ok = server.active_files().get(&f.path) == Some(&f.vfs_edit.as_bytes().to_vec());

    let ok = f1.deferred_locked == 1
        && locked_mid == 1
        && read_while_locked == f.vfs_edit.as_bytes()
        && f2.uploaded == 1
        && vfs.list_locked_items()?.is_empty()
        && server_ok;
    Ok((
        ok,
        format!(
            "deferred={} dirty_intact={} uploaded_after_unlock={} server_ok={server_ok}",
            f1.deferred_locked,
            read_while_locked == f.vfs_edit.as_bytes(),
            f2.uploaded
        ),
    ))
}

// ---------------------------------------------------------------------------
// 101. CLI `sync --cas-dir`, `cas-stats`, `cas-gc`, `shared`, `locked` + v4->v5 migration
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CliPass6Fixture {
    shared_payload: String,
    locked_file: String,
}

fn eval_cli_cas_shared_locked_v5(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CliPass6Fixture = serde_json::from_value(fixture)?;
    let bin = find_cli_binary()?;
    let server = LiveMockGraphServer::start()?;
    server.create_drive("sp-cli", Some("site-1"), "CLI Lib");
    server.create_drive("drive-colleague", None, "Colleague");
    server.put_file_direct("dup.txt", f.shared_payload.as_bytes().to_vec());
    server.put_file_direct_in_drive("sp-cli", "dup.txt", f.shared_payload.as_bytes().to_vec());
    server.put_file_direct(&f.locked_file, b"v1".to_vec());
    server.put_file_direct_in_drive("drive-colleague", "handbook.md", b"read-only".to_vec());
    server.share_item_with_me("drive-colleague", "handbook.md", true, "Colleague");

    let g = TempDirGuard::new("cli-101")?;
    let db_path = g.path().join("shared.db");
    let cas_dir = g.path().join("cas");
    let dir_me = g.path().join("me");
    let dir_sp = g.path().join("sp");
    fs::create_dir_all(&dir_me)?;
    fs::create_dir_all(&dir_sp)?;

    // Seed a legacy v4 schema DB first to verify non-destructive v4 -> v5 migration!
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        conn.execute_batch(
            "
            CREATE TABLE sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO sync_meta (key, value) VALUES ('schema_version', '4');
            CREATE TABLE drives (
                drive_id TEXT PRIMARY KEY, site_id TEXT, display_name TEXT NOT NULL DEFAULT '',
                local_root TEXT NOT NULL DEFAULT '', delta_link TEXT, sync_list_fingerprint TEXT,
                files_on_demand INTEGER NOT NULL DEFAULT 0, created_at_ns INTEGER NOT NULL DEFAULT 0,
                last_sync_ns INTEGER
            );
            INSERT INTO drives (drive_id, display_name) VALUES ('me', 'Personal');
            ",
        )?;
    }

    // Sync personal + SharePoint via CLI sharing --db and --cas-dir
    let s1 = Command::new(&bin)
        .args([
            "sync",
            "--local",
            dir_me.to_str().ok_or("utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("utf8")?,
            "--cas-dir",
            cas_dir.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    let s2 = Command::new(&bin)
        .args([
            "sync",
            "--local",
            dir_sp.to_str().ok_or("utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("utf8")?,
            "--site-id",
            "site-1",
            "--drive-id",
            "sp-cli",
            "--cas-dir",
            cas_dir.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;

    // Verify schema upgraded cleanly to v5!
    let db_check = SyncDb::open(&db_path)?;
    let v5_ok = db_check.get_meta("schema_version")?.as_deref()
        == Some(DB_SCHEMA_VERSION.to_string().as_str());

    // CLI `cas-stats --json` & `cas-gc --json`
    let cas_out = Command::new(&bin)
        .args([
            "cas-stats",
            "--cas-dir",
            cas_dir.to_str().ok_or("utf8")?,
            "--db",
            db_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    let cas_json: serde_json::Value = serde_json::from_slice(&cas_out.stdout)?;
    let cas_ok = cas_out.status.success()
        && cas_json["unique_blobs"].as_u64() == Some(2)
        && cas_json["logical_refs"].as_u64() == Some(3);

    let gc_out = Command::new(&bin)
        .args([
            "cas-gc",
            "--cas-dir",
            cas_dir.to_str().ok_or("utf8")?,
            "--db",
            db_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    let gc_ok = gc_out.status.success();

    // CLI `shared --json`
    let shared_out = Command::new(&bin)
        .args(["shared", "--graph-url", server.base_url(), "--json"])
        .output()?;
    let shared_json: serde_json::Value = serde_json::from_slice(&shared_out.stdout)?;
    let shared_ok =
        shared_out.status.success() && shared_json.as_array().is_some_and(|a| a.len() == 1);

    // Trigger 423 Locked and inspect via CLI `locked --json`
    server.lock_item(&f.locked_file, Some(7));
    write_disk_file(&dir_me, &f.locked_file, b"v2-locked-edit")?;
    let s3 = Command::new(&bin)
        .args([
            "sync",
            "--local",
            dir_me.to_str().ok_or("utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("utf8")?,
            "--cas-dir",
            cas_dir.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    let locked_out = Command::new(&bin)
        .args([
            "locked",
            "--local",
            dir_me.to_str().ok_or("utf8")?,
            "--db",
            db_path.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    let locked_json: serde_json::Value = serde_json::from_slice(&locked_out.stdout)?;
    let locked_ok = s3.status.success()
        && locked_out.status.success()
        && locked_json
            .as_array()
            .is_some_and(|a| a.len() == 1 && a[0]["path"].as_str() == Some(f.locked_file.as_str()));

    let ok = s1.status.success()
        && s2.status.success()
        && v5_ok
        && cas_ok
        && gc_ok
        && shared_ok
        && locked_ok;
    Ok((
        ok,
        format!(
            "v{DB_SCHEMA_VERSION}_ok={v5_ok} cas_ok={cas_ok} gc_ok={gc_ok} shared_ok={shared_ok} locked_ok={locked_ok}"
        ),
    ))
}

// ---------------------------------------------------------------------------
// 102. Deterministic randomized POSIX VFS operation sequence vs in-memory model
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VfsModelEquivFixture {
    seed: u64,
    steps: usize,
}

fn eval_vfs_randomized_model_equiv(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VfsModelEquivFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vfs-102")?;
    let vfs = VfsProjection::mount(fast_vfs_config(g.path(), server.base_url()))?;

    // Reference in-memory POSIX model: dirs set + files map (rel_path -> Vec<u8>)
    let mut model_dirs: BTreeSet<String> = BTreeSet::new();
    let mut model_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut rng = f.seed.max(1);
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let dir_pool = ["alpha", "beta", "gamma"];
    let file_pool = ["f0.txt", "f1.txt", "f2.txt", "f3.txt", "f4.txt"];

    let mut ops_checked = 0usize;
    for step in 0..f.steps {
        let choice = next_u64() % 7;
        let dname = dir_pool[(next_u64() as usize) % dir_pool.len()];
        let fname = file_pool[(next_u64() as usize) % file_pool.len()];
        let in_subdir = (next_u64() % 2) == 1 && model_dirs.contains(dname);
        let parent_ino = if in_subdir {
            vfs.lookup(VFS_ROOT_INO, dname)?.ino
        } else {
            VFS_ROOT_INO
        };
        let rel = if in_subdir {
            format!("{dname}/{fname}")
        } else {
            fname.to_string()
        };

        match choice {
            0 => {
                // mkdir
                let res = vfs.mkdir(VFS_ROOT_INO, dname, 0o755);
                if model_dirs.contains(dname) || model_files.contains_key(dname) {
                    if res.err().map(|e| e.errno) != Some(PosixErrno::Eexist) {
                        return Ok((false, format!("step {step}: mkdir expected EEXIST")));
                    }
                } else {
                    res?;
                    model_dirs.insert(dname.to_string());
                }
            }
            1 => {
                // create + write + flush
                let res = vfs.create(parent_ino, fname, 0o644);
                if model_files.contains_key(&rel) || (!in_subdir && model_dirs.contains(fname)) {
                    if res.err().map(|e| e.errno) != Some(PosixErrno::Eexist) {
                        return Ok((false, format!("step {step}: create expected EEXIST")));
                    }
                } else {
                    let (attr, fh) = res?;
                    let body = format!("s{step}-{}", next_u64() % 9999).into_bytes();
                    vfs.write(attr.ino, fh, 0, &body)?;
                    vfs.flush(attr.ino, fh)?;
                    vfs.release(attr.ino, fh)?;
                    model_files.insert(rel, body);
                }
            }
            2 => {
                // partial overwrite write
                if let Some(mbytes) = model_files.get_mut(&rel) {
                    let attr = vfs.resolve_path(&rel)?;
                    let fh = vfs.open(attr.ino, OpenFlags::RDWR)?;
                    let off = (next_u64() % 12) as usize;
                    let patch = format!("P{step}").into_bytes();
                    vfs.write(attr.ino, fh, off as u64, &patch)?;
                    vfs.flush(attr.ino, fh)?;
                    vfs.release(attr.ino, fh)?;
                    if mbytes.len() < off + patch.len() {
                        mbytes.resize(off + patch.len(), 0);
                    }
                    mbytes[off..off + patch.len()].copy_from_slice(&patch);
                }
            }
            3 => {
                // truncate
                if let Some(mbytes) = model_files.get_mut(&rel) {
                    let attr = vfs.resolve_path(&rel)?;
                    let new_len = (next_u64() % 16) as usize;
                    let after = vfs.truncate(attr.ino, new_len as u64)?;
                    mbytes.resize(new_len, 0);
                    if after.size != new_len as u64 {
                        return Ok((false, format!("step {step}: truncate size mismatch")));
                    }
                }
            }
            4 => {
                // read & verify byte-for-byte against model
                if let Some(mbytes) = model_files.get(&rel) {
                    let attr = vfs.resolve_path(&rel)?;
                    let fh = vfs.open(attr.ino, OpenFlags::READ)?;
                    let got = vfs.read(attr.ino, fh, 0, mbytes.len() + 32)?;
                    vfs.release(attr.ino, fh)?;
                    if &got != mbytes {
                        return Ok((false, format!("step {step}: read mismatch on {rel}")));
                    }
                }
            }
            5 => {
                // unlink
                let res = vfs.unlink(parent_ino, fname);
                if model_files.remove(&rel).is_some() {
                    res?;
                } else if !in_subdir && model_dirs.contains(fname) {
                    if res.err().map(|e| e.errno) != Some(PosixErrno::Eisdir) {
                        return Ok((false, format!("step {step}: unlink dir expected EISDIR")));
                    }
                } else if res.err().map(|e| e.errno) != Some(PosixErrno::Enoent) {
                    return Ok((
                        false,
                        format!("step {step}: unlink missing expected ENOENT"),
                    ));
                }
            }
            _ => {
                // rmdir
                let res = vfs.rmdir(VFS_ROOT_INO, dname);
                if model_dirs.contains(dname) {
                    let prefix = format!("{dname}/");
                    let has_children = model_files.keys().any(|k| k.starts_with(&prefix));
                    if has_children {
                        if res.err().map(|e| e.errno) != Some(PosixErrno::Enotempty) {
                            return Ok((
                                false,
                                format!("step {step}: rmdir non-empty expected ENOTEMPTY"),
                            ));
                        }
                    } else {
                        res?;
                        model_dirs.remove(dname);
                    }
                } else if res.err().map(|e| e.errno) != Some(PosixErrno::Enoent) {
                    return Ok((false, format!("step {step}: rmdir missing expected ENOENT")));
                }
            }
        }
        ops_checked += 1;
    }

    // Flush to live HTTP Graph and verify exact convergence with reference model!
    vfs.flush_upload_queue()?;
    let srv_files = server.active_files();
    let model_match = srv_files == model_files;

    // Also verify readdir children match model at root!
    let root_children: BTreeSet<String> = vfs
        .readdir(VFS_ROOT_INO, 2)?
        .into_iter()
        .map(|e| e.name)
        .collect();
    let expected_root: BTreeSet<String> = model_dirs
        .iter()
        .cloned()
        .chain(model_files.keys().filter(|k| !k.contains('/')).cloned())
        .collect();
    let readdir_match = root_children == expected_root;
    let qxh_match = model_files.iter().all(|(p, b)| {
        server
            .active_item_by_path(p)
            .and_then(|i| i.quick_xor_hash().map(String::from))
            == Some(quickxorhash_base64(b))
    });

    let _ = (
        CasKey::from_bytes(b""),
        VfsFileType::RegularFile,
        SyncRunOptions::default(),
    );
    let ok = ops_checked == f.steps && model_match && readdir_match && qxh_match;
    Ok((
        ok,
        format!(
            "ops={ops_checked} files={} dirs={} model_match={model_match} readdir_match={readdir_match} qxh_ok={qxh_match}",
            model_files.len(),
            model_dirs.len()
        ),
    ))
}
