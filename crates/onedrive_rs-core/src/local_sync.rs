use crate::journal::{RecoveryReport, SyncJournal};
use crate::policy::{IgnoreRules, SyncList, SYNC_LIST_FILENAME};
use crate::quickxorhash::quickxorhash_file_with_buf;
use crate::security::{
    classify_non_regular_entry, is_file_executable, preserve_permissions_before_rename,
    resolve_confined_path, SkippedLocalEntry,
};
use crate::sync_engine::{
    plan_three_way_sync, ConflictSide, EntryKind, SyncAction, SyncConfig, SyncEntry, SyncPlan,
    TreeSnapshot,
};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::UNIX_EPOCH;

/// Filename of the crash-safe local sync state journal stored in the local root.
pub const STATE_JOURNAL_FILENAME: &str = ".onedrive-rs-state.json";

/// Report produced by `sync_local_with_mock_remote`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalSyncReport {
    pub local_root: String,
    pub remote_root: String,
    pub dry_run: bool,
    pub recovery: RecoveryReport,
    pub plan: SyncPlan,
    pub applied_actions: usize,
}

/// Loads `.onedriveignore` from `root` (if present) and merges it into `base`.
pub fn load_ignore_rules(root: &Path, base: &IgnoreRules) -> Result<IgnoreRules, CoreError> {
    let mut rules = base.clone();
    let ignore_path = root.join(".onedriveignore");
    if ignore_path.is_file() {
        let content = fs::read_to_string(&ignore_path)?;
        rules.add_onedriveignore(&content);
    }
    Ok(rules)
}

/// Loads `sync_list` from `root` (if present) and merges it into `base`.
///
/// If `base` already contains explicit programmatic rules, `base` is returned as-is unless empty,
/// or file rules are loaded when `base` is empty.
pub fn load_sync_list(root: &Path, base: &SyncList) -> Result<SyncList, CoreError> {
    if !base.is_empty() {
        return Ok(base.clone());
    }
    let mut list = base.clone();
    let list_path = root.join(SYNC_LIST_FILENAME);
    if list_path.is_file() {
        let content = fs::read_to_string(&list_path)?;
        list.add_rules(&content);
    }
    Ok(list)
}

/// Deterministically scans a directory tree into a `TreeSnapshot`, computing QuickXorHash
/// for every non-ignored regular file while safely skipping symlinks, FIFOs, sockets, and devices.
pub fn scan_directory_tree(
    root: &Path,
    ignore_rules: &IgnoreRules,
) -> Result<TreeSnapshot, CoreError> {
    let (snap, _) = scan_directory_tree_with_report(root, ignore_rules, &SyncList::default())?;
    Ok(snap)
}

/// Deterministically scans a directory tree with both `ignore_rules` and selective-sync `sync_list`,
/// returning both the `TreeSnapshot` and the sorted list of safely skipped non-regular entries
/// (escaping symlinks, FIFOs, sockets, devices).
pub fn scan_directory_tree_with_report(
    root: &Path,
    ignore_rules: &IgnoreRules,
    sync_list: &SyncList,
) -> Result<(TreeSnapshot, Vec<SkippedLocalEntry>), CoreError> {
    let mut snap = TreeSnapshot::new();
    let mut skipped = Vec::new();
    if !root.exists() {
        return Ok((snap, skipped));
    }
    let mut hash_buf = vec![0u8; 64 * 1024];
    scan_recursive(
        root,
        root,
        ignore_rules,
        sync_list,
        &mut hash_buf,
        &mut snap,
        &mut skipped,
    )?;
    skipped.sort();
    Ok((snap, skipped))
}

fn scan_recursive(
    root: &Path,
    current: &Path,
    ignore_rules: &IgnoreRules,
    sync_list: &SyncList,
    hash_buf: &mut [u8],
    out: &mut TreeSnapshot,
    skipped: &mut Vec<SkippedLocalEntry>,
) -> Result<(), CoreError> {
    let mut paths = Vec::new();
    for entry_res in fs::read_dir(current)? {
        let entry = entry_res?;
        paths.push(entry.path());
    }
    paths.sort();

    for path in paths {
        let meta = fs::symlink_metadata(&path)?;
        let rel = path
            .strip_prefix(root)
            .map_err(|e| CoreError::InvalidPath {
                path: path.display().to_string(),
                reason: e.to_string(),
            })?;

        let mut parts = Vec::new();
        for comp in rel.components() {
            parts.push(comp.as_os_str().to_string_lossy().into_owned());
        }
        let rel_str = parts.join("/");
        if rel_str.is_empty() {
            continue;
        }

        if let Some((kind, detail)) = classify_non_regular_entry(root, &path, &meta) {
            skipped.push(SkippedLocalEntry {
                rel_path: rel_str,
                kind,
                detail,
            });
            continue;
        }

        let is_dir = meta.is_dir();
        if ignore_rules.is_ignored(&rel_str, is_dir) || !sync_list.is_included(&rel_str, is_dir) {
            continue;
        }

        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);

        let inode = extract_inode(&meta);

        if is_dir {
            out.insert(
                rel_str.clone(),
                SyncEntry {
                    path: rel_str,
                    kind: EntryKind::Folder,
                    hash: None,
                    size: 0,
                    item_id: None,
                    inode,
                    etag: None,
                    ctag: None,
                    mtime_secs,
                    is_executable: false,
                    checked_out_by: None,
                    retention_label: None,
                    retention_locked: false,
                    record_locked: false,
                },
            );
            scan_recursive(root, &path, ignore_rules, sync_list, hash_buf, out, skipped)?;
        } else {
            let hash = quickxorhash_file_with_buf(&path, hash_buf)?;
            let is_executable = is_file_executable(&meta);
            out.insert(
                rel_str.clone(),
                SyncEntry {
                    path: rel_str,
                    kind: EntryKind::File,
                    hash: Some(hash),
                    size: meta.len(),
                    item_id: None,
                    inode,
                    etag: None,
                    ctag: None,
                    mtime_secs,
                    is_executable,
                    checked_out_by: None,
                    retention_label: None,
                    retention_locked: false,
                    record_locked: false,
                },
            );
        }
    }

    Ok(())
}

#[cfg(unix)]
fn extract_inode(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.ino())
}

#[cfg(not(unix))]
fn extract_inode(_meta: &fs::Metadata) -> Option<u64> {
    None
}

/// Runs a full three-way sync between a real local directory and a local mock-remote directory,
/// persisting crash-safe state in `<local_dir>/.onedrive-rs-state.json`.
pub fn sync_local_with_mock_remote(
    local_dir: &Path,
    remote_dir: &Path,
    config: &SyncConfig,
    dry_run: bool,
) -> Result<LocalSyncReport, CoreError> {
    if !dry_run {
        fs::create_dir_all(local_dir)?;
        fs::create_dir_all(remote_dir)?;
    }

    let journal_path = local_dir.join(STATE_JOURNAL_FILENAME);
    let mut journal = SyncJournal::load_or_new(&journal_path, config.host_name.clone())?;
    let recovery = journal.recover();

    let effective_ignore = load_ignore_rules(local_dir, &config.ignore_rules)?;
    let effective_sync_list = load_sync_list(local_dir, &config.sync_list)?;
    let effective_config = SyncConfig {
        host_name: config.host_name.clone(),
        ignore_rules: effective_ignore,
        sync_list: effective_sync_list,
        validate_paths: config.validate_paths,
        defer_office_locks: config.defer_office_locks,
        current_user: config.current_user.clone(),
    };

    let (local_snap, _) = scan_directory_tree_with_report(
        local_dir,
        &effective_config.ignore_rules,
        &effective_config.sync_list,
    )?;
    let (remote_snap, _) = scan_directory_tree_with_report(
        remote_dir,
        &effective_config.ignore_rules,
        &effective_config.sync_list,
    )?;

    let plan = plan_three_way_sync(
        &journal.baseline,
        &local_snap,
        &remote_snap,
        &effective_config,
    );

    if dry_run {
        return Ok(LocalSyncReport {
            local_root: local_dir.display().to_string(),
            remote_root: remote_dir.display().to_string(),
            dry_run: true,
            recovery,
            plan,
            applied_actions: 0,
        });
    }

    journal.begin_plan(&plan.actions);
    journal.save_atomic(&journal_path)?;

    let mut applied = 0usize;
    for (seq, action) in plan.actions.iter().enumerate() {
        apply_action_on_disk(local_dir, remote_dir, action)?;
        applied += 1;
        journal.commit_step(seq as u64, Vec::new());
    }

    // Re-scan converged directories to build exact updated baseline.
    let (post_local, _) = scan_directory_tree_with_report(
        local_dir,
        &effective_config.ignore_rules,
        &effective_config.sync_list,
    )?;
    let (post_remote, _) = scan_directory_tree_with_report(
        remote_dir,
        &effective_config.ignore_rules,
        &effective_config.sync_list,
    )?;
    let mut next_baseline = TreeSnapshot::new();
    for (path, le) in &post_local {
        if let Some(re) = post_remote.get(path) {
            if le.kind == re.kind && (le.kind == EntryKind::Folder || le.hash == re.hash) {
                next_baseline.insert(path.clone(), le.clone());
            }
        }
    }
    journal.baseline = next_baseline;
    journal.finish_sync(None);
    journal.save_atomic(&journal_path)?;

    Ok(LocalSyncReport {
        local_root: local_dir.display().to_string(),
        remote_root: remote_dir.display().to_string(),
        dry_run: false,
        recovery,
        plan,
        applied_actions: applied,
    })
}

fn apply_action_on_disk(
    local_dir: &Path,
    remote_dir: &Path,
    action: &SyncAction,
) -> Result<(), CoreError> {
    match action {
        SyncAction::CreateLocalDir { path } => {
            fs::create_dir_all(resolve_confined_path(local_dir, path)?)?;
        }
        SyncAction::CreateRemoteDir { path } => {
            fs::create_dir_all(resolve_confined_path(remote_dir, path)?)?;
        }
        SyncAction::Upload { path, .. } => {
            copy_file_atomic(
                &resolve_confined_path(local_dir, path)?,
                &resolve_confined_path(remote_dir, path)?,
            )?;
        }
        SyncAction::Download { path, .. } => {
            copy_file_atomic(
                &resolve_confined_path(remote_dir, path)?,
                &resolve_confined_path(local_dir, path)?,
            )?;
        }
        SyncAction::RenameLocal {
            from,
            to,
            case_only,
        } => {
            rename_path_safe(
                &resolve_confined_path(local_dir, from)?,
                &resolve_confined_path(local_dir, to)?,
                *case_only,
            )?;
        }
        SyncAction::RenameRemote {
            from,
            to,
            case_only,
            ..
        } => {
            rename_path_safe(
                &resolve_confined_path(remote_dir, from)?,
                &resolve_confined_path(remote_dir, to)?,
                *case_only,
            )?;
        }
        SyncAction::MoveLocal { from, to } => {
            rename_path_safe(
                &resolve_confined_path(local_dir, from)?,
                &resolve_confined_path(local_dir, to)?,
                false,
            )?;
        }
        SyncAction::MoveRemote { from, to, .. } => {
            rename_path_safe(
                &resolve_confined_path(remote_dir, from)?,
                &resolve_confined_path(remote_dir, to)?,
                false,
            )?;
        }
        SyncAction::DeleteLocal { path, kind } => {
            remove_entry(&resolve_confined_path(local_dir, path)?, *kind)?;
        }
        SyncAction::DeleteRemote { path, kind, .. } => {
            remove_entry(&resolve_confined_path(remote_dir, path)?, *kind)?;
        }
        SyncAction::ResolveEditEditConflict {
            path,
            local_source_path,
            conflict_copy_path,
            ..
        } => {
            let src =
                resolve_confined_path(local_dir, local_source_path.as_deref().unwrap_or(path))?;
            let local_conflict = resolve_confined_path(local_dir, conflict_copy_path)?;
            let remote_conflict = resolve_confined_path(remote_dir, conflict_copy_path)?;
            copy_file_atomic(&src, &local_conflict)?;
            copy_file_atomic(&src, &remote_conflict)?;
            if let Some(old_src) = local_source_path {
                if old_src != path && src.exists() {
                    fs::remove_file(&src)?;
                }
            }
            copy_file_atomic(
                &resolve_confined_path(remote_dir, path)?,
                &resolve_confined_path(local_dir, path)?,
            )?;
        }
        SyncAction::ResolveEditDeleteConflict {
            path,
            surviving_side,
            ..
        } => match surviving_side {
            ConflictSide::Local => {
                copy_file_atomic(
                    &resolve_confined_path(local_dir, path)?,
                    &resolve_confined_path(remote_dir, path)?,
                )?;
            }
            ConflictSide::Remote => {
                copy_file_atomic(
                    &resolve_confined_path(remote_dir, path)?,
                    &resolve_confined_path(local_dir, path)?,
                )?;
            }
        },
        SyncAction::ResolveUnicodeCollision {
            source_path,
            preserved_copy_path,
            ..
        } => {
            let src = resolve_confined_path(local_dir, source_path)?;
            let local_dst = resolve_confined_path(local_dir, preserved_copy_path)?;
            let remote_dst = resolve_confined_path(remote_dir, preserved_copy_path)?;
            if src.is_file() {
                copy_file_atomic(&src, &local_dst)?;
                copy_file_atomic(&src, &remote_dst)?;
                fs::remove_file(&src)?;
            }
        }
        SyncAction::DeferOfficeLocked { .. }
        | SyncAction::CheckedOutByOther { .. }
        | SyncAction::RetentionLocked { .. }
        | SyncAction::RejectInvalidPath { .. } => {}
    }
    Ok(())
}

fn copy_file_atomic(src: &Path, dst: &Path) -> Result<(), CoreError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let src_exec = fs::symlink_metadata(src)
        .ok()
        .is_some_and(|m| is_file_executable(&m));
    let bytes = fs::read(src)?;
    let file_name = dst
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp_path = dst.with_file_name(format!(".onedrive-rs-tmp-{file_name}"));
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    preserve_permissions_before_rename(dst, &tmp_path, src_exec)?;
    fs::rename(&tmp_path, dst)?;
    Ok(())
}

fn rename_path_safe(from: &Path, to: &Path, case_only: bool) -> Result<(), CoreError> {
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent)?;
    }
    if case_only {
        // Two-step temporary rename ensures case-only renames succeed on case-insensitive FS (macOS/Windows) too.
        let tmp_name = format!(
            ".onedrive-rs-tmp-case-{}",
            from.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "item".to_string())
        );
        let tmp_path = from.with_file_name(tmp_name);
        fs::rename(from, &tmp_path)?;
        fs::rename(&tmp_path, to)?;
    } else {
        fs::rename(from, to)?;
    }
    Ok(())
}

fn remove_entry(path: &Path, kind: EntryKind) -> Result<(), CoreError> {
    if !path.exists() {
        return Ok(());
    }
    match kind {
        EntryKind::File => fs::remove_file(path)?,
        EntryKind::Folder => {
            if fs::read_dir(path)?.next().is_none() {
                fs::remove_dir(path)?;
            }
        }
    }
    Ok(())
}
