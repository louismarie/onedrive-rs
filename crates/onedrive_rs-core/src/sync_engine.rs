use crate::conflict_merge::{
    find_active_office_locks, is_office_lock_or_temp_file, OfficeLockMatch,
};
use crate::policy::{validate_paths, IgnoreRules, SyncList, ValidationReport};
use crate::sharepoint::{
    evaluate_checkout_guard, evaluate_retention_guard, CheckOutGuardDecision, GovernanceOperation,
    RetentionGuardDecision,
};
use crate::unicode_norm::{canonical_unicode_key_cow, is_nfc, to_nfc_cow};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

/// Minimal v0.1 map-based sync state (retained for backwards compatibility).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncState {
    pub baseline: BTreeMap<String, String>,
    pub local: BTreeMap<String, String>,
    pub remote: BTreeMap<String, String>,
}

/// Minimal v0.1 string-action planner (retained for backwards compatibility).
#[must_use]
pub fn plan_sync(state: &SyncState) -> Vec<String> {
    let mut paths: BTreeSet<&String> = BTreeSet::new();
    paths.extend(state.baseline.keys());
    paths.extend(state.local.keys());
    paths.extend(state.remote.keys());

    let mut actions = Vec::new();
    for p in paths {
        let b = state.baseline.get(p);
        let l = state.local.get(p);
        let r = state.remote.get(p);
        if l == r {
            continue;
        }
        match (b, l, r) {
            (None, Some(_), None) => actions.push(format!("upload:{p}")),
            (None, None, Some(_)) => actions.push(format!("download:{p}")),
            (Some(bv), Some(lv), Some(rv)) if lv == bv && rv != bv => {
                actions.push(format!("download:{p}"));
            }
            (Some(bv), Some(lv), Some(rv)) if rv == bv && lv != bv => {
                actions.push(format!("upload:{p}"));
            }
            (Some(_), Some(_), Some(_)) | (None, Some(_), Some(_)) => {
                actions.push(format!("conflict:{p}"));
            }
            (Some(bv), None, Some(rv)) if rv == bv => actions.push(format!("delete_remote:{p}")),
            (Some(bv), Some(lv), None) if lv == bv => actions.push(format!("delete_local:{p}")),
            (Some(_), None, Some(_)) | (Some(_), Some(_), None) => {
                actions.push(format!("conflict:{p}"));
            }
            (Some(_), None, None) | (None, None, None) => {}
        }
    }
    actions
}

/// File or folder entry kind.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Folder,
}

/// Rich metadata for a single local, remote, or baseline tree entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncEntry {
    pub path: String,
    pub kind: EntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_secs: Option<i64>,
    #[serde(default)]
    pub is_executable: bool,
    /// Optional SharePoint Check-Out owner (user ID or display name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_out_by: Option<String>,
    /// Optional SharePoint Retention / Hold label name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_label: Option<String>,
    /// When `true`, SharePoint retention/hold policy blocks deleting or purging this item.
    #[serde(default)]
    pub retention_locked: bool,
    /// When `true`, SharePoint immutable record lock blocks both deleting and overwriting this item.
    #[serde(default)]
    pub record_locked: bool,
}

impl SyncEntry {
    /// Helper constructor for a file entry.
    #[must_use]
    pub fn file(path: impl Into<String>, hash: impl Into<String>, size: u64) -> Self {
        Self {
            path: path.into(),
            kind: EntryKind::File,
            hash: Some(hash.into()),
            size,
            item_id: None,
            inode: None,
            etag: None,
            ctag: None,
            mtime_secs: None,
            is_executable: false,
            checked_out_by: None,
            retention_label: None,
            retention_locked: false,
            record_locked: false,
        }
    }

    /// Helper constructor for a folder entry.
    #[must_use]
    pub fn folder(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            kind: EntryKind::Folder,
            hash: None,
            size: 0,
            item_id: None,
            inode: None,
            etag: None,
            ctag: None,
            mtime_secs: None,
            is_executable: false,
            checked_out_by: None,
            retention_label: None,
            retention_locked: false,
            record_locked: false,
        }
    }
}

/// Deterministic snapshot of a directory tree keyed by slash-separated relative path.
pub type TreeSnapshot = BTreeMap<String, SyncEntry>;

/// Configuration governing sync planning, ignore filtering, selective sync, path validation, and conflict naming.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncConfig {
    pub host_name: String,
    #[serde(default)]
    pub ignore_rules: IgnoreRules,
    #[serde(default)]
    pub sync_list: SyncList,
    #[serde(default = "default_true")]
    pub validate_paths: bool,
    /// When `true`, detects Microsoft Office / LibreOffice lock files (`~$*.docx`, `~$*.xlsx`,
    /// `~$*.pptx`, `.~lock.*#`, `*.tmp`) and defers uploading or conflicting their paired target documents.
    #[serde(default)]
    pub defer_office_locks: bool,
    /// Optional authenticated user ID / email used to evaluate SharePoint Check-Out ownership.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user: Option<String>,
}

fn default_true() -> bool {
    true
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            host_name: "local".to_string(),
            ignore_rules: IgnoreRules::default(),
            sync_list: SyncList::default(),
            validate_paths: true,
            defer_office_locks: false,
            current_user: None,
        }
    }
}

/// Which side holds the surviving edit in an edit-delete conflict.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ConflictSide {
    Local,
    Remote,
}

/// Deterministic action emitted by the three-way sync planner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SyncAction {
    CreateLocalDir {
        path: String,
    },
    CreateRemoteDir {
        path: String,
    },
    Upload {
        path: String,
        hash: String,
        size: u64,
    },
    Download {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        hash: String,
        size: u64,
    },
    RenameLocal {
        from: String,
        to: String,
        case_only: bool,
    },
    RenameRemote {
        from: String,
        to: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        case_only: bool,
    },
    MoveLocal {
        from: String,
        to: String,
    },
    MoveRemote {
        from: String,
        to: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
    },
    DeleteLocal {
        path: String,
        kind: EntryKind,
    },
    DeleteRemote {
        path: String,
        kind: EntryKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
    },
    /// Preserves BOTH versions: saves local content at `conflict_copy_path` (and uploads it),
    /// while placing the remote version at `path`.
    ResolveEditEditConflict {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_source_path: Option<String>,
        conflict_copy_path: String,
        local_hash: String,
        remote_hash: String,
    },
    /// Never silently deletes modified work: restores/re-uploads the surviving modified side.
    ResolveEditDeleteConflict {
        path: String,
        surviving_side: ConflictSide,
        hash: String,
    },
    /// Safely preserves a colliding local NFC/NFD file at a deterministic OneDrive-safe
    /// NFC copy path so neither colliding file is overwritten or lost.
    ResolveUnicodeCollision {
        source_path: String,
        canonical_path: String,
        preserved_copy_path: String,
        hash: String,
        size: u64,
    },
    /// Defers syncing a document paired with an active local Office/LibreOffice lock file
    /// (`~$*.docx`, `~$*.xlsx`, `~$*.pptx`, `.~lock.*#`) to avoid uploading partial writes
    /// or creating spurious conflict copies.
    DeferOfficeLocked {
        path: String,
        lock_file: String,
    },
    /// Blocks overwriting, renaming, or deleting a SharePoint file checked out by another user.
    CheckedOutByOther {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        checked_out_by: String,
        attempted_operation: String,
    },
    /// Explicitly blocks deleting, purging, or overwriting an item protected by a SharePoint
    /// Retention / Hold Label or immutable Record Lock instead of risking silent data loss.
    RetentionLocked {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        label_name: String,
        attempted_operation: String,
        reason: String,
    },
    RejectInvalidPath {
        path: String,
        reason: String,
    },
}

/// Output of `plan_three_way_sync`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SyncPlan {
    pub actions: Vec<SyncAction>,
    pub ignored: Vec<String>,
    pub validation: ValidationReport,
}

impl SyncPlan {
    /// Returns `true` when there are no mutations or rejections to perform.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }
}

/// Computes a deterministic OneDrive-safe conflict copy path `<stem>-<host>-conflict.<ext>`,
/// deduplicating with `-2`, `-3`, ... against `existing_paths` (case-insensitively and
/// Unicode NFC-canonically).
#[must_use]
pub fn make_conflict_copy_path(
    original_path: &str,
    host_name: &str,
    existing_paths: &BTreeSet<String>,
) -> String {
    make_suffixed_copy_path(original_path, host_name, "conflict", existing_paths)
}

/// Computes a deterministic OneDrive-safe NFC copy path `<stem>-<host>-unicode-conflict.<ext>`
/// for preserving a colliding local NFC/NFD file without overwriting its sibling.
#[must_use]
pub fn make_unicode_collision_copy_path(
    canonical_nfc_path: &str,
    host_name: &str,
    existing_paths: &BTreeSet<String>,
) -> String {
    let nfc_base = to_nfc_cow(canonical_nfc_path);
    make_suffixed_copy_path(&nfc_base, host_name, "unicode-conflict", existing_paths)
}

fn make_suffixed_copy_path(
    original_path: &str,
    host_name: &str,
    label: &str,
    existing_paths: &BTreeSet<String>,
) -> String {
    let existing_keys: BTreeSet<Cow<'_, str>> = existing_paths
        .iter()
        .map(|p| canonical_unicode_key_cow(p))
        .collect();
    make_suffixed_copy_path_with_keys(original_path, host_name, label, &existing_keys)
}

fn make_suffixed_copy_path_with_keys<'a>(
    original_path: &str,
    host_name: &str,
    label: &str,
    existing_keys: &BTreeSet<Cow<'a, str>>,
) -> String {
    let safe_host: String = host_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let host = if safe_host.is_empty() {
        "local"
    } else {
        safe_host.as_str()
    };

    let (parent, file_name) = match original_path.rsplit_once('/') {
        Some((p, f)) => (Some(p), f),
        None => (None, original_path),
    };

    let (stem, ext) = split_stem_ext(file_name);

    let mut suffix_idx: u32 = 1;
    loop {
        let candidate_name = match (suffix_idx, ext) {
            (1, Some(e)) => format!("{stem}-{host}-{label}.{e}"),
            (1, None) => format!("{stem}-{host}-{label}"),
            (n, Some(e)) => format!("{stem}-{host}-{label}-{n}.{e}"),
            (n, None) => format!("{stem}-{host}-{label}-{n}"),
        };
        let candidate_path = match parent {
            Some(p) => format!("{p}/{candidate_name}"),
            None => candidate_name,
        };
        if !existing_keys.contains(canonical_unicode_key_cow(&candidate_path).as_ref()) {
            return candidate_path;
        }
        suffix_idx = suffix_idx.saturating_add(1);
    }
}

fn split_stem_ext(file_name: &str) -> (&str, Option<&str>) {
    // Dotfiles like `.env` have no extension unless they have another dot (`.env.local`).
    if let Some((stem, ext)) = file_name.rsplit_once('.') {
        if !stem.is_empty() && !ext.is_empty() {
            return (stem, Some(ext));
        }
    }
    (file_name, None)
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(p, _)| p)
}

fn path_depth(path: &str) -> usize {
    path.matches('/').count()
}

fn entries_same_content(a: &SyncEntry, b: &SyncEntry) -> bool {
    a.kind == b.kind && (a.kind == EntryKind::Folder || a.hash == b.hash)
}

/// Full deterministic three-way sync planner handling creates, modifies, renames/moves
/// (via item_id, inode, or unique content hash), case-only renames, deletes, edit-edit
/// conflicts, edit-delete conflicts, cross-side case collisions, ignore rules, and path policy.
#[must_use]
pub fn plan_three_way_sync(
    baseline: &TreeSnapshot,
    local: &TreeSnapshot,
    remote: &TreeSnapshot,
    config: &SyncConfig,
) -> SyncPlan {
    let mut ignored_set = BTreeSet::new();

    // Step 1: Ignore & selective-sync (`sync_list`) filtering (zero-clone borrowed views)
    // Step 0 (optional): Detect active local Office/LibreOffice lock files BEFORE ignore filtering.
    let active_office_locks: BTreeMap<String, OfficeLockMatch> = if config.defer_office_locks {
        let raw_local_paths: BTreeSet<String> = local.keys().cloned().collect();
        find_active_office_locks(&raw_local_paths)
    } else {
        BTreeMap::new()
    };

    let mut local_filtered: BTreeMap<&str, &SyncEntry> = BTreeMap::new();
    for (p, e) in local {
        let is_dir = e.kind == EntryKind::Folder;
        let is_office_temp = config.defer_office_locks && !is_dir && is_office_lock_or_temp_file(p);
        if is_office_temp
            || config.ignore_rules.is_ignored(p, is_dir)
            || !config.sync_list.is_included(p, is_dir)
        {
            ignored_set.insert(p.clone());
        } else {
            local_filtered.insert(p.as_str(), e);
        }
    }

    let mut remote_filtered: BTreeMap<&str, &SyncEntry> = BTreeMap::new();
    for (p, e) in remote {
        let is_dir = e.kind == EntryKind::Folder;
        if config.ignore_rules.is_ignored(p, is_dir) || !config.sync_list.is_included(p, is_dir) {
            ignored_set.insert(p.clone());
        } else {
            remote_filtered.insert(p.as_str(), e);
        }
    }

    let mut base_filtered: BTreeMap<&str, &SyncEntry> = BTreeMap::new();
    for (p, e) in baseline {
        let is_dir = e.kind == EntryKind::Folder;
        if !config.ignore_rules.is_ignored(p, is_dir) && config.sync_list.is_included(p, is_dir) {
            base_filtered.insert(p.as_str(), e);
        }
    }

    let mut dir_creates = Vec::new();
    let mut renames_moves = Vec::new();
    let mut transfers_conflicts = Vec::new();
    let mut deletes = Vec::new();

    // Lazily populate canonical keys for O(log N) conflict-copy deduplication instead of
    // rebuilding the full key set on every conflict (avoids O(conflicts * N log N) blowup).
    let mut known_keys: Option<BTreeSet<Cow<'_, str>>> = None;

    // Step 2: Validate local paths against OneDrive filename/path policy, sibling case collisions,
    // and cross-platform Unicode NFC/NFD collisions (preserving colliding NFC/NFD files safely!).
    let mut reject_actions = Vec::new();
    let mut invalid_local: BTreeSet<String> = BTreeSet::new();
    let mut unicode_preserved_sources: BTreeSet<String> = BTreeSet::new();
    let validation = if config.validate_paths {
        let report = validate_paths(local_filtered.keys().copied());

        let mut reasons_by_path: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for v in &report.violations {
            invalid_local.insert(v.path.clone());
            reasons_by_path
                .entry(v.path.clone())
                .or_default()
                .push(format!("{:?}", v.violation));
        }
        for c in &report.case_collisions {
            for colliding in &c.colliding_paths {
                let colliding_slash = format!("{colliding}/");
                // Reject any local path equal to or nested under a colliding prefix.
                for &lp in local_filtered.keys() {
                    if lp == colliding.as_str() || lp.starts_with(&colliding_slash) {
                        invalid_local.insert(lp.to_string());
                        reasons_by_path
                            .entry(lp.to_string())
                            .or_default()
                            .push(format!(
                                "case-insensitive collision with {:?}",
                                c.colliding_paths
                            ));
                    }
                }
            }
        }

        // Preserve both files safely whenever two distinct local NFC/NFD paths collide!
        if !report.unicode_collisions.is_empty() {
            let mut sorted_uc = report.unicode_collisions.clone();
            sorted_uc.sort_by(|a, b| {
                path_depth(&a.canonical_nfc_path)
                    .cmp(&path_depth(&b.canonical_nfc_path))
                    .then_with(|| a.canonical_nfc_path.cmp(&b.canonical_nfc_path))
            });
            for uc in &sorted_uc {
                // Deterministically choose the winning canonical prefix:
                // 1) Already tracked in baseline or remote, 2) NFC form, 3) lexicographically smallest.
                let winner = uc
                    .colliding_paths
                    .iter()
                    .min_by_key(|p| {
                        let in_synced = !(base_filtered.contains_key(p.as_str())
                            || remote_filtered.contains_key(p.as_str()));
                        let non_nfc = !is_nfc(p);
                        (in_synced, non_nfc, (*p).as_str())
                    })
                    .cloned();

                let Some(winner_prefix) = winner else {
                    continue;
                };
                let winner_nfc = to_nfc_cow(&winner_prefix).into_owned();

                for colliding in &uc.colliding_paths {
                    if colliding == &winner_prefix {
                        continue;
                    }
                    let colliding_slash = format!("{colliding}/");
                    for (&lp, &entry) in &local_filtered {
                        if invalid_local.contains(lp) || unicode_preserved_sources.contains(lp) {
                            continue;
                        }
                        let canonical_target = if lp == colliding.as_str() {
                            Some(winner_nfc.clone())
                        } else {
                            lp.strip_prefix(&colliding_slash)
                                .map(|rest| format!("{winner_nfc}/{}", to_nfc_cow(rest)))
                        };

                        if let Some(canon_target) = canonical_target {
                            unicode_preserved_sources.insert(lp.to_string());
                            if entry.kind == EntryKind::File {
                                let keys = known_keys.get_or_insert_with(|| {
                                    let mut set = BTreeSet::new();
                                    set.extend(
                                        base_filtered.keys().map(|&p| canonical_unicode_key_cow(p)),
                                    );
                                    set.extend(
                                        local_filtered
                                            .keys()
                                            .map(|&p| canonical_unicode_key_cow(p)),
                                    );
                                    set.extend(
                                        remote_filtered
                                            .keys()
                                            .map(|&p| canonical_unicode_key_cow(p)),
                                    );
                                    set
                                });
                                let nfc_base = to_nfc_cow(&canon_target);
                                let preserved_copy = make_suffixed_copy_path_with_keys(
                                    &nfc_base,
                                    &config.host_name,
                                    "unicode-conflict",
                                    keys,
                                );
                                keys.insert(Cow::Owned(
                                    canonical_unicode_key_cow(&preserved_copy).into_owned(),
                                ));
                                transfers_conflicts.push(SyncAction::ResolveUnicodeCollision {
                                    source_path: lp.to_string(),
                                    canonical_path: canon_target,
                                    preserved_copy_path: preserved_copy,
                                    hash: entry.hash.clone().unwrap_or_default(),
                                    size: entry.size,
                                });
                            }
                        }
                    }
                }
            }
        }

        for (path, mut reasons) in reasons_by_path {
            reasons.sort();
            reasons.dedup();
            reject_actions.push(SyncAction::RejectInvalidPath {
                path,
                reason: reasons.join("; "),
            });
        }
        report
    } else {
        ValidationReport::default()
    };

    let local_active: BTreeMap<&str, &SyncEntry> = if invalid_local.is_empty()
        && unicode_preserved_sources.is_empty()
    {
        local_filtered
    } else {
        local_filtered
            .into_iter()
            .filter(|(p, _)| !invalid_local.contains(*p) && !unicode_preserved_sources.contains(*p))
            .collect()
    };

    let mut alloc_conflict_copy = |orig: &str| -> String {
        let keys = known_keys.get_or_insert_with(|| {
            let mut set = BTreeSet::new();
            set.extend(base_filtered.keys().map(|&p| canonical_unicode_key_cow(p)));
            set.extend(local_active.keys().map(|&p| canonical_unicode_key_cow(p)));
            set.extend(
                invalid_local
                    .iter()
                    .map(|p| Cow::Owned(canonical_unicode_key_cow(p).into_owned())),
            );
            set.extend(
                unicode_preserved_sources
                    .iter()
                    .map(|p| Cow::Owned(canonical_unicode_key_cow(p).into_owned())),
            );
            set.extend(
                remote_filtered
                    .keys()
                    .map(|&p| canonical_unicode_key_cow(p)),
            );
            set
        });
        let copy = make_suffixed_copy_path_with_keys(orig, &config.host_name, "conflict", keys);
        keys.insert(Cow::Owned(canonical_unicode_key_cow(&copy).into_owned()));
        copy
    };

    // Paths already consumed by Unicode canonical reconciliation, rename/move, or case collision rules.
    let mut consumed_paths: BTreeSet<&str> = BTreeSet::new();

    // Step 2.5: Cross-side canonical Unicode NFC/NFD reconciliation.
    // Prevents infinite macOS (NFD `e\u{0301}`) <-> Windows/Linux/OneDrive (NFC `\u{00e9}`)
    // rename ping-pong loops while preserving edits and divergent edit-edit conflicts safely.
    let has_non_ascii = base_filtered.keys().any(|p| !p.is_ascii())
        || local_active.keys().any(|p| !p.is_ascii())
        || remote_filtered.keys().any(|p| !p.is_ascii());

    if has_non_ascii {
        let mut base_by_nfc: BTreeMap<String, &str> = BTreeMap::new();
        for &p in base_filtered.keys() {
            base_by_nfc.entry(to_nfc_cow(p).into_owned()).or_insert(p);
        }
        let mut local_by_nfc: BTreeMap<String, &str> = BTreeMap::new();
        for &p in local_active.keys() {
            local_by_nfc.entry(to_nfc_cow(p).into_owned()).or_insert(p);
        }
        let mut remote_by_nfc: BTreeMap<String, &str> = BTreeMap::new();
        for &p in remote_filtered.keys() {
            remote_by_nfc.entry(to_nfc_cow(p).into_owned()).or_insert(p);
        }

        let mut all_nfc: BTreeSet<String> = BTreeSet::new();
        all_nfc.extend(base_by_nfc.keys().cloned());
        all_nfc.extend(local_by_nfc.keys().cloned());
        all_nfc.extend(remote_by_nfc.keys().cloned());

        for nfc_path in all_nfc {
            let b_raw = base_by_nfc.get(&nfc_path).copied();
            let l_raw = local_by_nfc.get(&nfc_path).copied();
            let r_raw = remote_by_nfc.get(&nfc_path).copied();

            let mut distinct_raw: BTreeSet<&str> = BTreeSet::new();
            if let Some(p) = b_raw {
                distinct_raw.insert(p);
            }
            if let Some(p) = l_raw {
                distinct_raw.insert(p);
            }
            if let Some(p) = r_raw {
                distinct_raw.insert(p);
            }

            // Only handle paths where two or more sides disagree on NFC vs NFD byte encoding.
            if distinct_raw.len() <= 1 {
                continue;
            }

            if let Some(p) = b_raw {
                consumed_paths.insert(p);
            }
            if let Some(p) = l_raw {
                consumed_paths.insert(p);
            }
            if let Some(p) = r_raw {
                consumed_paths.insert(p);
            }

            let b_entry = b_raw.and_then(|p| base_filtered.get(p).copied());
            let l_entry = l_raw.and_then(|p| local_active.get(p).copied());
            let r_entry = r_raw.and_then(|p| remote_filtered.get(p).copied());

            match (b_entry, l_entry, r_entry) {
                (Some(be), Some(le), Some(re)) => {
                    if entries_same_content(le, re) {
                        // Canonically identical path + identical content: ZERO actions (no ping-pong!).
                    } else if entries_same_content(le, be) && !entries_same_content(re, be) {
                        if re.kind == EntryKind::File {
                            transfers_conflicts.push(SyncAction::Download {
                                path: nfc_path,
                                item_id: re.item_id.clone(),
                                hash: re.hash.clone().unwrap_or_default(),
                                size: re.size,
                            });
                        }
                    } else if entries_same_content(re, be) && !entries_same_content(le, be) {
                        if le.kind == EntryKind::File {
                            transfers_conflicts.push(SyncAction::Upload {
                                path: nfc_path,
                                hash: le.hash.clone().unwrap_or_default(),
                                size: le.size,
                            });
                        }
                    } else {
                        let conflict_copy = alloc_conflict_copy(&nfc_path);
                        transfers_conflicts.push(SyncAction::ResolveEditEditConflict {
                            path: nfc_path.clone(),
                            local_source_path: l_raw
                                .filter(|&lp| lp != nfc_path.as_str())
                                .map(str::to_string),
                            conflict_copy_path: conflict_copy,
                            local_hash: le.hash.clone().unwrap_or_default(),
                            remote_hash: re.hash.clone().unwrap_or_default(),
                        });
                    }
                }
                (None, Some(le), Some(re)) => {
                    if entries_same_content(le, re) {
                        // Created independently on macOS (NFD) and Windows (NFC) with identical bytes.
                    } else {
                        let conflict_copy = alloc_conflict_copy(&nfc_path);
                        transfers_conflicts.push(SyncAction::ResolveEditEditConflict {
                            path: nfc_path.clone(),
                            local_source_path: l_raw
                                .filter(|&lp| lp != nfc_path.as_str())
                                .map(str::to_string),
                            conflict_copy_path: conflict_copy,
                            local_hash: le.hash.clone().unwrap_or_default(),
                            remote_hash: re.hash.clone().unwrap_or_default(),
                        });
                    }
                }
                (Some(be), None, Some(re)) => {
                    if entries_same_content(re, be) {
                        deletes.push(SyncAction::DeleteRemote {
                            path: r_raw.map_or(nfc_path, str::to_string),
                            kind: re.kind,
                            item_id: re.item_id.clone(),
                        });
                    } else {
                        transfers_conflicts.push(SyncAction::ResolveEditDeleteConflict {
                            path: nfc_path,
                            surviving_side: ConflictSide::Remote,
                            hash: re.hash.clone().unwrap_or_default(),
                        });
                    }
                }
                (Some(be), Some(le), None) => {
                    if entries_same_content(le, be) {
                        deletes.push(SyncAction::DeleteLocal {
                            path: l_raw.map_or(nfc_path, str::to_string),
                            kind: le.kind,
                        });
                    } else {
                        transfers_conflicts.push(SyncAction::ResolveEditDeleteConflict {
                            path: nfc_path,
                            surviving_side: ConflictSide::Local,
                            hash: le.hash.clone().unwrap_or_default(),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    // Step 3A: Detect LOCAL renames & moves (propagated to REMOTE).
    // Candidate disappeared baseline entries: absent locally, present & unchanged remotely.
    let local_disappeared: Vec<&str> = base_filtered
        .iter()
        .filter(|(&p, &b)| {
            !consumed_paths.contains(p)
                && !local_active.contains_key(p)
                && remote_filtered
                    .get(p)
                    .is_some_and(|&r| entries_same_content(b, r))
        })
        .map(|(&p, _)| p)
        .collect();

    // Candidate newly added local entries: absent in baseline & absent remotely,
    // and not case-colliding with a DIFFERENT active remote path.
    let local_added: Vec<&str> = if local_disappeared.is_empty() {
        Vec::new()
    } else {
        let local_added_raw: Vec<&str> = local_active
            .keys()
            .copied()
            .filter(|&p| {
                !consumed_paths.contains(p)
                    && !base_filtered.contains_key(p)
                    && !remote_filtered.contains_key(p)
            })
            .collect();
        if local_added_raw.is_empty() {
            Vec::new()
        } else {
            let local_disappeared_lower: BTreeSet<Cow<'_, str>> = local_disappeared
                .iter()
                .map(|&p| canonical_unicode_key_cow(p))
                .collect();
            let remote_lower_set: BTreeSet<Cow<'_, str>> = remote_filtered
                .keys()
                .map(|&p| canonical_unicode_key_cow(p))
                .collect();
            local_added_raw
                .into_iter()
                .filter(|&p| {
                    let key = canonical_unicode_key_cow(p);
                    !remote_lower_set.contains(key.as_ref())
                        || local_disappeared_lower.contains(key.as_ref())
                })
                .collect()
        }
    };

    let local_pairs = match_renames_and_moves(
        &local_disappeared,
        &local_added,
        &base_filtered,
        &local_active,
        true,
    );

    for (from_path, to_path) in local_pairs {
        consumed_paths.insert(from_path);
        consumed_paths.insert(to_path);

        if let (Some(&b_entry), Some(&l_entry)) =
            (base_filtered.get(from_path), local_active.get(to_path))
        {
            let case_only = from_path.to_lowercase() == to_path.to_lowercase();
            if parent_dir(from_path) == parent_dir(to_path) {
                renames_moves.push(SyncAction::RenameRemote {
                    from: from_path.to_string(),
                    to: to_path.to_string(),
                    item_id: b_entry.item_id.clone(),
                    case_only,
                });
            } else {
                renames_moves.push(SyncAction::MoveRemote {
                    from: from_path.to_string(),
                    to: to_path.to_string(),
                    item_id: b_entry.item_id.clone(),
                });
            }
            // If the file was BOTH renamed/moved and edited locally, also upload new content!
            if l_entry.kind == EntryKind::File && l_entry.hash != b_entry.hash {
                transfers_conflicts.push(SyncAction::Upload {
                    path: to_path.to_string(),
                    hash: l_entry.hash.clone().unwrap_or_default(),
                    size: l_entry.size,
                });
            }
        }
    }

    // Step 3B: Detect REMOTE renames & moves (propagated to LOCAL).
    let remote_disappeared: Vec<&str> = base_filtered
        .iter()
        .filter(|(&p, &b)| {
            !consumed_paths.contains(p)
                && !remote_filtered.contains_key(p)
                && local_active
                    .get(p)
                    .is_some_and(|&l| entries_same_content(b, l))
        })
        .map(|(&p, _)| p)
        .collect();

    let remote_added: Vec<&str> = if remote_disappeared.is_empty() {
        Vec::new()
    } else {
        let remote_added_raw: Vec<&str> = remote_filtered
            .keys()
            .copied()
            .filter(|&p| {
                !consumed_paths.contains(p)
                    && !base_filtered.contains_key(p)
                    && !local_active.contains_key(p)
            })
            .collect();
        if remote_added_raw.is_empty() {
            Vec::new()
        } else {
            let remote_disappeared_lower: BTreeSet<Cow<'_, str>> = remote_disappeared
                .iter()
                .map(|&p| canonical_unicode_key_cow(p))
                .collect();
            let local_lower_set: BTreeSet<Cow<'_, str>> = local_active
                .keys()
                .map(|&p| canonical_unicode_key_cow(p))
                .collect();
            remote_added_raw
                .into_iter()
                .filter(|&p| {
                    let key = canonical_unicode_key_cow(p);
                    !local_lower_set.contains(key.as_ref())
                        || remote_disappeared_lower.contains(key.as_ref())
                })
                .collect()
        }
    };

    let remote_pairs = match_renames_and_moves(
        &remote_disappeared,
        &remote_added,
        &base_filtered,
        &remote_filtered,
        false,
    );

    for (from_path, to_path) in remote_pairs {
        consumed_paths.insert(from_path);
        consumed_paths.insert(to_path);

        if let (Some(&b_entry), Some(&r_entry)) =
            (base_filtered.get(from_path), remote_filtered.get(to_path))
        {
            let case_only = from_path.to_lowercase() == to_path.to_lowercase();
            if parent_dir(from_path) == parent_dir(to_path) {
                renames_moves.push(SyncAction::RenameLocal {
                    from: from_path.to_string(),
                    to: to_path.to_string(),
                    case_only,
                });
            } else {
                renames_moves.push(SyncAction::MoveLocal {
                    from: from_path.to_string(),
                    to: to_path.to_string(),
                });
            }
            // If remotely renamed/moved AND modified, also download new content!
            if r_entry.kind == EntryKind::File && r_entry.hash != b_entry.hash {
                transfers_conflicts.push(SyncAction::Download {
                    path: to_path.to_string(),
                    item_id: r_entry.item_id.clone(),
                    hash: r_entry.hash.clone().unwrap_or_default(),
                    size: r_entry.size,
                });
            }
        }
    }

    // Step 3C: Cross-side case-insensitive & Unicode-canonical reconciliation for any remaining
    // unmatched local/remote pair sharing the same canonical NFC+case-folded path (e.g. concurrent
    // case-only rename + remote/local edit, or independent creation of `Notes.txt` vs `notes.txt`,
    // or `Café.txt` NFC vs `cafe\u{0301}.txt` NFD).
    let local_remaining_candidates: Vec<&str> = local_active
        .keys()
        .copied()
        .filter(|&p| !consumed_paths.contains(p) && !remote_filtered.contains_key(p))
        .collect();
    if !local_remaining_candidates.is_empty() {
        let mut remote_remaining_by_lower: BTreeMap<Cow<'_, str>, &str> = BTreeMap::new();
        for &p in remote_filtered.keys() {
            if !consumed_paths.contains(p) && !local_active.contains_key(p) {
                remote_remaining_by_lower.insert(canonical_unicode_key_cow(p), p);
            }
        }

        if !remote_remaining_by_lower.is_empty() {
            for l_path in local_remaining_candidates {
                let lowered = canonical_unicode_key_cow(l_path);
                if let Some(&r_path) = remote_remaining_by_lower.get(lowered.as_ref()) {
                    if l_path != r_path && !consumed_paths.contains(r_path) {
                        if let (Some(&l_entry), Some(&r_entry)) =
                            (local_active.get(l_path), remote_filtered.get(r_path))
                        {
                            if l_entry.kind == EntryKind::File && r_entry.kind == EntryKind::File {
                                consumed_paths.insert(l_path);
                                consumed_paths.insert(r_path);

                                let b_at_r = base_filtered.get(r_path).copied();
                                let b_at_l = base_filtered.get(l_path).copied();
                                let base_entry = b_at_r.or(b_at_l);

                                if entries_same_content(l_entry, r_entry) {
                                    if b_at_r.is_some() {
                                        renames_moves.push(SyncAction::RenameRemote {
                                            from: r_path.to_string(),
                                            to: l_path.to_string(),
                                            item_id: r_entry.item_id.clone(),
                                            case_only: true,
                                        });
                                    } else {
                                        renames_moves.push(SyncAction::RenameLocal {
                                            from: l_path.to_string(),
                                            to: r_path.to_string(),
                                            case_only: true,
                                        });
                                    }
                                } else if let Some(be) = base_entry {
                                    if entries_same_content(l_entry, be)
                                        && !entries_same_content(r_entry, be)
                                    {
                                        // Remote edited content; local only changed casing (or stayed same).
                                        if b_at_r.is_some() {
                                            renames_moves.push(SyncAction::RenameRemote {
                                                from: r_path.to_string(),
                                                to: l_path.to_string(),
                                                item_id: r_entry.item_id.clone(),
                                                case_only: true,
                                            });
                                            transfers_conflicts.push(SyncAction::Download {
                                                path: l_path.to_string(),
                                                item_id: r_entry.item_id.clone(),
                                                hash: r_entry.hash.clone().unwrap_or_default(),
                                                size: r_entry.size,
                                            });
                                        } else {
                                            renames_moves.push(SyncAction::RenameLocal {
                                                from: l_path.to_string(),
                                                to: r_path.to_string(),
                                                case_only: true,
                                            });
                                            transfers_conflicts.push(SyncAction::Download {
                                                path: r_path.to_string(),
                                                item_id: r_entry.item_id.clone(),
                                                hash: r_entry.hash.clone().unwrap_or_default(),
                                                size: r_entry.size,
                                            });
                                        }
                                    } else if entries_same_content(r_entry, be)
                                        && !entries_same_content(l_entry, be)
                                    {
                                        // Local edited content; remote only changed casing (or stayed same).
                                        if b_at_l.is_some() {
                                            renames_moves.push(SyncAction::RenameLocal {
                                                from: l_path.to_string(),
                                                to: r_path.to_string(),
                                                case_only: true,
                                            });
                                            transfers_conflicts.push(SyncAction::Upload {
                                                path: r_path.to_string(),
                                                hash: l_entry.hash.clone().unwrap_or_default(),
                                                size: l_entry.size,
                                            });
                                        } else {
                                            renames_moves.push(SyncAction::RenameRemote {
                                                from: r_path.to_string(),
                                                to: l_path.to_string(),
                                                item_id: r_entry.item_id.clone(),
                                                case_only: true,
                                            });
                                            transfers_conflicts.push(SyncAction::Upload {
                                                path: l_path.to_string(),
                                                hash: l_entry.hash.clone().unwrap_or_default(),
                                                size: l_entry.size,
                                            });
                                        }
                                    } else {
                                        // Divergent edits + case divergence: preserve both versions.
                                        let conflict_copy = alloc_conflict_copy(r_path);
                                        transfers_conflicts.push(
                                            SyncAction::ResolveEditEditConflict {
                                                path: r_path.to_string(),
                                                local_source_path: Some(l_path.to_string()),
                                                conflict_copy_path: conflict_copy,
                                                local_hash: l_entry
                                                    .hash
                                                    .clone()
                                                    .unwrap_or_default(),
                                                remote_hash: r_entry
                                                    .hash
                                                    .clone()
                                                    .unwrap_or_default(),
                                            },
                                        );
                                    }
                                } else {
                                    let conflict_copy = alloc_conflict_copy(r_path);
                                    transfers_conflicts.push(SyncAction::ResolveEditEditConflict {
                                        path: r_path.to_string(),
                                        local_source_path: Some(l_path.to_string()),
                                        conflict_copy_path: conflict_copy,
                                        local_hash: l_entry.hash.clone().unwrap_or_default(),
                                        remote_hash: r_entry.hash.clone().unwrap_or_default(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Step 4: Three-way path-by-path reconciliation for all remaining paths.
    let mut remaining_paths: BTreeSet<&str> = BTreeSet::new();
    remaining_paths.extend(base_filtered.keys().copied());
    remaining_paths.extend(local_active.keys().copied());
    remaining_paths.extend(remote_filtered.keys().copied());

    for path in remaining_paths {
        if consumed_paths.contains(path) {
            continue;
        }
        let b = base_filtered.get(path).copied();
        let l = local_active.get(path).copied();
        let r = remote_filtered.get(path).copied();

        match (b, l, r) {
            // New local item
            (None, Some(le), None) => match le.kind {
                EntryKind::Folder => dir_creates.push(SyncAction::CreateRemoteDir {
                    path: path.to_string(),
                }),
                EntryKind::File => transfers_conflicts.push(SyncAction::Upload {
                    path: path.to_string(),
                    hash: le.hash.clone().unwrap_or_default(),
                    size: le.size,
                }),
            },
            // New remote item
            (None, None, Some(re)) => match re.kind {
                EntryKind::Folder => dir_creates.push(SyncAction::CreateLocalDir {
                    path: path.to_string(),
                }),
                EntryKind::File => transfers_conflicts.push(SyncAction::Download {
                    path: path.to_string(),
                    item_id: re.item_id.clone(),
                    hash: re.hash.clone().unwrap_or_default(),
                    size: re.size,
                }),
            },
            // Created independently on both sides
            (None, Some(le), Some(re)) => {
                if entries_same_content(le, re) {
                    // Already converged — no transfer needed!
                } else if le.kind == EntryKind::File && re.kind == EntryKind::File {
                    let conflict_copy = alloc_conflict_copy(path);
                    transfers_conflicts.push(SyncAction::ResolveEditEditConflict {
                        path: path.to_string(),
                        local_source_path: None,
                        conflict_copy_path: conflict_copy,
                        local_hash: le.hash.clone().unwrap_or_default(),
                        remote_hash: re.hash.clone().unwrap_or_default(),
                    });
                } else {
                    // File vs folder type conflict: preserve local file as conflict copy if file,
                    // or create directory cleanly without deleting data.
                    let conflict_copy = alloc_conflict_copy(path);
                    transfers_conflicts.push(SyncAction::ResolveEditEditConflict {
                        path: path.to_string(),
                        local_source_path: None,
                        conflict_copy_path: conflict_copy,
                        local_hash: le.hash.clone().unwrap_or_default(),
                        remote_hash: re.hash.clone().unwrap_or_default(),
                    });
                }
            }
            // Present in all three
            (Some(be), Some(le), Some(re)) => {
                if entries_same_content(le, re) {
                    // Converged
                } else if entries_same_content(le, be) && !entries_same_content(re, be) {
                    // Remote modified
                    if re.kind == EntryKind::File {
                        transfers_conflicts.push(SyncAction::Download {
                            path: path.to_string(),
                            item_id: re.item_id.clone(),
                            hash: re.hash.clone().unwrap_or_default(),
                            size: re.size,
                        });
                    }
                } else if entries_same_content(re, be) && !entries_same_content(le, be) {
                    // Local modified
                    if le.kind == EntryKind::File {
                        transfers_conflicts.push(SyncAction::Upload {
                            path: path.to_string(),
                            hash: le.hash.clone().unwrap_or_default(),
                            size: le.size,
                        });
                    }
                } else {
                    // Divergent edit-edit conflict: preserve BOTH versions!
                    let conflict_copy = alloc_conflict_copy(path);
                    transfers_conflicts.push(SyncAction::ResolveEditEditConflict {
                        path: path.to_string(),
                        local_source_path: None,
                        conflict_copy_path: conflict_copy,
                        local_hash: le.hash.clone().unwrap_or_default(),
                        remote_hash: re.hash.clone().unwrap_or_default(),
                    });
                }
            }
            // Deleted locally, still present remotely
            (Some(be), None, Some(re)) => {
                if entries_same_content(re, be) {
                    deletes.push(SyncAction::DeleteRemote {
                        path: path.to_string(),
                        kind: re.kind,
                        item_id: re.item_id.clone(),
                    });
                } else {
                    // Edit-delete conflict: remote was modified! Never lose remote edit.
                    transfers_conflicts.push(SyncAction::ResolveEditDeleteConflict {
                        path: path.to_string(),
                        surviving_side: ConflictSide::Remote,
                        hash: re.hash.clone().unwrap_or_default(),
                    });
                }
            }
            // Deleted remotely, still present locally
            (Some(be), Some(le), None) => {
                if entries_same_content(le, be) {
                    deletes.push(SyncAction::DeleteLocal {
                        path: path.to_string(),
                        kind: le.kind,
                    });
                } else {
                    // Edit-delete conflict: local was modified! Never silently delete local edit.
                    transfers_conflicts.push(SyncAction::ResolveEditDeleteConflict {
                        path: path.to_string(),
                        surviving_side: ConflictSide::Local,
                        hash: le.hash.clone().unwrap_or_default(),
                    });
                }
            }
            // Deleted on both sides or absent everywhere
            (Some(_), None, None) | (None, None, None) => {}
        }
    }

    // Step 4B: Enforce Office lock-file grace deferral & SharePoint Check-Out / Retention-Label guards.
    let mut guarded_deferred: Vec<SyncAction> = Vec::new();
    let mut deferred_office_paths: BTreeSet<String> = BTreeSet::new();
    let guard_action = |action: SyncAction,
                        deferred_out: &mut Vec<SyncAction>,
                        seen_office: &mut BTreeSet<String>|
     -> Option<SyncAction> {
        let target_path = action_path(&action);
        if let Some(lock_match) = active_office_locks.get(target_path) {
            if seen_office.insert(target_path.to_string()) {
                deferred_out.push(SyncAction::DeferOfficeLocked {
                    path: target_path.to_string(),
                    lock_file: lock_match.lock_path.clone(),
                });
            }
            return None;
        }
        if let Some(blocked) = evaluate_sharepoint_action_guard(
            &action,
            &remote_filtered,
            config.current_user.as_deref(),
        ) {
            deferred_out.push(blocked);
            return None;
        }
        Some(action)
    };

    renames_moves = renames_moves
        .into_iter()
        .filter_map(|a| guard_action(a, &mut guarded_deferred, &mut deferred_office_paths))
        .collect();
    transfers_conflicts = transfers_conflicts
        .into_iter()
        .filter_map(|a| guard_action(a, &mut guarded_deferred, &mut deferred_office_paths))
        .collect();
    deletes = deletes
        .into_iter()
        .filter_map(|a| guard_action(a, &mut guarded_deferred, &mut deferred_office_paths))
        .collect();

    // Step 5: Deterministic safe execution ordering
    reject_actions.sort();
    guarded_deferred.sort();
    guarded_deferred.dedup();

    dir_creates.sort_by(|a, b| {
        let pa = action_path(a);
        let pb = action_path(b);
        path_depth(pa).cmp(&path_depth(pb)).then_with(|| a.cmp(b))
    });

    renames_moves.sort();
    transfers_conflicts.sort();

    // Delete files first, then folders deepest-first so rmdir succeeds cleanly.
    deletes.sort_by(|a, b| {
        let (ka, pa) = delete_sort_key(a);
        let (kb, pb) = delete_sort_key(b);
        ka.cmp(&kb)
            .then_with(|| path_depth(pb).cmp(&path_depth(pa)))
            .then_with(|| pa.cmp(pb))
            .then_with(|| a.cmp(b))
    });

    let mut actions = Vec::with_capacity(
        reject_actions.len()
            + guarded_deferred.len()
            + dir_creates.len()
            + renames_moves.len()
            + transfers_conflicts.len()
            + deletes.len(),
    );
    actions.extend(reject_actions);
    actions.extend(guarded_deferred);
    actions.extend(dir_creates);
    actions.extend(renames_moves);
    actions.extend(transfers_conflicts);
    actions.extend(deletes);

    SyncPlan {
        actions,
        ignored: ignored_set.into_iter().collect(),
        validation,
    }
}

fn evaluate_sharepoint_action_guard(
    action: &SyncAction,
    remote_filtered: &BTreeMap<&str, &SyncEntry>,
    current_user: Option<&str>,
) -> Option<SyncAction> {
    match action {
        SyncAction::DeleteRemote { path, item_id, .. } => {
            let re = remote_filtered.get(path.as_str()).copied()?;
            if let RetentionGuardDecision::RetentionLocked {
                label_name, reason, ..
            } = evaluate_retention_guard(
                re.retention_label.as_deref(),
                re.retention_locked,
                re.record_locked,
                GovernanceOperation::DeleteRemote,
            ) {
                return Some(SyncAction::RetentionLocked {
                    path: path.clone(),
                    item_id: item_id.clone().or_else(|| re.item_id.clone()),
                    label_name,
                    attempted_operation: GovernanceOperation::DeleteRemote.as_str().to_string(),
                    reason,
                });
            }
            if let CheckOutGuardDecision::BlockedByOtherUser { checked_out_by } =
                evaluate_checkout_guard(re.checked_out_by.as_deref(), current_user)
            {
                return Some(SyncAction::CheckedOutByOther {
                    path: path.clone(),
                    item_id: item_id.clone().or_else(|| re.item_id.clone()),
                    checked_out_by,
                    attempted_operation: GovernanceOperation::DeleteRemote.as_str().to_string(),
                });
            }
            None
        }
        SyncAction::Upload { path, .. }
        | SyncAction::ResolveEditEditConflict { path, .. }
        | SyncAction::ResolveEditDeleteConflict {
            path,
            surviving_side: ConflictSide::Local,
            ..
        } => {
            let re = remote_filtered.get(path.as_str()).copied()?;
            if let RetentionGuardDecision::RetentionLocked {
                label_name, reason, ..
            } = evaluate_retention_guard(
                re.retention_label.as_deref(),
                re.retention_locked,
                re.record_locked,
                GovernanceOperation::OverwriteContent,
            ) {
                return Some(SyncAction::RetentionLocked {
                    path: path.clone(),
                    item_id: re.item_id.clone(),
                    label_name,
                    attempted_operation: GovernanceOperation::OverwriteContent.as_str().to_string(),
                    reason,
                });
            }
            if let CheckOutGuardDecision::BlockedByOtherUser { checked_out_by } =
                evaluate_checkout_guard(re.checked_out_by.as_deref(), current_user)
            {
                return Some(SyncAction::CheckedOutByOther {
                    path: path.clone(),
                    item_id: re.item_id.clone(),
                    checked_out_by,
                    attempted_operation: GovernanceOperation::OverwriteContent.as_str().to_string(),
                });
            }
            None
        }
        SyncAction::RenameRemote { from, item_id, .. }
        | SyncAction::MoveRemote { from, item_id, .. } => {
            let re = remote_filtered.get(from.as_str()).copied()?;
            if let CheckOutGuardDecision::BlockedByOtherUser { checked_out_by } =
                evaluate_checkout_guard(re.checked_out_by.as_deref(), current_user)
            {
                return Some(SyncAction::CheckedOutByOther {
                    path: from.clone(),
                    item_id: item_id.clone().or_else(|| re.item_id.clone()),
                    checked_out_by,
                    attempted_operation: GovernanceOperation::RenameOrMove.as_str().to_string(),
                });
            }
            None
        }
        _ => None,
    }
}

fn action_path(action: &SyncAction) -> &str {
    match action {
        SyncAction::CreateLocalDir { path }
        | SyncAction::CreateRemoteDir { path }
        | SyncAction::Upload { path, .. }
        | SyncAction::Download { path, .. }
        | SyncAction::DeleteLocal { path, .. }
        | SyncAction::DeleteRemote { path, .. }
        | SyncAction::ResolveEditEditConflict { path, .. }
        | SyncAction::ResolveEditDeleteConflict { path, .. }
        | SyncAction::DeferOfficeLocked { path, .. }
        | SyncAction::CheckedOutByOther { path, .. }
        | SyncAction::RetentionLocked { path, .. }
        | SyncAction::RejectInvalidPath { path, .. } => path,
        SyncAction::ResolveUnicodeCollision { source_path, .. } => source_path,
        SyncAction::RenameLocal { from, .. }
        | SyncAction::RenameRemote { from, .. }
        | SyncAction::MoveLocal { from, .. }
        | SyncAction::MoveRemote { from, .. } => from,
    }
}

fn delete_sort_key(action: &SyncAction) -> (u8, &str) {
    match action {
        SyncAction::DeleteLocal { path, kind } | SyncAction::DeleteRemote { path, kind, .. } => {
            let order = match kind {
                EntryKind::File => 0,
                EntryKind::Folder => 1,
            };
            (order, path.as_str())
        }
        _ => (2, action_path(action)),
    }
}

/// Deterministic matcher pairing disappeared baseline entries with newly appeared target entries.
/// Priority:
/// 1. Case-only rename (`from.to_lowercase() == to.to_lowercase()`)
/// 2. Unique Graph `item_id` match
/// 3. Unique local filesystem `inode` match (when `use_inode == true`)
/// 4. Unique content `hash` match (non-empty file hash)
fn match_renames_and_moves<'a>(
    disappeared: &[&'a str],
    added: &[&'a str],
    baseline: &BTreeMap<&'a str, &'a SyncEntry>,
    target: &BTreeMap<&'a str, &'a SyncEntry>,
    use_inode: bool,
) -> Vec<(&'a str, &'a str)> {
    if disappeared.is_empty() || added.is_empty() {
        return Vec::new();
    }
    let mut pairs = Vec::new();
    let mut used_from: BTreeSet<&'a str> = BTreeSet::new();
    let mut used_to: BTreeSet<&'a str> = BTreeSet::new();

    // Pass 1: Case-only renames
    let mut added_by_lower: BTreeMap<Cow<'a, str>, Vec<&'a str>> = BTreeMap::new();
    for &to in added {
        added_by_lower
            .entry(canonical_unicode_key_cow(to))
            .or_default()
            .push(to);
    }
    for &from in disappeared {
        let lower = canonical_unicode_key_cow(from);
        if let Some(cands) = added_by_lower.get(lower.as_ref()) {
            if cands.len() == 1 {
                if let Some(&to) = cands.first() {
                    if !used_to.contains(to) {
                        if let (Some(&be), Some(&te)) = (baseline.get(from), target.get(to)) {
                            if be.kind == te.kind {
                                used_from.insert(from);
                                used_to.insert(to);
                                pairs.push((from, to));
                            }
                        }
                    }
                }
            }
        }
    }

    // Pass 2: Graph item_id match
    let mut added_by_item_id: BTreeMap<&str, Vec<&'a str>> = BTreeMap::new();
    for &to in added {
        if used_to.contains(to) {
            continue;
        }
        if let Some(id) = target.get(to).and_then(|e| e.item_id.as_deref()) {
            added_by_item_id.entry(id).or_default().push(to);
        }
    }
    for &from in disappeared {
        if used_from.contains(from) {
            continue;
        }
        if let Some(&be) = baseline.get(from) {
            if let Some(id) = be.item_id.as_deref() {
                if let Some(cands) = added_by_item_id.get(id) {
                    if cands.len() == 1 {
                        if let Some(&to) = cands.first() {
                            if !used_to.contains(to)
                                && target.get(to).is_some_and(|te| te.kind == be.kind)
                            {
                                used_from.insert(from);
                                used_to.insert(to);
                                pairs.push((from, to));
                            }
                        }
                    }
                }
            }
        }
    }

    // Pass 3: Local inode match
    if use_inode {
        let mut added_by_inode: BTreeMap<u64, Vec<&'a str>> = BTreeMap::new();
        for &to in added {
            if used_to.contains(to) {
                continue;
            }
            if let Some(ino) = target.get(to).and_then(|e| e.inode) {
                added_by_inode.entry(ino).or_default().push(to);
            }
        }
        for &from in disappeared {
            if used_from.contains(from) {
                continue;
            }
            if let Some(&be) = baseline.get(from) {
                if let Some(ino) = be.inode {
                    if let Some(cands) = added_by_inode.get(&ino) {
                        if cands.len() == 1 {
                            if let Some(&to) = cands.first() {
                                if !used_to.contains(to)
                                    && target.get(to).is_some_and(|te| te.kind == be.kind)
                                {
                                    used_from.insert(from);
                                    used_to.insert(to);
                                    pairs.push((from, to));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Pass 4: Unique content hash match (files only, non-empty hash)
    let mut from_by_hash: BTreeMap<&str, Vec<&'a str>> = BTreeMap::new();
    for &from in disappeared {
        if used_from.contains(from) {
            continue;
        }
        if let Some(&be) = baseline.get(from) {
            if be.kind == EntryKind::File {
                if let Some(h) = be.hash.as_deref() {
                    if !h.is_empty() {
                        from_by_hash.entry(h).or_default().push(from);
                    }
                }
            }
        }
    }

    let mut to_by_hash: BTreeMap<&str, Vec<&'a str>> = BTreeMap::new();
    for &to in added {
        if used_to.contains(to) {
            continue;
        }
        if let Some(&te) = target.get(to) {
            if te.kind == EntryKind::File {
                if let Some(h) = te.hash.as_deref() {
                    if !h.is_empty() {
                        to_by_hash.entry(h).or_default().push(to);
                    }
                }
            }
        }
    }

    for (h, from_list) in from_by_hash {
        if from_list.len() == 1 {
            if let Some(to_list) = to_by_hash.get(h) {
                if to_list.len() == 1 {
                    if let (Some(&from), Some(&to)) = (from_list.first(), to_list.first()) {
                        if !used_from.contains(from) && !used_to.contains(to) {
                            used_from.insert(from);
                            used_to.insert(to);
                            pairs.push((from, to));
                        }
                    }
                }
            }
        }
    }

    pairs.sort_unstable();
    pairs
}
