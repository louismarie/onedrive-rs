use onedrive_rs_core::{
    base64_encode, make_conflict_copy_path, plan_sync, plan_three_way_sync, quickxorhash_base64,
    quickxorhash_bytes, quickxorhash_file, quickxorhash_hex, sync_local_with_mock_remote,
    validate_directory_tree, validate_path, validate_paths, ByteRange, ConflictSide, CoreError,
    DeltaAccumulator, DeltaPage, DeltaPageStatus, IgnoreRules, MockClient, MockGraphServer,
    PathViolationKind, QuickXorHash, SyncAction, SyncConfig, SyncEntry, SyncJournal, SyncState,
    TreeSnapshot, UploadChunkResponse, UploadSession, UploadSessionPlanner, UploadSessionState,
    ONEDRIVE_MAX_PATH_UTF16, UPLOAD_CHUNK_ALIGNMENT,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Verbatim translation of Microsoft's official C# `QuickXorHash.cs` (`u64[3]` reference)
/// used as an independent oracle to cross-verify our fast ring-buffer implementation.
fn microsoft_reference_quickxorhash(data: &[u8]) -> [u8; 20] {
    const WIDTH_IN_BITS: usize = 160;
    const SHIFT: usize = 11;
    const BITS_IN_LAST_CELL: usize = 32;

    let mut cells = [0u64; 3];
    let mut shift_so_far: usize = 0;

    for &b in data {
        let vector_idx = shift_so_far / 64;
        let vector_off = shift_so_far % 64;
        let is_last = vector_idx == 2;
        let bits_in_cell = if is_last { BITS_IN_LAST_CELL } else { 64 };

        if vector_off <= bits_in_cell - 8 {
            cells[vector_idx] ^= u64::from(b) << vector_off;
        } else {
            let next_idx = if is_last { 0 } else { vector_idx + 1 };
            let low = bits_in_cell - vector_off;
            cells[vector_idx] ^= u64::from(b) << vector_off;
            cells[next_idx] ^= u64::from(b) >> low;
        }
        shift_so_far = (shift_so_far + SHIFT) % WIDTH_IN_BITS;
    }

    let mut out = [0u8; 20];
    out[0..8].copy_from_slice(&cells[0].to_le_bytes());
    out[8..16].copy_from_slice(&cells[1].to_le_bytes());
    out[16..20].copy_from_slice(&cells[2].to_le_bytes()[0..4]);

    let len_bytes = (data.len() as u64).to_le_bytes();
    for i in 0..8 {
        out[12 + i] ^= len_bytes[i];
    }
    out
}

fn unique_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "onedrive-rs-test-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

// ---------------------------------------------------------------------------
// QuickXorHash tests
// ---------------------------------------------------------------------------

#[test]
fn qxh_empty_vector() {
    assert_eq!(quickxorhash_base64(b""), "AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    assert_eq!(
        quickxorhash_hex(b""),
        "0000000000000000000000000000000000000000"
    );
    assert_eq!(
        quickxorhash_bytes(b""),
        microsoft_reference_quickxorhash(b"")
    );
}

#[test]
fn qxh_hello_world_official_vector() {
    assert_eq!(
        quickxorhash_hex(b"hello world"),
        "6828031bd8f00610dce10d726b03190000000000"
    );
    assert_eq!(
        quickxorhash_base64(b"hello world"),
        "aCgDG9jwBhDc4Q1yawMZAAAAAAA="
    );
    assert_eq!(
        quickxorhash_bytes(b"hello world"),
        microsoft_reference_quickxorhash(b"hello world")
    );
}

#[test]
fn qxh_matches_microsoft_reference_across_wrap_boundaries() {
    for len in [1, 14, 15, 16, 20, 64, 159, 160, 161, 320, 513, 1024] {
        let data: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) % 251) as u8).collect();
        assert_eq!(
            quickxorhash_bytes(&data),
            microsoft_reference_quickxorhash(&data),
            "mismatch at length {len}"
        );
    }
}

#[test]
fn qxh_streaming_chunks_match_single_shot() {
    let payload: Vec<u8> = (0..2048).map(|i| ((i * 17 + 5) & 0xFF) as u8).collect();
    let expected = quickxorhash_base64(&payload);

    for chunk_size in [1, 3, 7, 11, 16, 159, 160, 161, 333] {
        let mut h = QuickXorHash::new();
        for chunk in payload.chunks(chunk_size) {
            h.update(chunk);
        }
        assert_eq!(h.bytes_hashed(), payload.len() as u64);
        assert_eq!(h.finalize_base64(), expected);
    }
}

#[test]
fn qxh_file_on_disk() {
    let dir = unique_temp_dir("qxh-file");
    let file_path = dir.join("sample.txt");
    fs::write(&file_path, b"hello world").expect("write sample");
    let got = quickxorhash_file(&file_path).expect("hash file");
    assert_eq!(got, "aCgDG9jwBhDc4Q1yawMZAAAAAAA=");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn base64_rfc4648_vectors() {
    assert_eq!(base64_encode(b""), "");
    assert_eq!(base64_encode(b"f"), "Zg==");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    assert_eq!(base64_encode(b"foo"), "Zm9v");
    assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
    assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
    assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
}

// ---------------------------------------------------------------------------
// OneDrive Filename & Path Validation tests
// ---------------------------------------------------------------------------

#[test]
fn policy_accepts_valid_onedrive_paths() {
    let report = validate_paths([
        "README.md",
        "Projects/2026/Q1 Budget (Final).xlsx",
        "notes/café-résumé.txt",
        "src/main.rs",
        ".gitignore",
    ]);
    assert!(report.is_clean(), "unexpected issues: {report:?}");
    assert_eq!(report.scanned_paths, 5);
}

#[test]
fn policy_rejects_all_forbidden_characters() {
    for ch in ['"', '*', ':', '<', '>', '?', '\\', '|'] {
        let p = format!("docs/bad{ch}name.txt");
        let issues = validate_path(&p);
        assert!(
            issues
                .iter()
                .any(|v| matches!(&v.violation, PathViolationKind::ForbiddenChar { ch: c, .. } if c == &ch.to_string())),
            "expected forbidden char {ch:?} violation for {p}, got {issues:?}"
        );
    }
}

#[test]
fn policy_rejects_control_characters() {
    let issues = validate_path("docs/bad\x07bell.txt");
    assert!(issues.iter().any(|v| matches!(
        v.violation,
        PathViolationKind::ControlChar { code_point: 7, .. }
    )));
}

#[test]
fn policy_rejects_reserved_windows_names() {
    for name in [
        "CON", "con.txt", "PRN", "prn.log", "AUX", "NUL.md", "COM0", "COM1", "com9.bin", "LPT0",
        "LPT5.dat", "LPT9",
    ] {
        let path = format!("folder/{name}");
        let issues = validate_path(&path);
        assert!(
            issues
                .iter()
                .any(|v| matches!(v.violation, PathViolationKind::ReservedWindowsName { .. })),
            "expected reserved Windows name rejection for {path}, got {issues:?}"
        );
    }
}

#[test]
fn policy_rejects_vti_lock_and_desktop_ini() {
    for path in [
        "site/_vti_cnf/index.html",
        "docs/my_VTI_file.txt",
        "dir/.lock",
        "dir/.LOCK",
        "desktop.ini",
        "sub/Desktop.INI",
    ] {
        let issues = validate_path(path);
        assert!(!issues.is_empty(), "expected policy violation for {path}");
    }
}

#[test]
fn policy_rejects_leading_trailing_spaces_and_trailing_dots() {
    let leading = validate_path("docs/ leading.txt");
    assert!(leading
        .iter()
        .any(|v| matches!(v.violation, PathViolationKind::LeadingWhitespace { .. })));

    let trailing = validate_path("docs/trailing.txt ");
    assert!(trailing
        .iter()
        .any(|v| matches!(v.violation, PathViolationKind::TrailingWhitespace { .. })));

    let dot = validate_path("docs/trailingdot.");
    assert!(dot
        .iter()
        .any(|v| matches!(v.violation, PathViolationKind::TrailingDot { .. })));
}

#[test]
fn policy_enforces_400_utf16_path_limit_including_surrogate_pairs() {
    // Exactly 400 ASCII chars across 2 valid segments -> passes
    let seg_a = "a".repeat(199);
    let seg_b = "b".repeat(200);
    let ok_path = format!("{seg_a}/{seg_b}");
    assert_eq!(ok_path.encode_utf16().count(), ONEDRIVE_MAX_PATH_UTF16);
    assert!(validate_path(&ok_path).is_empty());

    // 401 UTF-16 code units -> fails
    let too_long = format!("{ok_path}c");
    assert!(validate_path(&too_long).iter().any(|v| matches!(
        v.violation,
        PathViolationKind::PathTooLong { utf16_len: 401, .. }
    )));

    // 201 emoji = 402 UTF-16 code units (> 400) even though char count is 201!
    let emoji_path = format!("{}/{}", "😀".repeat(100), "😀".repeat(100));
    // 200*2 + 1 slash = 401 UTF-16 code units
    assert_eq!(emoji_path.encode_utf16().count(), 401);
    assert!(validate_path(&emoji_path).iter().any(|v| matches!(
        v.violation,
        PathViolationKind::PathTooLong { utf16_len: 401, .. }
    )));
}

#[test]
fn policy_detects_case_insensitive_file_and_folder_collisions() {
    let report = validate_paths([
        "docs/Readme.md",
        "docs/README.md",
        "Reports/q1.pdf",
        "reports/q2.pdf",
    ]);
    assert!(!report.is_clean());
    assert_eq!(report.case_collisions.len(), 2);
    assert_eq!(report.case_collisions[0].folded_path, "docs/readme.md");
    assert_eq!(
        report.case_collisions[0].colliding_paths,
        vec!["docs/README.md", "docs/Readme.md"]
    );
    assert_eq!(report.case_collisions[1].folded_path, "reports");
    assert_eq!(
        report.case_collisions[1].colliding_paths,
        vec!["Reports", "reports"]
    );
}

#[test]
fn ignore_rules_handle_defaults_and_onedriveignore_syntax() {
    let rules = IgnoreRules::from_onedriveignore(
        "# Build outputs\n\
         target/\n\
         *.log\n\
         !important.log\n\
         /root_only.tmp\n",
    );

    assert!(rules.is_ignored(".DS_Store", false));
    assert!(rules.is_ignored("docs/.DS_Store", false));
    assert!(rules.is_ignored("~$Budget.xlsx", false));
    assert!(rules.is_ignored("finance/~$Q1.docx", false));
    assert!(rules.is_ignored("target/debug/bin", false));
    assert!(rules.is_ignored("app.log", false));
    assert!(!rules.is_ignored("important.log", false));
    assert!(rules.is_ignored("root_only.tmp", false));
    assert!(!rules.is_ignored("nested/root_only.tmp", false));
    assert!(!rules.is_ignored("src/lib.rs", false));
}

#[test]
fn validate_directory_tree_scans_disk() {
    let dir = unique_temp_dir("validate-tree");
    fs::create_dir_all(dir.join("sub")).expect("mkdir");
    fs::write(dir.join("sub/good.txt"), b"ok").expect("write");
    fs::write(dir.join("sub/CON.txt"), b"bad").expect("write");
    fs::write(dir.join("sub/Readme.md"), b"1").expect("write");
    fs::write(dir.join("sub/README.md"), b"2").expect("write");
    fs::write(dir.join(".DS_Store"), b"ignored").expect("write");

    let report = validate_directory_tree(&dir, &IgnoreRules::default()).expect("validate");
    assert!(!report.is_clean());
    assert!(report.violations.iter().any(|v| v.path == "sub/CON.txt"));
    assert!(report
        .case_collisions
        .iter()
        .any(|c| c.folded_path == "sub/readme.md"));
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Three-Way Sync Engine tests
// ---------------------------------------------------------------------------

#[test]
fn legacy_plan_sync_backwards_compatible() {
    let state = SyncState {
        baseline: BTreeMap::from([("a.txt".into(), "h1".into())]),
        local: BTreeMap::from([
            ("a.txt".into(), "h1".into()),
            ("new_l.txt".into(), "h2".into()),
        ]),
        remote: BTreeMap::from([
            ("a.txt".into(), "h1".into()),
            ("new_r.txt".into(), "h3".into()),
        ]),
    };
    assert_eq!(
        plan_sync(&state),
        vec!["upload:new_l.txt", "download:new_r.txt"]
    );
}

#[test]
fn three_way_detects_local_rename_by_content_hash() {
    let h = quickxorhash_base64(b"unique report content");
    let mut base = TreeSnapshot::new();
    let mut entry = SyncEntry::file("draft.md", &h, 21);
    entry.item_id = Some("item-1".into());
    base.insert("draft.md".into(), entry.clone());

    let mut remote = TreeSnapshot::new();
    remote.insert("draft.md".into(), entry);

    let mut local = TreeSnapshot::new();
    local.insert("final.md".into(), SyncEntry::file("final.md", &h, 21));

    let plan = plan_three_way_sync(&base, &local, &remote, &SyncConfig::default());
    assert_eq!(
        plan.actions,
        vec![SyncAction::RenameRemote {
            from: "draft.md".into(),
            to: "final.md".into(),
            item_id: Some("item-1".into()),
            case_only: false,
        }]
    );
}

#[test]
fn three_way_detects_local_move_and_edit_via_inode() {
    let h1 = quickxorhash_base64(b"v1");
    let h2 = quickxorhash_base64(b"v2-edited");
    let mut base_e = SyncEntry::file("inbox/spec.md", &h1, 2);
    base_e.item_id = Some("id-42".into());
    base_e.inode = Some(9001);

    let mut base = TreeSnapshot::new();
    base.insert("inbox/spec.md".into(), base_e.clone());

    let mut remote = TreeSnapshot::new();
    remote.insert("inbox/spec.md".into(), base_e);

    let mut local_e = SyncEntry::file("archive/spec.md", &h2, 9);
    local_e.inode = Some(9001);
    let mut local = TreeSnapshot::new();
    local.insert("archive/spec.md".into(), local_e);

    let plan = plan_three_way_sync(&base, &local, &remote, &SyncConfig::default());
    assert_eq!(
        plan.actions,
        vec![
            SyncAction::MoveRemote {
                from: "inbox/spec.md".into(),
                to: "archive/spec.md".into(),
                item_id: Some("id-42".into()),
            },
            SyncAction::Upload {
                path: "archive/spec.md".into(),
                hash: h2,
                size: 9,
            }
        ]
    );
}

#[test]
fn three_way_detects_remote_move_and_edit_via_item_id() {
    let h1 = quickxorhash_base64(b"v1");
    let h2 = quickxorhash_base64(b"v2-remote");
    let mut base_e = SyncEntry::file("a/doc.txt", &h1, 2);
    base_e.item_id = Some("item-99".into());

    let mut base = TreeSnapshot::new();
    base.insert("a/doc.txt".into(), base_e.clone());

    let mut local = TreeSnapshot::new();
    local.insert("a/doc.txt".into(), base_e);

    let mut remote_e = SyncEntry::file("b/doc.txt", &h2, 9);
    remote_e.item_id = Some("item-99".into());
    let mut remote = TreeSnapshot::new();
    remote.insert("b/doc.txt".into(), remote_e);

    let plan = plan_three_way_sync(&base, &local, &remote, &SyncConfig::default());
    assert_eq!(
        plan.actions,
        vec![
            SyncAction::MoveLocal {
                from: "a/doc.txt".into(),
                to: "b/doc.txt".into(),
            },
            SyncAction::Download {
                path: "b/doc.txt".into(),
                item_id: Some("item-99".into()),
                hash: h2,
                size: 9,
            }
        ]
    );
}

#[test]
fn three_way_detects_case_only_rename_both_directions() {
    let h = quickxorhash_base64(b"readme body");
    let mut base_e = SyncEntry::file("Readme.md", &h, 11);
    base_e.item_id = Some("item-7".into());

    // Local case-only rename
    let base = TreeSnapshot::from([("Readme.md".into(), base_e.clone())]);
    let remote = TreeSnapshot::from([("Readme.md".into(), base_e.clone())]);
    let local = TreeSnapshot::from([("README.md".into(), SyncEntry::file("README.md", &h, 11))]);

    let plan = plan_three_way_sync(&base, &local, &remote, &SyncConfig::default());
    assert_eq!(
        plan.actions,
        vec![SyncAction::RenameRemote {
            from: "Readme.md".into(),
            to: "README.md".into(),
            item_id: Some("item-7".into()),
            case_only: true,
        }]
    );

    // Remote case-only rename
    let remote2 = TreeSnapshot::from([("README.md".into(), SyncEntry::file("README.md", &h, 11))]);
    let local2 = TreeSnapshot::from([("Readme.md".into(), base_e)]);
    let plan2 = plan_three_way_sync(&base, &local2, &remote2, &SyncConfig::default());
    assert_eq!(
        plan2.actions,
        vec![SyncAction::RenameLocal {
            from: "Readme.md".into(),
            to: "README.md".into(),
            case_only: true,
        }]
    );
}

#[test]
fn conflict_copy_naming_and_deduplication() {
    let mut existing = BTreeSet::new();
    let c1 = make_conflict_copy_path("finance/budget.xlsx", "workstation", &existing);
    assert_eq!(c1, "finance/budget-workstation-conflict.xlsx");

    existing.insert(c1);
    let c2 = make_conflict_copy_path("finance/budget.xlsx", "workstation", &existing);
    assert_eq!(c2, "finance/budget-workstation-conflict-2.xlsx");

    assert_eq!(
        make_conflict_copy_path("Makefile", "laptop", &BTreeSet::new()),
        "Makefile-laptop-conflict"
    );
    assert_eq!(
        make_conflict_copy_path(".env", "laptop", &BTreeSet::new()),
        ".env-laptop-conflict"
    );
}

#[test]
fn three_way_preserves_both_versions_on_edit_edit_conflict() {
    let base = TreeSnapshot::from([(
        "budget.xlsx".into(),
        SyncEntry::file("budget.xlsx", "h0", 10),
    )]);
    let local = TreeSnapshot::from([(
        "budget.xlsx".into(),
        SyncEntry::file("budget.xlsx", "h_local", 12),
    )]);
    let remote = TreeSnapshot::from([(
        "budget.xlsx".into(),
        SyncEntry::file("budget.xlsx", "h_remote", 14),
    )]);

    let cfg = SyncConfig {
        host_name: "macbook".into(),
        ..SyncConfig::default()
    };
    let plan = plan_three_way_sync(&base, &local, &remote, &cfg);
    assert_eq!(
        plan.actions,
        vec![SyncAction::ResolveEditEditConflict {
            path: "budget.xlsx".into(),
            local_source_path: None,
            conflict_copy_path: "budget-macbook-conflict.xlsx".into(),
            local_hash: "h_local".into(),
            remote_hash: "h_remote".into(),
        }]
    );
}

#[test]
fn three_way_never_silently_deletes_on_edit_delete_conflict() {
    let base = TreeSnapshot::from([("notes.md".into(), SyncEntry::file("notes.md", "h0", 5))]);

    // Local edited, remote deleted -> Local survives!
    let local_edited =
        TreeSnapshot::from([("notes.md".into(), SyncEntry::file("notes.md", "h1", 8))]);
    let plan1 = plan_three_way_sync(
        &base,
        &local_edited,
        &TreeSnapshot::new(),
        &SyncConfig::default(),
    );
    assert_eq!(
        plan1.actions,
        vec![SyncAction::ResolveEditDeleteConflict {
            path: "notes.md".into(),
            surviving_side: ConflictSide::Local,
            hash: "h1".into(),
        }]
    );

    // Remote edited, local deleted -> Remote survives!
    let remote_edited =
        TreeSnapshot::from([("notes.md".into(), SyncEntry::file("notes.md", "h2", 9))]);
    let plan2 = plan_three_way_sync(
        &base,
        &TreeSnapshot::new(),
        &remote_edited,
        &SyncConfig::default(),
    );
    assert_eq!(
        plan2.actions,
        vec![SyncAction::ResolveEditDeleteConflict {
            path: "notes.md".into(),
            surviving_side: ConflictSide::Remote,
            hash: "h2".into(),
        }]
    );
}

#[test]
fn three_way_ignores_office_locks_and_rejects_invalid_paths_without_blocking_valid_files() {
    let local = TreeSnapshot::from([
        (
            "~$Budget.xlsx".into(),
            SyncEntry::file("~$Budget.xlsx", "h_lock", 162),
        ),
        (
            ".DS_Store".into(),
            SyncEntry::file(".DS_Store", "h_ds", 6148),
        ),
        (
            "bad:name.txt".into(),
            SyncEntry::file("bad:name.txt", "h_bad", 4),
        ),
        ("good.txt".into(), SyncEntry::file("good.txt", "h_ok", 10)),
    ]);

    let plan = plan_three_way_sync(
        &TreeSnapshot::new(),
        &local,
        &TreeSnapshot::new(),
        &SyncConfig::default(),
    );
    assert_eq!(plan.ignored, vec![".DS_Store", "~$Budget.xlsx"]);
    assert_eq!(plan.actions.len(), 2);
    assert!(
        matches!(plan.actions[0], SyncAction::RejectInvalidPath { ref path, .. } if path == "bad:name.txt")
    );
    assert!(matches!(plan.actions[1], SyncAction::Upload { ref path, .. } if path == "good.txt"));
}

#[test]
fn three_way_handles_cross_side_case_collision_without_data_loss() {
    let local = TreeSnapshot::from([("Notes.txt".into(), SyncEntry::file("Notes.txt", "h_a", 3))]);
    let remote = TreeSnapshot::from([("notes.txt".into(), SyncEntry::file("notes.txt", "h_b", 3))]);
    let cfg = SyncConfig {
        host_name: "hostA".into(),
        ..SyncConfig::default()
    };
    let plan = plan_three_way_sync(&TreeSnapshot::new(), &local, &remote, &cfg);
    assert_eq!(
        plan.actions,
        vec![SyncAction::ResolveEditEditConflict {
            path: "notes.txt".into(),
            local_source_path: Some("Notes.txt".into()),
            conflict_copy_path: "notes-hostA-conflict.txt".into(),
            local_hash: "h_a".into(),
            remote_hash: "h_b".into(),
        }]
    );
}

// ---------------------------------------------------------------------------
// Microsoft Graph Delta Protocol & Chunked Upload tests
// ---------------------------------------------------------------------------

#[test]
fn graph_delta_pagination_deserialization_and_tombstones() {
    let page1_json = r#"{
        "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#Collection(driveItem)",
        "@odata.nextLink": "https://graph.microsoft.com/v1.0/me/drive/root/delta?$skiptoken=p2",
        "value": [
            {
                "id": "root",
                "name": "root",
                "folder": { "childCount": 2 }
            },
            {
                "id": "item-1",
                "name": "report.pdf",
                "eTag": "\"e1\"",
                "cTag": "\"c1\"",
                "size": 1024,
                "parentReference": { "path": "/drive/root:/Docs" },
                "file": { "hashes": { "quickXorHash": "aCgDG9jwBhDc4Q1yawMZAAAAAAA=" } }
            },
            {
                "id": "item-2",
                "name": "old.txt",
                "size": 10,
                "parentReference": { "path": "/drive/root:" },
                "file": { "hashes": { "quickXorHash": "h2" } }
            }
        ]
    }"#;

    let page2_json = r#"{
        "@odata.deltaLink": "https://graph.microsoft.com/v1.0/me/drive/root/delta?token=final_42",
        "value": [
            {
                "id": "item-2",
                "name": "old.txt",
                "deleted": { "state": "deleted" }
            }
        ]
    }"#;

    let p1: DeltaPage = serde_json::from_str(page1_json).expect("parse p1");
    let p2: DeltaPage = serde_json::from_str(page2_json).expect("parse p2");

    let mut acc = DeltaAccumulator::new();
    let s1 = acc.apply_page(p1).expect("apply p1");
    assert!(matches!(s1, DeltaPageStatus::MorePages { .. }));
    let s2 = acc.apply_page(p2).expect("apply p2");
    assert_eq!(
        s2,
        DeltaPageStatus::Complete {
            delta_link: "https://graph.microsoft.com/v1.0/me/drive/root/delta?token=final_42"
                .into()
        }
    );

    let snap = acc.to_tree_snapshot();
    assert_eq!(snap.len(), 1);
    let report = snap.get("Docs/report.pdf").expect("report present");
    assert_eq!(report.hash.as_deref(), Some("aCgDG9jwBhDc4Q1yawMZAAAAAAA="));
    assert_eq!(report.etag.as_deref(), Some("\"e1\""));
    assert_eq!(report.ctag.as_deref(), Some("\"c1\""));
}

#[test]
fn graph_delta_rejects_malformed_links() {
    let bad = DeltaPage {
        odata_context: None,
        odata_next_link: Some("next".into()),
        odata_delta_link: Some("delta".into()),
        value: Vec::new(),
    };
    let mut acc = DeltaAccumulator::new();
    assert!(matches!(
        acc.apply_page(bad),
        Err(CoreError::DeltaProtocol(_))
    ));

    let empty = DeltaPage {
        odata_context: None,
        odata_next_link: None,
        odata_delta_link: None,
        value: Vec::new(),
    };
    assert!(matches!(
        acc.apply_page(empty),
        Err(CoreError::DeltaProtocol(_))
    ));
}

#[test]
fn upload_session_planner_enforces_320kib_alignment() {
    assert!(UploadSessionPlanner::new(1_000_000, 100_000).is_err());
    assert!(UploadSessionPlanner::new(1_000_000, 0).is_err());

    let total = 2 * UPLOAD_CHUNK_ALIGNMENT + 1234;
    let planner = UploadSessionPlanner::new(total, UPLOAD_CHUNK_ALIGNMENT).expect("aligned");
    let chunks = planner.plan_all_chunks();
    assert_eq!(chunks.len(), 3);
    assert_eq!(
        chunks[0],
        ByteRange {
            start: 0,
            end_inclusive: UPLOAD_CHUNK_ALIGNMENT - 1
        }
    );
    assert_eq!(
        chunks[0].content_range_header(total),
        format!("bytes 0-{}/{total}", UPLOAD_CHUNK_ALIGNMENT - 1)
    );
    assert_eq!(
        chunks[2],
        ByteRange {
            start: 2 * UPLOAD_CHUNK_ALIGNMENT,
            end_inclusive: total - 1
        }
    );
}

#[test]
fn chunked_upload_resumes_cleanly_after_mid_upload_crash() {
    let total_size = 3 * UPLOAD_CHUNK_ALIGNMENT + 4096;
    let payload: Vec<u8> = (0..total_size)
        .map(|i| ((i.wrapping_mul(31) + 7) & 0xFF) as u8)
        .collect();
    let expected_hash = quickxorhash_base64(&payload);

    let mut server = MockGraphServer::new();
    let session: UploadSession = server.create_upload_session("backups/archive.bin", total_size);
    let mut state = UploadSessionState::start(
        "backups/archive.bin".into(),
        &session,
        total_size,
        UPLOAD_CHUNK_ALIGNMENT,
        expected_hash.clone(),
    )
    .expect("start upload session");

    // Upload first 2 chunks, then simulate crash!
    for _ in 0..2 {
        let range = state.next_chunk().expect("next chunk");
        let slice = &payload[range.start as usize..=range.end_inclusive as usize];
        let resp = server
            .upload_chunk(&state.upload_url, range, slice)
            .expect("upload chunk");
        assert!(matches!(resp, UploadChunkResponse::Accepted { .. }));
        state.apply_response(resp).expect("apply ack");
    }
    assert!(!state.is_completed());
    assert_eq!(state.bytes_acknowledged, 2 * UPLOAD_CHUNK_ALIGNMENT);

    // Persist state to JSON (simulating crash recovery from disk journal)
    let serialized = serde_json::to_string(&state).expect("serialize state");
    let mut recovered: UploadSessionState =
        serde_json::from_str(&serialized).expect("deserialize state");

    // Query server status (`GET uploadUrl`) and resume
    let status = server
        .get_upload_session_status(&recovered.upload_url)
        .expect("get status");
    assert_eq!(
        status.next_expected_ranges,
        vec![format!("{}-", 2 * UPLOAD_CHUNK_ALIGNMENT)]
    );
    recovered.resume_from_status(&status).expect("resume");
    assert_eq!(recovered.pending_chunks.len(), 2);

    while let Some(range) = recovered.next_chunk() {
        let slice = &payload[range.start as usize..=range.end_inclusive as usize];
        let resp = server
            .upload_chunk(&recovered.upload_url, range, slice)
            .expect("upload resumed chunk");
        recovered.apply_response(resp).expect("apply resumed ack");
    }

    assert!(recovered.is_completed());
    assert_eq!(recovered.bytes_acknowledged, total_size);
    let stored = server.download_file("backups/archive.bin").expect("stored");
    assert_eq!(stored, payload);
    assert_eq!(quickxorhash_base64(&stored), expected_hash);
}

// ---------------------------------------------------------------------------
// Crash-Safe Journal, Multi-Client Simulator & Local Disk Sync tests
// ---------------------------------------------------------------------------

#[test]
fn journal_atomic_persistence_and_crash_recovery() {
    let dir = unique_temp_dir("journal");
    let path = dir.join(".onedrive-rs-state.json");

    let mut journal = SyncJournal::new("workstation-1");
    let actions = vec![
        SyncAction::Upload {
            path: "a.txt".into(),
            hash: "h1".into(),
            size: 5,
        },
        SyncAction::Upload {
            path: "b.txt".into(),
            hash: "h2".into(),
            size: 6,
        },
    ];
    journal.begin_plan(&actions);
    journal.commit_step(
        0,
        vec![("a.txt".into(), Some(SyncEntry::file("a.txt", "h1", 5)))],
    );
    journal.save_atomic(&path).expect("save atomic");

    // Simulate process restart after crash between step 0 and step 1
    let mut loaded = SyncJournal::load_or_new(&path, "workstation-1").expect("load");
    let report = loaded.recover();
    assert!(report.had_unclean_shutdown);
    assert_eq!(report.committed_steps, 1);
    assert_eq!(report.rolled_back_pending_steps, 1);
    assert!(loaded.baseline.contains_key("a.txt"));
    assert!(!loaded.baseline.contains_key("b.txt"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn two_client_simulator_converges_after_mid_sync_crash_and_conflict() {
    let mut server = MockGraphServer::new();
    let mut client_a = MockClient::new("laptop-a");
    let mut client_b = MockClient::new("desktop-b");

    // Seed initial shared file
    client_a.write_file("shared.txt", b"initial".to_vec());
    client_a.write_file("alpha.txt", b"alpha".to_vec());
    client_a.write_file("beta.txt", b"beta".to_vec());
    client_a.sync_once(&mut server, 2, None).expect("sync A1");
    client_b.sync_once(&mut server, 2, None).expect("sync B1");

    // Divergent edits + ignored Office lock file
    client_a.write_file("shared.txt", b"from-a".to_vec());
    client_a.write_file("~$shared.txt", b"office-lock".to_vec());
    client_b.write_file("shared.txt", b"from-b".to_vec());
    client_b.rename_or_move("alpha.txt", "docs/alpha_renamed.txt");

    // Client A syncs cleanly
    client_a.sync_once(&mut server, 2, None).expect("sync A2");

    // Client B crashes after executing only 1 step!
    let crashed = client_b
        .sync_once(&mut server, 2, Some(1))
        .expect("crash B");
    assert!(crashed.crashed);

    // Recover & converge both clients
    let recovered = client_b.sync_once(&mut server, 2, None).expect("recover B");
    assert!(recovered.recovery.had_unclean_shutdown);
    client_a
        .sync_once(&mut server, 2, None)
        .expect("converge A");
    client_b
        .sync_once(&mut server, 2, None)
        .expect("converge B");

    assert_eq!(client_a.synced_files(), server.active_files());
    assert_eq!(client_b.synced_files(), server.active_files());

    // Both edits survived; renamed file moved; Office lock never uploaded!
    let active = server.active_files();
    assert!(!active.contains_key("~$shared.txt"));
    assert!(active.contains_key("docs/alpha_renamed.txt"));
    assert!(!active.contains_key("alpha.txt"));
    let all_values: BTreeSet<Vec<u8>> = active.values().cloned().collect();
    assert!(all_values.contains(b"from-a".as_slice()));
    assert!(all_values.contains(b"from-b".as_slice()));
}

#[test]
fn real_filesystem_sync_dry_run_apply_and_idempotency() {
    let root = unique_temp_dir("fs-sync");
    let local_dir = root.join("local");
    let remote_dir = root.join("remote");
    fs::create_dir_all(&local_dir).expect("mkdir local");
    fs::create_dir_all(&remote_dir).expect("mkdir remote");

    fs::write(local_dir.join("local_only.txt"), b"from local").expect("write");
    fs::write(local_dir.join("~$temp.docx"), b"lock").expect("write");
    fs::write(remote_dir.join("remote_only.txt"), b"from remote").expect("write");

    let cfg = SyncConfig {
        host_name: "cli-test".into(),
        ..SyncConfig::default()
    };

    // Dry run makes zero changes
    let dry = sync_local_with_mock_remote(&local_dir, &remote_dir, &cfg, true).expect("dry run");
    assert!(dry.dry_run);
    assert_eq!(dry.applied_actions, 0);
    assert_eq!(dry.plan.actions.len(), 2);
    assert!(!remote_dir.join("local_only.txt").exists());

    // Real sync applies actions and persists state
    let applied = sync_local_with_mock_remote(&local_dir, &remote_dir, &cfg, false).expect("sync");
    assert_eq!(applied.applied_actions, 2);
    assert_eq!(
        fs::read(remote_dir.join("local_only.txt")).expect("read"),
        b"from local"
    );
    assert_eq!(
        fs::read(local_dir.join("remote_only.txt")).expect("read"),
        b"from remote"
    );
    assert!(!remote_dir.join("~$temp.docx").exists());

    // Second run is a clean 0-action no-op
    let second = sync_local_with_mock_remote(&local_dir, &remote_dir, &cfg, false).expect("sync2");
    assert!(second.plan.is_empty());

    // Edit-edit conflict preserves both versions on disk
    fs::write(local_dir.join("local_only.txt"), b"v2-local").expect("write");
    fs::write(remote_dir.join("local_only.txt"), b"v2-remote").expect("write");
    let third = sync_local_with_mock_remote(&local_dir, &remote_dir, &cfg, false).expect("sync3");
    assert_eq!(third.applied_actions, 1);
    assert_eq!(
        fs::read(local_dir.join("local_only.txt")).expect("read"),
        b"v2-remote"
    );
    assert_eq!(
        fs::read(local_dir.join("local_only-cli-test-conflict.txt")).expect("read"),
        b"v2-local"
    );
    assert_eq!(
        fs::read(remote_dir.join("local_only-cli-test-conflict.txt")).expect("read"),
        b"v2-local"
    );

    let _ = fs::remove_dir_all(&root);
}
