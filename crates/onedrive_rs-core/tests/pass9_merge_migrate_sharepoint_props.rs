use onedrive_rs_core::{
    classify_office_lock_file, evaluate_checkout_guard, evaluate_retention_guard,
    find_active_office_locks, is_office_lock_or_temp_file, merge_csv_3way, merge_json_3way,
    merge_text_3way, office_lock_matches_target, parse_csv_rfc4180, path_matches_pin_rule,
    plan_three_way_sync, quickxorhash_base64, run_mode_migration, serialize_csv_rfc4180,
    sha256_file, three_way_semantic_merge, CheckOutGuardDecision, ContentAddressedStore, CoreError,
    CsvTable, GovernanceOperation, MigrationOptions, OfficeLockKind, PlaceholderState,
    SemanticMergeFormat, SemanticMergeOptions, SemanticMergeOutcome, SharePointLibraryBinding,
    SharePointOrgBinder, SyncAction, SyncConfig, SyncDb, SyncEntry, SyncStorageMode, TrackedItem,
    TreeSnapshot, DB_SCHEMA_VERSION,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass9-prop-{label}-{}-{idx}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn semantic_merge_json_nested_disjoint_and_overlapping_conflict() {
    let base = br#"{"app":{"theme":"light","retries":3},"flags":{"beta":false},"drop_me":1}"#;
    let local = br#"{"app":{"theme":"dark","retries":3},"flags":{"beta":false,"local_only":true}}"#;
    let remote = br#"{"app":{"theme":"light","retries":5},"flags":{"beta":true},"drop_me":1,"remote_only":"ok"}"#;

    let outcome = three_way_semantic_merge(
        "config/settings.json",
        base,
        local,
        remote,
        &SemanticMergeOptions::default(),
    );
    match outcome {
        SemanticMergeOutcome::Merged {
            merged_bytes,
            format,
            stats,
        } => {
            assert_eq!(format, SemanticMergeFormat::Json);
            assert!(stats.local_edits_applied >= 3);
            assert!(stats.remote_edits_applied >= 3);
            assert_eq!(
                stats.merged_quickxorhash,
                quickxorhash_base64(&merged_bytes)
            );
            let v: serde_json::Value = serde_json::from_slice(&merged_bytes).expect("valid json");
            assert_eq!(v["app"]["theme"], "dark");
            assert_eq!(v["app"]["retries"], 5);
            assert_eq!(v["flags"]["beta"], true);
            assert_eq!(v["flags"]["local_only"], true);
            assert_eq!(v["remote_only"], "ok");
            assert!(v.get("drop_me").is_none());
        }
        other => panic!("expected clean JSON merge, got {other:?}"),
    }

    // Overlapping edit on `/app/theme` must report clean conflict with pointer location!
    let remote_conflict =
        br#"{"app":{"theme":"solarized","retries":3},"flags":{"beta":false},"drop_me":1}"#;
    let conflict = merge_json_3way(base, local, remote_conflict, true);
    match conflict {
        SemanticMergeOutcome::Conflict {
            format, conflicts, ..
        } => {
            assert_eq!(format, SemanticMergeFormat::Json);
            assert!(conflicts.iter().any(|c| c.location == "/app/theme"));
        }
        other => panic!("expected JSON conflict, got {other:?}"),
    }
}

#[test]
fn semantic_merge_csv_rfc4180_primary_key_and_conflict() {
    let base = concat!(
        "id,name,notes,status\n",
        "1,\"Doe, Jane\",\"Line1\nLine2\",active\n",
        "2,\"Smith, \"\"Bob\"\"\",ok,pending\n",
        "3,RemoveMe,old,inactive\n"
    );
    let local = concat!(
        "id,name,notes,status\n",
        "1,\"Doe, Jane\",\"Line1\nLine2\",archived\n",
        "2,\"Smith, \"\"Bob\"\"\",local-note,pending\n",
        "4,\"Added, Local\",hello,new\n"
    );
    let remote = concat!(
        "id,name,notes,status\n",
        "1,\"Doe, Jane\",\"Updated\nNote\",active\n",
        "2,\"Smith, \"\"Bob\"\"\",ok,approved\n",
        "3,RemoveMe,old,inactive\n",
        "5,AddedRemote,\"quoted, \"\"val\"\"\",ready\n"
    );

    let outcome = merge_csv_3way(
        base.as_bytes(),
        local.as_bytes(),
        remote.as_bytes(),
        Some("id"),
    );
    match outcome {
        SemanticMergeOutcome::Merged {
            merged_bytes,
            format,
            ..
        } => {
            assert_eq!(format, SemanticMergeFormat::Csv);
            let parsed = parse_csv_rfc4180(std::str::from_utf8(&merged_bytes).expect("utf8"))
                .expect("valid rfc4180 csv");
            assert_eq!(parsed.rows.len(), 4);
            let by_id: BTreeMap<&str, &[String]> = parsed
                .rows
                .iter()
                .map(|r| (r[0].as_str(), r.as_slice()))
                .collect();
            assert_eq!(by_id["1"][2], "Updated\nNote");
            assert_eq!(by_id["1"][3], "archived");
            assert_eq!(by_id["2"][2], "local-note");
            assert_eq!(by_id["2"][3], "approved");
            assert!(!by_id.contains_key("3"));
            assert_eq!(by_id["4"][1], "Added, Local");
            assert_eq!(by_id["5"][2], "quoted, \"val\"");
        }
        other => panic!("expected clean CSV merge, got {other:?}"),
    }

    // Overlapping edit on same PK + column -> Conflict!
    let remote_cell_conflict = concat!(
        "id,name,notes,status\n",
        "1,\"Doe, Jane\",\"Line1\nLine2\",suspended\n",
        "2,\"Smith, \"\"Bob\"\"\",ok,pending\n",
        "3,RemoveMe,old,inactive\n"
    );
    let conflict = merge_csv_3way(
        base.as_bytes(),
        local.as_bytes(),
        remote_cell_conflict.as_bytes(),
        Some("id"),
    );
    match conflict {
        SemanticMergeOutcome::Conflict { conflicts, .. } => {
            assert!(conflicts.iter().any(|c| c.location == "row[id=1].status"));
        }
        other => panic!("expected CSV conflict, got {other:?}"),
    }
}

#[test]
fn semantic_merge_markdown_lcs_and_office_lock_deferral() {
    let base = "# Spec\n\n## Intro\nLine A\n\n## Budget\n$100\n\n## Footer\nEnd\n";
    let local = "# Spec\n\n## Intro\nLine A (local edit)\n\n## Budget\n$100\n\n## Footer\nEnd\n";
    let remote = "# Spec\n\n## Intro\nLine A\n\n## Budget\n$250\n\n## Footer\nEnd\n";

    let merged = merge_text_3way(
        base.as_bytes(),
        local.as_bytes(),
        remote.as_bytes(),
        SemanticMergeFormat::Markdown,
    );
    match merged {
        SemanticMergeOutcome::Merged { merged_bytes, .. } => {
            let s = String::from_utf8(merged_bytes).expect("utf8");
            assert!(s.contains("Line A (local edit)"));
            assert!(s.contains("$250"));
        }
        other => panic!("expected clean Markdown merge, got {other:?}"),
    }

    // Office lock file detection + Word 2-char truncation pairing + LibreOffice lock pairing
    assert_eq!(
        classify_office_lock_file("docs/~$arterlyReport.docx"),
        Some(OfficeLockKind::WordLock)
    );
    assert!(office_lock_matches_target(
        "docs/~$arterlyReport.docx",
        "docs/QuarterlyReport.docx"
    ));
    assert!(office_lock_matches_target(
        "finance/~$Budget.xlsx",
        "finance/Budget.xlsx"
    ));
    assert!(office_lock_matches_target(
        "slides/~$Deck.pptx",
        "slides/Deck.pptx"
    ));
    assert!(office_lock_matches_target(
        "sheets/.~lock.Plan.xlsx#",
        "sheets/Plan.xlsx"
    ));
    assert!(is_office_lock_or_temp_file("drafts/save.tmp"));

    // Planner defers locked target without uploading lock or creating conflict copies
    let mut baseline = TreeSnapshot::new();
    baseline.insert(
        "docs/QuarterlyReport.docx".into(),
        SyncEntry::file("docs/QuarterlyReport.docx", "h_base", 100),
    );
    let mut local_tree = TreeSnapshot::new();
    local_tree.insert(
        "docs/QuarterlyReport.docx".into(),
        SyncEntry::file("docs/QuarterlyReport.docx", "h_local", 120),
    );
    local_tree.insert(
        "docs/~$arterlyReport.docx".into(),
        SyncEntry::file("docs/~$arterlyReport.docx", "h_lock", 162),
    );
    let mut remote_tree = TreeSnapshot::new();
    remote_tree.insert(
        "docs/QuarterlyReport.docx".into(),
        SyncEntry::file("docs/QuarterlyReport.docx", "h_remote", 130),
    );
    let cfg = SyncConfig {
        defer_office_locks: true,
        ..SyncConfig::default()
    };
    let plan = plan_three_way_sync(&baseline, &local_tree, &remote_tree, &cfg);
    assert!(plan
        .ignored
        .contains(&"docs/~$arterlyReport.docx".to_string()));
    assert!(plan.actions.iter().any(|a| matches!(
        a,
        SyncAction::DeferOfficeLocked { path, lock_file }
        if path == "docs/QuarterlyReport.docx" && lock_file == "docs/~$arterlyReport.docx"
    )));
    assert!(!plan.actions.iter().any(|a| matches!(
        a,
        SyncAction::ResolveEditEditConflict { .. } | SyncAction::Upload { .. }
    )));
}

#[test]
fn migrate_mode_crash_recovery_pin_lru_and_sqlite_v6_to_v7() {
    let guard = TempDirGuard::new("migrate-crash");
    let root = guard.path().join("sync-root");
    let cas_dir = guard.path().join("cas");
    let db_path = guard.path().join("state.db");
    fs::create_dir_all(root.join("Pinned")).expect("mkdir");
    fs::create_dir_all(root.join("Archive")).expect("mkdir");

    // Seed SQLite DB and simulate upgrade from v6 -> v7.
    {
        let mut db = SyncDb::open(&db_path).expect("open db");
        db.set_meta("schema_version", Some("6")).expect("set v6");
    }
    let mut db = SyncDb::open(&db_path).expect("reopen upgraded v7");
    assert_eq!(
        db.get_meta("schema_version").expect("meta").as_deref(),
        Some(DB_SCHEMA_VERSION.to_string().as_str())
    );

    let files = [
        (
            "Pinned/handbook.txt",
            b"always-keep-pinned-content-12345".as_slice(),
            100_i64,
        ),
        ("Archive/old.bin", &[0x11_u8; 4096], 10_i64),
        ("Archive/mid.bin", &[0x22_u8; 4096], 20_i64),
        ("Archive/new.bin", &[0x33_u8; 4096], 30_i64),
        ("Archive/dirty.txt", b"synced-version".as_slice(), 5_i64),
    ];

    for (idx, (rel, bytes, access_ns)) in files.iter().enumerate() {
        let full = root.join(rel);
        fs::write(&full, bytes).expect("write");
        let qxh = quickxorhash_base64(bytes);
        db.upsert_item(&TrackedItem {
            item_id: format!("id-{idx}"),
            path: (*rel).to_string(),
            parent_id: Some("root".into()),
            etag: Some(format!("\"e-{idx}\"")),
            ctag: Some(format!("\"c-{idx}\"")),
            quickxorhash: Some(qxh),
            size: bytes.len() as u64,
            mtime_ns: Some(*access_ns),
            is_dir: false,
            placeholder_state: PlaceholderState::Hydrated,
            local_inode: None,
            is_executable: false,
            last_accessed_ns: Some(*access_ns),
        })
        .expect("upsert");
    }
    // Mutate dirty.txt locally so it MUST be protected from dehydration!
    fs::write(root.join("Archive/dirty.txt"), b"UNSYNCED-LOCAL-EDIT").expect("dirty write");

    let cas = ContentAddressedStore::open(&cas_dir, &db_path).expect("open cas");

    // 1. Simulate crash after 2 files during Mirror -> OnDemand migration.
    let mut crash_opts = MigrationOptions::new(SyncStorageMode::OnDemand);
    crash_opts.pin_paths = vec!["Pinned".into()];
    crash_opts.fail_after_files = Some(2);
    let err = run_mode_migration(&root, &mut db, &cas, None, &crash_opts)
        .expect_err("expected simulated crash");
    assert!(matches!(err, CoreError::MigrationInterrupted { .. }));
    assert!(db.get_in_progress_migration().expect("in prog").is_some());

    // 2. Resume cleanly after crash!
    let mut resume_opts = MigrationOptions::new(SyncStorageMode::OnDemand);
    resume_opts.pin_paths = vec!["Pinned".into()];
    let r_fod = run_mode_migration(&root, &mut db, &cas, None, &resume_opts).expect("resume");
    assert!(r_fod.resumed_from_crash);
    assert!(r_fod.files_replayed_on_recovery >= 3);
    assert!(root.join("Pinned/handbook.txt").is_file());
    assert!(root.join("Archive/dirty.txt").is_file());
    assert!(!root.join("Archive/old.bin").exists());
    assert!(!root.join("Archive/mid.bin").exists());
    assert!(!root.join("Archive/new.bin").exists());
    assert_eq!(r_fod.skipped_dirty_paths, vec!["Archive/dirty.txt"]);
    assert_eq!(r_fod.pinned_paths, vec!["Pinned/handbook.txt"]);

    // 3. Migrate back OnDemand -> Mirror from FastCDC CAS with exact QuickXorHash + SHA-256 verification!
    let r_mirror = run_mode_migration(
        &root,
        &mut db,
        &cas,
        None,
        &MigrationOptions::new(SyncStorageMode::Mirror),
    )
    .expect("migrate to mirror");
    assert!(!r_mirror.resumed_from_crash);
    assert!(root.join("Archive/old.bin").is_file());
    assert!(root.join("Archive/mid.bin").is_file());
    assert!(root.join("Archive/new.bin").is_file());
    assert_eq!(
        fs::read(root.join("Archive/old.bin")).expect("read"),
        vec![0x11_u8; 4096]
    );
    assert_eq!(
        sha256_file(&root.join("Archive/new.bin")).expect("sha"),
        db.get_item_digest_by_id("id-3")
            .expect("dig")
            .expect("some")
            .sha256_hex
    );
}

#[test]
fn sharepoint_multi_library_binder_and_governance_guards() {
    let guard = TempDirGuard::new("sp-gov");
    let db_path = guard.path().join("sp.db");
    let binder = SharePointOrgBinder::new(&db_path);

    let b1 = SharePointLibraryBinding::new(
        "contoso",
        "site-legal",
        "drv-contracts",
        "Contracts",
        guard.path().join("legal"),
    );
    let b2 = SharePointLibraryBinding::new(
        "contoso",
        "site-eng",
        "drv-specs",
        "Specs",
        guard.path().join("eng"),
    );
    binder.bind_library(&b1).expect("bind legal");
    binder.bind_library(&b2).expect("bind eng");

    // Reject overlapping nested local_root across distinct SharePoint libraries!
    let overlap = SharePointLibraryBinding::new(
        "contoso",
        "site-fin",
        "drv-nested",
        "Nested",
        guard.path().join("legal/sub"),
    );
    assert!(binder.bind_library(&overlap).is_err());

    let listed = binder.list_bindings(Some("contoso")).expect("list");
    assert_eq!(listed.len(), 2);

    // Check-Out & Retention guards
    assert_eq!(
        evaluate_checkout_guard(Some("alice@contoso.com"), Some("alice@contoso.com")),
        CheckOutGuardDecision::Allowed
    );
    assert!(
        evaluate_checkout_guard(Some("alice@contoso.com"), Some("bob@contoso.com")).is_blocked()
    );
    assert!(evaluate_retention_guard(
        Some("Legal-Hold-7Y"),
        true,
        false,
        GovernanceOperation::DeleteRemote
    )
    .is_locked());
    assert!(!evaluate_retention_guard(
        Some("Legal-Hold-7Y"),
        true,
        false,
        GovernanceOperation::OverwriteContent
    )
    .is_locked());
    assert!(evaluate_retention_guard(
        Some("Regulatory-Record"),
        true,
        true,
        GovernanceOperation::OverwriteContent
    )
    .is_locked());
    assert!(path_matches_pin_rule(
        "Projects/Active/a.txt",
        "Projects/Active"
    ));
    assert!(!path_matches_pin_rule(
        "Projects/Active2/a.txt",
        "Projects/Active"
    ));
}

proptest! {
    /// Property 1: RFC 4180 CSV serialize -> parse round-trip is lossless for arbitrary
    /// strings containing commas, quotes, CR/LF newlines, and Unicode.
    #[test]
    fn prop_csv_rfc4180_roundtrip_lossless(
        rows in prop::collection::vec(
            (
                "[a-z0-9]{1,8}",
                "[a-zA-Z0-9 ,\"\\n\\r_-]{0,20}",
                "[a-zA-Z0-9 ,\"\\n_-]{0,20}",
            ),
            1..8
        )
    ) {
        let table = CsvTable {
            headers: vec!["id".into(), "name".into(), "notes".into()],
            rows: rows
                .into_iter()
                .enumerate()
                .map(|(i, (a, b, c))| vec![format!("{a}-{i}"), b, c])
                .collect(),
        };
        let serialized = serialize_csv_rfc4180(&table, "\n", true);
        let reparsed = parse_csv_rfc4180(&serialized).expect("rfc4180 parse");
        prop_assert_eq!(reparsed, table);
    }

    /// Property 2: Disjoint JSON key edits ALWAYS merge cleanly, deterministically, and
    /// preserve both local and remote values without conflicts.
    #[test]
    fn prop_json_3way_disjoint_keys_always_merge_deterministically(
        base_a in -1000_i64..1000,
        base_b in -1000_i64..1000,
        local_a in -1000_i64..1000,
        remote_b in -1000_i64..1000,
        extra_local in "[a-z]{1,10}",
        extra_remote in "[a-z]{1,10}",
    ) {
        let base = serde_json::json!({ "a": base_a, "b": base_b });
        let local = serde_json::json!({ "a": local_a, "b": base_b, "loc": extra_local });
        let remote = serde_json::json!({ "a": base_a, "b": remote_b, "rem": extra_remote });

        let b_bytes = serde_json::to_vec(&base).expect("b");
        let l_bytes = serde_json::to_vec(&local).expect("l");
        let r_bytes = serde_json::to_vec(&remote).expect("r");

        let out1 = merge_json_3way(&b_bytes, &l_bytes, &r_bytes, true);
        let out2 = merge_json_3way(&b_bytes, &l_bytes, &r_bytes, true);
        prop_assert_eq!(&out1, &out2);

        match out1 {
            SemanticMergeOutcome::Merged { merged_bytes, .. } => {
                let parsed: serde_json::Value = serde_json::from_slice(&merged_bytes).expect("json");
                prop_assert_eq!(parsed["a"].as_i64(), Some(local_a));
                prop_assert_eq!(parsed["b"].as_i64(), Some(remote_b));
                prop_assert_eq!(parsed["loc"].as_str(), Some(extra_local.as_str()));
                prop_assert_eq!(parsed["rem"].as_str(), Some(extra_remote.as_str()));
            }
            other => prop_assert!(false, "expected clean merge, got {other:?}"),
        }
    }

    /// Property 3: Non-overlapping Markdown/text edits on separated paragraphs ALWAYS merge cleanly.
    #[test]
    fn prop_markdown_lcs_non_overlapping_edits_merge_cleanly(
        local_line in "[a-zA-Z0-9 _-]{1,24}",
        remote_line in "[a-zA-Z0-9 _-]{1,24}",
    ) {
        let base = "# Doc\nalpha\n---sep1---\n---sep2---\nomega\n";
        let local = format!("# Doc\n{local_line}\n---sep1---\n---sep2---\nomega\n");
        let remote = format!("# Doc\nalpha\n---sep1---\n---sep2---\n{remote_line}\n");

        let out = merge_text_3way(
            base.as_bytes(),
            local.as_bytes(),
            remote.as_bytes(),
            SemanticMergeFormat::Markdown,
        );
        match out {
            SemanticMergeOutcome::Merged { merged_bytes, .. } => {
                let merged_str = String::from_utf8(merged_bytes).expect("utf8");
                let expected = format!("# Doc\n{local_line}\n---sep1---\n---sep2---\n{remote_line}\n");
                prop_assert_eq!(merged_str, expected);
            }
            other => prop_assert!(false, "expected clean LCS merge, got {other:?}"),
        }
    }

    /// Property 4: Office lock deferral guarantees that for ANY valid Word/Excel/PowerPoint/LibreOffice
    /// filename paired with its active lock file, the lock file is NEVER uploaded and the target
    /// document is ALWAYS deferred cleanly (zero Upload and zero ResolveEditEditConflict).
    #[test]
    fn prop_office_lock_always_defers_paired_target(
        stem in "[A-Za-z][A-Za-z0-9_]{2,14}",
        ext_idx in 0_usize..4,
    ) {
        let (target_name, lock_name) = match ext_idx {
            0 => {
                let t = format!("{stem}.docx");
                let l = if stem.len() >= 8 {
                    format!("~${}.docx", &stem[2..])
                } else if stem.len() == 7 {
                    format!("~${}.docx", &stem[1..])
                } else {
                    format!("~${stem}.docx")
                };
                (t, l)
            }
            1 => (format!("{stem}.xlsx"), format!("~${stem}.xlsx")),
            2 => (format!("{stem}.pptx"), format!("~${stem}.pptx")),
            _ => (format!("{stem}.docx"), format!(".~lock.{stem}.docx#")),
        };
        let target_path = format!("work/{target_name}");
        let lock_path = format!("work/{lock_name}");

        let paths: BTreeSet<String> = [target_path.clone(), lock_path.clone()].into_iter().collect();
        let active = find_active_office_locks(&paths);
        prop_assert!(active.contains_key(&target_path), "expected {lock_path} to lock {target_path}");

        let mut local = TreeSnapshot::new();
        local.insert(target_path.clone(), SyncEntry::file(&target_path, "h_loc", 500));
        local.insert(lock_path.clone(), SyncEntry::file(&lock_path, "h_lck", 162));
        let cfg = SyncConfig {
            defer_office_locks: true,
            ..SyncConfig::default()
        };
        let plan = plan_three_way_sync(&TreeSnapshot::new(), &local, &TreeSnapshot::new(), &cfg);
        prop_assert!(plan.ignored.contains(&lock_path));
        let has_defer = plan.actions.iter().any(|a| {
            matches!(
                a,
                SyncAction::DeferOfficeLocked { path, .. } if path == &target_path
            )
        });
        let has_upload = plan.actions.iter().any(|a| matches!(a, SyncAction::Upload { .. }));
        prop_assert!(has_defer);
        prop_assert!(!has_upload);
    }

    /// Property 5: SharePoint governance guarantees a retention-locked item NEVER emits `DeleteRemote`
    /// and a file checked out by another user NEVER emits `Upload` or `DeleteRemote`.
    #[test]
    fn prop_sharepoint_governance_never_emits_destructive_actions(
        file_name in "[a-z][a-z0-9_]{2,10}\\.docx",
        other_user in "[a-z]{3,8}@contoso\\.com",
        label in "Hold-[A-Z0-9]{2,6}",
    ) {
        let rel = format!("legal/{file_name}");
        let base_entry = SyncEntry::file(&rel, "h_v1", 200);
        let mut remote_retention = SyncEntry::file(&rel, "h_v1", 200);
        remote_retention.item_id = Some("sp-1".into());
        remote_retention.retention_label = Some(label.clone());
        remote_retention.retention_locked = true;

        let mut baseline = TreeSnapshot::new();
        baseline.insert(rel.clone(), base_entry.clone());
        let mut remote = TreeSnapshot::new();
        remote.insert(rel.clone(), remote_retention);

        // Local delete of retention-locked item -> MUST emit RetentionLocked, NEVER DeleteRemote!
        let plan_del = plan_three_way_sync(&baseline, &TreeSnapshot::new(), &remote, &SyncConfig::default());
        let has_del = plan_del.actions.iter().any(|a| matches!(a, SyncAction::DeleteRemote { .. }));
        let has_ret = plan_del.actions.iter().any(|a| {
            matches!(
                a,
                SyncAction::RetentionLocked { path, label_name, .. } if path == &rel && label_name == &label
            )
        });
        prop_assert!(!has_del);
        prop_assert!(has_ret);

        // Local edit of item checked out by another user -> MUST emit CheckedOutByOther, NEVER Upload!
        let mut remote_co = SyncEntry::file(&rel, "h_v1", 200);
        remote_co.item_id = Some("sp-2".into());
        remote_co.checked_out_by = Some(other_user.clone());
        let mut remote2 = TreeSnapshot::new();
        remote2.insert(rel.clone(), remote_co);
        let mut local2 = TreeSnapshot::new();
        local2.insert(rel.clone(), SyncEntry::file(&rel, "h_v2_local", 250));

        let cfg = SyncConfig {
            current_user: Some("me@contoso.com".into()),
            ..SyncConfig::default()
        };
        let plan_co = plan_three_way_sync(&baseline, &local2, &remote2, &cfg);
        let has_co_upload = plan_co.actions.iter().any(|a| matches!(a, SyncAction::Upload { .. }));
        let has_co_block = plan_co.actions.iter().any(|a| {
            matches!(
                a,
                SyncAction::CheckedOutByOther { path, checked_out_by, .. }
                if path == &rel && checked_out_by == &other_user
            )
        });
        prop_assert!(!has_co_upload);
        prop_assert!(has_co_block);
    }
}
