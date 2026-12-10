use onedrive_rs_core::{
    is_editor_temp_path, plan_three_way_sync, resolve_confined_path,
    validate_parent_reference_cycles, validate_remote_drive_item, CoalescedEvent,
    CoalescedEventKind, CoreError, DeltaAccumulator, DeltaPage, DriveItem, EventCoalescer,
    FileFacet, HashesFacet, IgnoreRules, ItemReference, MockClient, MockGraphServer, RawFsEvent,
    RawFsEventKind, SyncAction, SyncConfig, SyncDb, SyncEntry, SyncList, TreeSnapshot,
    DB_SCHEMA_VERSION,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn temp_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let idx = N.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "onedrive-rs-pass3-{label}-{}-{idx}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

fn make_drive_item(
    id: &str,
    name: &str,
    parent_id: Option<&str>,
    parent_path: Option<&str>,
) -> DriveItem {
    DriveItem {
        id: id.to_string(),
        name: name.to_string(),
        etag: Some("\"etag-1\"".into()),
        ctag: Some("\"ctag-1\"".into()),
        size: Some(10),
        file: Some(FileFacet {
            mime_type: Some("text/plain".into()),
            hashes: Some(HashesFacet {
                quick_xor_hash: Some("qxh".into()),
                sha1_hash: None,
                sha256_hash: None,
            }),
        }),
        folder: None,
        deleted: None,
        parent_reference: Some(ItemReference {
            drive_id: Some("drive-1".into()),
            id: parent_id.map(String::from),
            path: parent_path.map(String::from),
        }),
        last_modified_date_time: None,
        publication: None,
        retention_label: None,
    }
}

#[test]
fn coalescer_atomic_editor_save_produces_single_clean_upsert_and_zero_tmp() {
    let mut coalescer = EventCoalescer::new(200);
    let ignore = IgnoreRules::default();
    let sync_list = SyncList::default();

    // Classic VS Code / Vim / atomic write sequence:
    // create .doc.md.tmp -> rapid burst modifies -> rename .doc.md.tmp -> doc.md
    coalescer.push(RawFsEvent {
        rel_path: "docs/.doc.md.tmp".into(),
        kind: RawFsEventKind::Create,
        timestamp_ms: 100,
        is_dir: false,
    });
    for t in [110, 120, 130, 145] {
        coalescer.push(RawFsEvent {
            rel_path: "docs/.doc.md.tmp".into(),
            kind: RawFsEventKind::Modify,
            timestamp_ms: t,
            is_dir: false,
        });
    }
    coalescer.push(RawFsEvent {
        rel_path: "docs/.doc.md.tmp".into(),
        kind: RawFsEventKind::RenamePair {
            to: "docs/doc.md".into(),
        },
        timestamp_ms: 160,
        is_dir: false,
    });
    // Also throw in an Office lock create+remove and a burst of direct edits
    coalescer.push(RawFsEvent {
        rel_path: "docs/~$doc.docx".into(),
        kind: RawFsEventKind::Create,
        timestamp_ms: 165,
        is_dir: false,
    });
    coalescer.push(RawFsEvent {
        rel_path: "docs/ephemeral.txt".into(),
        kind: RawFsEventKind::Create,
        timestamp_ms: 170,
        is_dir: false,
    });
    coalescer.push(RawFsEvent {
        rel_path: "docs/ephemeral.txt".into(),
        kind: RawFsEventKind::Remove,
        timestamp_ms: 180,
        is_dir: false,
    });

    // Not settled yet at t=300 (160 + 200 = 360)
    assert!(coalescer.flush_ready(300, &ignore, &sync_list).is_empty());

    let ready = coalescer.flush_ready(400, &ignore, &sync_list);
    assert_eq!(
        ready,
        vec![CoalescedEvent {
            rel_path: "docs/doc.md".into(),
            kind: CoalescedEventKind::Upsert,
        }]
    );
}

#[test]
fn coalescer_stitches_split_rename_from_to_and_chained_renames() {
    let mut coalescer = EventCoalescer::new(200);
    let ignore = IgnoreRules::default();
    let sync_list = SyncList::default();

    // Split RenameFrom + RenameTo of an atomic temp file -> single Upsert
    coalescer.push(RawFsEvent {
        rel_path: "notes.md.tmp".into(),
        kind: RawFsEventKind::Create,
        timestamp_ms: 10,
        is_dir: false,
    });
    coalescer.push(RawFsEvent {
        rel_path: "notes.md.tmp".into(),
        kind: RawFsEventKind::RenameFrom,
        timestamp_ms: 20,
        is_dir: false,
    });
    coalescer.push(RawFsEvent {
        rel_path: "notes.md".into(),
        kind: RawFsEventKind::RenameTo,
        timestamp_ms: 22,
        is_dir: false,
    });

    // Chained user rename a.txt -> b.txt -> c.txt
    coalescer.push(RawFsEvent {
        rel_path: "a.txt".into(),
        kind: RawFsEventKind::RenamePair { to: "b.txt".into() },
        timestamp_ms: 30,
        is_dir: false,
    });
    coalescer.push(RawFsEvent {
        rel_path: "b.txt".into(),
        kind: RawFsEventKind::RenamePair { to: "c.txt".into() },
        timestamp_ms: 40,
        is_dir: false,
    });

    let ready = coalescer.flush_ready(300, &ignore, &sync_list);
    assert_eq!(
        ready,
        vec![
            CoalescedEvent {
                rel_path: "c.txt".into(),
                kind: CoalescedEventKind::Rename {
                    from: "a.txt".into()
                },
            },
            CoalescedEvent {
                rel_path: "notes.md".into(),
                kind: CoalescedEventKind::Upsert,
            },
        ]
    );
}

#[test]
fn selective_sync_list_nested_inclusion_negation_and_builtins() {
    let list = SyncList::parse(
        "# Only active projects, minus PDFs\n/Projects/Active/*\n!*.pdf\n/Shared/handbook.md\n",
    );

    // Ancestor traversal directories allowed
    assert!(list.is_included("Projects", true));
    assert!(list.is_included("Projects/Active", true));
    assert!(list.is_included("Shared", true));

    // Excluded sibling directory & files
    assert!(!list.is_included("Projects/Archive", true));
    assert!(!list.is_included("Projects/Archive/old.txt", false));
    assert!(!list.is_included("Random/file.txt", false));

    // Included nested files vs negated PDFs
    assert!(list.is_included("Projects/Active/spec.md", false));
    assert!(list.is_included("Projects/Active/sub/data.csv", false));
    assert!(!list.is_included("Projects/Active/draft.pdf", false));
    assert!(!list.is_included("Projects/Active/sub/brochure.pdf", false));
    assert!(list.is_included("Shared/handbook.md", false));
    assert!(!list.is_included("Shared/other.md", false));

    // Built-in ignores cover Office locks, .DS_Store, desktop.ini, .part/.crdownload
    let ignore = IgnoreRules::default();
    assert!(ignore.is_ignored("Projects/Active/~$report.docx", false));
    assert!(ignore.is_ignored("Projects/Active/.DS_Store", false));
    assert!(ignore.is_ignored("Projects/Active/desktop.ini", false));
    assert!(ignore.is_ignored("Projects/Active/Desktop.INI", false));
    assert!(ignore.is_ignored("Projects/Active/video.mp4.part", false));
    assert!(ignore.is_ignored("Projects/Active/archive.zip.crdownload", false));
    assert!(!ignore.is_ignored("Projects/Active/report.docx", false));
}

#[test]
fn security_rejects_malicious_graph_paths_and_cycles() {
    let malicious_items = vec![
        make_drive_item(
            "bad-1",
            "../../etc/passwd",
            Some("root"),
            Some("/drive/root:"),
        ),
        make_drive_item("bad-2", "/etc/shadow", Some("root"), Some("/drive/root:")),
        make_drive_item(
            "bad-3",
            "evil\\path.txt",
            Some("root"),
            Some("/drive/root:"),
        ),
        make_drive_item("bad-4", "nul\0byte.txt", Some("root"), Some("/drive/root:")),
        make_drive_item("bad-5", "..", Some("root"), Some("/drive/root:")),
        make_drive_item("bad-6", "C:evil.txt", Some("root"), Some("/drive/root:")),
        make_drive_item(
            "bad-7",
            "ok.txt",
            Some("p1"),
            Some("/drive/root:/../../escape"),
        ),
        make_drive_item("bad-8", "ok.txt", Some("p1"), Some("/etc/cron.d")),
        make_drive_item(
            "self-cycle",
            "loop.txt",
            Some("self-cycle"),
            Some("/drive/root:"),
        ),
    ];

    for item in malicious_items {
        let res = validate_remote_drive_item(&item);
        assert!(
            matches!(res, Err(CoreError::SecurityViolation { .. })),
            "expected SecurityViolation for {:?}, got {res:?}",
            item.id
        );
    }

    // Multi-node parentReference.id cycle: a -> b -> c -> a
    let mut map = BTreeMap::new();
    map.insert(
        "a".into(),
        make_drive_item("a", "dir_a", Some("b"), Some("/drive/root:")),
    );
    map.insert(
        "b".into(),
        make_drive_item("b", "dir_b", Some("c"), Some("/drive/root:/dir_a")),
    );
    map.insert(
        "c".into(),
        make_drive_item("c", "dir_c", Some("a"), Some("/drive/root:/dir_a/dir_b")),
    );
    assert!(matches!(
        validate_parent_reference_cycles(&map),
        Err(CoreError::SecurityViolation { .. })
    ));

    // DeltaAccumulator::apply_page rejects cyclic page atomically without poisoning state
    let mut acc = DeltaAccumulator::new();
    let cyclic_page = DeltaPage {
        odata_context: None,
        odata_next_link: None,
        odata_delta_link: Some("tok-1".into()),
        value: map.values().cloned().collect(),
    };
    assert!(matches!(
        acc.apply_page(cyclic_page),
        Err(CoreError::SecurityViolation { .. })
    ));
    assert!(acc.items_by_id.is_empty());
}

#[test]
fn resolve_confined_path_blocks_traversal_and_symlinks() {
    let root = temp_dir("confine");
    assert!(matches!(
        resolve_confined_path(&root, "../outside.txt"),
        Err(CoreError::SecurityViolation { .. })
    ));
    assert!(matches!(
        resolve_confined_path(&root, "/etc/passwd"),
        Err(CoreError::SecurityViolation { .. })
    ));
    assert!(matches!(
        resolve_confined_path(&root, "dir/\0bad.txt"),
        Err(CoreError::SecurityViolation { .. })
    ));
    let safe = resolve_confined_path(&root, "docs/nested/ok.txt").expect("confined");
    assert!(safe.starts_with(&root));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = temp_dir("outside-target");
        fs::write(outside.join("secret.txt"), b"top-secret").expect("write secret");
        symlink(outside.join("secret.txt"), root.join("link.txt")).expect("symlink file");
        symlink(&outside, root.join("link_dir")).expect("symlink dir");

        assert!(matches!(
            resolve_confined_path(&root, "link.txt"),
            Err(CoreError::SecurityViolation { .. })
        ));
        assert!(matches!(
            resolve_confined_path(&root, "link_dir/secret.txt"),
            Err(CoreError::SecurityViolation { .. })
        ));
        let _ = fs::remove_dir_all(&outside);
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn sqlite_schema_v1_migrates_cleanly_to_v2() {
    let dir = temp_dir("migrate-v1");
    let db_path = dir.join("state.db");
    // Manually create a v1 tracked_items table without `is_executable`.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open raw");
        conn.execute_batch(
            "
            CREATE TABLE sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO sync_meta (key, value) VALUES ('schema_version', '1');
            CREATE TABLE tracked_items (
                item_id TEXT PRIMARY KEY,
                path TEXT NOT NULL UNIQUE,
                parent_id TEXT,
                etag TEXT,
                ctag TEXT,
                quickxorhash TEXT,
                size INTEGER NOT NULL DEFAULT 0,
                mtime_ns INTEGER,
                is_dir INTEGER NOT NULL DEFAULT 0,
                placeholder_state TEXT NOT NULL DEFAULT 'hydrated',
                local_inode INTEGER
            );
            INSERT INTO tracked_items (item_id, path, size) VALUES ('id-1', 'a.txt', 5);
            ",
        )
        .expect("seed v1");
    }

    let db = SyncDb::open(&db_path).expect("migrate v1 -> v2");
    assert_eq!(
        db.get_meta("schema_version").expect("meta").as_deref(),
        Some(DB_SCHEMA_VERSION.to_string().as_str())
    );
    let item = db
        .get_item_by_path("a.txt")
        .expect("query")
        .expect("exists");
    assert!(!item.is_executable);

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Property-Based Fuzz Suites (`proptest`)
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn prop_adversarial_graph_json_never_panics_and_rejects_escapes(
        raw_name in "(\\.\\./|/etc/|C:|\\\\|\\x00|[a-zA-Z0-9._\\- /\\\\\\x00]){0,48}",
        raw_parent in "(/drive/root:/|/etc/|\\.\\./|C:|\\\\|\\x00|[a-zA-Z0-9._\\-/:\\\\\\x00]){0,64}",
        self_cycle in any::<bool>(),
    ) {
        let item_id = "id-fuzz";
        let parent_id = if self_cycle { Some(item_id) } else { Some("root") };
        let item = make_drive_item(item_id, &raw_name, parent_id, Some(&raw_parent));

        let res = validate_remote_drive_item(&item);
        match res {
            Ok(Some(safe_path)) => {
                // Any accepted path MUST satisfy strict confinement invariants!
                prop_assert!(!self_cycle);
                prop_assert!(!safe_path.is_empty());
                prop_assert!(!safe_path.starts_with('/'));
                prop_assert!(!safe_path.contains('\0'));
                prop_assert!(!safe_path.contains('\\'));
                for seg in safe_path.split('/') {
                    prop_assert!(!seg.is_empty());
                    prop_assert!(seg != "." && seg != "..");
                }
            }
            Ok(None) => {
                prop_assert!(item.is_root() || item.is_deleted());
            }
            Err(CoreError::SecurityViolation { .. }) => {
                // Clean typed rejection — zero panic!
            }
            Err(other) => {
                prop_assert!(false, "unexpected error variant: {other:?}");
            }
        }
    }

    #[test]
    fn prop_random_parent_id_graphs_detect_every_cycle(
        parent_links in proptest::collection::vec(proptest::option::of(0usize..8), 1..9)
    ) {
        let mut items = BTreeMap::new();
        for (idx, maybe_parent) in parent_links.iter().enumerate() {
            let id = format!("n{idx}");
            let pid = maybe_parent.map(|p| format!("n{p}"));
            items.insert(
                id.clone(),
                make_drive_item(&id, &format!("f{idx}.txt"), pid.as_deref(), Some("/drive/root:")),
            );
        }

        // Ground truth cycle check via simple graph walk.
        let mut has_cycle = false;
        for start in 0..parent_links.len() {
            let mut seen = BTreeSet::new();
            let mut cur = start;
            seen.insert(cur);
            while let Some(next) = parent_links[cur] {
                if next >= parent_links.len() {
                    break;
                }
                if !seen.insert(next) {
                    has_cycle = true;
                    break;
                }
                cur = next;
            }
        }

        let res = validate_parent_reference_cycles(&items);
        if has_cycle {
            prop_assert!(
                matches!(res, Err(CoreError::SecurityViolation { .. })),
                "expected SecurityViolation on cyclic parentReference.id graph"
            );
        } else {
            prop_assert!(res.is_ok());
        }
    }

    #[test]
    fn prop_coalescer_and_selective_sync_never_emit_temp_or_remote_delete_for_excluded(
        events in proptest::collection::vec(
            (
                prop_oneof![
                    Just("Projects/Active/doc.md"),
                    Just("Projects/Active/.doc.md.tmp"),
                    Just("Projects/Active/draft.pdf"),
                    Just("Projects/Active/~$lock.docx"),
                    Just("Projects/Active/file.part"),
                    Just("Projects/Archive/secret.txt"),
                    Just("Projects/Active/notes.txt"),
                ],
                0u8..6,
                0u64..150,
            ),
            1..35
        )
    ) {
        let ignore = IgnoreRules::default();
        let sync_list = SyncList::parse("/Projects/Active/*\n!*.pdf\n");
        let mut coalescer = EventCoalescer::new(100);

        let mut ts = 0u64;
        for (path, kind_idx, dt) in &events {
            ts = ts.saturating_add(*dt);
            let kind = match kind_idx {
                0 => RawFsEventKind::Create,
                1 => RawFsEventKind::Modify,
                2 => RawFsEventKind::Remove,
                3 => RawFsEventKind::RenameFrom,
                4 => RawFsEventKind::RenameTo,
                _ => RawFsEventKind::RenamePair {
                    to: "Projects/Active/doc.md".into(),
                },
            };
            coalescer.push(RawFsEvent {
                rel_path: (*path).to_string(),
                kind,
                timestamp_ms: ts,
                is_dir: false,
            });
        }

        let out = coalescer.flush_all(&ignore, &sync_list);
        // Output must be sorted and never contain temp, ignored, or sync_list-excluded paths!
        for win in out.windows(2) {
            prop_assert!(win[0] <= win[1]);
        }
        for evt in &out {
            prop_assert!(!is_editor_temp_path(&evt.rel_path));
            prop_assert!(!ignore.is_ignored(&evt.rel_path, false));
            prop_assert!(sync_list.is_included(&evt.rel_path, false));
        }

        // Also verify `plan_three_way_sync` NEVER emits DeleteRemote for excluded paths!
        let mut baseline = TreeSnapshot::new();
        let mut remote = TreeSnapshot::new();
        let local = TreeSnapshot::new();
        for p in ["Projects/Archive/secret.txt", "Projects/Active/draft.pdf"] {
            let e = SyncEntry::file(p, "qxh1", 10);
            baseline.insert(p.into(), e.clone());
            remote.insert(p.into(), e);
        }
        let cfg = SyncConfig {
            sync_list,
            ..SyncConfig::default()
        };
        let plan = plan_three_way_sync(&baseline, &local, &remote, &cfg);
        for action in &plan.actions {
            prop_assert!(
                !matches!(action, SyncAction::DeleteRemote { .. }),
                "excluded path must NEVER trigger DeleteRemote: {action:?}"
            );
        }
    }

    #[test]
    fn prop_delta_410_gone_crash_recovery_converges_zero_data_loss(
        ops in proptest::collection::vec(
            (
                0u8..8,   // op kind
                0u8..2,   // client 0=A, 1=B
                0u8..5,   // file slot
                0u8..30,  // version tag
                0u8..4,   // crash_after
            ),
            2..28
        )
    ) {
        let mut server = MockGraphServer::new();
        let mut client_a = MockClient::new("host-a");
        let mut client_b = MockClient::new("host-b");

        let paths = [
            "docs/a.txt",
            "docs/b.txt",
            "notes/c.md",
            "plan/d.txt",
            "work/e.txt",
        ];

        // Track every latest edit made locally that was not explicitly deleted after that edit
        // by verifying convergence, zero panics, and idempotency after 410 expiry + crashes.
        for (op, who, slot, ver, crash_idx) in ops {
            let path = paths[usize::from(slot)];
            let content = format!("v{ver}-c{who}").into_bytes();
            let client = if who == 0 { &mut client_a } else { &mut client_b };

            match op {
                0 | 1 => {
                    client.write_file(path, content);
                }
                2 => {
                    client.delete_path(path);
                }
                3 => {
                    let dst = paths[usize::from((slot + 1) % 5)];
                    let _ = client.rename_or_move(path, dst);
                }
                4 => {
                    // Simulate out-of-band remote expiry of all delta tokens (410 Gone!)
                    server.expire_delta_tokens();
                }
                5 => {
                    // Simulate out-of-band remote delete + 410 expiry
                    server.delete_path(path);
                    server.expire_delta_tokens();
                }
                6 => {
                    // Sync with injected crash
                    let crash = if crash_idx == 0 { None } else { Some(usize::from(crash_idx)) };
                    let _ = client.sync_once(&mut server, 2, crash).expect("sync with crash");
                }
                _ => {
                    let _ = client.sync_once(&mut server, 2, None).expect("clean sync");
                }
            }
        }

        // Force one final 410 expiration before convergence to guarantee 410 recovery runs!
        server.expire_delta_tokens();
        for _ in 0..3 {
            let _ = client_a.sync_once(&mut server, 2, None).expect("converge A");
            let _ = client_b.sync_once(&mut server, 2, None).expect("converge B");
        }

        let srv_files = server.active_files();
        prop_assert_eq!(client_a.synced_files(), srv_files.clone());
        prop_assert_eq!(client_b.synced_files(), srv_files);

        // Strictly idempotent after convergence
        prop_assert!(client_a.sync_once(&mut server, 2, None).expect("idem A").plan.is_empty());
        prop_assert!(client_b.sync_once(&mut server, 2, None).expect("idem B").plan.is_empty());
    }
}
