use onedrive_rs_core::{
    evaluate_mass_delete_guard, hex_encode, make_restored_copy_path, make_version_backup_path,
    plan_three_way_sync, sha256, sha256_file, BandwidthSchedule, BandwidthWindow,
    MassDeleteDirection, MassDeletePolicy, ScrubRepairQueueRecord, SyncConfig, SyncDb, SyncEntry,
    TokenBucket, TreeSnapshot, Weekday, DB_SCHEMA_VERSION, MINUTES_PER_DAY,
};
use proptest::prelude::*;
use std::collections::BTreeSet;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

fn temp_file_path(label: &str) -> std::path::PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let idx = N.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "onedrive-rs-pass7-core-test-{label}-{}-{idx}",
        std::process::id()
    ))
}

proptest! {
    #[test]
    fn prop_mass_delete_guard_exact_integer_bounds(
        baseline_files in 0usize..60,
        rem_del_frac in 0usize..60,
        loc_del_frac in 0usize..60,
        max_pct in 0u8..=100,
        min_thresh in 1usize..20,
    ) {
        let mut base = TreeSnapshot::new();
        let mut local = TreeSnapshot::new();
        let mut remote = TreeSnapshot::new();
        for i in 0..baseline_files {
            let p = format!("dir/f_{i:03}.txt");
            let e = SyncEntry::file(&p, format!("h-{i}"), 32);
            base.insert(p.clone(), e.clone());
            local.insert(p.clone(), e.clone());
            remote.insert(p, e);
        }

        // Disjoint local deletes (become DeleteRemote) and remote deletes (become DeleteLocal)
        let actual_rem_dels = rem_del_frac.min(baseline_files);
        let remaining_for_loc = baseline_files.saturating_sub(actual_rem_dels);
        let actual_loc_dels = loc_del_frac.min(remaining_for_loc);

        for i in 0..actual_rem_dels {
            local.remove(&format!("dir/f_{i:03}.txt"));
        }
        for i in actual_rem_dels..(actual_rem_dels + actual_loc_dels) {
            remote.remove(&format!("dir/f_{i:03}.txt"));
        }

        let plan = plan_three_way_sync(&base, &local, &remote, &SyncConfig::default());
        let policy = MassDeletePolicy::enabled(max_pct, min_thresh);
        let alert = evaluate_mass_delete_guard(&plan, &base, &policy);

        let rem_trips = baseline_files >= min_thresh
            && actual_rem_dels > 0
            && (actual_rem_dels as u128) * 100 > (baseline_files as u128) * u128::from(max_pct);
        let loc_trips = baseline_files >= min_thresh
            && actual_loc_dels > 0
            && (actual_loc_dels as u128) * 100 > (baseline_files as u128) * u128::from(max_pct);

        match (rem_trips, loc_trips) {
            (false, false) => prop_assert!(alert.is_none()),
            (true, false) => {
                let a = alert.expect("expected RemoteDeletes alert");
                prop_assert_eq!(a.direction, MassDeleteDirection::RemoteDeletes);
                prop_assert_eq!(a.planned_remote_deletes, actual_rem_dels);
                prop_assert!(a.sample_paths.len() <= 16);
            }
            (false, true) => {
                let a = alert.expect("expected LocalDeletes alert");
                prop_assert_eq!(a.direction, MassDeleteDirection::LocalDeletes);
                prop_assert_eq!(a.planned_local_deletes, actual_loc_dels);
                prop_assert!(a.sample_paths.len() <= 16);
            }
            (true, true) => {
                let a = alert.expect("expected Both alert");
                prop_assert_eq!(a.direction, MassDeleteDirection::Both);
                prop_assert_eq!(a.planned_remote_deletes, actual_rem_dels);
                prop_assert_eq!(a.planned_local_deletes, actual_loc_dels);
                prop_assert!(a.sample_paths.len() <= 16);
            }
        }
    }

    #[test]
    fn prop_restore_and_backup_paths_never_collide_case_insensitively(
        has_dir in any::<bool>(),
        stem in "[A-Za-z0-9_]{1,12}",
        ext in prop::option::of("[A-Za-z0-9]{1,5}"),
        host in "[A-Za-z0-9_-]{0,8}",
        collision_count in 0usize..6,
    ) {
        let fname = match &ext {
            Some(e) => format!("{stem}.{e}"),
            None => stem.clone(),
        };
        let orig = if has_dir {
            format!("SubDir/{fname}")
        } else {
            fname
        };

        let mut existing = BTreeSet::new();
        existing.insert(orig.to_uppercase());

        // Repeatedly generate restored paths and ensure zero case-insensitive collisions
        for _ in 0..collision_count {
            let next_restored = make_restored_copy_path(&orig, &existing);
            let folded_existing: BTreeSet<String> = existing.iter().map(|s| s.to_lowercase()).collect();
            prop_assert!(!folded_existing.contains(&next_restored.to_lowercase()));
            if has_dir {
                prop_assert!(next_restored.starts_with("SubDir/"));
            }
            if let Some(ref e) = ext {
                let expected_ext = format!(".{e}");
                prop_assert!(next_restored.ends_with(&expected_ext));
            }
            existing.insert(next_restored.to_uppercase());
        }

        // Same guarantee for version pre-restore backup paths
        let backup = make_version_backup_path(&orig, &host, &existing);
        let folded_existing: BTreeSet<String> = existing.iter().map(|s| s.to_lowercase()).collect();
        prop_assert!(!folded_existing.contains(&backup.to_lowercase()));
        prop_assert!(backup.contains("pre-restore"));
    }

    #[test]
    fn prop_bandwidth_schedule_deterministic_and_midnight_wrap_safe(
        start_min in 0u16..MINUTES_PER_DAY,
        span in 1u16..MINUTES_PER_DAY,
        day_idx in 0u8..7,
        probe_min in 0u16..MINUTES_PER_DAY,
        window_bps in 1024u64..10_000_000,
        default_bps in prop::option::of(1024u64..10_000_000),
    ) {
        let end_min = (start_min + span) % MINUTES_PER_DAY;
        let day = Weekday::from_index(day_idx).expect("valid weekday");
        let w = BandwidthWindow {
            name: "fuzz_window".to_string(),
            days: BTreeSet::new(), // daily
            start_minute: start_min,
            end_minute: end_min,
            max_upload_bps: Some(window_bps),
            max_download_bps: Some(window_bps * 2),
        };
        prop_assert!(w.validate().is_ok());

        let sched = BandwidthSchedule {
            default_upload_bps: default_bps,
            default_download_bps: default_bps,
            windows: vec![w.clone()],
        };
        let eff1 = sched.resolve_at(day, probe_min);
        let eff2 = sched.resolve_at(day, probe_min);
        prop_assert_eq!(&eff1, &eff2);

        let expected_in_window = if start_min < end_min {
            probe_min >= start_min && probe_min < end_min
        } else {
            probe_min >= start_min || probe_min < end_min
        };
        prop_assert_eq!(w.matches(day, probe_min), expected_in_window);
        if expected_in_window {
            prop_assert_eq!(eff1.matched_window, "fuzz_window");
            prop_assert_eq!(eff1.upload_bps, Some(window_bps));
        } else {
            prop_assert_eq!(eff1.matched_window, "default");
            prop_assert_eq!(eff1.upload_bps, default_bps);
        }
    }

    #[test]
    fn prop_token_bucket_dynamic_rate_switch_preserves_accounting(
        ops in prop::collection::vec((0u64..262_144, 0u64..500_000_000, prop::option::of(0u64..1_000_000)), 1..30)
    ) {
        let mut bucket = TokenBucket::new(65_536, None);
        let mut now_ns = 0u64;
        let mut expected_bytes = 0u64;

        for (bytes, dt_ns, maybe_new_rate) in ops {
            if let Some(new_rate) = maybe_new_rate {
                bucket.set_rate_bytes_per_sec(new_rate);
            }
            now_ns = now_ns.saturating_add(dt_ns);
            let wait = bucket.consume_at(bytes, now_ns);
            expected_bytes = expected_bytes.saturating_add(bytes);
            if bucket.stats().rate_bytes_per_sec == 0 {
                prop_assert!(wait.is_zero());
            }
        }
        prop_assert_eq!(bucket.stats().total_bytes, expected_bytes);
    }

    #[test]
    fn prop_sha256_file_matches_in_memory_sha256(
        payload in prop::collection::vec(any::<u8>(), 0..4096)
    ) {
        let path = temp_file_path("sha256");
        fs::write(&path, &payload).expect("write temp file");
        let file_hex = sha256_file(&path).expect("sha256_file");
        let _ = fs::remove_file(&path);
        let mem_hex = hex_encode(&sha256(&payload));
        prop_assert_eq!(file_hex, mem_hex);
    }
}

#[test]
fn sqlite_v5_to_v6_non_destructive_migration_and_scrub_queue_crud() {
    let db_path = temp_file_path("v5-to-v6.db");
    let _ = fs::remove_file(&db_path);

    {
        let mut db = SyncDb::open(&db_path).expect("open db");
        db.set_meta("schema_version", Some("5")).expect("set v5");
        db.set_delta_link(Some("delta-v5-preserved"))
            .expect("set delta");
    }

    let mut db = SyncDb::open(&db_path).expect("reopen migrated v6 db");
    assert_eq!(
        db.get_meta("schema_version").expect("meta").as_deref(),
        Some(DB_SCHEMA_VERSION.to_string().as_str())
    );
    assert_eq!(
        db.get_delta_link().expect("delta").as_deref(),
        Some("delta-v5-preserved")
    );

    // Exercise item_digests CRUD
    db.upsert_item_digest("item-1", "docs/a.txt", Some("qxh-1"), "abcd1234", 128)
        .expect("upsert digest");
    let got = db
        .get_item_digest_by_id("item-1")
        .expect("get digest")
        .expect("present");
    assert_eq!(got.sha256_hex, "abcd1234");
    assert_eq!(got.size, 128);

    // Exercise scrub_repair_queue CRUD
    db.enqueue_scrub_repair(&ScrubRepairQueueRecord {
        drive_id: "me".to_string(),
        path: "docs/a.txt".to_string(),
        item_id: "item-1".to_string(),
        reason: "bit-rot detected".to_string(),
        expected_qxh: Some("qxh-1".to_string()),
        actual_qxh: Some("qxh-bad".to_string()),
        expected_sha256: Some("abcd1234".to_string()),
        actual_sha256: Some("deadbeef".to_string()),
        detected_at_ns: 42,
    })
    .expect("enqueue repair");
    assert_eq!(db.list_scrub_repairs().expect("list repairs").len(), 1);
    assert!(db.remove_scrub_repair("docs/a.txt").expect("remove repair"));
    assert!(db.list_scrub_repairs().expect("list empty").is_empty());

    let _ = fs::remove_file(&db_path);
    let _ = fs::remove_file(db_path.with_extension("db-wal"));
    let _ = fs::remove_file(db_path.with_extension("db-shm"));
}
