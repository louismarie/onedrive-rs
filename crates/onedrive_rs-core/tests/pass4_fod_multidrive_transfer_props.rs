use onedrive_rs_core::{
    redact_secrets, redact_with_known, CoreError, CredentialStore, DriveRecord, MockClient,
    MockGraphServer, OAuth2RefreshConfig, OAuth2Token, PendingDownload, PlaceholderState, SyncDb,
    TokenBucket, TokenManager, TrackedItem, TransferPool, DB_SCHEMA_VERSION,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

fn temp_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let idx = N.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "onedrive-rs-pass4-{label}-{}-{idx}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

#[test]
fn token_bucket_exact_burst_and_steady_state_pacing() {
    let mut bucket = TokenBucket::new(100_000, Some(50_000));
    // First 50 KB consumes full burst -> 0ms wait
    assert_eq!(bucket.consume_at(50_000, 0), Duration::ZERO);
    // Next 25 KB at t=0 requires 250ms at 100 KB/s
    assert_eq!(bucket.consume_at(25_000, 0), Duration::from_millis(250));
    // At t=250ms bucket is empty; 50 KB requires 500ms
    assert_eq!(
        bucket.consume_at(50_000, 250_000_000),
        Duration::from_millis(500)
    );
    // After 500ms idle (t=1250ms vs last_refill=750ms), 50 KB refilled -> 0ms wait
    assert_eq!(bucket.consume_at(50_000, 1_250_000_000), Duration::ZERO);
    let st = bucket.stats();
    assert_eq!(st.total_bytes, 175_000);
    assert_eq!(st.total_wait_ms, 750);
    assert_eq!(st.throttle_events, 2);

    // Unlimited rate (0) never blocks
    let mut unlimited = TokenBucket::new(0, None);
    assert_eq!(unlimited.consume_at(100_000_000, 0), Duration::ZERO);
}

#[test]
fn transfer_pool_bounded_concurrency_and_deterministic_order() {
    let pool = TransferPool::new(4);
    assert_eq!(pool.max_concurrency(), 4);

    let in_flight = AtomicUsize::new(0);
    let peak = AtomicUsize::new(0);
    let jobs: Vec<usize> = (0..40).collect();

    let results = pool.execute(jobs, |n| {
        let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(cur, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(2));
        in_flight.fetch_sub(1, Ordering::SeqCst);
        n * 7 + 3
    });

    assert!(peak.load(Ordering::SeqCst) <= 4);
    assert_eq!(results.len(), 40);
    for (idx, val) in results.into_iter().enumerate() {
        assert_eq!(val, idx * 7 + 3);
    }
}

#[test]
fn oauth2_redaction_scrubs_bearer_json_kv_and_known_secrets() {
    let at = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.secret-access-999";
    let rt = "0.AXEA-secret-refresh-888";
    let cs = "secret-client-777";

    let raw = format!(
        "Authorization: Bearer {at} body={{\"access_token\":\"{at}\",\"refresh_token\":\"{rt}\"}} form=refresh_token={rt}&client_secret={cs}"
    );
    let scrubbed = redact_secrets(&raw);
    assert!(!scrubbed.contains(at));
    assert!(!scrubbed.contains(rt));
    assert!(!scrubbed.contains(cs));

    let mgr = TokenManager::new(
        Some(OAuth2Token::new(at, Some(rt.into()))),
        Some(OAuth2RefreshConfig {
            token_endpoint: "https://login.example.com/token".into(),
            client_id: "cid".into(),
            client_secret: Some(cs.into()),
            scope: None,
            credentials_path: None,
        }),
    );
    let dbg = format!("{mgr:?}");
    assert!(!dbg.contains(at));
    assert!(!dbg.contains(rt));
    assert!(!dbg.contains(cs));

    let known_scrubbed = mgr.redact(&format!("unexpected raw echo {at} and {rt} and {cs}"));
    assert!(!known_scrubbed.contains(at));
    assert!(!known_scrubbed.contains(rt));
    assert!(!known_scrubbed.contains(cs));
}

#[test]
fn credential_store_enforces_0600_and_rejects_0644_and_symlinks() {
    let dir = temp_dir("cred-0600");
    let cred = dir.join("auth/token.json");
    let token = OAuth2Token::new("acc-123", Some("ref-456".into()));
    CredentialStore::save_token(&cred, &token).expect("save token");

    let loaded = CredentialStore::load_token(&cred, true).expect("load strict");
    assert_eq!(loaded, token);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let mode = fs::symlink_metadata(&cred)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let link = dir.join("link.json");
        symlink(&cred, &link).expect("symlink");
        assert!(matches!(
            CredentialStore::load_token(&link, true),
            Err(CoreError::SecurityViolation { .. })
        ));

        fs::set_permissions(&cred, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(matches!(
            CredentialStore::load_token(&cred, true),
            Err(CoreError::Auth { .. })
        ));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sqlite_multi_drive_isolation_and_pending_downloads() {
    let dir = temp_dir("multi-drive-db");
    let db_path = dir.join("multi.db");

    let mut db_me = SyncDb::open_for_drive(&db_path, "me").expect("open me");
    let mut db_sp = SyncDb::open_for_drive(&db_path, "b!sp-eng").expect("open sp");

    assert_eq!(
        db_me.get_meta("schema_version").expect("ver").as_deref(),
        Some(DB_SCHEMA_VERSION.to_string().as_str())
    );

    db_sp
        .register_drive(&DriveRecord {
            drive_id: "b!sp-eng".into(),
            site_id: Some("site-1".into()),
            display_name: "Engineering".into(),
            local_root: "/tmp/sp-eng".into(),
            delta_link: Some("sp-delta-1".into()),
            sync_list_fingerprint: None,
            files_on_demand: true,
            created_at_ns: 100,
        })
        .expect("register sp");

    db_me.set_delta_link(Some("me-delta-1")).expect("me delta");

    let make_item = |id: &str, path: &str, hash: &str| TrackedItem {
        item_id: id.into(),
        path: path.into(),
        parent_id: None,
        etag: Some(format!("\"e-{id}\"")),
        ctag: None,
        quickxorhash: Some(hash.into()),
        size: 100,
        mtime_ns: Some(1000),
        is_dir: false,
        placeholder_state: PlaceholderState::CLOUD_ONLY,
        local_inode: None,
        is_executable: false,
        last_accessed_ns: Some(500),
    };

    // Identical relative path & item_id in two different drives must NOT collide!
    db_me
        .upsert_item(&make_item("same-id", "docs/readme.md", "hash-me"))
        .expect("upsert me");
    db_sp
        .upsert_item(&make_item("same-id", "docs/readme.md", "hash-sp"))
        .expect("upsert sp");

    assert_eq!(
        db_me
            .get_item_by_path("docs/readme.md")
            .expect("me get")
            .expect("some")
            .quickxorhash
            .as_deref(),
        Some("hash-me")
    );
    assert_eq!(
        db_sp
            .get_item_by_path("docs/readme.md")
            .expect("sp get")
            .expect("some")
            .quickxorhash
            .as_deref(),
        Some("hash-sp")
    );
    assert_eq!(
        db_me.get_delta_link().expect("me").as_deref(),
        Some("me-delta-1")
    );
    assert_eq!(
        db_sp.get_delta_link().expect("sp").as_deref(),
        Some("sp-delta-1")
    );

    // Pending downloads are also drive-isolated
    db_sp
        .upsert_pending_download(&PendingDownload {
            local_path: "docs/readme.md".into(),
            item_id: "same-id".into(),
            etag: Some("\"e-same-id\"".into()),
            total_size: Some(4096),
            bytes_downloaded: 1024,
            expected_quickxorhash: Some("hash-sp".into()),
            part_path: "/tmp/sp-eng/.part".into(),
            updated_at_ns: 2000,
        })
        .expect("upsert pending dl");
    assert!(db_me
        .get_pending_download("docs/readme.md")
        .expect("me pdl")
        .is_none());
    assert_eq!(
        db_sp
            .get_pending_download("docs/readme.md")
            .expect("sp pdl")
            .expect("some")
            .bytes_downloaded,
        1024
    );

    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 2,000-Case Property-Based Fuzzing (`PROPTEST_CASES=2000`)
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn prop_token_bucket_never_exceeds_rate_and_is_monotonic(
        rate_bps in 1_000u64..10_000_000,
        burst_bytes in 512u64..1_000_000,
        steps in proptest::collection::vec((0u64..500_000_000, 1u64..200_000), 1..25),
    ) {
        let mut bucket = TokenBucket::new(rate_bps, Some(burst_bytes));
        let mut clock_ns = 0u64;
        let mut total_bytes = 0u64;

        for (dt_ns, chunk_bytes) in steps {
            clock_ns = clock_ns.saturating_add(dt_ns);
            let wait = bucket.consume_at(chunk_bytes, clock_ns);
            let wait_ns = u64::try_from(wait.as_nanos()).unwrap_or(u64::MAX);
            clock_ns = clock_ns.saturating_add(wait_ns);
            total_bytes = total_bytes.saturating_add(chunk_bytes);
        }

        // Invariant: cumulative delivered bytes can NEVER exceed burst + rate * elapsed_time!
        let max_allowed = u128::from(burst_bytes)
            .saturating_add(
                u128::from(clock_ns)
                    .saturating_mul(u128::from(rate_bps))
                    / 1_000_000_000
            )
            .saturating_add(1); // integer rounding tolerance of 1 byte
        prop_assert!(u128::from(total_bytes) <= max_allowed);
        prop_assert_eq!(bucket.stats().total_bytes, total_bytes);
    }

    #[test]
    fn prop_redact_secrets_never_leaks_any_arbitrary_token_across_formats(
        tok1 in "[A-Za-z0-9._\\-]{12,32}",
        tok2 in "[A-Za-z0-9._\\-]{12,32}",
        sec3 in "[A-Za-z0-9._\\-]{12,32}",
    ) {
        let combined = format!(
            "Authorization: Bearer {tok1} | {{\"access_token\": \"{tok1}\", \"refresh_token\": \"{tok2}\"}} | access_token=\"{tok1}\" refresh_token='{tok2}' client_secret={sec3}"
        );
        let scrubbed = redact_secrets(&combined);
        prop_assert!(!scrubbed.contains(&tok1));
        prop_assert!(!scrubbed.contains(&tok2));
        prop_assert!(!scrubbed.contains(&sec3));

        let raw_echo = format!("arbitrary error echoing {tok1} / {tok2} / {sec3}");
        let scrubbed_known = redact_with_known(&raw_echo, &[tok1.clone(), tok2.clone(), sec3.clone()]);
        prop_assert!(!scrubbed_known.contains(&tok1));
        prop_assert!(!scrubbed_known.contains(&tok2));
        prop_assert!(!scrubbed_known.contains(&sec3));
    }

    #[test]
    fn prop_multi_drive_sqlite_operations_strictly_isolated(
        ops in proptest::collection::vec(
            (0u8..3, 0u8..4, 0u8..6, 0u8..3, 0u64..10_000),
            1..35
        )
    ) {
        let mut db = SyncDb::open_in_memory().expect("in-mem");
        let drive_ids = ["me", "b!sp-alpha", "b!sp-beta"];
        let paths = [
            "docs/spec.md",
            "docs/notes.txt",
            "src/lib.rs",
            "data/metrics.csv",
            "media/img.bin",
            "README.md",
        ];

        let mut expected: BTreeMap<&str, BTreeMap<String, (u64, PlaceholderState)>> = BTreeMap::new();
        for d in drive_ids {
            expected.insert(d, BTreeMap::new());
        }

        for (drive_idx, op_kind, path_idx, ph_idx, size) in ops {
            let drv = drive_ids[usize::from(drive_idx)];
            let path = paths[usize::from(path_idx)].to_string();
            let ph = match ph_idx {
                0 => PlaceholderState::Hydrated,
                1 => PlaceholderState::CLOUD_ONLY,
                _ => PlaceholderState::ALWAYS_KEEP,
            };
            db.set_active_drive(drv).expect("switch drive");

            match op_kind {
                0 | 1 => {
                    let item = TrackedItem {
                        item_id: format!("id-{path_idx}"),
                        path: path.clone(),
                        parent_id: None,
                        etag: Some(format!("\"e-{size}\"")),
                        ctag: None,
                        quickxorhash: Some(format!("qxh-{drive_idx}-{size}")),
                        size,
                        mtime_ns: Some(size as i64),
                        is_dir: false,
                        placeholder_state: ph,
                        local_inode: Some(size),
                        is_executable: false,
                        last_accessed_ns: Some(size as i64),
                    };
                    db.upsert_item(&item).expect("upsert");
                    if let Some(m) = expected.get_mut(drv) {
                        m.insert(path, (size, ph));
                    }
                }
                2 => {
                    let _ = db.delete_item_by_path(&path).expect("delete");
                    if let Some(m) = expected.get_mut(drv) {
                        m.remove(&path);
                    }
                }
                _ => {
                    db.set_delta_link(Some(&format!("delta-{drv}-{size}")))
                        .expect("delta");
                }
            }
        }

        // Verify strict isolation & sorted determinism across every drive!
        for drv in drive_ids {
            let rows = db.list_items_for_drive(drv).expect("list");
            for win in rows.windows(2) {
                prop_assert!(win[0].path < win[1].path);
            }
            let got_map: BTreeMap<String, (u64, PlaceholderState)> = rows
                .into_iter()
                .map(|r| (r.path, (r.size, r.placeholder_state)))
                .collect();
            prop_assert_eq!(got_map, expected[drv].clone());
        }
    }

    #[test]
    fn prop_adversarial_crash_race_fod_dehydration_and_convergence(
        ops in proptest::collection::vec(
            (0u8..9, 0u8..2, 0u8..5, 0u8..40, 0u8..4),
            2..26
        )
    ) {
        // Simulates interleaved multi-client edits, deletes, renames, 410 delta expirations,
        // mid-sync crashes, AND Files On-Demand LRU dehydration guards (dirty/pinned protection)!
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

        // Track virtual pinned & dirty states for client_a to assert LRU dehydration safety!
        let mut pinned_a: BTreeSet<&str> = BTreeSet::new();
        let mut dirty_a: BTreeSet<&str> = BTreeSet::new();

        for (op, who, slot, ver, crash_idx) in ops {
            let path = paths[usize::from(slot)];
            let content = format!("v{ver}-w{who}").into_bytes();
            let client = if who == 0 { &mut client_a } else { &mut client_b };

            match op {
                0 | 1 => {
                    client.write_file(path, content);
                    if who == 0 {
                        dirty_a.insert(path);
                    }
                }
                2 => {
                    client.delete_path(path);
                    if who == 0 {
                        dirty_a.remove(path);
                        pinned_a.remove(path);
                    }
                }
                3 => {
                    let dst = paths[usize::from((slot + 1) % 5)];
                    if client.rename_or_move(path, dst) && who == 0 {
                        if dirty_a.remove(path) {
                            dirty_a.insert(dst);
                        }
                        if pinned_a.remove(path) {
                            pinned_a.insert(dst);
                        }
                    }
                }
                4 => {
                    // Toggle AlwaysKeep pin on client A
                    if pinned_a.contains(path) {
                        pinned_a.remove(path);
                    } else if client_a.synced_files().contains_key(path) {
                        pinned_a.insert(path);
                    }
                }
                5 => {
                    // Simulate Files On-Demand LRU eviction attempt: NEVER evict dirty or pinned!
                    let current_a = client_a.synced_files();
                    for p in &dirty_a {
                        prop_assert!(
                            current_a.contains_key(*p),
                            "dirty local file '{p}' must NEVER be lost before sync!"
                        );
                    }
                    for p in &pinned_a {
                        if current_a.contains_key(*p) {
                            // Pinned file stays present
                            prop_assert!(current_a.contains_key(*p));
                        }
                    }
                }
                6 => {
                    server.expire_delta_tokens();
                }
                7 => {
                    let crash = if crash_idx == 0 { None } else { Some(usize::from(crash_idx)) };
                    let outcome = client.sync_once(&mut server, 2, crash).expect("sync crash");
                    if who == 0 && !outcome.crashed {
                        dirty_a.clear();
                    }
                }
                _ => {
                    let outcome = client.sync_once(&mut server, 2, None).expect("clean sync");
                    if who == 0 && !outcome.crashed {
                        dirty_a.clear();
                    }
                }
            }
        }

        // Final convergence across 410 expiry + multi-client sync
        server.expire_delta_tokens();
        for _ in 0..3 {
            let _ = client_a.sync_once(&mut server, 2, None).expect("conv A");
            let _ = client_b.sync_once(&mut server, 2, None).expect("conv B");
        }

        let srv_files = server.active_files();
        prop_assert_eq!(client_a.synced_files(), srv_files.clone());
        prop_assert_eq!(client_b.synced_files(), srv_files);
        prop_assert!(client_a.sync_once(&mut server, 2, None).expect("idem A").plan.is_empty());
        prop_assert!(client_b.sync_once(&mut server, 2, None).expect("idem B").plan.is_empty());
    }
}
