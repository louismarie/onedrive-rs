use onedrive_rs_core::{
    compute_retry_delay, encode_graph_path_segments, percent_decode, percent_encode_segment,
    PendingUpload, PlaceholderState, SyncDb, TrackedItem,
};
use proptest::prelude::*;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

fn temp_db_path(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let idx = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "onedrive-rs-db-test-{label}-{}-{idx}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir.join(".onedrive-rs-state.db")
}

#[test]
fn sqlite_wal_persistence_across_reopen() {
    let db_path = temp_db_path("wal");
    {
        let mut db = SyncDb::open(&db_path).expect("open wal db");
        assert_eq!(
            db.journal_mode().expect("journal_mode").to_lowercase(),
            "wal"
        );

        let item = TrackedItem {
            item_id: "id-1".into(),
            path: "docs/résumé.txt".into(),
            parent_id: Some("root".into()),
            etag: Some("\"etag-1\"".into()),
            ctag: Some("\"ctag-1\"".into()),
            quickxorhash: Some("aCgDG9jwBhDc4Q1yawMZAAAAAAA=".into()),
            size: 11,
            mtime_ns: Some(1_700_000_000_000_000_000),
            is_dir: false,
            placeholder_state: PlaceholderState::Pinned,
            local_inode: Some(42),
            is_executable: false,
            last_accessed_ns: Some(1_700_000_000_000_000_000),
        };
        db.commit_sync_batch(
            &[item],
            &[],
            Some("https://graph.microsoft.com/v1.0/me/drive/root/delta?token=abc"),
            &[(
                "upload",
                Some("docs/résumé.txt"),
                Some("id-1"),
                "initial upload",
            )],
        )
        .expect("commit batch");

        let pending = PendingUpload {
            upload_url: "https://upload.example/sess-1".into(),
            local_path: "video/big.mp4".into(),
            total_size: 2_000_000,
            next_offset: 655_360,
            chunk_size: 327_680,
            quickxorhash: "qxh-big".into(),
            expiration_date_time: "2099-01-01T00:00:00Z".into(),
            created_at_ns: 100,
            updated_at_ns: 200,
        };
        db.upsert_pending_upload(&pending).expect("upsert pending");
        db.checkpoint_wal().expect("checkpoint");
    }

    // Reopen fresh connection and verify all persisted state survived cleanly.
    let db2 = SyncDb::open(&db_path).expect("reopen wal db");
    assert_eq!(
        db2.get_delta_link().expect("delta").as_deref(),
        Some("https://graph.microsoft.com/v1.0/me/drive/root/delta?token=abc")
    );
    let loaded = db2
        .get_item_by_path("docs/résumé.txt")
        .expect("get")
        .expect("exists");
    assert_eq!(loaded.item_id, "id-1");
    assert_eq!(loaded.placeholder_state, PlaceholderState::Pinned);
    assert_eq!(loaded.local_inode, Some(42));

    let pending = db2
        .get_pending_upload("video/big.mp4")
        .expect("get pending")
        .expect("exists");
    assert_eq!(pending.next_offset, 655_360);

    let audit = db2.list_audit_log(10).expect("audit");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].event_kind, "upload");

    let _ = fs::remove_dir_all(db_path.parent().expect("parent"));
}

#[test]
fn retry_delay_honors_retry_after_and_exponential_backoff() {
    assert_eq!(
        compute_retry_delay(Some("7"), 0, 200, 30_000, None),
        Duration::from_secs(7)
    );
    assert_eq!(
        compute_retry_delay(Some("7"), 0, 200, 30_000, Some(50)),
        Duration::from_millis(50)
    );
    assert_eq!(
        compute_retry_delay(None, 0, 200, 30_000, None),
        Duration::from_millis(200)
    );
    assert_eq!(
        compute_retry_delay(None, 3, 200, 30_000, None),
        Duration::from_millis(1600)
    );
    assert_eq!(
        compute_retry_delay(None, 15, 200, 5_000, None),
        Duration::from_millis(5_000)
    );
    assert_eq!(
        compute_retry_delay(Some("not-a-number"), 2, 100, 10_000, None),
        Duration::from_millis(400)
    );
}

proptest! {
    #[test]
    fn prop_percent_encode_decode_unicode_roundtrip(s in "[\\PC]{0,120}") {
        let encoded = percent_encode_segment(&s);
        prop_assert!(encoded.is_ascii());
        let decoded = percent_decode(&encoded).expect("valid decode");
        prop_assert_eq!(decoded, s);
    }

    #[test]
    fn prop_encode_graph_path_preserves_slashes(
        segs in proptest::collection::vec("[a-zA-Z0-9 _\\-é日🚀]{1,16}", 1..5)
    ) {
        let joined = segs.join("/");
        let encoded = encode_graph_path_segments(&joined);
        let decoded_segs: Vec<String> = encoded
            .split('/')
            .map(|p| percent_decode(p).expect("decode seg"))
            .collect();
        prop_assert_eq!(decoded_segs, segs);
    }

    #[test]
    fn prop_retry_delay_never_exceeds_cap(
        retry_after in proptest::option::of(0u64..120),
        attempt in 0u32..32,
        init_ms in 1u64..1000,
        max_ms in 1000u64..60_000,
        cap_ms in 1u64..500,
    ) {
        let header = retry_after.map(|s| s.to_string());
        let d = compute_retry_delay(header.as_deref(), attempt, init_ms, max_ms, Some(cap_ms));
        prop_assert!(d <= Duration::from_millis(cap_ms));
    }

    #[test]
    fn prop_sqlite_tracked_items_always_sorted_and_consistent(
        ops in proptest::collection::vec(
            (0u8..3, 0u8..12, "[a-z0-9]{1,8}", 0u64..1_000_000, 0u8..3),
            1..40
        )
    ) {
        let mut db = SyncDb::open_in_memory().expect("in-memory db");
        for (op_kind, id_idx, name, size, ph_idx) in ops {
            let item_id = format!("id-{id_idx}");
            let path = format!("dir/{name}_{id_idx}.txt");
            let ph = match ph_idx {
                0 => PlaceholderState::Hydrated,
                1 => PlaceholderState::Dehydrated,
                _ => PlaceholderState::Pinned,
            };
            match op_kind {
                0 => {
                    let item = TrackedItem {
                        item_id,
                        path,
                        parent_id: None,
                        etag: Some(format!("\"e-{size}\"")),
                        ctag: None,
                        quickxorhash: Some("qxh".into()),
                        size,
                        mtime_ns: Some(12345),
                        is_dir: false,
                        placeholder_state: ph,
                        local_inode: Some(size),
                        is_executable: false,
                        last_accessed_ns: Some(12345),
                    };
                    db.upsert_item(&item).expect("upsert");
                }
                1 => {
                    let _ = db.delete_item_by_id(&item_id).expect("delete");
                }
                _ => {
                    db.set_delta_link(Some(&format!("tok-{size}"))).expect("delta");
                }
            }
        }
        let items = db.list_items().expect("list");
        for win in items.windows(2) {
            prop_assert!(win[0].path < win[1].path);
        }
        let snap = db.to_tree_snapshot().expect("snapshot");
        prop_assert_eq!(snap.len(), items.len());
    }
}
