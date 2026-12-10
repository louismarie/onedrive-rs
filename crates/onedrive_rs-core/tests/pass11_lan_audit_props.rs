use onedrive_rs_core::{
    compute_compliance_entry_hash, export_compliance_audit, format_timestamp_rfc3339, hex_encode,
    parse_csv_rfc4180, parse_rfc3339_ns, parse_since_timestamp_ns, query_compliance_audit,
    quickxorhash_base64, record_compliance_event_at, record_compliance_event_redacted,
    record_compliance_events_batch, sanitize_csv_formula_cell, store_chunked_bytes,
    verify_audit_chain, verify_audit_chain_with_expected_head, AuditExportFormat, AuditQueryFilter,
    CasKey, ChainTamperKind, ComplianceAction, ComplianceAuditEntry, ComplianceEventInput,
    ContentAddressedStore, CoreError, FastCdcConfig, LanPeerClient, LanPeerEndpoint, LanPeerServer,
    LanPeerServerConfig, LanWorkspaceKey, PlaceholderState, SyncDb, TrackedItem,
    ALL_COMPLIANCE_ACTIONS, AUDIT_GENESIS_PREV_HASH, DB_SCHEMA_VERSION, REDACTED_MARKER,
};
use proptest::prelude::*;
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

fn unique_tmp_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let idx = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "onedrive-rs-pass11-core-{label}-{}-{idx}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create tmp dir");
    dir
}

fn pseudo_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = seed;
    for b in &mut out {
        s = s
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *b = (s >> 56) as u8;
    }
    out
}

#[test]
fn sqlite_v8_to_v9_non_destructive_migration_and_compliance_chain() {
    let dir = unique_tmp_dir("v8-to-v9");
    let db_path = dir.join(".onedrive-rs-state.db");

    {
        let mut db = SyncDb::open(&db_path).expect("open");
        db.upsert_item(&TrackedItem {
            item_id: "item-v8-1".into(),
            path: "finance/budget.xlsx".into(),
            parent_id: Some("root".into()),
            etag: Some("\"etag-v8\"".into()),
            ctag: None,
            quickxorhash: Some("qxh-v8".into()),
            size: 1024,
            mtime_ns: Some(2_000_000),
            is_dir: false,
            placeholder_state: PlaceholderState::Hydrated,
            local_inode: None,
            is_executable: false,
            last_accessed_ns: Some(2_000_000),
        })
        .expect("seed");
        db.set_meta("schema_version", Some("8")).expect("set v8");
    }

    let mut db = SyncDb::open(&db_path).expect("reopen v9");
    assert_eq!(
        db.get_meta("schema_version").expect("meta").as_deref(),
        Some(DB_SCHEMA_VERSION.to_string().as_str())
    );
    assert!(db
        .get_item_by_path("finance/budget.xlsx")
        .expect("item")
        .is_some());

    // Append every single one of the 10 compliance actions and verify chain!
    for (idx, &action) in ALL_COMPLIANCE_ACTIONS.iter().enumerate() {
        let entry = record_compliance_event_at(
            &mut db,
            Some("me"),
            1_700_000_000_000_000_000 + (idx as i64) * 1_000_000_000,
            "alice@example.com",
            action,
            &format!("docs/event-{idx}.txt"),
            &format!("hash-{idx}"),
            &format!("recorded {}", action.as_str()),
        )
        .expect("append");
        assert_eq!(entry.seq, (idx as u64) + 1);
    }

    let report = verify_audit_chain(&db).expect("verify");
    assert!(report.valid);
    assert_eq!(report.total_entries, 10);
    assert_eq!(report.verified_entries, 10);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lan_sync_live_full_delta_wrong_key_unauth_corrupt_chunk() {
    let dir_a = unique_tmp_dir("lan-a");
    let dir_b = unique_tmp_dir("lan-b");
    let db_b_path = dir_b.join(".onedrive-rs-state.db");
    let cas_a = Arc::new(ContentAddressedStore::open_standalone(&dir_a).expect("cas a"));
    let cas_b = ContentAddressedStore::open(dir_b.join("cas"), &db_b_path).expect("cas b");
    let mut db_b = SyncDb::open(&db_b_path).expect("db b");

    let v1 = pseudo_bytes(512 * 1024, 0x1111_2222);
    let mut v2 = vec![0xA5u8; 4096];
    v2.extend_from_slice(&v1);
    let cdc_cfg = FastCdcConfig::default();

    // Seed v1 locally on Peer B, v2 on Peer A.
    store_chunked_bytes(&cas_b, "me", "datasets/model.bin", &v1, &cdc_cfg).expect("store b v1");
    store_chunked_bytes(&cas_a, "me", "datasets/model.bin", &v2, &cdc_cfg).expect("store a v2");

    let psk = LanWorkspaceKey::from_passphrase("eng-team", "shared-office-key-99").expect("psk");
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "eng-team", psk.clone()),
        Arc::clone(&cas_a),
    )
    .expect("start srv");
    let addr = srv.addr().to_string();

    // 1. Wrong key strictly rejected!
    let bad = LanWorkspaceKey::from_passphrase("eng-team", "wrong-key").expect("bad");
    assert!(matches!(
        LanPeerClient::connect(LanPeerEndpoint::new(&addr, "eng-team", bad)),
        Err(CoreError::LanPeerAuth { .. })
    ));

    // 2. Unauthenticated raw TCP HAVE frame without handshake strictly rejected!
    {
        let mut raw = TcpStream::connect(&addr).expect("raw tcp");
        onedrive_rs_core::write_raw_odlp_frame(
            &mut raw,
            0x14,
            br#"{"sha256_list":["0000000000000000000000000000000000000000000000000000000000000000"]}"#,
        )
        .expect("write raw");
        let (kind, payload) = onedrive_rs_core::read_raw_odlp_frame(&mut raw).expect("read err");
        assert_eq!(kind, 0xFF);
        let msg = String::from_utf8_lossy(&payload);
        assert!(msg.contains("AUTH_REQUIRED"), "got {msg}");
    }

    // 3. Authenticated delta pull transfers ONLY modified chunks and achieves 100% WAN offload!
    let out_v2 = dir_b.join("model-v2.bin");
    let mut client =
        LanPeerClient::connect(LanPeerEndpoint::new(&addr, "eng-team", psk.clone())).expect("conn");
    let rep = client
        .pull_file(
            "me",
            "datasets/model.bin",
            &cas_b,
            Some(&out_v2),
            Some(&quickxorhash_base64(&v2)),
            Some(&mut db_b),
            Some("bob@example.com"),
        )
        .expect("delta pull");
    client.close();
    let stats = srv.shutdown();

    assert!(rep.complete);
    assert_eq!(rep.wan_bytes_needed, 0);
    assert!((rep.wan_offload_pct - 100.0).abs() < 1e-6);
    assert!(rep.local_reused_chunks >= 4);
    assert!(rep.lan_pulled_bytes < (v2.len() as u64) / 2);
    assert_eq!(fs::read(&out_v2).expect("read v2"), v2);
    assert!(stats.auth_rejected >= 1);
    assert!(stats.unauthenticated_rejected >= 1);

    // Compliance audit chain recorded `lan_peer_pull` and verifies cleanly!
    let entries = query_compliance_audit(
        &db_b,
        &AuditQueryFilter {
            actions: vec!["lan_peer_pull".into()],
            ..AuditQueryFilter::default()
        },
    )
    .expect("query");
    assert_eq!(entries.len(), 1);
    assert!(verify_audit_chain(&db_b).expect("verify").valid);

    // 4. Corrupt-chunk fault injection must be strictly rejected without polluting CAS!
    let dir_c = unique_tmp_dir("lan-c-corrupt");
    let cas_c = ContentAddressedStore::open_standalone(&dir_c).expect("cas c");
    let mut bad_srv_cfg = LanPeerServerConfig::new("127.0.0.1:0", "eng-team", psk.clone());
    bad_srv_cfg.corrupt_wire_chunk_index = Some(0);
    let bad_srv = LanPeerServer::start(bad_srv_cfg, Arc::clone(&cas_a)).expect("bad srv");
    let bad_addr = bad_srv.addr().to_string();

    let out_corrupt = dir_c.join("should-not-exist.bin");
    let mut c_client =
        LanPeerClient::connect(LanPeerEndpoint::new(&bad_addr, "eng-team", psk)).expect("conn c");
    let pull_err = c_client.pull_file(
        "me",
        "datasets/model.bin",
        &cas_c,
        Some(&out_corrupt),
        None,
        None,
        None,
    );
    c_client.close();
    bad_srv.shutdown();

    assert!(matches!(
        pull_err,
        Err(CoreError::LanPeerCorruptChunk { .. })
    ));
    assert!(!out_corrupt.exists());
    assert!(cas_c
        .verify_integrity()
        .expect("cas verify")
        .corrupted_blobs
        .is_empty());

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&dir_c);
}

#[test]
fn audit_chain_detects_modify_delete_reorder_and_tail_truncation() {
    let dir = unique_tmp_dir("audit-tamper");
    let db_path = dir.join("state.db");
    {
        let mut db = SyncDb::open(&db_path).expect("open");
        for i in 0..5 {
            record_compliance_event_at(
                &mut db,
                Some("me"),
                1_700_000_000_000_000_000 + i * 1_000_000_000,
                "auditor@example.com",
                ComplianceAction::Upload,
                &format!("legal/contract-{i}.pdf"),
                &format!("qxh-{i}"),
                "uploaded",
            )
            .expect("append");
        }
        assert!(verify_audit_chain(&db).expect("clean").valid);
    }

    // Clone DB helper to test each attack independently.
    let clone_db = |tag: &str| -> PathBuf {
        let p = dir.join(format!("tamper-{tag}.db"));
        fs::copy(&db_path, &p).expect("copy db");
        p
    };

    // 1. Modify payload field (`path`)
    {
        let p = clone_db("mod-path");
        let conn = rusqlite::Connection::open(&p).expect("raw");
        conn.execute(
            "UPDATE compliance_audit_chain SET path = 'forged.pdf' WHERE seq = 3",
            [],
        )
        .expect("update");
        drop(conn);
        let db = SyncDb::open(&p).expect("open");
        let rep = verify_audit_chain(&db).expect("verify");
        assert!(!rep.valid);
        assert!(rep
            .violations
            .iter()
            .any(|v| v.seq == 3 && v.kind == ChainTamperKind::EntryHashMismatch));
    }

    // 2. Delete middle row (`seq = 2`)
    {
        let p = clone_db("del-mid");
        let conn = rusqlite::Connection::open(&p).expect("raw");
        conn.execute("DELETE FROM compliance_audit_chain WHERE seq = 2", [])
            .expect("del");
        drop(conn);
        let db = SyncDb::open(&p).expect("open");
        let rep = verify_audit_chain(&db).expect("verify");
        assert!(!rep.valid);
        assert!(rep
            .violations
            .iter()
            .any(|v| v.kind == ChainTamperKind::SequenceGapOrReorder));
        assert!(rep
            .violations
            .iter()
            .any(|v| v.kind == ChainTamperKind::BrokenPrevHashLink));
    }

    // 3. Delete tail row (`seq = 5`) — caught by persisted anchor!
    {
        let p = clone_db("del-tail");
        let conn = rusqlite::Connection::open(&p).expect("raw");
        conn.execute("DELETE FROM compliance_audit_chain WHERE seq = 5", [])
            .expect("del tail");
        drop(conn);
        let db = SyncDb::open(&p).expect("open");
        let rep = verify_audit_chain(&db).expect("verify");
        assert!(!rep.valid);
        assert!(rep
            .violations
            .iter()
            .any(|v| v.kind == ChainTamperKind::TailTruncated));
    }

    // 4. Reorder/swap rows 2 and 3
    {
        let p = clone_db("swap");
        let conn = rusqlite::Connection::open(&p).expect("raw");
        conn.execute_batch(
            "UPDATE compliance_audit_chain SET seq = 999 WHERE seq = 2;
             UPDATE compliance_audit_chain SET seq = 2 WHERE seq = 3;
             UPDATE compliance_audit_chain SET seq = 3 WHERE seq = 999;",
        )
        .expect("swap");
        drop(conn);
        let db = SyncDb::open(&p).expect("open");
        let rep = verify_audit_chain(&db).expect("verify");
        assert!(!rep.valid);
        assert!(rep
            .violations
            .iter()
            .any(|v| v.kind == ChainTamperKind::EntryHashMismatch));
    }

    // 5. External pinned `--expected-head-hash` rejects mismatch
    {
        let db = SyncDb::open(&db_path).expect("open");
        let rep = verify_audit_chain_with_expected_head(&db, Some(AUDIT_GENESIS_PREV_HASH))
            .expect("verify");
        assert!(!rep.valid);
        assert!(rep
            .violations
            .iter()
            .any(|v| v.kind == ChainTamperKind::AnchorMismatch));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_secret_redaction_and_concurrent_wal_appends() {
    let dir = unique_tmp_dir("audit-conc-redact");
    let db_path = dir.join("state.db");
    {
        let mut db = SyncDb::open(&db_path).expect("init");
        let secret_psk = "TOP_SECRET_LAN_PSK_987654321";
        let e = record_compliance_event_redacted(
            &mut db,
            Some("me"),
            1_700_000_000_000_000_000,
            "Bearer eyJhbGciOiJIUzI1NiJ9.secret.token",
            ComplianceAction::LanPeerPull,
            "docs/file.bin",
            "qxh-1",
            &format!("pulled with psk={secret_psk}"),
            &[secret_psk],
        )
        .expect("append redacted");
        assert!(!e.actor.contains("eyJhbGci"));
        assert!(!e.detail.contains(secret_psk));
        assert!(e.detail.contains(REDACTED_MARKER));
    }

    // 4 concurrent writer threads appending 20 rows each = 80 more rows (81 total)!
    let mut handles = Vec::new();
    for tid in 0..4usize {
        let p = db_path.clone();
        handles.push(thread::spawn(move || {
            let mut db = SyncDb::open(&p).expect("open thread db");
            for i in 0..20usize {
                record_compliance_event_at(
                    &mut db,
                    Some("me"),
                    1_700_000_100_000_000_000 + ((tid * 100 + i) as i64) * 1_000,
                    &format!("worker-{tid}"),
                    ComplianceAction::Upload,
                    &format!("t{tid}/f{i}.txt"),
                    &format!("qxh-{tid}-{i}"),
                    "concurrent wal append",
                )
                .expect("append");
            }
        }));
    }
    for h in handles {
        h.join().expect("join");
    }

    let db = SyncDb::open(&db_path).expect("verify db");
    let rep = verify_audit_chain(&db).expect("verify");
    assert!(rep.valid, "violations={:?}", rep.violations);
    assert_eq!(rep.total_entries, 81);
    assert_eq!(rep.head_seq, 81);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lan_sync_oversized_frame_rejected_safely() {
    let dir = unique_tmp_dir("oversize");
    let cas = Arc::new(ContentAddressedStore::open_standalone(&dir).expect("cas"));
    let psk = LanWorkspaceKey::from_passphrase("ws", "key").expect("psk");
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "ws", psk.clone()),
        cas,
    )
    .expect("start");
    let addr = srv.addr().to_string();

    {
        let mut s = TcpStream::connect(&addr).expect("conn");
        // Send frame header claiming 512 MiB payload (> 16 MiB MAX_LAN_FRAME_BYTES).
        let fake_hdr: [u8; 5] = [0x20, 0x00, 0x00, 0x00, 0x01];
        let _ = s.write_all(&fake_hdr);
        let _ = s.flush();
    }

    // Server must still be alive and authenticate legitimate peers cleanly!
    let mut ok_client =
        LanPeerClient::connect(LanPeerEndpoint::new(&addr, "ws", psk)).expect("still alive");
    assert!(ok_client.list_manifests().expect("list").is_empty());
    ok_client.close();
    let stats = srv.shutdown();
    assert!(stats.protocol_errors >= 1);
    assert!(stats.auth_succeeded >= 1);

    let _ = fs::remove_dir_all(&dir);
}

proptest! {
    #[test]
    fn prop_compliance_hash_chain_deterministic_and_tamper_sensitive(
        events in prop::collection::vec(
            (
                0usize..10,
                "[a-zA-Z0-9_@.-]{1,24}",
                "[a-zA-Z0-9_./-]{1,32}",
                "[a-zA-Z0-9+/=_-]{0,28}",
                0i64..2_000_000_000_000_000_000i64,
            ),
            1..12
        )
    ) {
        let mut db = SyncDb::open_in_memory().expect("mem db");
        let batch: Vec<ComplianceEventInput> = events
            .iter()
            .map(|(act_idx, actor, path, hash, ts)| ComplianceEventInput {
                drive_id: Some("me".into()),
                timestamp_ns: *ts,
                actor: actor.clone(),
                action: ALL_COMPLIANCE_ACTIONS[*act_idx % ALL_COMPLIANCE_ACTIONS.len()],
                path: path.clone(),
                content_hash: hash.clone(),
                detail: String::new(),
            })
            .collect();
        let inserted = record_compliance_events_batch(&mut db, &batch).expect("batch");
        prop_assert_eq!(inserted.len(), batch.len());

        let rep = verify_audit_chain(&db).expect("verify");
        prop_assert!(rep.valid);
        prop_assert_eq!(rep.total_entries, batch.len());
        prop_assert_eq!(rep.verified_entries, batch.len());

        // Check formula determinism and field-mutation sensitivity on every inserted entry.
        for e in &inserted {
            let recomputed = compute_compliance_entry_hash(
                &e.prev_hash,
                e.seq,
                e.timestamp_ns,
                &e.actor,
                &e.action,
                &e.path,
                &e.content_hash,
            );
            prop_assert_eq!(&recomputed, &e.entry_hash);

            let tampered = compute_compliance_entry_hash(
                &e.prev_hash,
                e.seq,
                e.timestamp_ns,
                &e.actor,
                &e.action,
                &format!("{}x", e.path),
                &e.content_hash,
            );
            prop_assert_ne!(&tampered, &e.entry_hash);
        }

        // JSONL export round-trips every entry cleanly.
        let jsonl = export_compliance_audit(&inserted, AuditExportFormat::Jsonl).expect("jsonl");
        let parsed: Vec<ComplianceAuditEntry> = jsonl
            .lines()
            .map(|l| serde_json::from_str(l).expect("parse jsonl"))
            .collect();
        prop_assert_eq!(parsed, inserted);
    }

    #[test]
    fn prop_csv_formula_injection_strictly_neutralized_and_rfc4180_valid(
        prefix in prop::sample::select(vec!["", "=", "+", "-", "@", "\t=", "\r+", "  =", "|", "normal_"]),
        body in "[a-zA-Z0-9 ,\"'=+-@|/._]{0,40}"
    ) {
        let raw = format!("{prefix}{body}");
        let safe = sanitize_csv_formula_cell(&raw);
        let trimmed = safe.trim_start_matches([' ', '\t', '\r', '\n']);
        let unsafe_start = safe
            .chars()
            .next()
            .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r' | '|'))
            || trimmed
                .chars()
                .next()
                .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '|'));
        prop_assert!(!unsafe_start, "formula trigger leaked in '{safe}' from '{raw}'");

        let entry = ComplianceAuditEntry {
            seq: 1,
            drive_id: "me".into(),
            timestamp_ns: 1_700_000_000_000_000_000,
            timestamp_rfc3339: format_timestamp_rfc3339(1_700_000_000_000_000_000),
            actor: raw.clone(),
            action: "upload".into(),
            path: raw.clone(),
            content_hash: raw.clone(),
            detail: raw,
            prev_hash: AUDIT_GENESIS_PREV_HASH.into(),
            entry_hash: AUDIT_GENESIS_PREV_HASH.into(),
        };
        let csv = export_compliance_audit(&[entry], AuditExportFormat::Csv).expect("csv");
        let parsed = parse_csv_rfc4180(&csv).expect("rfc4180 parse");
        prop_assert_eq!(parsed.headers.len(), 11);
        prop_assert_eq!(parsed.rows.len(), 1);
        prop_assert_eq!(parsed.rows[0].len(), 11);
        for col in &parsed.rows[0][2..] {
            let t = col.trim_start_matches([' ', '\t', '\r', '\n']);
            let bad = col
                .chars()
                .next()
                .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r' | '|'))
                || t.chars()
                    .next()
                    .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '|'));
            prop_assert!(!bad, "CSV cell still starts with formula trigger: {col:?}");
        }
    }

    #[test]
    fn prop_rfc3339_roundtrip_and_since_relative_parsing(
        ts_secs in 0i64..4_102_444_800i64,
        subsec_ns in 0i64..1_000_000_000i64,
        rel_hours in 1i64..720i64
    ) {
        let ts_ns = ts_secs * 1_000_000_000 + subsec_ns;
        let formatted = format_timestamp_rfc3339(ts_ns);
        let parsed = parse_rfc3339_ns(&formatted).expect("parse rfc3339");
        prop_assert_eq!(parsed, ts_ns);

        let via_since = parse_since_timestamp_ns(&formatted, ts_ns).expect("since rfc3339");
        prop_assert_eq!(via_since, ts_ns);

        let now_ns = 1_800_000_000_000_000_000i64;
        let rel = parse_since_timestamp_ns(&format!("{rel_hours}h"), now_ns).expect("rel");
        prop_assert_eq!(rel, now_ns - rel_hours * 3_600 * 1_000_000_000);
    }

    #[test]
    fn prop_lan_psk_derivation_domain_isolation_and_zero_debug_leak(
        ws_a in "[a-z0-9_-]{1,16}",
        ws_b in "[a-z0-9_-]{1,16}",
        pass_a in "[a-zA-Z0-9!@#$%^&*]{6,24}",
        pass_b in "[a-zA-Z0-9!@#$%^&*]{6,24}",
        raw_bytes in prop::array::uniform32(any::<u8>()),
    ) {
        let k_a = LanWorkspaceKey::from_passphrase(&ws_a, &pass_a).expect("ka");
        let k_b = LanWorkspaceKey::from_passphrase(&ws_b, &pass_b).expect("kb");
        if ws_a == ws_b && pass_a == pass_b {
            prop_assert_eq!(&k_a, &k_b);
        } else {
            prop_assert_ne!(&k_a, &k_b);
        }

        let hex_spec = format!("hex:{}", hex_encode(&raw_bytes));
        let k_hex = LanWorkspaceKey::parse_spec(&ws_a, &hex_spec).expect("hex");
        prop_assert_eq!(&k_hex, &LanWorkspaceKey::from_raw(raw_bytes));

        let dbg_out = format!("{k_a:?} {k_hex:?}");
        prop_assert!(!dbg_out.contains(&pass_a));
        prop_assert!(!dbg_out.contains(&hex_encode(&raw_bytes)));
        prop_assert!(dbg_out.contains(REDACTED_MARKER));
    }

    #[test]
    fn prop_cas_dual_hash_key_detects_any_single_bit_flip(
        mut data in prop::collection::vec(any::<u8>(), 1..4096),
        flip_pos in any::<usize>(),
        bit_idx in 0u8..8u8,
    ) {
        let k_orig = CasKey::from_bytes(&data);
        let idx = flip_pos % data.len();
        data[idx] ^= 1u8 << bit_idx;
        let k_flipped = CasKey::from_bytes(&data);
        prop_assert_ne!(k_orig.sha256_hex, k_flipped.sha256_hex);
        prop_assert_ne!(k_orig.quickxorhash, k_flipped.quickxorhash);
    }
}
