use onedrive_rs_core::{
    collect_metrics_snapshot, compute_dedup_ratio, is_odc1_ciphertext,
    is_url_safe_encrypted_segment, parse_prometheus_text, quickxorhash_base64,
    render_combined_prometheus_at, render_telemetry_prometheus, ContentAddressedStore, CoreError,
    CryptChunkMode, CryptMasterKey, MetricsRegistry, PersonalVaultOverlay,
    ScheduledBandwidthThrottler, SyncDb, ThrottleConfig, TrackedItem, VaultInitOptions, Weekday,
    DB_SCHEMA_VERSION, METRIC_BYTES_DOWNLOADED, METRIC_BYTES_UPLOADED,
    METRIC_CONFLICTS_AUTO_MERGED, METRIC_SHAREPOINT_RETENTION_BLOCKED, METRIC_SYNC_ERRORS,
    REDACTED_MARKER, VAULT_SESSION_KEY_FILENAME,
};
use proptest::prelude::*;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

fn unique_tmp_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let idx = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "onedrive-rs-pass10-core-{label}-{}-{idx}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create tmp dir");
    dir
}

#[test]
fn sqlite_v7_to_v8_non_destructive_migration_and_tables() {
    let dir = unique_tmp_dir("v7-to-v8");
    let db_path = dir.join(".onedrive-rs-state.db");

    {
        let mut db = SyncDb::open(&db_path).expect("open db");
        db.upsert_item(&TrackedItem {
            item_id: "item-v7-1".into(),
            path: "docs/legacy.md".into(),
            parent_id: Some("root".into()),
            etag: Some("\"etag-v7\"".into()),
            ctag: None,
            quickxorhash: Some("qxh-v7".into()),
            size: 128,
            mtime_ns: Some(1_000_000),
            is_dir: false,
            placeholder_state: onedrive_rs_core::PlaceholderState::Hydrated,
            local_inode: None,
            is_executable: false,
            last_accessed_ns: Some(1_000_000),
        })
        .expect("seed item");
        db.set_meta("schema_version", Some("7")).expect("set v7");
    }

    let mut db = SyncDb::open(&db_path).expect("reopen upgraded v8");
    assert_eq!(
        db.get_meta("schema_version").expect("meta").as_deref(),
        Some(DB_SCHEMA_VERSION.to_string().as_str())
    );
    assert_eq!(
        db.get_item_by_path("docs/legacy.md")
            .expect("item")
            .map(|t| t.item_id),
        Some("item-v7-1".to_string())
    );

    // Exercise all three new v8 tables cleanly.
    let ov = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            kdf_iterations: 64,
            auto_lock_secs: 300,
            ..VaultInitOptions::default()
        },
        "v8-passphrase",
        10_000_000_000,
    )
    .expect("init vault");
    assert!(!ov.is_locked());
    assert_eq!(db.list_all_vault_overlays().expect("list").len(), 1);

    let mut th = ScheduledBandwidthThrottler::load_persistent(&db, None).expect("load th");
    th.pause(
        Some(&mut db),
        Some("maintenance".into()),
        Some(120),
        10_000_000_000,
    )
    .expect("pause");
    assert!(db.get_throttle_state().expect("ts").expect("row").paused);

    assert_eq!(
        db.increment_metric_counter(METRIC_BYTES_UPLOADED, 4096)
            .expect("inc"),
        4096
    );
    assert_eq!(
        db.get_metric_counter_for_drive("me", METRIC_BYTES_UPLOADED)
            .expect("get"),
        4096
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn crypt_overlay_fastcdc_cas_dedup_zero_plaintext_and_tamper_rejection() {
    let dir = unique_tmp_dir("crypt-cas-dedup");
    let db_path = dir.join(".onedrive-rs-state.db");
    let cas_dir = dir.join("cas");
    let mut db = SyncDb::open(&db_path).expect("open db");
    let cas = ContentAddressedStore::open(&cas_dir, &db_path).expect("open cas");

    let mut overlay = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into(), "Private/Finance".into()],
            auto_lock_secs: 600,
            chunk_size: 16 * 1024,
            dedup_mode: true,
            kdf_iterations: 64,
            start_locked: false,
            salt_override: Some([0xAB; 32]),
            session_key_path: Some(dir.join(VAULT_SESSION_KEY_FILENAME)),
            ..VaultInitOptions::default()
        },
        "ultra-secret-vault-passphrase",
        1_000_000_000,
    )
    .expect("init");

    // Create a 512 KiB pseudo-random binary payload with recognizable marker text.
    let marker = b"CONFIDENTIAL_SALARY_LEDGER_2026_PLAINTEXT_SENTINEL";
    let mut payload_v1 = vec![0u8; 512 * 1024];
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for b in &mut payload_v1 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (state >> 56) as u8;
    }
    payload_v1[1000..1000 + marker.len()].copy_from_slice(marker);

    // Prepend 4 KiB onto v1 to produce v2.
    let mut payload_v2 = vec![0x5Au8; 4096];
    payload_v2.extend_from_slice(&payload_v1);

    let enc1 = overlay
        .encrypt_and_store_cas(
            &mut db,
            &cas,
            "Personal Vault/Q4 Ledger.bin",
            &payload_v1,
            2_000_000_000,
        )
        .expect("enc1");
    let enc2 = overlay
        .encrypt_and_store_cas(
            &mut db,
            &cas,
            "Personal Vault/Q4 Ledger v2.bin",
            &payload_v2,
            3_000_000_000,
        )
        .expect("enc2");

    // Zero plaintext content or filename leakage in ciphertext or remote path.
    assert!(!enc1.remote_enc_path.contains("Ledger"));
    assert!(!enc1.ciphertext.windows(marker.len()).any(|w| w == marker));
    assert!(!enc2.ciphertext.windows(marker.len()).any(|w| w == marker));
    assert!(is_odc1_ciphertext(&enc1.ciphertext));
    assert_eq!(enc1.cipher_qxh, quickxorhash_base64(&enc1.ciphertext));

    // FastCDC CAS dedup on ciphertext blobs achieves strong reuse across 4 KiB prepend!
    assert!(
        enc2.cdc_report.deduplicated_chunks > 0 && enc2.cdc_report.byte_reuse_pct >= 75.0,
        "expected >=75% encrypted byte reuse, got {:.2}% ({}/{})",
        enc2.cdc_report.byte_reuse_pct,
        enc2.cdc_report.deduplicated_chunks,
        enc2.cdc_report.total_chunks
    );

    // Reconstruct & decrypt with QuickXorHash verification.
    let dec1 = overlay
        .reconstruct_and_decrypt_cas(
            &mut db,
            &cas,
            &enc1.remote_enc_path,
            Some(&enc1.cipher_qxh),
            4_000_000_000,
        )
        .expect("dec1");
    assert_eq!(dec1.plain_rel_path, "Personal Vault/Q4 Ledger.bin");
    assert_eq!(dec1.plaintext, payload_v1);

    // Wrong QuickXorHash rejected immediately!
    let bad_qxh = overlay.reconstruct_and_decrypt_cas(
        &mut db,
        &cas,
        &enc1.remote_enc_path,
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        5_000_000_000,
    );
    assert!(matches!(bad_qxh, Err(CoreError::HashMismatch { .. })));

    // Verify zero secret leakage in Debug and SQLite audit log.
    let dbg_str = format!("{overlay:?}");
    assert!(!dbg_str.contains("ultra-secret-vault-passphrase"));
    assert!(dbg_str.contains(REDACTED_MARKER));
    for entry in db.list_audit_log(100).expect("audit") {
        assert!(!entry.detail.contains("ultra-secret-vault-passphrase"));
    }

    // Verify clean vault audit passes.
    let rep = overlay
        .verify_vault(&mut db, &dir, Some(&cas), 6_000_000_000)
        .expect("verify ok");
    assert!(rep.ok);
    assert!(rep.cas_blobs_checked >= 2);
    assert_eq!(rep.cas_blobs_valid, rep.cas_blobs_checked);

    // Lock vault -> session key wiped & decrypt strictly refused!
    let sp = dir.join(VAULT_SESSION_KEY_FILENAME);
    assert!(sp.is_file());
    overlay
        .lock(&mut db, "manual_test", 7_000_000_000)
        .expect("lock");
    assert!(!sp.exists());
    assert!(matches!(
        overlay.reconstruct_and_decrypt_cas(
            &mut db,
            &cas,
            &enc1.remote_enc_path,
            Some(&enc1.cipher_qxh),
            8_000_000_000,
        ),
        Err(CoreError::VaultLocked { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn personal_vault_autolock_restart_clock_rollback_and_session_perms() {
    let dir = unique_tmp_dir("vault-autolock");
    let db_path = dir.join(".onedrive-rs-state.db");
    let sp = dir.join(VAULT_SESSION_KEY_FILENAME);
    let mut db = SyncDb::open(&db_path).expect("open db");

    let t0 = 1_000_000_000_000i64;
    let mut ov = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            auto_lock_secs: 300,
            kdf_iterations: 64,
            start_locked: false,
            session_key_path: Some(sp.clone()),
            ..VaultInitOptions::default()
        },
        "my-secret-pass",
        t0,
    )
    .expect("init");

    // Clock rollback (now_ns < last_activity_ns) does not panic or spuriously lock.
    assert!(!ov
        .check_auto_lock(&mut db, t0 - 50_000_000_000)
        .expect("rb"));
    assert!(!ov.is_locked());

    // Activity at t0 + 200s extends sliding timeout to t0 + 500s.
    let _ = ov
        .encrypt_rel_path(&mut db, "Personal Vault/tax.pdf", t0 + 200_000_000_000)
        .expect("sliding active");
    assert!(!ov
        .check_auto_lock(&mut db, t0 + 499_000_000_000)
        .expect("still active"));

    // Reopen from SQLite at t0 + 500s -> auto-locks immediately across restart!
    let mut reopened =
        PersonalVaultOverlay::open(&mut db, None, t0 + 500_000_000_000).expect("reopen");
    assert!(reopened.is_locked());
    assert!(!sp.exists());
    assert_eq!(
        reopened
            .status_at(t0 + 500_000_000_000)
            .lock_reason
            .as_deref(),
        Some("inactivity_timeout")
    );

    // Wrong passphrase rejected and increments failed attempts.
    assert!(reopened
        .unlock(&mut db, "wrong-pass", t0 + 501_000_000_000)
        .is_err());
    assert_eq!(
        reopened
            .status_at(t0 + 501_000_000_000)
            .failed_unlock_attempts,
        1
    );
    assert!(reopened.is_locked());

    // Correct passphrase unlocks and resets attempts + writes 0600 session file.
    let unlocked = reopened
        .unlock(&mut db, "my-secret-pass", t0 + 502_000_000_000)
        .expect("unlock");
    assert!(!unlocked.is_locked);
    assert_eq!(unlocked.failed_unlock_attempts, 0);
    assert!(sp.is_file());

    // Insecure 0644 permissions on session file are rejected on reopen and lock the vault.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sp, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let insecure = PersonalVaultOverlay::open(&mut db, None, t0 + 503_000_000_000);
        assert!(insecure.is_err());
        assert!(!sp.exists());
        let now_locked =
            PersonalVaultOverlay::open(&mut db, None, t0 + 504_000_000_000).expect("reopen locked");
        assert!(now_locked.is_locked());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prometheus_combined_snapshot_reflects_all_pass10_metrics() {
    let dir = unique_tmp_dir("prom-combined");
    let db_path = dir.join(".onedrive-rs-state.db");
    let cas_dir = dir.join("cas");
    let mut db = SyncDb::open(&db_path).expect("open db");
    let cas = ContentAddressedStore::open(&cas_dir, &db_path).expect("cas");

    // Store 3 identical 10 KiB refs -> physical = 10 KiB, logical = 30 KiB, ratio = 2/3.
    let blob = vec![0x77u8; 10_000];
    cas.put_and_attach("me", "a.bin", &blob).expect("put a");
    cas.put_and_attach("me", "b.bin", &blob).expect("put b");
    cas.put_and_attach("me", "c.bin", &blob).expect("put c");

    db.increment_metric_counter(METRIC_BYTES_UPLOADED, 8192)
        .expect("up");
    db.increment_metric_counter(METRIC_BYTES_DOWNLOADED, 4096)
        .expect("down");
    db.increment_metric_counter(METRIC_CONFLICTS_AUTO_MERGED, 5)
        .expect("merged");
    db.increment_metric_counter(METRIC_SHAREPOINT_RETENTION_BLOCKED, 3)
        .expect("ret");
    db.increment_metric_counter(METRIC_SYNC_ERRORS, 2)
        .expect("err");

    let snap = collect_metrics_snapshot(&db, Some(&cas_dir), 1_000_000_000, 1).expect("snap");
    assert!((snap.cas.dedup_ratio - (2.0 / 3.0)).abs() < 1e-6);

    let text = render_combined_prometheus_at(&db, Some(&cas_dir), 1_000_000_000, 1).expect("prom");
    let doc = parse_prometheus_text(&text).expect("strict prom grammar");
    assert_eq!(
        doc.get_for_drive("onedrive_sync_bytes_uploaded_total", "me"),
        Some(8192.0)
    );
    assert_eq!(
        doc.get_for_drive("onedrive_sync_conflicts_auto_merged_total", "me"),
        Some(5.0)
    );
    assert_eq!(
        doc.get_for_drive("onedrive_sharepoint_retention_blocked_total", "me"),
        Some(3.0)
    );
    assert!(
        (doc.get_unlabeled("onedrive_cas_dedup_ratio")
            .expect("ratio")
            - (2.0 / 3.0))
            .abs()
            < 1e-5
    );
    assert_eq!(
        doc.get_for_drive("onedrive_sync_errors_total", "me"),
        Some(2.0)
    );

    let _ = fs::remove_dir_all(&dir);
}

proptest! {
    #[test]
    fn prop_crypt_segment_urlsafe_deterministic_and_tamper_reject(
        master in any::<[u8; 32]>(),
        salt in any::<[u8; 32]>(),
        seg in "[A-Za-z0-9 _().-]{1,48}",
        flip_idx in 0usize..64,
    ) {
        let key = CryptMasterKey::from_raw_master(master, salt);
        let mut alt_master = master;
        alt_master[0] ^= 0x01;
        let wrong_key = CryptMasterKey::from_raw_master(alt_master, salt);

        if seg == "." || seg == ".." {
            prop_assert!(key.encrypt_segment(&seg).is_err());
            return Ok(());
        }

        let enc1 = key.encrypt_segment(&seg).expect("enc1");
        let enc2 = key.encrypt_segment(&seg).expect("enc2");
        prop_assert_eq!(&enc1, &enc2);
        prop_assert!(is_url_safe_encrypted_segment(&enc1));
        prop_assert_eq!(key.decrypt_segment(&enc1).expect("dec"), seg);
        prop_assert!(wrong_key.decrypt_segment(&enc1).is_err());

        // Flip a character inside the encoded base32 body -> strictly rejected.
        let mut bytes = enc1.into_bytes();
        let body_len = bytes.len() - 5;
        let pos = 5 + (flip_idx % body_len);
        bytes[pos] = if bytes[pos] == b'a' { b'b' } else { b'a' };
        let tampered = String::from_utf8(bytes).expect("utf8");
        prop_assert!(key.decrypt_segment(&tampered).is_err());
    }

    #[test]
    fn prop_crypt_stream_roundtrip_tamper_truncation_pathswap(
        master in any::<[u8; 32]>(),
        salt in any::<[u8; 32]>(),
        file_salt in any::<[u8; 12]>(),
        payload in prop::collection::vec(any::<u8>(), 0..4096),
        use_cdc in any::<bool>(),
        chunk_sz in prop::sample::select(vec![256u32, 512u32, 1024u32]),
        flip_pos in any::<usize>(),
        flip_bit in 0u8..8,
        trunc_drop in 1usize..64,
    ) {
        let key = CryptMasterKey::from_raw_master(master, salt);
        let mut alt_master = master;
        alt_master[31] ^= 0x80;
        let wrong_key = CryptMasterKey::from_raw_master(alt_master, salt);

        let mode = if use_cdc {
            CryptChunkMode::FastCdcDedup
        } else {
            CryptChunkMode::Fixed
        };
        let remote = "Personal Vault/odc1_target";
        let ct = key
            .encrypt_bytes_with_salt(&payload, remote, mode, chunk_sz, file_salt)
            .expect("encrypt");
        prop_assert!(is_odc1_ciphertext(&ct));

        // Exact round-trip
        let pt = key.decrypt_bytes(&ct, remote).expect("decrypt");
        prop_assert_eq!(&pt, &payload);

        // Wrong key rejected
        prop_assert!(wrong_key.decrypt_bytes(&ct, remote).is_err());

        // Path-swapping rejected
        prop_assert!(key.decrypt_bytes(&ct, "Personal Vault/odc1_swapped").is_err());

        // Single-bit flip at ANY offset rejected
        let mut bad = ct.clone();
        let idx = flip_pos % bad.len();
        bad[idx] ^= 1u8 << flip_bit;
        prop_assert!(key.decrypt_bytes(&bad, remote).is_err());

        // Truncation rejected
        let cut = ct.len().saturating_sub(trunc_drop.min(ct.len()));
        prop_assert!(key.decrypt_bytes(&ct[..cut], remote).is_err());

        // Trailing garbage append rejected
        let mut ext = ct.clone();
        ext.push(0x00);
        prop_assert!(key.decrypt_bytes(&ext, remote).is_err());
    }

    #[test]
    fn prop_crypt_wrong_passphrase_always_rejected(
        pass1 in "[ -~]{1,32}",
        pass2 in "[ -~]{1,32}",
        salt in any::<[u8; 32]>(),
    ) {
        prop_assume!(pass1 != pass2);
        let k1 = CryptMasterKey::derive_from_passphrase(&pass1, salt, 4).expect("k1");
        let k2 = CryptMasterKey::derive_from_passphrase(&pass2, salt, 4).expect("k2");
        prop_assert!(k1.verify_key_check_mac_hex(&k1.key_check_mac_hex()));
        prop_assert!(!k2.verify_key_check_mac_hex(&k1.key_check_mac_hex()));
    }

    #[test]
    fn prop_personal_vault_autolock_state_machine(
        auto_lock_secs in 10u64..600,
        steps in prop::collection::vec((0u8..5, 0u64..400), 1..25),
    ) {
        let mut db = SyncDb::open_in_memory().expect("mem db");
        let mut now_secs = 1_000u64;
        let mut ov = PersonalVaultOverlay::init(
            &mut db,
            VaultInitOptions {
                folders: vec!["Personal Vault".into()],
                auto_lock_secs,
                kdf_iterations: 4,
                start_locked: true,
                salt_override: Some([0x11; 32]),
                ..VaultInitOptions::default()
            },
            "prop-secret",
            (now_secs as i64) * 1_000_000_000,
        )
        .expect("init");

        // Reference state machine
        let mut ref_locked = true;
        let mut ref_last_activity = now_secs;

        for (op, dt) in steps {
            now_secs = now_secs.saturating_add(dt);
            let now_ns = (now_secs as i64) * 1_000_000_000;
            if !ref_locked && now_secs.saturating_sub(ref_last_activity) >= auto_lock_secs {
                ref_locked = true;
            }
            match op {
                0 => {
                    // Attempt authorized path encrypt
                    let res = ov.encrypt_rel_path(&mut db, "Personal Vault/a.txt", now_ns);
                    if ref_locked {
                        let is_vault_locked = matches!(res, Err(CoreError::VaultLocked { .. }));
                        prop_assert!(is_vault_locked);
                    } else {
                        prop_assert!(res.is_ok());
                        ref_last_activity = now_secs;
                    }
                }
                1 => {
                    // Explicit lock
                    ov.lock(&mut db, "manual", now_ns).expect("lock");
                    ref_locked = true;
                }
                2 => {
                    // Unlock with valid passphrase
                    ov.unlock(&mut db, "prop-secret", now_ns).expect("unlock");
                    ref_locked = false;
                    ref_last_activity = now_secs;
                }
                3 => {
                    // Unlock with wrong passphrase -> never changes unlocked/locked security posture when locked
                    let res = ov.unlock(&mut db, "wrong-secret", now_ns);
                    prop_assert!(res.is_err());
                }
                _ => {
                    // Auto-lock check
                    let _ = ov.check_auto_lock(&mut db, now_ns).expect("check");
                    prop_assert_eq!(ov.is_locked(), ref_locked);
                }
            }
        }
    }

    #[test]
    fn prop_scheduled_throttler_windows_and_pause_invariants(
        day_start in 0u16..1439,
        day_end in 1u16..=1440,
        day_bps in 1024u64..10_000_000,
        off_bps in 0u64..10_000_000,
        burst_ms in 100u64..5000,
        bytes in 1u64..500_000,
        pause_secs in 1u64..3600,
    ) {
        prop_assume!(day_start != day_end);
        let cfg = ThrottleConfig::daytime_offpeak(
            BTreeSet::from([Weekday::Mon, Weekday::Tue, Weekday::Wed, Weekday::Thu, Weekday::Fri]),
            day_start,
            day_end,
            Some(day_bps),
            Some(day_bps),
            (off_bps > 0).then_some(off_bps),
            (off_bps > 0).then_some(off_bps),
        )
        .expect("cfg")
        .with_burst_ms(burst_ms)
        .expect("burst");

        let mut th = ScheduledBandwidthThrottler::new("me", cfg).expect("th");
        // Verify timed pause refuses before expiry and auto-resumes at expiry.
        let t0 = 100_000_000_000i64;
        th.pause(None, Some("prop".into()), Some(pause_secs), t0).expect("pause");
        let mid_ns = t0 + ((pause_secs - 1) as i64) * 1_000_000_000;
        let monday_noon_unix = 4 * 86_400 + 12 * 3600;
        let paused_res = th.consume_upload_at(None, bytes, 0, mid_ns, monday_noon_unix);
        let is_paused_err = matches!(paused_res, Err(CoreError::SyncPaused { .. }));
        prop_assert!(is_paused_err);
        let end_ns = t0 + (pause_secs as i64) * 1_000_000_000;
        let out = th
            .consume_upload_at(None, bytes, 0, end_ns, monday_noon_unix)
            .expect("resumed");
        prop_assert!(!th.pause_status().paused);
        if out.applied_rate_bps.is_none() {
            prop_assert_eq!(out.wait, Duration::ZERO);
        }
    }

    #[test]
    fn prop_prometheus_metrics_strict_grammar_and_accuracy(
        drive_id in "[a-zA-Z0-9_-]{1,24}",
        up in 0u64..10_000_000_000,
        down in 0u64..10_000_000_000,
        merged in 0u64..100_000,
        ret in 0u64..100_000,
        errs in 0u64..100_000,
        logical in 0u64..10_000_000,
        physical in 0u64..10_000_000,
        paused in any::<bool>(),
        locked in any::<bool>(),
    ) {
        let reg = MetricsRegistry::new();
        reg.add_bytes_uploaded(up);
        reg.add_bytes_downloaded(down);
        reg.inc_conflicts_auto_merged(merged);
        reg.inc_sharepoint_retention_blocked(ret);
        reg.inc_sync_errors(errs);
        reg.set_cas_bytes(logical, physical);
        reg.set_throttle_state(paused, 524_288, 2_097_152);
        reg.set_vault_state(true, locked);

        let snap = reg.snapshot(&drive_id);
        let text1 = render_telemetry_prometheus(&snap);
        let text2 = render_telemetry_prometheus(&snap);
        prop_assert_eq!(&text1, &text2);

        let parsed = parse_prometheus_text(&text1).expect("strict prom 0.0.4");
        prop_assert_eq!(
            parsed.get_for_drive("onedrive_sync_bytes_uploaded_total", &drive_id),
            Some(up as f64)
        );
        prop_assert_eq!(
            parsed.get_for_drive("onedrive_sync_conflicts_auto_merged_total", &drive_id),
            Some(merged as f64)
        );
        prop_assert_eq!(
            parsed.get_for_drive("onedrive_sharepoint_retention_blocked_total", &drive_id),
            Some(ret as f64)
        );
        prop_assert_eq!(
            parsed.get_for_drive("onedrive_sync_errors_total", &drive_id),
            Some(errs as f64)
        );
        let expected_ratio = compute_dedup_ratio(logical, physical);
        prop_assert!((0.0..=1.0).contains(&expected_ratio));
        let got_ratio = parsed.get_unlabeled("onedrive_cas_dedup_ratio").expect("ratio");
        prop_assert!((got_ratio - expected_ratio).abs() < 1e-5);
        prop_assert_eq!(
            parsed.get_for_drive("onedrive_throttle_paused", &drive_id),
            Some(if paused { 1.0 } else { 0.0 })
        );
        prop_assert_eq!(
            parsed.get_for_drive("onedrive_vault_locked", &drive_id),
            Some(if locked { 1.0 } else { 0.0 })
        );
    }
}
