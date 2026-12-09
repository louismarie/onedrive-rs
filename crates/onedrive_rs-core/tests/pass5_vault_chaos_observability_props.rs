use onedrive_rs_core::{
    aes256_gcm_decrypt, aes256_gcm_encrypt, collect_status_report, redact_secrets,
    render_prometheus_metrics, run_doctor, validate_segment, ConflictRecord, PendingDownload,
    PlaceholderState, SyncDb, TrackedItem, VaultKey, VaultKeyRing, DB_SCHEMA_VERSION,
    REDACTED_MARKER, VAULT_HEADER_LEN,
};
use proptest::prelude::*;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempGuard(PathBuf);

impl TempGuard {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let id = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass5-core-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

proptest! {
    #[test]
    fn prop_aes256_gcm_roundtrip_and_single_bit_tamper_rejected(
        key in prop::array::uniform32(any::<u8>()),
        nonce in prop::array::uniform12(any::<u8>()),
        aad in prop::collection::vec(any::<u8>(), 0..96),
        plaintext in prop::collection::vec(any::<u8>(), 0..256),
        flip_pos in any::<usize>(),
        flip_bit in 0u8..8u8,
    ) {
        let (ct, tag) = aes256_gcm_encrypt(&key, &nonce, &aad, &plaintext);
        prop_assert_eq!(ct.len(), plaintext.len());
        let dec = aes256_gcm_decrypt(&key, &nonce, &aad, &ct, &tag).expect("valid decrypt");
        prop_assert_eq!(dec, plaintext);

        // Flip any bit in tag -> always rejected
        let mut bad_tag = tag;
        bad_tag[flip_pos % 16] ^= 1u8 << flip_bit;
        prop_assert!(aes256_gcm_decrypt(&key, &nonce, &aad, &ct, &bad_tag).is_err());

        // Flip any bit in ciphertext (if non-empty) -> always rejected
        if !ct.is_empty() {
            let mut bad_ct = ct.clone();
            let idx = flip_pos % bad_ct.len();
            bad_ct[idx] ^= 1u8 << flip_bit;
            prop_assert!(aes256_gcm_decrypt(&key, &nonce, &aad, &bad_ct, &tag).is_err());
        }

        // Flip any bit in AAD (if non-empty) -> always rejected
        if !aad.is_empty() {
            let mut bad_aad = aad.clone();
            let idx = flip_pos % bad_aad.len();
            bad_aad[idx] ^= 1u8 << flip_bit;
            prop_assert!(aes256_gcm_decrypt(&key, &nonce, &bad_aad, &ct, &tag).is_err());
        }
    }

    #[test]
    fn prop_vault_chunked_streaming_roundtrip_and_tamper(
        master in prop::array::uniform32(any::<u8>()),
        nonce_prefix in prop::array::uniform8(any::<u8>()),
        chunk_size in 64u32..512u32,
        plaintext in prop::collection::vec(any::<u8>(), 0..1600),
        flip_idx in any::<usize>(),
    ) {
        let key = VaultKey::from_bytes(master);
        let ring = VaultKeyRing::new(key.clone(), Some("Vault".into()));
        let remote_path = "Vault/odv1_test_object";

        let ct = key
            .encrypt_bytes_with_params(&plaintext, remote_path, chunk_size, nonce_prefix)
            .expect("encrypt");
        let dec = ring.decrypt_bytes(&ct, remote_path).expect("decrypt");
        prop_assert_eq!(dec, plaintext);

        // Any single flipped byte anywhere in header, chunk length, payload, or tag MUST fail!
        let mut tampered = ct.clone();
        let pos = flip_idx % tampered.len();
        tampered[pos] ^= 0x01;
        prop_assert!(ring.decrypt_bytes(&tampered, remote_path).is_err());

        // Path swap MUST fail!
        prop_assert!(ring.decrypt_bytes(&ct, "Vault/odv1_swapped").is_err());

        // Truncating any non-zero tail MUST fail!
        if ct.len() > VAULT_HEADER_LEN {
            let cut = ct.len() - 1;
            prop_assert!(ring.decrypt_bytes(&ct[..cut], remote_path).is_err());
        }
    }

    #[test]
    fn prop_vault_hmac_filename_deterministic_valid_onedrive_segment(
        master in prop::array::uniform32(any::<u8>()),
        seg in "[A-Za-z0-9._ -]{1,40}",
    ) {
        prop_assume!(seg != "." && seg != "..");
        let key = VaultKey::from_bytes(master);
        let ring = VaultKeyRing::new(key.clone(), Some("Vault".into()));
        let enc1 = key.encrypt_segment(&seg).expect("enc1");
        let enc2 = key.encrypt_segment(&seg).expect("enc2");
        prop_assert_eq!(&enc1, &enc2);
        prop_assert!(enc1.starts_with("odv1_"));
        // Encoded segment must NEVER violate OneDrive filename rules
        prop_assert!(validate_segment(&enc1).is_empty());
        // Case-insensitive round-trip must recover exact original segment
        prop_assert_eq!(ring.decrypt_rel_path(&format!("Vault/{enc1}")).expect("dec"), format!("Vault/{seg}"));
        prop_assert_eq!(
            ring.decrypt_rel_path(&format!("Vault/{}", enc1.to_ascii_uppercase())).expect("dec upper"),
            format!("Vault/{seg}")
        );
    }

    #[test]
    fn prop_zero_vault_key_leak_in_debug_and_redaction(
        master in prop::array::uniform32(any::<u8>()),
        raw_secret in "[A-Za-z0-9_-]{12,48}",
    ) {
        let key = VaultKey::from_bytes(master);
        let ring = VaultKeyRing::new(key.clone(), Some("Vault".into()));
        let dbg = format!("{key:?} {ring:?}");
        prop_assert!(!dbg.contains(&raw_secret));
        prop_assert!(dbg.contains(REDACTED_MARKER));

        let msg = format!(
            "cmd=--vault-key {raw_secret} json={{\"vault_key\":\"{raw_secret}\"}} kv=vault_key={raw_secret}"
        );
        let redacted = redact_secrets(&msg);
        prop_assert!(!redacted.contains(&raw_secret));
        prop_assert!(redacted.contains(REDACTED_MARKER));
    }
}

#[test]
fn sqlite_v4_conflict_and_status_metrics_and_doctor_orphan_cleanup() {
    let g = TempGuard::new("obs-doctor");
    let db_path = g.0.join(".onedrive-rs-state.db");
    let mut db = SyncDb::open(&db_path).expect("open db");

    assert_eq!(
        db.get_meta("schema_version").expect("meta").as_deref(),
        Some(DB_SCHEMA_VERSION.to_string().as_str())
    );

    db.upsert_item(&TrackedItem {
        item_id: "id-1".into(),
        path: "docs/report.txt".into(),
        parent_id: None,
        etag: Some("\"e1\"".into()),
        ctag: Some("\"c1\"".into()),
        quickxorhash: Some("qxh1".into()),
        size: 1024,
        mtime_ns: Some(100),
        is_dir: false,
        placeholder_state: PlaceholderState::Hydrated,
        local_inode: None,
        is_executable: false,
        last_accessed_ns: Some(100),
    })
    .expect("upsert 1");
    db.upsert_item(&TrackedItem {
        item_id: "id-2".into(),
        path: "archive/big.bin".into(),
        parent_id: None,
        etag: Some("\"e2\"".into()),
        ctag: Some("\"c2\"".into()),
        quickxorhash: Some("qxh2".into()),
        size: 8192,
        mtime_ns: Some(200),
        is_dir: false,
        placeholder_state: PlaceholderState::CLOUD_ONLY,
        local_inode: None,
        is_executable: false,
        last_accessed_ns: Some(200),
    })
    .expect("upsert 2");
    db.set_delta_link(Some("delta-v4")).expect("delta");

    db.upsert_conflict(&ConflictRecord {
        drive_id: "me".into(),
        original_path: "docs/report.txt".into(),
        conflict_copy_path: "docs/report-laptop-conflict.txt".into(),
        kind: "edit_edit".into(),
        local_hash: Some("qxh-local".into()),
        remote_hash: Some("qxh-remote".into()),
        detected_at_ns: 123456,
        resolved_at_ns: None,
        resolution: None,
    })
    .expect("conflict");

    // Active `.part` file tracked in pending_downloads MUST be preserved by doctor,
    // while orphan `.part` and `.onedrive-rs-tmp-*` MUST be cleaned up!
    let active_part = g.0.join("active.bin.onedrive-rs.part");
    let orphan_part = g.0.join("stale_download.part");
    let orphan_tmp = g.0.join(".onedrive-rs-tmp-aborted");
    fs::write(&active_part, b"partial").expect("write active");
    fs::write(&orphan_part, b"orphan").expect("write orphan");
    fs::write(&orphan_tmp, b"tmp").expect("write tmp");
    fs::write(g.0.join("docs_ok.txt"), b"ok").expect("write ok");

    db.upsert_pending_download(&PendingDownload {
        local_path: "active.bin".into(),
        item_id: "id-active".into(),
        etag: Some("\"e-act\"".into()),
        total_size: Some(4096),
        bytes_downloaded: 7,
        expected_quickxorhash: None,
        part_path: active_part.display().to_string(),
        updated_at_ns: 100,
    })
    .expect("pending dl");

    let status = collect_status_report(&db).expect("status");
    assert_eq!(status.total_active_conflicts, 1);
    assert!(!status.healthy);
    assert_eq!(status.drives[0].hydrated_bytes, 1024);
    assert_eq!(status.drives[0].cloud_only_bytes, 8192);
    assert!(status.drives[0].last_delta_timestamp_ns.is_some());

    let prom = render_prometheus_metrics(&status);
    assert!(prom.contains("onedrive_rs_hydrated_bytes{drive_id=\"me\"} 1024"));
    assert!(prom.contains("onedrive_rs_cloud_only_bytes{drive_id=\"me\"} 8192"));
    assert!(prom.contains("onedrive_rs_active_conflicts{drive_id=\"me\"} 1"));

    let doc = run_doctor(&mut db, &g.0, true).expect("doctor");
    assert!(doc.sqlite_integrity_ok);
    assert_eq!(doc.orphan_part_files_removed.len(), 2);
    assert!(active_part.is_file(), "active .part must be preserved");
    assert!(!orphan_part.exists(), "orphan .part must be removed");
    assert!(!orphan_tmp.exists(), "orphan tmp must be removed");
}
