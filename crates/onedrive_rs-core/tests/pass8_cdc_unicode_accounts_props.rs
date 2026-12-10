use onedrive_rs_core::{
    canonical_unicode_key, chunk_boundaries, detach_chunked_file, diff_manifests, is_nfc,
    load_chunked_manifest, plan_three_way_sync, quickxorhash_base64, reconstruct_bytes,
    reconstruct_to_file, store_chunked_bytes, store_chunked_file, to_nfc, to_nfd,
    unicode_canonical_eq, validate_paths, AccountConfig, AccountConflictPolicy, AccountType,
    AccountsConfig, ContentAddressedStore, FastCdcConfig, FastCdcStream, SyncAction, SyncConfig,
    SyncEntry, TreeSnapshot,
};
use proptest::prelude::*;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass8-prop-{label}-{}-{idx}",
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

fn deterministic_pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed ^ 0xA5A5_5A5A_1234_5678;
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let word = z ^ (z >> 31);
        for b in word.to_le_bytes() {
            if out.len() < len {
                out.push(b);
            }
        }
    }
    out
}

#[test]
fn fastcdc_prepend_4kib_on_10mib_exceeds_95pct_dedup_and_reconstructs_exact_qxh() {
    let guard = TempDirGuard::new("cdc-10mib");
    let cas = ContentAddressedStore::open_in_memory_index(guard.path().join("cas"))
        .expect("open in-memory CAS");
    let cfg = FastCdcConfig::default();

    let ten_mib = 10 * 1024 * 1024;
    let v1 = deterministic_pseudo_random_bytes(ten_mib, 0xCAFE_BABE_0001);
    let expected_v1_qxh = quickxorhash_base64(&v1);

    let r1 = store_chunked_bytes(&cas, "me", "vm/image.bin", &v1, &cfg).expect("store v1");
    assert_eq!(r1.manifest.file_quickxorhash, expected_v1_qxh);
    assert_eq!(r1.manifest.total_size, ten_mib as u64);

    // Prepend 4 KiB at byte offset 0 of the 10 MiB binary file.
    let prefix = deterministic_pseudo_random_bytes(4 * 1024, 0xDEAD_BEEF_9999);
    let mut v2 = Vec::with_capacity(prefix.len() + v1.len());
    v2.extend_from_slice(&prefix);
    v2.extend_from_slice(&v1);
    let expected_v2_qxh = quickxorhash_base64(&v2);

    let r2 = store_chunked_bytes(&cas, "me", "vm/image-v2.bin", &v2, &cfg).expect("store v2");
    assert_eq!(r2.manifest.file_quickxorhash, expected_v2_qxh);
    assert!(
        r2.chunk_reuse_pct > 95.0,
        "expected >95% chunk reuse after 4 KiB prepend on 10 MiB file, got {:.2}% ({}/{})",
        r2.chunk_reuse_pct,
        r2.deduplicated_chunks,
        r2.total_chunks
    );

    let delta = diff_manifests(&r1.manifest, &r2.manifest);
    assert!(delta.chunk_reuse_pct > 95.0);
    assert!(delta.byte_savings_pct > 95.0);

    // Lossless reconstruction matches byte-for-byte + exact QuickXorHash!
    let rec_v1 = reconstruct_bytes(&cas, &r1.manifest).expect("reconstruct v1");
    assert_eq!(rec_v1, v1);
    assert_eq!(quickxorhash_base64(&rec_v1), expected_v1_qxh);

    let rec_v2 = reconstruct_bytes(&cas, &r2.manifest).expect("reconstruct v2");
    assert_eq!(rec_v2, v2);
    assert_eq!(quickxorhash_base64(&rec_v2), expected_v2_qxh);

    // Detach one copy and verify GC keeps all chunks needed by surviving copy.
    detach_chunked_file(&cas, "me", "vm/image.bin").expect("detach v1");
    let gc = cas.gc().expect("gc");
    assert!(gc.blobs_removed >= 1);
    let m2 = load_chunked_manifest(&cas, "me", "vm/image-v2.bin")
        .expect("load manifest")
        .expect("manifest exists");
    assert_eq!(m2, r2.manifest);
}

#[test]
fn fastcdc_streaming_file_store_and_atomic_reconstruct() {
    let guard = TempDirGuard::new("cdc-stream-file");
    let cas = ContentAddressedStore::open_standalone(guard.path().join("cas")).expect("open CAS");
    let cfg = FastCdcConfig::default();

    let bytes = deterministic_pseudo_random_bytes(512 * 1024, 0x1234_ABCD);
    let src_file = guard.path().join("src.bin");
    let out_file = guard.path().join("restored.bin");
    fs::write(&src_file, &bytes).expect("write src");

    let rep = store_chunked_file(&cas, "sp-1", "vm/src.bin", &src_file, &cfg).expect("store");
    let written = reconstruct_to_file(&cas, &rep.manifest, &out_file).expect("reconstruct");
    assert_eq!(written, bytes.len() as u64);
    let restored = fs::read(&out_file).expect("read restored");
    assert_eq!(restored, bytes);
    assert_eq!(quickxorhash_base64(&restored), quickxorhash_base64(&bytes));
}

#[test]
fn unicode_nfc_nfd_latin_hangul_japanese_and_vietnamese_roundtrip() {
    let samples = [
        ("caf\u{00e9}.txt", "cafe\u{0301}.txt"),
        ("R\u{00e9}sum\u{00e9}.pdf", "Re\u{0301}sume\u{0301}.pdf"),
        ("\u{00c5}ngstr\u{00f6}m.csv", "A\u{030a}ngstro\u{0308}m.csv"),
        ("\u{1EC7}.txt", "e\u{0302}\u{0323}.txt"),
        ("\u{1EC7}.txt", "e\u{0323}\u{0302}.txt"),
        (
            "\u{D55C}\u{AE00}.docx",
            "\u{1112}\u{1161}\u{11AB}\u{1100}\u{1173}\u{11AF}.docx",
        ),
        (
            "\u{30D1}\u{30BD}\u{30B3}\u{30F3}.pdf",
            "\u{30CF}\u{309A}\u{30BD}\u{30B3}\u{30F3}.pdf",
        ),
    ];
    for (nfc, nfd) in samples {
        assert!(is_nfc(nfc), "expected '{nfc}' to be NFC");
        assert!(!is_nfc(nfd), "expected '{nfd}' to be NFD");
        assert_eq!(to_nfc(nfd), nfc);
        assert_eq!(to_nfc(nfc), nfc);
        assert!(unicode_canonical_eq(nfc, nfd));
        assert_eq!(canonical_unicode_key(nfc), canonical_unicode_key(nfd));
        assert_eq!(to_nfc(&to_nfd(nfc)), nfc);
    }

    // Policy detection catches both file and directory collisions while preserving ASCII case checks.
    let rep = validate_paths([
        "caf\u{00e9}.txt",
        "cafe\u{0301}.txt",
        "R\u{00e9}sum\u{00e9}/a.txt",
        "Re\u{0301}sume\u{0301}/b.txt",
        "Readme.md",
        "README.md",
    ]);
    assert!(!rep.is_clean());
    assert_eq!(rep.unicode_collisions.len(), 2);
    assert_eq!(rep.case_collisions.len(), 1);
}

#[test]
fn accounts_toml_roundtrip_and_isolation_rejections() {
    let mut cfg = AccountsConfig {
        max_concurrent_accounts: 3,
        default_host: "workstation".into(),
        accounts: vec![
            {
                let mut a = AccountConfig::new(
                    "personal",
                    AccountType::Personal,
                    "/tmp/od-acc-1",
                    "http://127.0.0.1:9001",
                );
                a.credentials_path = Some(PathBuf::from("/tmp/od-creds/personal.json"));
                a.conflict_policy = AccountConflictPolicy::KeepBoth;
                a.bandwidth_schedule = Some("mon-fri@09:00-18:00=512K/2M;default=unlimited".into());
                a.max_delete_percent = Some(20);
                a.token = Some("super-secret-inline-token-xyz".into());
                a
            },
            {
                let mut b = AccountConfig::new(
                    "work-sp",
                    AccountType::SharePoint,
                    "/tmp/od-acc-2",
                    "http://127.0.0.1:9002",
                );
                b.db_path = Some(PathBuf::from("/tmp/od-dbs/work-sp.db"));
                b.credentials_path = Some(PathBuf::from("/tmp/od-creds/work-sp.json"));
                b.site_id = Some("site-eng".into());
                b.drive_id = Some("drv-docs".into());
                b.conflict_policy = AccountConflictPolicy::KeepRemote;
                b.max_upload_bps = Some(1_048_576);
                b
            },
        ],
    };
    cfg.validate().expect("valid multi-account config");

    // Zero secret leakage in Debug and TOML output!
    let dbg_str = format!("{cfg:?}");
    assert!(!dbg_str.contains("super-secret-inline-token-xyz"));
    let toml_text = cfg.to_toml();
    assert!(!toml_text.contains("super-secret-inline-token-xyz"));

    let parsed = AccountsConfig::parse_toml(&toml_text).expect("parse roundtrip");
    parsed.validate().expect("validated parsed");
    // Compare ignoring inline token (intentionally not serialized).
    cfg.accounts[0].token = None;
    assert_eq!(parsed, cfg);

    // Reject nested local roots
    let mut nested = cfg.clone();
    nested.accounts[1].local_root = PathBuf::from("/tmp/od-acc-1/subdir");
    assert!(nested.validate().is_err());

    // Reject shared DB path
    let mut shared_db = cfg.clone();
    shared_db.accounts[1].db_path = Some(shared_db.accounts[0].effective_db_path());
    assert!(shared_db.validate().is_err());

    // Reject shared credentials path
    let mut shared_creds = cfg.clone();
    shared_creds.accounts[1].credentials_path = shared_creds.accounts[0].credentials_path.clone();
    assert!(shared_creds.validate().is_err());
}

proptest! {
    #[test]
    fn prop_fastcdc_bounds_streaming_equivalence_and_lossless_qxh(
        seed in any::<u64>(),
        len in 0usize..12000usize,
        min_size in 64usize..256usize,
        avg_mult in 2usize..5usize,
        max_mult in 2usize..5usize,
        nc_level in 0u32..=3u32,
    ) {
        let avg_size = min_size * avg_mult;
        let max_size = avg_size * max_mult;
        let cfg = FastCdcConfig::new(min_size, avg_size, max_size, nc_level).expect("valid cfg");
        let data = deterministic_pseudo_random_bytes(len, seed);

        let ranges = chunk_boundaries(&data, &cfg).expect("boundaries");
        let mut cursor = 0u64;
        for (idx, r) in ranges.iter().enumerate() {
            prop_assert_eq!(r.offset, cursor);
            prop_assert!(r.length >= 1);
            prop_assert!(r.length <= max_size);
            let is_last = idx + 1 == ranges.len();
            if !is_last {
                prop_assert!(r.length >= min_size);
            }
            cursor += r.length as u64;
        }
        prop_assert_eq!(cursor, len as u64);

        // Streaming chunker must emit byte-for-byte identical chunks.
        let mut stream = FastCdcStream::new(Cursor::new(&data), cfg).expect("stream");
        let mut streamed_ranges = Vec::new();
        let mut reconstructed = Vec::with_capacity(len);
        while let Some((off, chunk)) = stream.next_chunk().expect("next") {
            streamed_ranges.push((off, chunk.len()));
            reconstructed.extend_from_slice(&chunk);
        }
        let expected_ranges: Vec<(u64, usize)> = ranges.iter().map(|r| (r.offset, r.length)).collect();
        prop_assert_eq!(streamed_ranges, expected_ranges);
        prop_assert_eq!(reconstructed.as_slice(), data.as_slice());
        prop_assert_eq!(quickxorhash_base64(&reconstructed), quickxorhash_base64(&data));
    }

    #[test]
    fn prop_unicode_nfc_nfd_idempotent_and_pingpong_free(
        stem_idx in 0usize..12usize,
        ext_idx in 0usize..4usize,
        hash_seed in 0u64..1000u64,
    ) {
        let stems_nfc = [
            "caf\u{00e9}",
            "R\u{00e9}sum\u{00e9}",
            "na\u{00ef}ve",
            "\u{00fc}ber",
            "ma\u{00f1}ana",
            "\u{00c5}ngstr\u{00f6}m",
            "Vi\u{1EC7}t",
            "\u{010D}esk\u{00FD}",
            "\u{D55C}\u{AE00}",
            "\u{30D1}\u{30BD}\u{30B3}\u{30F3}",
            "\u{304C}\u{304E}\u{3050}",
            "\u{0439}\u{0451}",
        ];
        let exts = ["txt", "pdf", "docx", "md"];
        let nfc_name = format!("{}.{}", stems_nfc[stem_idx], exts[ext_idx]);
        let nfd_name = to_nfd(&nfc_name);

        // Idempotence & canonical equivalence
        prop_assert_eq!(to_nfc(&nfc_name), nfc_name.clone());
        prop_assert_eq!(to_nfc(&nfd_name), nfc_name.clone());
        prop_assert_eq!(to_nfd(&nfd_name), nfd_name.clone());
        prop_assert!(unicode_canonical_eq(&nfc_name, &nfd_name));
        prop_assert_eq!(canonical_unicode_key(&nfc_name), canonical_unicode_key(&nfd_name));

        // Zero ping-pong when macOS (NFD) and OneDrive/Windows (NFC) agree on content
        let h = format!("qxh-{hash_seed}");
        let mut base = TreeSnapshot::new();
        let mut local = TreeSnapshot::new();
        let mut remote = TreeSnapshot::new();
        base.insert(nfc_name.clone(), SyncEntry::file(&nfc_name, &h, 128));
        local.insert(nfd_name.clone(), SyncEntry::file(&nfd_name, &h, 128));
        remote.insert(nfc_name.clone(), SyncEntry::file(&nfc_name, &h, 128));

        let plan = plan_three_way_sync(&base, &local, &remote, &SyncConfig::default());
        prop_assert!(plan.actions.is_empty(), "expected 0 ping-pong actions, got {:?}", plan.actions);

        // When TWO distinct local files (NFC + NFD) coexist locally with distinct hashes, BOTH survive!
        let mut local_both = TreeSnapshot::new();
        local_both.insert(nfc_name.clone(), SyncEntry::file(&nfc_name, "h-nfc", 10));
        local_both.insert(nfd_name.clone(), SyncEntry::file(&nfd_name, "h-nfd", 20));
        let col_plan = plan_three_way_sync(
            &TreeSnapshot::new(),
            &local_both,
            &TreeSnapshot::new(),
            &SyncConfig::default(),
        );
        if nfc_name != nfd_name {
            let has_preserve = col_plan.actions.iter().any(|a| {
                matches!(a, SyncAction::ResolveUnicodeCollision { source_path, .. } if source_path == &nfd_name)
            });
            let has_winner_upload = col_plan.actions.iter().any(|a| {
                matches!(a, SyncAction::Upload { path, .. } if path == &nfc_name)
            });
            prop_assert!(has_preserve, "expected ResolveUnicodeCollision for {nfd_name}");
            prop_assert!(has_winner_upload, "expected Upload for winning {nfc_name}");
        }
    }

    #[test]
    fn prop_accounts_toml_roundtrip_deterministic(
        count in 1usize..=5usize,
        max_conc in 1usize..=8usize,
        policy_idx in 0usize..4usize,
    ) {
        let policies = [
            AccountConflictPolicy::Manual,
            AccountConflictPolicy::KeepBoth,
            AccountConflictPolicy::KeepLocal,
            AccountConflictPolicy::KeepRemote,
        ];
        let mut accounts = Vec::new();
        for i in 0..count {
            let mut acc = AccountConfig::new(
                format!("acct-{i}"),
                if i % 3 == 0 {
                    AccountType::Personal
                } else if i % 3 == 1 {
                    AccountType::Business
                } else {
                    AccountType::SharePoint
                },
                format!("/tmp/od-prop-root-{i}"),
                format!("http://127.0.0.1:{}", 18000 + i),
            );
            acc.db_path = Some(PathBuf::from(format!("/tmp/od-prop-db-{i}.db")));
            acc.credentials_path = Some(PathBuf::from(format!("/tmp/od-prop-cred-{i}.json")));
            acc.conflict_policy = policies[(policy_idx + i) % policies.len()];
            if acc.account_type == AccountType::SharePoint {
                acc.site_id = Some(format!("site-{i}"));
                acc.drive_id = Some(format!("drv-{i}"));
            }
            accounts.push(acc);
        }
        let cfg = AccountsConfig {
            max_concurrent_accounts: max_conc,
            default_host: "prop-host".into(),
            accounts,
        };
        prop_assert!(cfg.validate().is_ok());
        let toml = cfg.to_toml();
        let reparsed = AccountsConfig::parse_toml(&toml).expect("reparse");
        prop_assert_eq!(reparsed, cfg);
    }
}
