use onedrive_rs_core::{
    collect_metrics_snapshot, compute_burst_bytes, compute_dedup_ratio, current_time_ns,
    is_odc1_ciphertext, is_url_safe_encrypted_segment, load_chunked_manifest,
    parse_prometheus_text, quickxorhash_base64, render_combined_prometheus_at, store_chunked_bytes,
    BandwidthSchedule, ContentAddressedStore, CoreError, CryptChunkMode, CryptMasterKey,
    DiskSyncClient, DiskSyncConfig, DriveTarget, FastCdcConfig, MetricsHttpServer,
    PersonalVaultOverlay, PlaceholderState, ScheduledBandwidthThrottler, SyncDb, SyncRunOptions,
    ThrottleConfig, TrackedItem, VaultInitOptions, Weekday, CRYPT_HEADER_LEN, CRYPT_TRAILER_LEN,
    DB_SCHEMA_VERSION, METRIC_BYTES_UPLOADED, REDACTED_MARKER, UPLOAD_CHUNK_ALIGNMENT,
    VAULT_SESSION_KEY_FILENAME,
};
use onedrive_rs_parity::LiveMockGraphServer;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass10-parity-{label}-{}-{idx}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p)?;
        Ok(Self(p))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_disk_file(root: &Path, rel: &str, bytes: &[u8]) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, bytes)
}

fn fast_config(root: PathBuf, host: &str, base_url: &str) -> DiskSyncConfig {
    let mut cfg = DiskSyncConfig::new(root, host, base_url);
    cfg.graph_config.initial_backoff_ms = 2;
    cfg.graph_config.max_backoff_ms = 15;
    cfg.graph_config.retry_after_cap_ms = Some(10);
    cfg.graph_config.simple_upload_max_bytes = 256 * 1024;
    cfg.graph_config.upload_chunk_size = UPLOAD_CHUNK_ALIGNMENT;
    cfg
}

fn find_cli_binary() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let target_profile_dir = exe
        .parent()
        .ok_or("cannot determine cargo target directory")?;
    let bin_name = if cfg!(windows) {
        "onedrive-rs.exe"
    } else {
        "onedrive-rs"
    };
    let candidate = target_profile_dir.join(bin_name);
    if candidate.is_file() {
        return Ok(candidate);
    }
    let is_release = target_profile_dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n == "release");
    let mut cmd = Command::new("cargo");
    cmd.arg("build");
    if is_release {
        cmd.arg("--release");
    }
    cmd.args(["-p", "onedrive_rs-cli"]);
    let status = cmd.status()?;
    if !status.success() {
        return Err("failed to build onedrive_rs-cli".into());
    }
    if candidate.is_file() {
        return Ok(candidate);
    }
    let fallback = PathBuf::from(if is_release {
        "target/release"
    } else {
        "target/debug"
    })
    .join(bin_name);
    if fallback.is_file() {
        return Ok(fallback);
    }
    Err(format!(
        "onedrive-rs CLI binary not found at {}",
        candidate.display()
    )
    .into())
}

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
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

pub fn eval_pass10_fixture(
    kind: &str,
    fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "crypt_overlay_chunked_roundtrip" => Some(eval_crypt_overlay_chunked_roundtrip(fixture)),
        "crypt_overlay_urlsafe_filenames" => Some(eval_crypt_overlay_urlsafe_filenames(fixture)),
        "crypt_overlay_wrong_passphrase" => Some(eval_crypt_overlay_wrong_passphrase(fixture)),
        "crypt_overlay_single_bit_tamper" => Some(eval_crypt_overlay_single_bit_tamper(fixture)),
        "crypt_overlay_stream_attacks" => Some(eval_crypt_overlay_stream_attacks(fixture)),
        "crypt_overlay_fastcdc_cas_dedup" => Some(eval_crypt_overlay_fastcdc_cas_dedup(fixture)),
        "crypt_overlay_corrupt_cas_rejected" => {
            Some(eval_crypt_overlay_corrupt_cas_rejected(fixture))
        }
        "crypt_overlay_two_client_live_sync" => {
            Some(eval_crypt_overlay_two_client_live_sync(fixture))
        }
        "crypt_overlay_multi_folder_zero_leak" => {
            Some(eval_crypt_overlay_multi_folder_zero_leak(fixture))
        }
        "crypt_overlay_session_0600_wipe" => Some(eval_crypt_overlay_session_0600_wipe(fixture)),
        "personal_vault_lock_unlock_sm" => Some(eval_personal_vault_lock_unlock_sm(fixture)),
        "personal_vault_inactivity_autolock" => {
            Some(eval_personal_vault_inactivity_autolock(fixture))
        }
        "personal_vault_sliding_heartbeat" => Some(eval_personal_vault_sliding_heartbeat(fixture)),
        "personal_vault_locked_refuses_sync" => {
            Some(eval_personal_vault_locked_refuses_sync(fixture))
        }
        "personal_vault_verify_audit" => Some(eval_personal_vault_verify_audit(fixture)),
        "personal_vault_restart_clock_safety" => {
            Some(eval_personal_vault_restart_clock_safety(fixture))
        }
        "throttle_daytime_offpeak_windows" => Some(eval_throttle_daytime_offpeak_windows(fixture)),
        "throttle_midnight_wrap_burst" => Some(eval_throttle_midnight_wrap_burst(fixture)),
        "throttle_pause_resume_restart" => Some(eval_throttle_pause_resume_restart(fixture)),
        "throttle_timed_pause_autoresume" => Some(eval_throttle_timed_pause_autoresume(fixture)),
        "throttle_live_http_shaping" => Some(eval_throttle_live_http_shaping(fixture)),
        "throttle_invalid_config_rejection" => {
            Some(eval_throttle_invalid_config_rejection(fixture))
        }
        "metrics_bytes_uploaded_downloaded" => {
            Some(eval_metrics_bytes_uploaded_downloaded(fixture))
        }
        "metrics_conflicts_auto_merged" => Some(eval_metrics_conflicts_auto_merged(fixture)),
        "metrics_sharepoint_retention_blocked" => {
            Some(eval_metrics_sharepoint_retention_blocked(fixture))
        }
        "metrics_cas_dedup_ratio" => Some(eval_metrics_cas_dedup_ratio(fixture)),
        "metrics_sync_errors_vault_throttle" => {
            Some(eval_metrics_sync_errors_vault_throttle(fixture))
        }
        "metrics_prometheus_http_strict" => Some(eval_metrics_prometheus_http_strict(fixture)),
        "sqlite_v7_to_v8_and_cli_pass10_e2e" => {
            Some(eval_sqlite_v7_to_v8_and_cli_pass10_e2e(fixture))
        }
        "pass10_combined_invariants" => Some(eval_pass10_combined_invariants(fixture)),
        _ => None,
    }
}

// ===========================================================================
// 1. Zero-Knowledge Client-Side Encrypted Folder Overlay (187 - 196)
// ===========================================================================

#[derive(Debug, Deserialize)]
struct RoundtripFixture {
    sizes: Vec<usize>,
    sentinel: String,
    chunk_size: u32,
}

fn eval_crypt_overlay_chunked_roundtrip(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: RoundtripFixture = serde_json::from_value(fixture)?;
    let key = CryptMasterKey::derive_from_passphrase("pass10-roundtrip-key", [0x17; 32], 64)?;
    let remote_path = "Personal Vault/odc1_sample";
    let sentinel = f.sentinel.as_bytes();
    let mut verified = 0usize;

    for &sz in &f.sizes {
        let mut plain = pseudo_random_bytes(sz, 0xA100 + sz as u64);
        if sz >= sentinel.len() {
            plain[..sentinel.len()].copy_from_slice(sentinel);
        }
        for mode in [CryptChunkMode::Fixed, CryptChunkMode::FastCdcDedup] {
            let ct = key.encrypt_bytes(&plain, remote_path, mode, f.chunk_size)?;
            let magic_ok = is_odc1_ciphertext(&ct);
            let no_leak = sentinel.is_empty()
                || sz < sentinel.len()
                || !ct.windows(sentinel.len()).any(|w| w == sentinel);
            let (dec, info) = key.decrypt_bytes_with_info(&ct, remote_path)?;
            let qxh_ok = info.ciphertext_qxh == quickxorhash_base64(&ct);
            if !(magic_ok && no_leak && dec == plain && qxh_ok && info.plaintext_len == sz as u64) {
                return Ok((
                    false,
                    format!("mismatch at size={sz} mode={}", mode.as_str()),
                ));
            }
            verified += 1;
        }
    }

    Ok((
        true,
        format!(
            "verified={verified} chunked ODC1 Fixed+FastCDC roundtrips with zero plaintext leak"
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct FilenamesFixture {
    paths: Vec<String>,
    forbidden_substrings: Vec<String>,
}

fn eval_crypt_overlay_urlsafe_filenames(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FilenamesFixture = serde_json::from_value(fixture)?;
    let mut db = SyncDb::open_in_memory()?;
    let t0 = 1_000_000_000i64;
    let mut ov = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            kdf_iterations: 64,
            salt_override: Some([0x22; 32]),
            ..VaultInitOptions::default()
        },
        "urlsafe-pass",
        t0,
    )?;

    let mut enc_set = BTreeSet::new();
    for p in &f.paths {
        let e1 = ov.encrypt_rel_path(&mut db, p, t0 + 1)?;
        let e2 = ov.encrypt_rel_path(&mut db, p, t0 + 2)?;
        if e1 != e2 {
            return Ok((
                false,
                format!("non-deterministic path encryption for '{p}'"),
            ));
        }
        let rest = e1
            .strip_prefix("Personal Vault/")
            .ok_or("missing overlay folder prefix")?;
        for seg in rest.split('/') {
            if !is_url_safe_encrypted_segment(seg) {
                return Ok((
                    false,
                    format!("segment '{seg}' not URL-safe/OneDrive-valid"),
                ));
            }
        }
        for sub in &f.forbidden_substrings {
            if e1.to_ascii_lowercase().contains(&sub.to_ascii_lowercase()) {
                return Ok((false, format!("leaked substring '{sub}' in '{e1}'")));
            }
        }
        let dec = ov.decrypt_rel_path(&mut db, &e1, t0 + 3)?;
        if dec != *p {
            return Ok((false, format!("decrypt mismatch '{dec}' != '{p}'")));
        }
        enc_set.insert(e1.to_ascii_lowercase());
    }

    let unique_ok = enc_set.len() == f.paths.len();
    Ok((
        unique_ok,
        format!(
            "paths={} url_safe=true case_collision_free={unique_ok}",
            f.paths.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct WrongPassFixture {
    good_passphrase: String,
    wrong_passphrases: Vec<String>,
}

fn eval_crypt_overlay_wrong_passphrase(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: WrongPassFixture = serde_json::from_value(fixture)?;
    let mut db = SyncDb::open_in_memory()?;
    let t0 = 5_000_000_000i64;
    let salt = [0x33; 32];
    let mut ov = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            kdf_iterations: 64,
            start_locked: false,
            salt_override: Some(salt),
            ..VaultInitOptions::default()
        },
        &f.good_passphrase,
        t0,
    )?;

    let (remote_p, ct, _) =
        ov.encrypt_file_bytes(&mut db, "Personal Vault/keys.txt", b"master-secret", t0 + 1)?;
    ov.lock(&mut db, "test", t0 + 2)?;

    for (idx, bad) in f.wrong_passphrases.iter().enumerate() {
        let now = t0 + ((idx as i64) + 10) * 1_000_000_000;
        if ov.unlock(&mut db, bad, now).is_ok() {
            return Ok((
                false,
                format!("wrong passphrase #{idx} unexpectedly succeeded"),
            ));
        }
        if !bad.is_empty() {
            let wrong_key = CryptMasterKey::derive_from_passphrase(bad, salt, 64)?;
            if wrong_key.decrypt_bytes(&ct, &remote_p).is_ok() {
                return Ok((
                    false,
                    format!("wrong key #{idx} unexpectedly decrypted stream"),
                ));
            }
        }
    }

    // Audit log must never contain any passphrase!
    let mut leaked = false;
    for entry in db.list_audit_log(100)? {
        if entry.detail.contains(&f.good_passphrase) {
            leaked = true;
        }
        for bad in &f.wrong_passphrases {
            if !bad.is_empty() && entry.detail.contains(bad) {
                leaked = true;
            }
        }
    }

    let attempts = ov.status_at(t0 + 100_000_000_000).failed_unlock_attempts;
    let ok = !leaked && ov.is_locked() && attempts == f.wrong_passphrases.len() as u32;
    Ok((
        ok,
        format!(
            "rejected={} attempts={attempts} zero_leak={}",
            f.wrong_passphrases.len(),
            !leaked
        ),
    ))
}

fn eval_crypt_overlay_single_bit_tamper(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let key = CryptMasterKey::derive_from_passphrase("tamper-check-pass", [0x44; 32], 64)?;
    let plain = pseudo_random_bytes(48 * 1024, 0x9999);
    let remote = "Personal Vault/odc1_tamper";
    let mut total_checks = 0usize;

    for mode in [CryptChunkMode::Fixed, CryptChunkMode::FastCdcDedup] {
        let ct = key.encrypt_bytes(&plain, remote, mode, 16 * 1024)?;
        let len = ct.len();
        // Probe every critical region: magic, flags, key_id, chunk_size, file_salt, chunk kind,
        // chunk len, chunk nonce, chunk payload, GCM tag, trailer kind, counts, trailer HMAC.
        let offsets = [
            0usize,
            4,
            5,
            8,
            15,
            22,
            CRYPT_HEADER_LEN,
            CRYPT_HEADER_LEN + 2,
            CRYPT_HEADER_LEN + 8,
            CRYPT_HEADER_LEN + 25,
            len / 2,
            len - CRYPT_TRAILER_LEN - 4,
            len - CRYPT_TRAILER_LEN,
            len - CRYPT_TRAILER_LEN + 4,
            len - CRYPT_TRAILER_LEN + 12,
            len - 16,
            len - 1,
        ];
        for &off in &offsets {
            let mut bad = ct.clone();
            bad[off] ^= 0x01;
            if key.decrypt_bytes(&bad, remote).is_ok() {
                return Ok((
                    false,
                    format!(
                        "bit flip at offset {off} in {} mode was accepted!",
                        mode.as_str()
                    ),
                ));
            }
            total_checks += 1;
        }
    }

    Ok((
        true,
        format!("rejected all {total_checks} single-bit flips across header/chunk/tag/trailer"),
    ))
}

fn eval_crypt_overlay_stream_attacks(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let key = CryptMasterKey::derive_from_passphrase("stream-attacks-pass", [0x55; 32], 64)?;
    let plain = pseudo_random_bytes(80 * 1024, 0x7777);
    let remote = "Personal Vault/odc1_doc_a";
    let ct = key.encrypt_bytes(&plain, remote, CryptChunkMode::FastCdcDedup, 16 * 1024)?;

    // Parse chunk frame spans out of ct so we can craft exact reorder & duplicate attacks.
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut pos = CRYPT_HEADER_LEN;
    while pos < ct.len() && ct[pos] == 0x01 {
        let ct_len =
            u32::from_be_bytes([ct[pos + 1], ct[pos + 2], ct[pos + 3], ct[pos + 4]]) as usize;
        let frame_len = 1 + 4 + 12 + ct_len + 16;
        frames.push(ct[pos..pos + frame_len].to_vec());
        pos += frame_len;
    }
    let trailer = ct[pos..].to_vec();
    let header = ct[..CRYPT_HEADER_LEN].to_vec();
    if frames.len() < 2 {
        return Ok((false, format!("expected >=2 chunks, got {}", frames.len())));
    }

    // 1. Mid-header truncation
    let t1 = key.decrypt_bytes(&ct[..10], remote).is_err();
    // 2. Mid-chunk truncation
    let t2 = key
        .decrypt_bytes(&ct[..CRYPT_HEADER_LEN + 20], remote)
        .is_err();
    // 3. Missing trailer truncation
    let t3 = key.decrypt_bytes(&ct[..pos], remote).is_err();
    // 4. Chunk reordering (swap chunk 0 and chunk 1)
    let mut reordered = header.clone();
    reordered.extend_from_slice(&frames[1]);
    reordered.extend_from_slice(&frames[0]);
    for f in frames.iter().skip(2) {
        reordered.extend_from_slice(f);
    }
    reordered.extend_from_slice(&trailer);
    let t4 = key.decrypt_bytes(&reordered, remote).is_err();
    // 5. Chunk duplication
    let mut duplicated = header.clone();
    duplicated.extend_from_slice(&frames[0]);
    for f in &frames {
        duplicated.extend_from_slice(f);
    }
    duplicated.extend_from_slice(&trailer);
    let t5 = key.decrypt_bytes(&duplicated, remote).is_err();
    // 6. Trailing garbage append
    let mut appended = ct.clone();
    appended.extend_from_slice(b"junk");
    let t6 = key.decrypt_bytes(&appended, remote).is_err();
    // 7. Cross-file path swapping
    let t7 = key.decrypt_bytes(&ct, "Personal Vault/odc1_doc_b").is_err();

    let ok = t1 && t2 && t3 && t4 && t5 && t6 && t7;
    Ok((
        ok,
        format!(
            "chunks={} trunc={}/{}/{} reorder={t4} dup={t5} trail={t6} pathswap={t7}",
            frames.len(),
            t1,
            t2,
            t3
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct CryptCasDedupFixture {
    file_size_bytes: usize,
    prepend_bytes: usize,
    chunk_size: u32,
    min_dedup_pct: f64,
}

fn eval_crypt_overlay_fastcdc_cas_dedup(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CryptCasDedupFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("crypt-cas-192")?;
    let db_path = g.path().join(".onedrive-rs-state.db");
    let cas_dir = g.path().join("cas");
    let mut db = SyncDb::open(&db_path)?;
    let cas = ContentAddressedStore::open(&cas_dir, &db_path)?;

    let mut ov = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            chunk_size: f.chunk_size,
            dedup_mode: true,
            kdf_iterations: 64,
            salt_override: Some([0x66; 32]),
            ..VaultInitOptions::default()
        },
        "dedup-vault-secret",
        1_000_000_000,
    )?;

    let marker = b"SECRET_PLAINTEXT_MUST_NEVER_APPEAR_IN_CAS_CHUNKS";
    let mut v1 = pseudo_random_bytes(f.file_size_bytes, 0x2026_0010);
    v1[512..512 + marker.len()].copy_from_slice(marker);
    let mut v2 = vec![0xCCu8; f.prepend_bytes];
    v2.extend_from_slice(&v1);

    let e1 = ov.encrypt_and_store_cas(
        &mut db,
        &cas,
        "Personal Vault/archive.bin",
        &v1,
        2_000_000_000,
    )?;
    let e2 = ov.encrypt_and_store_cas(
        &mut db,
        &cas,
        "Personal Vault/archive_v2.bin",
        &v2,
        3_000_000_000,
    )?;

    let d1 = ov.reconstruct_and_decrypt_cas(
        &mut db,
        &cas,
        &e1.remote_enc_path,
        Some(&e1.cipher_qxh),
        4_000_000_000,
    )?;
    let d2 = ov.reconstruct_and_decrypt_cas(
        &mut db,
        &cas,
        &e2.remote_enc_path,
        Some(&e2.cipher_qxh),
        5_000_000_000,
    )?;

    // Scan every CAS blob file on disk to prove ZERO plaintext leaked into CAS!
    let mut cas_clean = true;
    let obj_dir = cas_dir.join("objects");
    if obj_dir.is_dir() {
        for sub in fs::read_dir(&obj_dir)? {
            let sub_p = sub?.path();
            if sub_p.is_dir() {
                for blob in fs::read_dir(&sub_p)? {
                    let bytes = fs::read(blob?.path())?;
                    if bytes.windows(marker.len()).any(|w| w == marker) {
                        cas_clean = false;
                    }
                }
            }
        }
    }

    let ok = cas_clean
        && d1.plaintext == v1
        && d2.plaintext == v2
        && e1.cipher_qxh == quickxorhash_base64(&e1.ciphertext)
        && e2.cdc_report.byte_reuse_pct >= f.min_dedup_pct;
    Ok((
        ok,
        format!(
            "dedup={:.2}% ({}/{} chunks) cas_zero_plaintext={cas_clean} exact_roundtrip={}",
            e2.cdc_report.byte_reuse_pct,
            e2.cdc_report.deduplicated_chunks,
            e2.cdc_report.total_chunks,
            d1.plaintext == v1 && d2.plaintext == v2
        ),
    ))
}

fn eval_crypt_overlay_corrupt_cas_rejected(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("crypt-cas-193")?;
    let db_path = g.path().join(".onedrive-rs-state.db");
    let cas_dir = g.path().join("cas");
    let mut db = SyncDb::open(&db_path)?;
    let cas = ContentAddressedStore::open(&cas_dir, &db_path)?;
    let mut ov = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            chunk_size: 8 * 1024,
            dedup_mode: true,
            kdf_iterations: 64,
            salt_override: Some([0x77; 32]),
            ..VaultInitOptions::default()
        },
        "corrupt-cas-pass",
        1_000_000_000,
    )?;

    let plain = pseudo_random_bytes(32 * 1024, 0x3333);
    let enc = ov.encrypt_and_store_cas(
        &mut db,
        &cas,
        "Personal Vault/important.bin",
        &plain,
        2_000_000_000,
    )?;

    // Corrupt 1 bit in the first CAS chunk file on disk!
    let manifest =
        load_chunked_manifest(&cas, "me", &enc.remote_enc_path)?.ok_or("missing manifest")?;
    let first_chunk_key = &manifest.chunks[0].key;
    let blob_path = cas_dir.join(first_chunk_key.blob_rel_path()?);
    let mut raw = fs::read(&blob_path)?;
    raw[10] ^= 0x04;
    fs::write(&blob_path, &raw)?;

    let err_recon = ov
        .reconstruct_and_decrypt_cas(
            &mut db,
            &cas,
            &enc.remote_enc_path,
            Some(&enc.cipher_qxh),
            3_000_000_000,
        )
        .is_err();
    let vrep = ov.verify_vault(&mut db, g.path(), Some(&cas), 4_000_000_000)?;
    let ok = err_recon && !vrep.ok && !vrep.failures.is_empty();
    Ok((
        ok,
        format!(
            "recon_rejected={err_recon} verify_failed={} failures={}",
            !vrep.ok,
            vrep.failures.len()
        ),
    ))
}

fn eval_crypt_overlay_two_client_live_sync(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("crypt-live-194")?;
    let root_a = g.path().join("a");
    let root_b = g.path().join("b");
    let salt = [0x88; 32];
    let t0 = 20_000_000_000i64;

    let mut ca = DiskSyncClient::open(fast_config(root_a.clone(), "a", server.base_url()))?;
    ca.init_personal_vault(
        VaultInitOptions {
            folders: vec!["Personal Vault".into(), "Private/Finance".into()],
            kdf_iterations: 64,
            salt_override: Some(salt),
            session_key_path: Some(root_a.join(VAULT_SESSION_KEY_FILENAME)),
            ..VaultInitOptions::default()
        },
        "two-client-pass",
        t0,
    )?;

    write_disk_file(
        &root_a,
        "Personal Vault/id_card.txt",
        b"SECRET_ID_CARD_PLAINTEXT",
    )?;
    write_disk_file(
        &root_a,
        "Private/Finance/Q4/tax.csv",
        b"SECRET_TAX_2026_ROW",
    )?;
    write_disk_file(&root_a, "Public/readme.md", b"# Public Documentation\n")?;
    ca.sync_once_at(SyncRunOptions::default(), t0 + 1_000_000_000)?;

    // Check server has ZERO plaintext filenames or payloads under encrypted folders.
    let remote = server.active_files();
    let pub_ok = remote.get("Public/readme.md").map(Vec::as_slice)
        == Some(b"# Public Documentation\n".as_slice());
    let mut enc_count = 0usize;
    let mut zero_leak = true;
    for (p, bytes) in &remote {
        if p.starts_with("Personal Vault/") || p.starts_with("Private/Finance/") {
            enc_count += 1;
            if p.contains("id_card") || p.contains("tax") || p.contains("Q4") {
                zero_leak = false;
            }
            if !is_odc1_ciphertext(bytes) || bytes.windows(6).any(|w| w == b"SECRET") {
                zero_leak = false;
            }
        }
    }

    let mut cb = DiskSyncClient::open(fast_config(root_b.clone(), "b", server.base_url()))?;
    cb.init_personal_vault(
        VaultInitOptions {
            folders: vec!["Personal Vault".into(), "Private/Finance".into()],
            kdf_iterations: 64,
            salt_override: Some(salt),
            session_key_path: Some(root_b.join(VAULT_SESSION_KEY_FILENAME)),
            ..VaultInitOptions::default()
        },
        "two-client-pass",
        t0,
    )?;
    cb.sync_once_at(SyncRunOptions::default(), t0 + 2_000_000_000)?;

    let b_id = fs::read(root_b.join("Personal Vault/id_card.txt"))?;
    let b_tax = fs::read(root_b.join("Private/Finance/Q4/tax.csv"))?;
    let b_pub = fs::read(root_b.join("Public/readme.md"))?;
    let ok = pub_ok
        && enc_count == 2
        && zero_leak
        && b_id == b"SECRET_ID_CARD_PLAINTEXT"
        && b_tax == b"SECRET_TAX_2026_ROW"
        && b_pub == b"# Public Documentation\n";
    Ok((
        ok,
        format!("encrypted_remote_files={enc_count} zero_leak={zero_leak} client_b_converged={ok}"),
    ))
}

fn eval_crypt_overlay_multi_folder_zero_leak(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let secret = "SUPER_CONFIDENTIAL_PASSPHRASE_XYZ987";
    let t0 = 1_000_000_000i64;
    let mut ov = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into(), "Private/Legal".into()],
            kdf_iterations: 64,
            salt_override: Some([0x99; 32]),
            ..VaultInitOptions::default()
        },
        secret,
        t0,
    )?;

    let root_not_enc =
        !ov.is_encrypted_path("Personal Vault") && ov.is_overlay_root("Personal Vault");
    let case_in_scope = ov.is_encrypted_path("personal vault/doc.pdf")
        && ov.is_encrypted_path("PRIVATE/LEGAL/contract.docx");
    let outside_plain = !ov.is_encrypted_path("Public/doc.pdf")
        && !ov.is_encrypted_path("Personal Vault Extra/doc.pdf")
        && ov.encrypt_rel_path(&mut db, "Public/doc.pdf", t0 + 1)? == "Public/doc.pdf";

    let dbg = format!("{ov:?}");
    let status_json = serde_json::to_string(&ov.status_at(t0 + 2))?;
    let mut audit_clean = true;
    for a in db.list_audit_log(100)? {
        if a.detail.contains(secret) {
            audit_clean = false;
        }
    }
    let redaction_ok = !dbg.contains(secret)
        && dbg.contains(REDACTED_MARKER)
        && !status_json.contains(secret)
        && audit_clean;

    let ok = root_not_enc && case_in_scope && outside_plain && redaction_ok;
    Ok((
        ok,
        format!("root_visible={root_not_enc} case_scope={case_in_scope} outside_plain={outside_plain} zero_leak={redaction_ok}"),
    ))
}

fn eval_crypt_overlay_session_0600_wipe(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("crypt-0600-196")?;
    let db_path = g.path().join(".onedrive-rs-state.db");
    let sp = g.path().join(VAULT_SESSION_KEY_FILENAME);
    let mut db = SyncDb::open(&db_path)?;
    let t0 = 5_000_000_000i64;

    let mut ov = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            kdf_iterations: 64,
            start_locked: false,
            session_key_path: Some(sp.clone()),
            ..VaultInitOptions::default()
        },
        "session-0600-pass",
        t0,
    )?;

    let created_ok = sp.is_file();
    #[cfg(unix)]
    let mode_0600_ok = {
        use std::os::unix::fs::MetadataExt;
        (fs::metadata(&sp)?.mode() & 0o777) == 0o600
    };
    #[cfg(not(unix))]
    let mode_0600_ok = true;

    // Lock wipes session file cleanly.
    ov.lock(&mut db, "manual", t0 + 1_000_000_000)?;
    let wiped_ok = !sp.exists();

    // Unlock recreates 0600 session file; chmod 0644 -> rejected on reopen & wiped!
    ov.unlock(&mut db, "session-0600-pass", t0 + 2_000_000_000)?;
    #[cfg(unix)]
    let insecure_rejected = {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sp, fs::Permissions::from_mode(0o644))?;
        let res = PersonalVaultOverlay::open(&mut db, None, t0 + 3_000_000_000);
        res.is_err() && !sp.exists()
    };
    #[cfg(not(unix))]
    let insecure_rejected = true;

    let ok = created_ok && mode_0600_ok && wiped_ok && insecure_rejected;
    Ok((
        ok,
        format!("created={created_ok} mode_0600={mode_0600_ok} wiped_on_lock={wiped_ok} insecure_0644_rejected={insecure_rejected}"),
    ))
}

// ===========================================================================
// 2. Personal Vault Auto-Lock State Machine (197 - 202)
// ===========================================================================

fn eval_personal_vault_lock_unlock_sm(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let t0 = 10_000_000_000i64;
    let mut ov = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            kdf_iterations: 64,
            start_locked: true,
            ..VaultInitOptions::default()
        },
        "sm-pass-197",
        t0,
    )?;

    let init_locked = ov.is_locked()
        && matches!(
            ov.encrypt_file_bytes(&mut db, "Personal Vault/a.txt", b"hi", t0 + 1),
            Err(CoreError::VaultLocked { .. })
        );
    let wrong_rejected = ov.unlock(&mut db, "bad", t0 + 2).is_err() && ov.is_locked();
    let unlocked = !ov.unlock(&mut db, "sm-pass-197", t0 + 3)?.is_locked;
    let (rp, ct, qxh) =
        ov.encrypt_file_bytes(&mut db, "Personal Vault/a.txt", b"hi-vault", t0 + 4)?;
    let (_, pt) = ov.decrypt_file_bytes(&mut db, &rp, &ct, Some(&qxh), t0 + 5)?;
    let locked_again = ov.lock(&mut db, "manual_lock", t0 + 6)?.is_locked;
    let refused_after_lock = matches!(
        ov.decrypt_file_bytes(&mut db, &rp, &ct, Some(&qxh), t0 + 7),
        Err(CoreError::VaultLocked { .. })
    );
    let relock_unlock = !ov.unlock(&mut db, "sm-pass-197", t0 + 8)?.is_locked;
    let (_, pt2) = ov.decrypt_file_bytes(&mut db, &rp, &ct, Some(&qxh), t0 + 9)?;

    let ok = init_locked
        && wrong_rejected
        && unlocked
        && pt == b"hi-vault"
        && locked_again
        && refused_after_lock
        && relock_unlock
        && pt2 == b"hi-vault";
    Ok((
        ok,
        format!("init_locked={init_locked} wrong_rej={wrong_rejected} refused_locked={refused_after_lock} roundtrip_ok={ok}"),
    ))
}

#[derive(Debug, Deserialize)]
struct AutoLockFixture {
    auto_lock_secs: u64,
}

fn eval_personal_vault_inactivity_autolock(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: AutoLockFixture = serde_json::from_value(fixture)?;
    let mut db = SyncDb::open_in_memory()?;
    let t0 = 1_000_000_000_000i64;
    let mut ov = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            auto_lock_secs: f.auto_lock_secs,
            kdf_iterations: 64,
            start_locked: false,
            ..VaultInitOptions::default()
        },
        "autolock-pass",
        t0,
    )?;

    let (rp, ct, qxh) =
        ov.encrypt_file_bytes(&mut db, "Personal Vault/note.txt", b"vault-body", t0)?;
    // Just before timeout -> still allowed.
    let before_ns = t0 + ((f.auto_lock_secs - 1) as i64) * 1_000_000_000;
    let before_ok = !ov.check_auto_lock(&mut db, before_ns)?;

    // At timeout -> auto-locks immediately and refuses decryption!
    let at_timeout_ns = t0 + (f.auto_lock_secs as i64) * 1_000_000_000;
    let refused = matches!(
        ov.decrypt_file_bytes(&mut db, &rp, &ct, Some(&qxh), at_timeout_ns),
        Err(CoreError::VaultLocked { .. })
    );
    let reason_ok =
        ov.status_at(at_timeout_ns).lock_reason.as_deref() == Some("inactivity_timeout");

    // Re-unlock works cleanly.
    ov.unlock(&mut db, "autolock-pass", at_timeout_ns + 1_000_000_000)?;
    let (_, pt) =
        ov.decrypt_file_bytes(&mut db, &rp, &ct, Some(&qxh), at_timeout_ns + 2_000_000_000)?;

    let ok = before_ok && refused && reason_ok && pt == b"vault-body";
    Ok((
        ok,
        format!(
            "timeout={}s before_ok={before_ok} autolock_refused={refused} reason_ok={reason_ok}",
            f.auto_lock_secs
        ),
    ))
}

fn eval_personal_vault_sliding_heartbeat(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let t0 = 1_000_000_000_000i64;
    let mut ov = PersonalVaultOverlay::init(
        &mut db,
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            auto_lock_secs: 300,
            kdf_iterations: 64,
            start_locked: false,
            ..VaultInitOptions::default()
        },
        "heartbeat-pass",
        t0,
    )?;

    // Operations at +200s, +400s, +550s keep sliding window alive even though total > 300s!
    let s1 = ov
        .encrypt_rel_path(&mut db, "Personal Vault/1.txt", t0 + 200_000_000_000)
        .is_ok();
    let s2 = ov
        .encrypt_rel_path(&mut db, "Personal Vault/2.txt", t0 + 400_000_000_000)
        .is_ok();
    let s3 = ov
        .encrypt_rel_path(&mut db, "Personal Vault/3.txt", t0 + 550_000_000_000)
        .is_ok();
    let rem_ok = ov.status_at(t0 + 650_000_000_000).seconds_until_auto_lock == Some(200);
    // Idle from +550s to +850s -> auto-locks!
    let locked = matches!(
        ov.encrypt_rel_path(&mut db, "Personal Vault/4.txt", t0 + 850_000_000_000),
        Err(CoreError::VaultLocked { .. })
    );

    let ok = s1 && s2 && s3 && rem_ok && locked;
    Ok((
        ok,
        format!("sliding_ops={s1}/{s2}/{s3} remaining_200s={rem_ok} locked_after_idle={locked}"),
    ))
}

fn eval_personal_vault_locked_refuses_sync(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vault-sync-200")?;
    let root = g.path().join("sync");
    let t0 = 50_000_000_000_000i64;

    let mut client = DiskSyncClient::open(fast_config(root.clone(), "host", server.base_url()))?;
    client.init_personal_vault(
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            auto_lock_secs: 60,
            kdf_iterations: 64,
            start_locked: false,
            session_key_path: Some(root.join(VAULT_SESSION_KEY_FILENAME)),
            ..VaultInitOptions::default()
        },
        "sync-lock-pass",
        t0,
    )?;

    write_disk_file(&root, "Personal Vault/secret.txt", b"INITIAL_SECRET")?;
    client.sync_once_at(SyncRunOptions::default(), t0 + 5_000_000_000)?;

    // Write new file and advance past 60s timeout -> sync MUST refuse with VaultLocked!
    write_disk_file(
        &root,
        "Personal Vault/secret2.txt",
        b"MUST_NOT_UPLOAD_LOCKED",
    )?;
    let count_before = server.active_files().len();
    let err = client.sync_once_at(SyncRunOptions::default(), t0 + 70_000_000_000);
    let refused = matches!(err, Err(CoreError::VaultLocked { .. }));
    let zero_uploaded = server.active_files().len() == count_before;

    // Explicit unlock -> sync uploads encrypted ciphertext cleanly!
    client.unlock_personal_vault("sync-lock-pass", t0 + 75_000_000_000)?;
    client.sync_once_at(SyncRunOptions::default(), t0 + 76_000_000_000)?;
    let synced_after = server.active_files().len() == count_before + 1;

    let ok = refused && zero_uploaded && synced_after;
    Ok((
        ok,
        format!("refused={refused} zero_uploaded_while_locked={zero_uploaded} synced_after_unlock={synced_after}"),
    ))
}

fn eval_personal_vault_verify_audit(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vault-verify-201")?;
    let root = g.path().join("sync");
    let cas_dir = g.path().join("cas");
    let t0 = 10_000_000_000_000i64;

    let mut cfg = fast_config(root.clone(), "host", server.base_url());
    cfg.cas_dir = Some(cas_dir.clone());
    let mut client = DiskSyncClient::open(cfg)?;
    client.init_personal_vault(
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            kdf_iterations: 64,
            start_locked: false,
            session_key_path: Some(root.join(VAULT_SESSION_KEY_FILENAME)),
            ..VaultInitOptions::default()
        },
        "verify-pass",
        t0,
    )?;

    write_disk_file(&root, "Personal Vault/doc1.txt", b"doc-one-bytes")?;
    write_disk_file(&root, "Personal Vault/doc2.txt", b"doc-two-bytes")?;
    client.sync_once_at(SyncRunOptions::default(), t0 + 1_000_000_000)?;

    // Clean verify passes!
    let clean = client.verify_personal_vault(t0 + 2_000_000_000)?;
    let clean_ok = clean.ok
        && clean.files_checked == 2
        && clean.files_valid == 2
        && clean.cas_blobs_valid == 2;

    // Lock -> verify refuses with VaultLocked!
    client.lock_personal_vault("audit_lock", t0 + 3_000_000_000)?;
    let locked_refused = matches!(
        client.verify_personal_vault(t0 + 4_000_000_000),
        Err(CoreError::VaultLocked { .. })
    );

    // Unlock + tamper local plaintext -> verify detects exact failure!
    client.unlock_personal_vault("verify-pass", t0 + 5_000_000_000)?;
    write_disk_file(&root, "Personal Vault/doc2.txt", b"doc-two-TAMPERED")?;
    let bad = client.verify_personal_vault(t0 + 6_000_000_000)?;
    let tamper_detected = !bad.ok
        && bad.files_valid == 1
        && bad
            .failures
            .iter()
            .any(|f| f.path == "Personal Vault/doc2.txt");

    let ok = clean_ok && locked_refused && tamper_detected;
    Ok((
        ok,
        format!(
            "clean={clean_ok} locked_refused={locked_refused} tamper_detected={tamper_detected}"
        ),
    ))
}

fn eval_personal_vault_restart_clock_safety(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("vault-restart-202")?;
    let db_path = g.path().join(".onedrive-rs-state.db");
    let sp = g.path().join(VAULT_SESSION_KEY_FILENAME);
    let t0 = 5_000_000_000_000i64;

    {
        let mut db = SyncDb::open(&db_path)?;
        let _ = PersonalVaultOverlay::init(
            &mut db,
            VaultInitOptions {
                folders: vec!["Personal Vault".into()],
                auto_lock_secs: 180,
                kdf_iterations: 64,
                start_locked: false,
                session_key_path: Some(sp.clone()),
                ..VaultInitOptions::default()
            },
            "restart-pass",
            t0,
        )?;
    }

    // Reopen before timeout with simulated backward clock jump -> still unlocked & no panic!
    let mut db = SyncDb::open(&db_path)?;
    let mut ov1 = PersonalVaultOverlay::open(&mut db, None, t0 - 10_000_000_000)?;
    let rollback_safe = !ov1.is_locked()
        && ov1
            .encrypt_rel_path(&mut db, "Personal Vault/x.txt", t0 + 10_000_000_000)
            .is_ok();

    // Reopen after timeout across daemon restart -> auto-locked and session key wiped!
    let ov2 = PersonalVaultOverlay::open(&mut db, None, t0 + 250_000_000_000)?;
    let expired_locked = ov2.is_locked() && !sp.exists();

    let ok = rollback_safe && expired_locked;
    Ok((
        ok,
        format!("rollback_safe={rollback_safe} expired_across_restart={expired_locked}"),
    ))
}

// ===========================================================================
// 3. Scheduled Token-Bucket Bandwidth Throttler & Pause/Resume (203 - 208)
// ===========================================================================

fn eval_throttle_daytime_offpeak_windows(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let cfg = ThrottleConfig::daytime_offpeak(
        Weekday::workdays(),
        9 * 60,
        18 * 60,
        Some(256 * 1024),
        Some(1024 * 1024),
        Some(4 * 1024 * 1024),
        None,
    )?;
    let mut th = ScheduledBandwidthThrottler::new("me", cfg)?;

    // Monday (1970-01-05 = day 4) 10:00 UTC -> daytime window
    let mon_1000 = 4 * 86_400 + 10 * 3600;
    let up_day = th.consume_upload_at(None, 512 * 1024, 0, 1_000_000_000, mon_1000)?;
    let day_ok = up_day.matched_window == "daytime"
        && up_day.applied_rate_bps == Some(256 * 1024)
        && up_day.wait == Duration::from_secs(1);

    // Monday 20:00 UTC -> off-peak window (4 MiB/s up, unlimited down)
    let mon_2000 = 4 * 86_400 + 20 * 3600;
    let up_off = th.consume_upload_at(
        None,
        2 * 1024 * 1024,
        2_000_000_000,
        2_000_000_000,
        mon_2000,
    )?;
    let dn_off = th.consume_download_at(
        None,
        10 * 1024 * 1024,
        2_000_000_000,
        2_000_000_000,
        mon_2000,
    )?;
    let off_ok = up_off.matched_window == "default"
        && up_off.applied_rate_bps == Some(4 * 1024 * 1024)
        && up_off.wait == Duration::ZERO
        && dn_off.applied_rate_bps.is_none()
        && dn_off.wait == Duration::ZERO;

    // Saturday (day 2 = 1970-01-03) 12:00 UTC -> off-peak weekend!
    let sat_1200 = 2 * 86_400 + 12 * 3600;
    let sat_dec = th.evaluate_at(None, 3_000_000_000, sat_1200)?;
    let wknd_ok = sat_dec.matched_window == "default" && sat_dec.download_bps.is_none();

    let ok = day_ok && off_ok && wknd_ok;
    Ok((
        ok,
        format!("daytime_ok={day_ok} offpeak_ok={off_ok} weekend_ok={wknd_ok}"),
    ))
}

fn eval_throttle_midnight_wrap_burst(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    // Overnight unlimited 22:00-06:00 Mon-Fri; daytime default 100 KiB/s with 500ms burst!
    let cfg =
        ThrottleConfig::from_schedule_spec("mon-fri@22:00-06:00=unlimited;default=102400/204800")?
            .with_burst_ms(500)?;
    let mut th = ScheduledBandwidthThrottler::new("me", cfg)?;

    // Friday 23:00 -> unlimited; Saturday 03:00 (continuation of Friday night!) -> unlimited;
    // Saturday 07:00 -> default 102400 B/s with 500ms burst (51200 B).
    let d_fri = th.evaluate_day_minute(None, 1_000, Weekday::Fri, 23 * 60)?;
    let d_sat_early = th.evaluate_day_minute(None, 2_000, Weekday::Sat, 3 * 60)?;
    let d_sat_morn = th.evaluate_day_minute(None, 3_000, Weekday::Sat, 7 * 60)?;

    // Consume 102400 B on Saturday 07:00 with 51200 B burst -> exact 500ms wait!
    let sat_0700_unix = 2 * 86_400 + 7 * 3600;
    let out = th.consume_upload_at(None, 102_400, 0, 4_000, sat_0700_unix)?;
    let burst_ok =
        compute_burst_bytes(102_400, 500) == Some(51_200) && out.wait == Duration::from_millis(500);
    let wrap_ok = d_fri.upload_bps.is_none()
        && d_sat_early.upload_bps.is_none()
        && d_sat_morn.upload_bps == Some(102_400);
    let snap = th.snapshot();

    let ok = wrap_ok
        && burst_ok
        && snap.window_transitions >= 2
        && snap.upload_stats.total_bytes == 102_400;
    Ok((
        ok,
        format!(
            "wrap_ok={wrap_ok} burst_500ms_ok={burst_ok} transitions={} total_bytes={}",
            snap.window_transitions, snap.upload_stats.total_bytes
        ),
    ))
}

fn eval_throttle_pause_resume_restart(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("throttle-205")?;
    let root = g.path().join("sync");
    let t0 = 5_000_000_000_000i64;

    {
        let mut c1 = DiskSyncClient::open(fast_config(root.clone(), "h", server.base_url()))?;
        c1.configure_throttle(
            ThrottleConfig::from_schedule_spec("mon-fri@09:00-18:00=512K/2M;default=unlimited")?,
            t0,
        )?;
        c1.pause_sync(Some("battery_saver".into()), None, t0 + 1_000_000_000)?;
    }

    // Fresh client reopen (daemon restart) preserves paused state and refuses transfer!
    write_disk_file(&root, "report.txt", b"deferred-while-paused")?;
    let mut c2 = DiskSyncClient::open(fast_config(root.clone(), "h", server.base_url()))?;
    let paused_refused = matches!(
        c2.sync_once_at(SyncRunOptions::default(), t0 + 2_000_000_000),
        Err(CoreError::SyncPaused { .. })
    );
    let server_empty = server.active_files().is_empty();

    // Resume persists across another restart and allows sync!
    c2.resume_sync(t0 + 3_000_000_000)?;
    drop(c2);
    let mut c3 = DiskSyncClient::open(fast_config(root.clone(), "h", server.base_url()))?;
    c3.sync_once_at(SyncRunOptions::default(), t0 + 4_000_000_000)?;
    let synced_ok = server.active_files().get("report.txt").map(Vec::as_slice)
        == Some(b"deferred-while-paused".as_slice());

    let ok = paused_refused && server_empty && synced_ok;
    Ok((
        ok,
        format!("paused_refused={paused_refused} zero_sent={server_empty} synced_after_resume={synced_ok}"),
    ))
}

fn eval_throttle_timed_pause_autoresume(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("throttle-206")?;
    let db_path = g.path().join(".onedrive-rs-state.db");
    let mut db = SyncDb::open(&db_path)?;
    let t0 = 100_000_000_000i64;

    let mut th = ScheduledBandwidthThrottler::load_persistent(&db, None)?;
    th.pause(Some(&mut db), Some("standup".into()), Some(600), t0)?;

    let paused_mid = th.is_paused_at(Some(&mut db), t0 + 599_000_000_000)?;
    // Reload from DB at expiry -> auto-resumes and persists paused=false!
    let mut th2 = ScheduledBandwidthThrottler::load_persistent(&db, None)?;
    let active_after = !th2.is_paused_at(Some(&mut db), t0 + 600_000_000_000)?;
    let persisted_resumed = !db.get_throttle_state()?.map(|r| r.paused).unwrap_or(true);

    let ok = paused_mid && active_after && persisted_resumed;
    Ok((
        ok,
        format!("paused_before_expiry={paused_mid} auto_resumed={active_after} persisted={persisted_resumed}"),
    ))
}

fn eval_throttle_live_http_shaping(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("throttle-207")?;
    let root = g.path().join("sync");
    let mut cfg = fast_config(root.clone(), "h", server.base_url());
    // Daytime Monday 10:00 UTC capped at 128 KiB/s; upload two 128 KiB files -> >= ~400ms wait with generous CI bounds.
    cfg.graph_config.bandwidth_schedule = Some(BandwidthSchedule::parse(
        "mon-fri@09:00-18:00=128K/128K;default=unlimited",
    )?);
    let mut client = DiskSyncClient::open(cfg)?;

    let payload = pseudo_random_bytes(128 * 1024, 0xABCD);
    write_disk_file(&root, "f1.bin", &payload)?;
    write_disk_file(&root, "f2.bin", &payload)?;

    let _ = client.apply_bandwidth_schedule_at(Weekday::Mon, 10 * 60);
    let t0 = Instant::now();
    client.sync_once()?;
    let throttled_ms = t0.elapsed().as_millis();
    let bw_stats = client.graph().bandwidth_stats();

    // Now switch to off-peak (Monday 21:00 -> unlimited) and upload another 128 KiB file cleanly.
    let _ = client.apply_bandwidth_schedule_at(Weekday::Mon, 21 * 60);
    write_disk_file(&root, "f3.bin", &payload)?;
    let t1 = Instant::now();
    client.sync_once()?;
    let offpeak_ms = t1.elapsed().as_millis();

    let ok = bw_stats.upload.throttle_events >= 1
        && bw_stats.upload.total_bytes >= (256 * 1024)
        && throttled_ms >= 250
        && offpeak_ms < 10_000;
    Ok((
        ok,
        format!(
            "throttled={}ms events={} offpeak={}ms total_up={}B",
            throttled_ms, bw_stats.upload.throttle_events, offpeak_ms, bw_stats.upload.total_bytes
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct InvalidThrottleFixture {
    bad_schedules: Vec<String>,
    bad_burst_values: Vec<u64>,
}

fn eval_throttle_invalid_config_rejection(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: InvalidThrottleFixture = serde_json::from_value(fixture)?;
    let mut sched_rejected = 0usize;
    for s in &f.bad_schedules {
        if ThrottleConfig::from_schedule_spec(s).is_err() {
            sched_rejected += 1;
        }
    }
    let mut burst_rejected = 0usize;
    for &b in &f.bad_burst_values {
        if ThrottleConfig::unlimited().with_burst_ms(b).is_err() {
            burst_rejected += 1;
        }
    }
    let ok = sched_rejected == f.bad_schedules.len() && burst_rejected == f.bad_burst_values.len();
    Ok((
        ok,
        format!(
            "bad_schedules_rejected={sched_rejected}/{} bad_burst_rejected={burst_rejected}/{}",
            f.bad_schedules.len(),
            f.bad_burst_values.len()
        ),
    ))
}

// ===========================================================================
// 4. Prometheus `/metrics` Exporter, Migration & Combined Suite (209 - 216)
// ===========================================================================

fn eval_metrics_bytes_uploaded_downloaded(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("metrics-209")?;
    let root_a = g.path().join("a");
    let root_b = g.path().join("b");

    let small = vec![0x11u8; 3_000];
    let large = pseudo_random_bytes(350_000, 0x4444); // > 256 KiB -> chunked upload!
    write_disk_file(&root_a, "small.bin", &small)?;
    write_disk_file(&root_a, "large.bin", &large)?;

    let mut ca = DiskSyncClient::open(fast_config(root_a, "a", server.base_url()))?;
    ca.sync_once()?;
    let prom_a = parse_prometheus_text(&ca.render_prometheus_metrics()?)?;
    let expected_up = (small.len() + large.len()) as f64;
    let got_up = prom_a
        .get_for_drive("onedrive_sync_bytes_uploaded_total", "me")
        .unwrap_or(-1.0);

    let mut cb = DiskSyncClient::open(fast_config(root_b, "b", server.base_url()))?;
    cb.sync_once()?;
    let prom_b = parse_prometheus_text(&cb.render_prometheus_metrics()?)?;
    let got_down = prom_b
        .get_for_drive("onedrive_sync_bytes_downloaded_total", "me")
        .unwrap_or(-1.0);

    let ok = (got_up - expected_up).abs() < 1e-6 && (got_down - expected_up).abs() < 1e-6;
    Ok((
        ok,
        format!("uploaded={got_up:.0}B downloaded={got_down:.0}B expected={expected_up:.0}B"),
    ))
}

fn eval_metrics_conflicts_auto_merged(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("metrics-210")?;
    let root_a = g.path().join("a");
    let root_b = g.path().join("b");

    let mut cfg_a = fast_config(root_a.clone(), "a", server.base_url());
    cfg_a.semantic_merge = true;
    let mut cfg_b = fast_config(root_b.clone(), "b", server.base_url());
    cfg_b.semantic_merge = true;
    let mut ca = DiskSyncClient::open(cfg_a)?;
    let mut cb = DiskSyncClient::open(cfg_b)?;

    write_disk_file(&root_a, "cfg.json", br#"{"x": 1, "y": 2}"#)?;
    write_disk_file(&root_a, "rows.csv", b"id,a,b\n1,10,20\n2,30,40\n")?;
    write_disk_file(
        &root_a,
        "doc.md",
        b"# Title\n\nline1\nline2\nline3\nline4\n",
    )?;
    ca.sync_once()?;
    cb.sync_once()?;

    // Non-overlapping edits on all 3 formats!
    write_disk_file(&root_a, "cfg.json", br#"{"x": 99, "y": 2}"#)?;
    write_disk_file(&root_b, "cfg.json", br#"{"x": 1, "y": 88}"#)?;
    write_disk_file(&root_a, "rows.csv", b"id,a,b\n1,11,20\n2,30,40\n")?;
    write_disk_file(&root_b, "rows.csv", b"id,a,b\n1,10,20\n2,30,44\n")?;
    write_disk_file(
        &root_a,
        "doc.md",
        b"# Title A\n\nline1\nline2\nline3\nline4\n",
    )?;
    write_disk_file(
        &root_b,
        "doc.md",
        b"# Title\n\nline1\nline2\nline3\nline4 B\n",
    )?;

    cb.sync_once()?;
    let rep = ca.sync_once()?;
    let parsed = parse_prometheus_text(&ca.render_prometheus_metrics()?)?;
    let merged = parsed
        .get_for_drive("onedrive_sync_conflicts_auto_merged_total", "me")
        .unwrap_or(-1.0);
    let ok = rep.semantic_merges == 3 && (merged - 3.0).abs() < 1e-6;
    Ok((ok, format!("conflicts_auto_merged_total={merged:.0}")))
}

fn eval_metrics_sharepoint_retention_blocked(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("metrics-211")?;
    let root = g.path().join("sp");

    let mut cfg = fast_config(root.clone(), "sp-host", server.base_url());
    cfg.graph_config.drive_target = DriveTarget::SharePointDrive {
        site_id: "site-legal".into(),
        drive_id: "drv-legal".into(),
    };
    let mut client = DiskSyncClient::open(cfg)?;

    server.create_drive("drv-legal", Some("site-legal"), "Legal");
    server.put_file_direct_in_drive("drv-legal", "contract.pdf", b"legal-contract".to_vec());
    server.put_file_direct_in_drive("drv-legal", "record.pdf", b"immutable-record".to_vec());
    server.apply_retention_label_in_drive(
        "drv-legal",
        "contract.pdf",
        "LegalHold-7Y",
        false,
        Some(false),
        Some(true),
        Some("hold"),
    );
    server.apply_retention_label_in_drive(
        "drv-legal",
        "record.pdf",
        "RegRecord",
        true,
        Some(false),
        Some(false),
        Some("record"),
    );

    client.sync_once()?;
    fs::remove_file(root.join("contract.pdf"))?;
    write_disk_file(&root, "record.pdf", b"attempted-overwrite")?;
    let rep = client.sync_once()?;

    let parsed = parse_prometheus_text(&client.render_prometheus_metrics()?)?;
    let blocked = parsed
        .get_for_drive(
            "onedrive_sharepoint_retention_blocked_total",
            client.drive_id(),
        )
        .unwrap_or(-1.0);
    let ok = rep.retention_locked_paths.len() == 2 && (blocked - 2.0).abs() < 1e-6;
    Ok((
        ok,
        format!("sharepoint_retention_blocked_total={blocked:.0}"),
    ))
}

fn eval_metrics_cas_dedup_ratio(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("metrics-212")?;
    let db_path = g.path().join(".onedrive-rs-state.db");
    let cas_dir = g.path().join("cas");
    let db = SyncDb::open(&db_path)?;

    // Empty CAS -> 0.0 (never NaN)
    let r0 = collect_metrics_snapshot(&db, Some(&cas_dir), 1_000, 1)?
        .cas
        .dedup_ratio;

    let cas = ContentAddressedStore::open(&cas_dir, &db_path)?;
    let block = vec![0x55u8; 16_384];
    cas.put_and_attach("me", "f1.bin", &block)?;
    let r1 = collect_metrics_snapshot(&db, Some(&cas_dir), 2_000, 2)?
        .cas
        .dedup_ratio;

    cas.put_and_attach("me", "f2.bin", &block)?;
    let r2 = collect_metrics_snapshot(&db, Some(&cas_dir), 3_000, 3)?
        .cas
        .dedup_ratio;

    cas.put_and_attach("me", "f3.bin", &block)?;
    let prom = render_combined_prometheus_at(&db, Some(&cas_dir), 4_000, 4)?;
    let parsed = parse_prometheus_text(&prom)?;
    let r3 = parsed
        .get_unlabeled("onedrive_cas_dedup_ratio")
        .unwrap_or(-1.0);

    // Also test FastCDC chunked dedup ratio with 4 KiB prepend on 512 KiB file.
    let g2 = TempDirGuard::new("metrics-212-cdc")?;
    let db2_path = g2.path().join(".onedrive-rs-state.db");
    let db2 = SyncDb::open(&db2_path)?;
    let cas2 = ContentAddressedStore::open(g2.path().join("cas"), &db2_path)?;
    let base = pseudo_random_bytes(512 * 1024, 0x8888);
    let mut prep = vec![0x99u8; 4096];
    prep.extend_from_slice(&base);
    store_chunked_bytes(&cas2, "me", "v1.bin", &base, &FastCdcConfig::default())?;
    store_chunked_bytes(&cas2, "me", "v2.bin", &prep, &FastCdcConfig::default())?;
    let r_cdc = collect_metrics_snapshot(&db2, Some(&g2.path().join("cas")), 5_000, 5)?
        .cas
        .dedup_ratio;

    let ok = r0 == 0.0
        && r1 == 0.0
        && (r2 - 0.5).abs() < 1e-6
        && (r3 - (2.0 / 3.0)).abs() < 1e-5
        && r_cdc > 0.40
        && compute_dedup_ratio(0, 0) == 0.0;
    Ok((
        ok,
        format!("empty={r0:.2} 1x={r1:.2} 2x={r2:.2} 3x={r3:.6} fastcdc_2rev={r_cdc:.4}"),
    ))
}

fn eval_metrics_sync_errors_vault_throttle(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("metrics-213")?;
    let root = g.path().join("sync");
    let t0 = 10_000_000_000_000i64;
    let mut client = DiskSyncClient::open(fast_config(root.clone(), "h", server.base_url()))?;

    client.init_personal_vault(
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            kdf_iterations: 32,
            start_locked: true,
            ..VaultInitOptions::default()
        },
        "err-pass",
        t0,
    )?;

    // Error #1: locked Personal Vault refuses sync!
    let _ = client.sync_once_at(SyncRunOptions::default(), t0 + 1_000_000_000);
    // Pause sync -> throttle_paused = 1, vault_locked = 1.
    client.pause_sync(Some("offline".into()), None, t0 + 2_000_000_000)?;

    let p1 = parse_prometheus_text(&render_combined_prometheus_at(
        client.db(),
        None,
        t0 + 3_000_000_000,
        10_003,
    )?)?;
    let err1 = p1.get_for_drive("onedrive_sync_errors_total", "me") == Some(1.0);
    let paused1 = p1.get_for_drive("onedrive_throttle_paused", "me") == Some(1.0);
    let locked1 = p1.get_for_drive("onedrive_vault_locked", "me") == Some(1.0);

    // Resume + unlock -> paused=0, locked=0!
    client.resume_sync(t0 + 4_000_000_000)?;
    client.unlock_personal_vault("err-pass", t0 + 5_000_000_000)?;
    let p2 = parse_prometheus_text(&render_combined_prometheus_at(
        client.db(),
        None,
        t0 + 6_000_000_000,
        10_006,
    )?)?;
    let paused0 = p2.get_for_drive("onedrive_throttle_paused", "me") == Some(0.0);
    let locked0 = p2.get_for_drive("onedrive_vault_locked", "me") == Some(0.0);

    let ok = err1 && paused1 && locked1 && paused0 && locked0;
    Ok((
        ok,
        format!(
            "errors={err1} paused_1_to_0={paused1}/{paused0} locked_1_to_0={locked1}/{locked0}"
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct StrictPromFixture {
    required_metric_names: Vec<String>,
}

fn eval_metrics_prometheus_http_strict(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: StrictPromFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("metrics-214")?;
    let root = g.path().join("sync");
    let cas_dir = g.path().join("cas");

    let mut cfg = fast_config(root.clone(), "h", server.base_url());
    cfg.cas_dir = Some(cas_dir.clone());
    let mut client = DiskSyncClient::open(cfg)?;
    write_disk_file(&root, "hello.txt", b"prometheus-http-endpoint")?;
    client.sync_once()?;

    let db_path = root.join(".onedrive-rs-state.db");
    let prom_srv = MetricsHttpServer::start_with_cas("127.0.0.1:0", db_path, Some(cas_dir))?;
    let mut stream = TcpStream::connect(prom_srv.addr())?;
    stream.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    prom_srv.shutdown();

    let header_ok =
        resp.starts_with("HTTP/1.1 200 OK") && resp.contains("text/plain; version=0.0.4");
    let body = resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    let parsed = parse_prometheus_text(body)?;
    let all_present = f
        .required_metric_names
        .iter()
        .all(|name| parsed.helps.contains_key(name) && parsed.types.contains_key(name));

    let ok = header_ok && all_present && !parsed.samples.is_empty();
    Ok((
        ok,
        format!(
            "http_ok={header_ok} families={} samples={} required_ok={all_present}",
            parsed.types.len(),
            parsed.samples.len()
        ),
    ))
}

fn eval_sqlite_v7_to_v8_and_cli_pass10_e2e(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("v7-v8-cli-215")?;
    let root = g.path().join("sync");
    fs::create_dir_all(&root)?;
    let db_path = root.join(".onedrive-rs-state.db");

    // 1. Seed a v7 DB and verify non-destructive upgrade to v8!
    {
        let mut db = SyncDb::open(&db_path)?;
        db.upsert_item(&TrackedItem {
            item_id: "legacy-v7".into(),
            path: "keep.txt".into(),
            parent_id: Some("root".into()),
            etag: Some("\"e7\"".into()),
            ctag: None,
            quickxorhash: Some("q7".into()),
            size: 42,
            mtime_ns: Some(1_000),
            is_dir: false,
            placeholder_state: PlaceholderState::Hydrated,
            local_inode: None,
            is_executable: false,
            last_accessed_ns: Some(1_000),
        })?;
        db.set_meta("schema_version", Some("7"))?;
    }
    let db = SyncDb::open(&db_path)?;
    let v8_ok = db.get_meta("schema_version")?.as_deref()
        == Some(DB_SCHEMA_VERSION.to_string().as_str())
        && db.get_item_by_path("keep.txt")?.is_some();
    drop(db);

    // 2. Run real compiled CLI binary through vault-init, vault-verify, vault-lock, vault-unlock, throttle, pause, resume, metrics!
    let bin = find_cli_binary()?;
    let root_s = root.to_str().ok_or("non-utf8 path")?;

    let o_init = Command::new(&bin)
        .args([
            "vault-init",
            "--local",
            root_s,
            "--folder",
            "Personal Vault",
            "--passphrase",
            "e2e-pass-215",
            "--kdf-iterations",
            "64",
            "--json",
        ])
        .output()?;
    let o_lock = Command::new(&bin)
        .args(["vault-lock", "--local", root_s, "--json"])
        .output()?;
    let o_ver_locked = Command::new(&bin)
        .args(["vault-verify", "--local", root_s, "--json"])
        .output()?;
    let o_unlock = Command::new(&bin)
        .args([
            "vault-unlock",
            "--local",
            root_s,
            "--passphrase",
            "e2e-pass-215",
            "--json",
        ])
        .output()?;
    let o_ver_ok = Command::new(&bin)
        .args(["vault-verify", "--local", root_s, "--json"])
        .output()?;
    let o_th = Command::new(&bin)
        .args([
            "throttle",
            "--local",
            root_s,
            "--schedule",
            "mon-fri@09:00-18:00=256K/1M;default=unlimited",
            "--json",
        ])
        .output()?;
    let o_pause = Command::new(&bin)
        .args(["pause", "--local", root_s, "--reason", "cli-test", "--json"])
        .output()?;
    let o_met = Command::new(&bin)
        .args(["metrics", "--local", root_s])
        .output()?;
    let o_res = Command::new(&bin)
        .args(["resume", "--local", root_s, "--json"])
        .output()?;

    let met_txt = String::from_utf8(o_met.stdout)?;
    let prom_ok = parse_prometheus_text(&met_txt).is_ok()
        && met_txt.contains("onedrive_sync_bytes_uploaded_total")
        && met_txt.contains("onedrive_sync_conflicts_auto_merged_total")
        && met_txt.contains("onedrive_sharepoint_retention_blocked_total")
        && met_txt.contains("onedrive_cas_dedup_ratio")
        && met_txt.contains("onedrive_sync_errors_total");

    let cli_ok = o_init.status.success()
        && o_lock.status.success()
        && !o_ver_locked.status.success()
        && o_unlock.status.success()
        && o_ver_ok.status.success()
        && o_th.status.success()
        && o_pause.status.success()
        && o_met.status.success()
        && o_res.status.success()
        && prom_ok;

    let ok = v8_ok && cli_ok;
    Ok((
        ok,
        format!("v{DB_SCHEMA_VERSION}_ok={v8_ok} cli_e2e_ok={cli_ok} prom_ok={prom_ok}"),
    ))
}

fn eval_pass10_combined_invariants(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("combined-216")?;
    let root_a = g.path().join("a");
    let root_b = g.path().join("b");
    let cas_a = g.path().join("cas-a");
    let salt = [0xEE; 32];
    let t0 = current_time_ns();

    let mut cfg_a = fast_config(root_a.clone(), "a", server.base_url());
    cfg_a.cas_dir = Some(cas_a.clone());
    cfg_a.semantic_merge = true;
    let mut ca = DiskSyncClient::open(cfg_a)?;
    ca.init_personal_vault(
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            auto_lock_secs: 600,
            chunk_size: 16 * 1024,
            dedup_mode: true,
            kdf_iterations: 64,
            start_locked: false,
            salt_override: Some(salt),
            session_key_path: Some(root_a.join(VAULT_SESSION_KEY_FILENAME)),
            ..VaultInitOptions::default()
        },
        "combined-pass-216",
        t0,
    )?;

    let mut cfg_b = fast_config(root_b.clone(), "b", server.base_url());
    cfg_b.semantic_merge = true;
    let mut cb = DiskSyncClient::open(cfg_b)?;
    cb.init_personal_vault(
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            auto_lock_secs: 600,
            chunk_size: 16 * 1024,
            dedup_mode: true,
            kdf_iterations: 64,
            start_locked: false,
            salt_override: Some(salt),
            session_key_path: Some(root_b.join(VAULT_SESSION_KEY_FILENAME)),
            ..VaultInitOptions::default()
        },
        "combined-pass-216",
        t0,
    )?;

    // Upload encrypted Personal Vault files + duplicate public files + JSON + legal retention file.
    let dup = vec![0x4Au8; 8192];
    write_disk_file(
        &root_a,
        "Personal Vault/keys.bin",
        &pseudo_random_bytes(32_768, 0x216),
    )?;
    write_disk_file(&root_a, "Public/dup1.bin", &dup)?;
    write_disk_file(&root_a, "Public/dup2.bin", &dup)?;
    write_disk_file(&root_a, "Public/app.json", br#"{"k1": 1, "k2": 2}"#)?;
    write_disk_file(&root_a, "Public/legal.doc", b"retention-protected")?;

    ca.sync_once_at(SyncRunOptions::default(), t0 + 1_000_000_000)?;
    cb.sync_once_at(SyncRunOptions::default(), t0 + 2_000_000_000)?;

    // Concurrent JSON merge + Retention block + Throttle pause/resume + Auto-lock refusal!
    write_disk_file(&root_a, "Public/app.json", br#"{"k1": 100, "k2": 2}"#)?;
    write_disk_file(&root_b, "Public/app.json", br#"{"k1": 1, "k2": 200}"#)?;
    cb.sync_once_at(SyncRunOptions::default(), t0 + 3_000_000_000)?;

    server.apply_retention_label_in_drive(
        "me",
        "Public/legal.doc",
        "Hold-5Y",
        false,
        Some(false),
        Some(true),
        Some("hold"),
    );
    fs::remove_file(root_a.join("Public/legal.doc"))?;
    let rep_a2 = ca.sync_once_at(SyncRunOptions::default(), t0 + 4_000_000_000)?;

    // Pause -> refused -> resume!
    ca.pause_sync(Some("paused".into()), None, t0 + 5_000_000_000)?;
    let paused_ok = matches!(
        ca.sync_once_at(SyncRunOptions::default(), t0 + 6_000_000_000),
        Err(CoreError::SyncPaused { .. })
    );
    ca.resume_sync(t0 + 7_000_000_000)?;

    // Auto-lock at t0 + 700s -> refused + sync_errors incremented!
    let autolocked_ok = matches!(
        ca.sync_once_at(SyncRunOptions::default(), t0 + 700_000_000_000),
        Err(CoreError::VaultLocked { .. })
    );

    // Scrape live Prometheus endpoint and validate ALL 5 required Pass 10 metrics!
    let db_path = root_a.join(".onedrive-rs-state.db");
    let srv = MetricsHttpServer::start_with_cas("127.0.0.1:0", db_path, Some(cas_a))?;
    let mut s = TcpStream::connect(srv.addr())?;
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut raw = String::new();
    s.read_to_string(&mut raw)?;
    srv.shutdown();

    let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    let parsed = parse_prometheus_text(body)?;
    let bytes_up = parsed
        .get_for_drive("onedrive_sync_bytes_uploaded_total", "me")
        .unwrap_or(0.0);
    let merged = parsed
        .get_for_drive("onedrive_sync_conflicts_auto_merged_total", "me")
        .unwrap_or(0.0);
    let ret = parsed
        .get_for_drive("onedrive_sharepoint_retention_blocked_total", "me")
        .unwrap_or(0.0);
    let ratio = parsed
        .get_unlabeled("onedrive_cas_dedup_ratio")
        .unwrap_or(0.0);
    let errs = parsed
        .get_for_drive("onedrive_sync_errors_total", "me")
        .unwrap_or(0.0);
    let vlocked = parsed
        .get_for_drive("onedrive_vault_locked", "me")
        .unwrap_or(0.0);
    let db_bytes = ca
        .db()
        .get_metric_counter_for_drive("me", METRIC_BYTES_UPLOADED)?;

    let ok = rep_a2.semantic_merges == 1
        && rep_a2.retention_locked_paths.len() == 1
        && paused_ok
        && autolocked_ok
        && bytes_up == db_bytes as f64
        && bytes_up > 40_000.0
        && (merged - 1.0).abs() < 1e-6
        && (ret - 1.0).abs() < 1e-6
        && ratio > 0.10
        && (errs - 1.0).abs() < 1e-6
        && (vlocked - 1.0).abs() < 1e-6;
    Ok((
        ok,
        format!(
            "up={bytes_up:.0}B merged={merged:.0} ret={ret:.0} cas_ratio={ratio:.4} errs={errs:.0} vault_locked={vlocked:.0}"
        ),
    ))
}
