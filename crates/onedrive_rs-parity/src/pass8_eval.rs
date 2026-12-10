use onedrive_rs_core::{
    canonical_unicode_key, chunk_boundaries, collect_all_accounts_status, detach_chunked_file,
    diff_manifests, evaluate_mass_delete_guard, is_nfc, load_chunked_manifest, plan_three_way_sync,
    quickxorhash_base64, reconstruct_bytes, reconstruct_to_file, store_chunked_bytes,
    store_chunked_file, to_nfc, to_nfd, unicode_canonical_eq, validate_paths, AccountConfig,
    AccountConflictPolicy, AccountType, AccountsConfig, ContentAddressedStore, CoreError,
    CredentialStore, DiskSyncClient, DiskSyncConfig, FastCdcConfig, FastCdcStream,
    MassDeleteDirection, MassDeletePolicy, MultiAccountOrchestrator, OAuth2Token, SyncAction,
    SyncAllOptions, SyncConfig, SyncEntry, TreeSnapshot, UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass8-parity-{label}-{}-{idx}",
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

fn deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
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
    let status = Command::new("cargo")
        .args(["build", "-p", "onedrive_rs-cli"])
        .status()?;
    if !status.success() {
        return Err("failed to build onedrive_rs-cli".into());
    }
    let debug_bin = PathBuf::from("target/debug").join(bin_name);
    if debug_bin.is_file() {
        return Ok(debug_bin);
    }
    Err(format!(
        "onedrive-rs CLI binary not found at {}",
        candidate.display()
    )
    .into())
}

pub fn eval_pass8_fixture(
    kind: &str,
    fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "fastcdc_bounds_and_determinism" => Some(eval_fastcdc_bounds_and_determinism(fixture)),
        "fastcdc_prepend_4kib_10mib" => Some(eval_fastcdc_prepend_4kib_10mib(fixture)),
        "fastcdc_middle_insert_delete" => Some(eval_fastcdc_middle_insert_delete(fixture)),
        "fastcdc_append_overwrite_delta" => Some(eval_fastcdc_append_overwrite_delta(fixture)),
        "fastcdc_streaming_file_roundtrip" => Some(eval_fastcdc_streaming_file_roundtrip(fixture)),
        "fastcdc_cross_drive_gc_safety" => Some(eval_fastcdc_cross_drive_gc_safety(fixture)),
        "fastcdc_corrupted_chunk_rejection" => {
            Some(eval_fastcdc_corrupted_chunk_rejection(fixture))
        }
        "fastcdc_repeated_blocks_dedup" => Some(eval_fastcdc_repeated_blocks_dedup(fixture)),
        "fastcdc_custom_and_invalid_config" => {
            Some(eval_fastcdc_custom_and_invalid_config(fixture))
        }
        "fastcdc_update_rebind_gc" => Some(eval_fastcdc_update_rebind_gc(fixture)),
        "unicode_nfc_nfd_latin_diacritics" => Some(eval_unicode_nfc_nfd_latin_diacritics(fixture)),
        "unicode_nfc_nfd_hangul_kana" => Some(eval_unicode_nfc_nfd_hangul_kana(fixture)),
        "unicode_policy_file_dir_collisions" => {
            Some(eval_unicode_policy_file_dir_collisions(fixture))
        }
        "unicode_macos_windows_zero_pingpong" => {
            Some(eval_unicode_macos_windows_zero_pingpong(fixture))
        }
        "unicode_nfd_edit_propagates_nfc" => Some(eval_unicode_nfd_edit_propagates_nfc(fixture)),
        "unicode_nfd_nfc_divergent_conflict" => {
            Some(eval_unicode_nfd_nfc_divergent_conflict(fixture))
        }
        "unicode_two_local_files_preserved" => {
            Some(eval_unicode_two_local_files_preserved(fixture))
        }
        "unicode_live_two_client_no_pingpong" => {
            Some(eval_unicode_live_two_client_no_pingpong(fixture))
        }
        "unicode_live_colliding_disk_sync" => Some(eval_unicode_live_colliding_disk_sync(fixture)),
        "unicode_dir_and_case_collision" => Some(eval_unicode_dir_and_case_collision(fixture)),
        "accounts_toml_parse_validate" => Some(eval_accounts_toml_parse_validate(fixture)),
        "multi_account_isolated_live" => Some(eval_multi_account_isolated_live(fixture)),
        "multi_account_fault_isolation_0644" => {
            Some(eval_multi_account_fault_isolation_0644(fixture))
        }
        "multi_account_conflict_policies" => Some(eval_multi_account_conflict_policies(fixture)),
        "multi_account_bandwidth_policies" => Some(eval_multi_account_bandwidth_policies(fixture)),
        "multi_account_status_all_json" => Some(eval_multi_account_status_all_json(fixture)),
        "multi_account_shared_cas_dedup" => Some(eval_multi_account_shared_cas_dedup(fixture)),
        "cli_pass8_sync_all_status_cdc_e2e" => {
            Some(eval_cli_pass8_sync_all_status_cdc_e2e(fixture))
        }
        "scale_100000_files_plan_and_guard" => {
            Some(eval_scale_100000_files_plan_and_guard(fixture))
        }
        "pass8_combined_invariants" => Some(eval_pass8_combined_invariants(fixture)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 127-136. FastCDC Content-Defined Chunking & Block-Level Delta Dedup
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct FastCdcBoundsFixture {
    sizes: Vec<usize>,
    seed: u64,
}

fn eval_fastcdc_bounds_and_determinism(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FastCdcBoundsFixture = serde_json::from_value(fixture)?;
    let cfg = FastCdcConfig::default();
    let mut total_chunks = 0usize;

    for &sz in &f.sizes {
        let data = deterministic_bytes(sz, f.seed ^ sz as u64);
        let r1 = chunk_boundaries(&data, &cfg)?;
        let r2 = chunk_boundaries(&data, &cfg)?;
        if r1 != r2 {
            return Ok((false, format!("non-deterministic boundaries for size={sz}")));
        }

        let mut cursor = 0u64;
        for (idx, r) in r1.iter().enumerate() {
            if r.offset != cursor || r.length == 0 || r.length > cfg.max_size {
                return Ok((false, format!("invalid chunk range {r:?} for size={sz}")));
            }
            if idx + 1 < r1.len() && r.length < cfg.min_size {
                return Ok((
                    false,
                    format!("non-final chunk below min_size: {r:?} for size={sz}"),
                ));
            }
            cursor += r.length as u64;
        }
        if cursor != sz as u64 {
            return Ok((false, format!("coverage mismatch {cursor} != {sz}")));
        }

        // Verify FastCdcStream produces exact identical chunks.
        let mut stream = FastCdcStream::new(Cursor::new(&data), cfg)?;
        let mut s_ranges = Vec::new();
        while let Some((off, ch)) = stream.next_chunk()? {
            s_ranges.push((off, ch.len()));
        }
        let exp: Vec<(u64, usize)> = r1.iter().map(|r| (r.offset, r.length)).collect();
        if s_ranges != exp {
            return Ok((false, format!("streaming mismatch for size={sz}")));
        }
        total_chunks += r1.len();
    }

    Ok((
        true,
        format!(
            "verified {} sizes (incl. 0-byte & boundaries), total_chunks={total_chunks}",
            f.sizes.len()
        ),
    ))
}

#[derive(Debug, Clone, Deserialize)]
pub struct FastCdcPrependFixture {
    pub file_size_bytes: usize,
    pub prepend_bytes: usize,
    pub min_reuse_pct: f64,
    pub seed: u64,
}

#[derive(Debug, Clone)]
pub struct FastCdcBenchResult {
    pub file_size_bytes: usize,
    pub chunk_ms: f64,
    pub throughput_mib_s: f64,
    pub total_chunks_v2: usize,
    pub dedup_chunks_v2: usize,
    pub chunk_reuse_pct: f64,
    pub byte_reuse_pct: f64,
    pub lossless_qxh_ok: bool,
}

pub fn run_fastcdc_10mib_prepend_bench(
    f: &FastCdcPrependFixture,
) -> Result<FastCdcBenchResult, Box<dyn std::error::Error>> {
    let guard = TempDirGuard::new("cdc-10mib")?;
    let cas = ContentAddressedStore::open_in_memory_index(guard.path().join("cas"))?;
    let cfg = FastCdcConfig::default();

    let v1 = deterministic_bytes(f.file_size_bytes, f.seed);
    let qxh_v1 = quickxorhash_base64(&v1);

    let t_chunk = Instant::now();
    let _bounds_only = chunk_boundaries(&v1, &cfg)?;
    let chunk_secs = t_chunk.elapsed().as_secs_f64();
    let throughput_mib_s = (f.file_size_bytes as f64 / (1024.0 * 1024.0)) / chunk_secs.max(1e-9);

    let r1 = store_chunked_bytes(&cas, "me", "media/archive.bin", &v1, &cfg)?;

    let prefix = deterministic_bytes(f.prepend_bytes, f.seed.wrapping_add(99));
    let mut v2 = Vec::with_capacity(prefix.len() + v1.len());
    v2.extend_from_slice(&prefix);
    v2.extend_from_slice(&v1);
    let qxh_v2 = quickxorhash_base64(&v2);

    let r2 = store_chunked_bytes(&cas, "me", "media/archive-v2.bin", &v2, &cfg)?;
    let delta = diff_manifests(&r1.manifest, &r2.manifest);

    let rec_v1 = reconstruct_bytes(&cas, &r1.manifest)?;
    let rec_v2 = reconstruct_bytes(&cas, &r2.manifest)?;

    let lossless_qxh_ok = rec_v1 == v1
        && rec_v2 == v2
        && quickxorhash_base64(&rec_v1) == qxh_v1
        && quickxorhash_base64(&rec_v2) == qxh_v2
        && r1.manifest.file_quickxorhash == qxh_v1
        && r2.manifest.file_quickxorhash == qxh_v2
        && delta.chunk_reuse_pct >= f.min_reuse_pct;

    Ok(FastCdcBenchResult {
        file_size_bytes: f.file_size_bytes,
        chunk_ms: chunk_secs * 1000.0,
        throughput_mib_s,
        total_chunks_v2: r2.total_chunks,
        dedup_chunks_v2: r2.deduplicated_chunks,
        chunk_reuse_pct: r2.chunk_reuse_pct,
        byte_reuse_pct: r2.byte_reuse_pct,
        lossless_qxh_ok,
    })
}

fn eval_fastcdc_prepend_4kib_10mib(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FastCdcPrependFixture = serde_json::from_value(fixture)?;
    let r = run_fastcdc_10mib_prepend_bench(&f)?;
    let ok = r.chunk_reuse_pct >= f.min_reuse_pct && r.lossless_qxh_ok;
    Ok((
        ok,
        format!(
            "size={}B chunks={}/{} reused ({:.2}% chunks, {:.2}% bytes) lossless_qxh={} throughput={:.1} MiB/s",
            r.file_size_bytes,
            r.dedup_chunks_v2,
            r.total_chunks_v2,
            r.chunk_reuse_pct,
            r.byte_reuse_pct,
            r.lossless_qxh_ok,
            r.throughput_mib_s
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct FastCdcMiddleFixture {
    file_size_bytes: usize,
    insert_offset: usize,
    insert_bytes: usize,
    delete_offset: usize,
    delete_bytes: usize,
    min_reuse_pct: f64,
    seed: u64,
}

fn eval_fastcdc_middle_insert_delete(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FastCdcMiddleFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("cdc-mid")?;
    let cas = ContentAddressedStore::open_in_memory_index(guard.path().join("cas"))?;
    let cfg = FastCdcConfig::default();

    let v1 = deterministic_bytes(f.file_size_bytes, f.seed);
    let r1 = store_chunked_bytes(&cas, "me", "doc/base.bin", &v1, &cfg)?;

    let ins = deterministic_bytes(f.insert_bytes, f.seed + 7);
    let mut v2 = Vec::with_capacity(v1.len() + f.insert_bytes);
    v2.extend_from_slice(&v1[..f.insert_offset]);
    v2.extend_from_slice(&ins);
    v2.extend_from_slice(&v1[f.insert_offset..f.delete_offset]);
    v2.extend_from_slice(&v1[(f.delete_offset + f.delete_bytes)..]);

    let r2 = store_chunked_bytes(&cas, "me", "doc/edited.bin", &v2, &cfg)?;
    let rec = reconstruct_bytes(&cas, &r2.manifest)?;
    let ok = r2.chunk_reuse_pct >= f.min_reuse_pct
        && rec == v2
        && quickxorhash_base64(&rec) == quickxorhash_base64(&v2)
        && r1.total_chunks > 0;
    Ok((
        ok,
        format!(
            "reused={}/{} ({:.2}% chunks, {:.2}% bytes) lossless={}",
            r2.deduplicated_chunks,
            r2.total_chunks,
            r2.chunk_reuse_pct,
            r2.byte_reuse_pct,
            rec == v2
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct FastCdcAppendOverwriteFixture {
    file_size_bytes: usize,
    overwrite_offset: usize,
    overwrite_bytes: usize,
    append_bytes: usize,
    min_reuse_pct: f64,
    seed: u64,
}

fn eval_fastcdc_append_overwrite_delta(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FastCdcAppendOverwriteFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("cdc-app")?;
    let cas = ContentAddressedStore::open_in_memory_index(guard.path().join("cas"))?;
    let cfg = FastCdcConfig::default();

    let v1 = deterministic_bytes(f.file_size_bytes, f.seed);
    let r1 = store_chunked_bytes(&cas, "me", "db/v1.bin", &v1, &cfg)?;

    let mut v2 = v1.clone();
    let patch = deterministic_bytes(f.overwrite_bytes, f.seed + 31);
    v2[f.overwrite_offset..f.overwrite_offset + f.overwrite_bytes].copy_from_slice(&patch);
    v2.extend_from_slice(&deterministic_bytes(f.append_bytes, f.seed + 53));

    let r2 = store_chunked_bytes(&cas, "me", "db/v2.bin", &v2, &cfg)?;
    let delta = diff_manifests(&r1.manifest, &r2.manifest);
    let rec = reconstruct_bytes(&cas, &r2.manifest)?;
    let ok = delta.chunk_reuse_pct >= f.min_reuse_pct
        && delta.reused_bytes + delta.transfer_bytes == v2.len() as u64
        && rec == v2;
    Ok((
        ok,
        format!(
            "delta_reused={}/{} ({:.2}%) transfer_bytes={} total_bytes={}",
            delta.reused_chunks,
            delta.new_chunk_count,
            delta.chunk_reuse_pct,
            delta.transfer_bytes,
            delta.new_total_size
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct FastCdcStreamFileFixture {
    file_size_bytes: usize,
    seed: u64,
}

fn eval_fastcdc_streaming_file_roundtrip(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FastCdcStreamFileFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("cdc-stream")?;
    let cas = ContentAddressedStore::open_standalone(guard.path().join("cas"))?;
    let cfg = FastCdcConfig::default();

    let bytes = deterministic_bytes(f.file_size_bytes, f.seed);
    let src = guard.path().join("source.bin");
    let dst = guard.path().join("reconstructed.bin");
    fs::write(&src, &bytes)?;

    let rep = store_chunked_file(&cas, "me", "stream/source.bin", &src, &cfg)?;
    let loaded =
        load_chunked_manifest(&cas, "me", "stream/source.bin")?.ok_or("manifest not persisted")?;
    let written = reconstruct_to_file(&cas, &loaded, &dst)?;
    let restored = fs::read(&dst)?;

    let ok = written == bytes.len() as u64
        && restored == bytes
        && quickxorhash_base64(&restored) == quickxorhash_base64(&bytes)
        && loaded == rep.manifest;
    Ok((
        ok,
        format!(
            "streamed={}B chunks={} restored_exact={}",
            written,
            rep.total_chunks,
            restored == bytes
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct FastCdcCrossDriveFixture {
    file_size_bytes: usize,
    prepend_bytes: usize,
    seed: u64,
}

fn eval_fastcdc_cross_drive_gc_safety(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FastCdcCrossDriveFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("cdc-xdrive")?;
    let cas = ContentAddressedStore::open_standalone(guard.path().join("cas"))?;
    let cfg = FastCdcConfig::default();

    let v1 = deterministic_bytes(f.file_size_bytes, f.seed);
    let mut v2 = deterministic_bytes(f.prepend_bytes, f.seed + 11);
    v2.extend_from_slice(&v1);

    let r1 = store_chunked_bytes(&cas, "personal", "shared/deck.bin", &v1, &cfg)?;
    let r2 = store_chunked_bytes(&cas, "sharepoint-eng", "team/deck-v2.bin", &v2, &cfg)?;

    let detached = detach_chunked_file(&cas, "personal", "shared/deck.bin")?;
    let gc = cas.gc()?;

    let m2 = load_chunked_manifest(&cas, "sharepoint-eng", "team/deck-v2.bin")?
        .ok_or("surviving manifest missing")?;
    let restored_v2 = reconstruct_bytes(&cas, &m2)?;
    let verify = cas.verify_integrity()?;

    let ok = r1.total_chunks > 0
        && r2.deduplicated_chunks > 0
        && detached >= 1
        && gc.blobs_removed >= 1
        && restored_v2 == v2
        && verify.corrupted_blobs.is_empty()
        && verify.missing_blobs.is_empty();
    Ok((
        ok,
        format!(
            "cross_drive_dedup_chunks={} detached={} gc_removed={} surviving_exact={}",
            r2.deduplicated_chunks,
            detached,
            gc.blobs_removed,
            restored_v2 == v2
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct FastCdcBitrotFixture {
    file_size_bytes: usize,
    seed: u64,
}

fn eval_fastcdc_corrupted_chunk_rejection(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FastCdcBitrotFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("cdc-bitrot")?;
    let cas = ContentAddressedStore::open_standalone(guard.path().join("cas"))?;
    let cfg = FastCdcConfig::default();

    let data = deterministic_bytes(f.file_size_bytes, f.seed);
    let rep = store_chunked_bytes(&cas, "me", "vid/clip.bin", &data, &cfg)?;
    let victim = rep
        .manifest
        .chunks
        .first()
        .ok_or("expected at least 1 chunk")?;
    let blob_path = cas.blob_path(&victim.key)?;
    let mut raw = fs::read(&blob_path)?;
    if let Some(b) = raw.first_mut() {
        *b ^= 0x01;
    }
    fs::write(&blob_path, &raw)?;

    let mem_res = reconstruct_bytes(&cas, &rep.manifest);
    let file_res = reconstruct_to_file(&cas, &rep.manifest, &guard.path().join("out.bin"));
    let rejected_mem = matches!(mem_res, Err(CoreError::HashMismatch { .. }));
    let rejected_file = matches!(file_res, Err(CoreError::HashMismatch { .. }));
    let no_corrupt_out = !guard.path().join("out.bin").exists();

    let ok = rejected_mem && rejected_file && no_corrupt_out;
    Ok((
        ok,
        format!(
            "rejected_mem={rejected_mem} rejected_file={rejected_file} no_corrupt_out={no_corrupt_out}"
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct FastCdcRepeatedFixture {
    block_size: usize,
    repeat_count: usize,
    seed: u64,
}

fn eval_fastcdc_repeated_blocks_dedup(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FastCdcRepeatedFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("cdc-repeat")?;
    let cas = ContentAddressedStore::open_in_memory_index(guard.path().join("cas"))?;
    let cfg = FastCdcConfig::default();

    let block = deterministic_bytes(f.block_size, f.seed);
    let mut data = Vec::with_capacity(f.block_size * f.repeat_count);
    for _ in 0..f.repeat_count {
        data.extend_from_slice(&block);
    }

    let rep = store_chunked_bytes(&cas, "me", "vm/repeated.img", &data, &cfg)?;
    let rec = reconstruct_bytes(&cas, &rep.manifest)?;
    let ok = rep.unique_chunks < rep.total_chunks
        && rep.deduplicated_chunks > 0
        && rec == data
        && quickxorhash_base64(&rec) == rep.manifest.file_quickxorhash;
    Ok((
        ok,
        format!(
            "total_chunks={} unique_chunks={} intra_dedup_chunks={} lossless={}",
            rep.total_chunks,
            rep.unique_chunks,
            rep.deduplicated_chunks,
            rec == data
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct FastCdcCustomCfgFixture {
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    file_size_bytes: usize,
    seed: u64,
}

fn eval_fastcdc_custom_and_invalid_config(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FastCdcCustomCfgFixture = serde_json::from_value(fixture)?;
    let valid_cfg = FastCdcConfig::new(f.min_size, f.avg_size, f.max_size, 2)?;
    let data = deterministic_bytes(f.file_size_bytes, f.seed);
    let bounds = chunk_boundaries(&data, &valid_cfg)?;

    let invalid_small = FastCdcConfig::new(32, 1024, 4096, 2).is_err();
    let invalid_order1 = FastCdcConfig::new(4096, 4096, 8192, 2).is_err();
    let invalid_order2 = FastCdcConfig::new(1024, 8192, 8192, 2).is_err();
    let invalid_nc = FastCdcConfig::new(1024, 4096, 16384, 9).is_err();

    let ok = !bounds.is_empty() && invalid_small && invalid_order1 && invalid_order2 && invalid_nc;
    Ok((
        ok,
        format!(
            "custom_chunks={} invalid_rejected=({invalid_small},{invalid_order1},{invalid_order2},{invalid_nc})",
            bounds.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct FastCdcUpdateRebindFixture {
    file_size_bytes: usize,
    seed: u64,
}

fn eval_fastcdc_update_rebind_gc(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FastCdcUpdateRebindFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("cdc-rebind")?;
    let cas = ContentAddressedStore::open_standalone(guard.path().join("cas"))?;
    let cfg = FastCdcConfig::default();

    let v1 = deterministic_bytes(f.file_size_bytes, f.seed);
    let mut v2 = deterministic_bytes(2048, f.seed + 1);
    v2.extend_from_slice(&v1);
    let mut v3 = deterministic_bytes(4096, f.seed + 2);
    v3.extend_from_slice(&v1);

    let _r1 = store_chunked_bytes(&cas, "me", "work/live.bin", &v1, &cfg)?;
    let _r2 = store_chunked_bytes(&cas, "me", "work/live.bin", &v2, &cfg)?;
    let r3 = store_chunked_bytes(&cas, "me", "work/live.bin", &v3, &cfg)?;

    let gc = cas.gc()?;
    let loaded = load_chunked_manifest(&cas, "me", "work/live.bin")?.ok_or("missing v3")?;
    let rec = reconstruct_bytes(&cas, &loaded)?;

    let ok = gc.blobs_removed >= 2 && rec == v3 && r3.deduplicated_chunks > 0;
    Ok((
        ok,
        format!(
            "rebind_v3_dedup_chunks={} gc_reclaimed_blobs={} v3_exact={}",
            r3.deduplicated_chunks,
            gc.blobs_removed,
            rec == v3
        ),
    ))
}

// ---------------------------------------------------------------------------
// 137-146. Cross-Platform Unicode NFC vs NFD Normalization Collision Defense
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct UnicodePairFixture {
    pairs: Vec<(String, String)>,
}

fn eval_unicode_nfc_nfd_latin_diacritics(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: UnicodePairFixture = serde_json::from_value(fixture)?;
    for (nfc, nfd) in &f.pairs {
        if !is_nfc(nfc)
            || is_nfc(nfd)
            || to_nfc(nfd) != *nfc
            || !unicode_canonical_eq(nfc, nfd)
            || canonical_unicode_key(nfc) != canonical_unicode_key(nfd)
        {
            return Ok((false, format!("mismatch on pair ({nfc:?}, {nfd:?})")));
        }
    }
    Ok((
        true,
        format!(
            "verified {} Latin/Vietnamese/Greek/Cyrillic NFC<->NFD pairs",
            f.pairs.len()
        ),
    ))
}

fn eval_unicode_nfc_nfd_hangul_kana(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: UnicodePairFixture = serde_json::from_value(fixture)?;
    for (nfc, nfd) in &f.pairs {
        if !is_nfc(nfc)
            || is_nfc(nfd)
            || to_nfc(nfd) != *nfc
            || to_nfd(nfc) != *nfd
            || !unicode_canonical_eq(nfc, nfd)
        {
            return Ok((false, format!("Hangul/Kana mismatch on ({nfc:?}, {nfd:?})")));
        }
    }
    Ok((
        true,
        format!(
            "verified {} Hangul & Japanese Kana NFC<->NFD pairs",
            f.pairs.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct UnicodePolicyFixture {
    paths: Vec<String>,
    expected_unicode_collisions: usize,
    expected_case_collisions: usize,
}

fn eval_unicode_policy_file_dir_collisions(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: UnicodePolicyFixture = serde_json::from_value(fixture)?;
    let refs: Vec<&str> = f.paths.iter().map(String::as_str).collect();
    let rep = validate_paths(refs);
    let ok = rep.unicode_collisions.len() == f.expected_unicode_collisions
        && rep.case_collisions.len() == f.expected_case_collisions
        && !rep.is_clean();
    Ok((
        ok,
        format!(
            "unicode_collisions={} case_collisions={}",
            rep.unicode_collisions.len(),
            rep.case_collisions.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct UnicodePingPongFixture {
    nfc_path: String,
    nfd_path: String,
    hash: String,
    cycles: usize,
}

fn eval_unicode_macos_windows_zero_pingpong(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: UnicodePingPongFixture = serde_json::from_value(fixture)?;
    let mut base = TreeSnapshot::new();
    let mut local = TreeSnapshot::new();
    let mut remote = TreeSnapshot::new();
    base.insert(
        f.nfc_path.clone(),
        SyncEntry::file(&f.nfc_path, &f.hash, 64),
    );
    local.insert(
        f.nfd_path.clone(),
        SyncEntry::file(&f.nfd_path, &f.hash, 64),
    );
    remote.insert(
        f.nfc_path.clone(),
        SyncEntry::file(&f.nfc_path, &f.hash, 64),
    );

    let mut total_actions = 0usize;
    for _ in 0..f.cycles {
        let plan = plan_three_way_sync(&base, &local, &remote, &SyncConfig::default());
        total_actions += plan.actions.len();
    }
    let ok = total_actions == 0;
    Ok((
        ok,
        format!("cycles={} total_pingpong_actions={total_actions}", f.cycles),
    ))
}

#[derive(Debug, Deserialize)]
struct UnicodeEditFixture {
    nfc_path: String,
    nfd_path: String,
    base_hash: String,
    new_hash: String,
}

fn eval_unicode_nfd_edit_propagates_nfc(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: UnicodeEditFixture = serde_json::from_value(fixture)?;
    let mut base = TreeSnapshot::new();
    let mut local = TreeSnapshot::new();
    let mut remote = TreeSnapshot::new();
    base.insert(
        f.nfc_path.clone(),
        SyncEntry::file(&f.nfc_path, &f.base_hash, 64),
    );
    local.insert(
        f.nfd_path.clone(),
        SyncEntry::file(&f.nfd_path, &f.new_hash, 96),
    );
    remote.insert(
        f.nfc_path.clone(),
        SyncEntry::file(&f.nfc_path, &f.base_hash, 64),
    );

    let plan_up = plan_three_way_sync(&base, &local, &remote, &SyncConfig::default());
    let up_ok = plan_up.actions.len() == 1
        && matches!(
            plan_up.actions.first(),
            Some(SyncAction::Upload { path, hash, .. }) if path == &f.nfc_path && hash == &f.new_hash
        );

    // Symmetric: Windows NFC remote edited while macOS NFD unchanged -> single Download!
    let mut local_same = TreeSnapshot::new();
    let mut remote_edited = TreeSnapshot::new();
    local_same.insert(
        f.nfd_path.clone(),
        SyncEntry::file(&f.nfd_path, &f.base_hash, 64),
    );
    remote_edited.insert(
        f.nfc_path.clone(),
        SyncEntry::file(&f.nfc_path, &f.new_hash, 128),
    );
    let plan_dl = plan_three_way_sync(&base, &local_same, &remote_edited, &SyncConfig::default());
    let dl_ok = plan_dl.actions.len() == 1
        && matches!(
            plan_dl.actions.first(),
            Some(SyncAction::Download { path, hash, .. }) if path == &f.nfc_path && hash == &f.new_hash
        );

    Ok((
        up_ok && dl_ok,
        format!("local_nfd_upload_ok={up_ok} remote_nfc_download_ok={dl_ok}"),
    ))
}

#[derive(Debug, Deserialize)]
struct UnicodeDivergentFixture {
    nfc_path: String,
    nfd_path: String,
    base_hash: String,
    local_hash: String,
    remote_hash: String,
    host_name: String,
}

fn eval_unicode_nfd_nfc_divergent_conflict(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: UnicodeDivergentFixture = serde_json::from_value(fixture)?;
    let mut base = TreeSnapshot::new();
    let mut local = TreeSnapshot::new();
    let mut remote = TreeSnapshot::new();
    base.insert(
        f.nfc_path.clone(),
        SyncEntry::file(&f.nfc_path, &f.base_hash, 64),
    );
    local.insert(
        f.nfd_path.clone(),
        SyncEntry::file(&f.nfd_path, &f.local_hash, 70),
    );
    remote.insert(
        f.nfc_path.clone(),
        SyncEntry::file(&f.nfc_path, &f.remote_hash, 80),
    );

    let cfg = SyncConfig {
        host_name: f.host_name.clone(),
        ..SyncConfig::default()
    };
    let plan = plan_three_way_sync(&base, &local, &remote, &cfg);
    let ok = plan.actions.len() == 1
        && matches!(
            plan.actions.first(),
            Some(SyncAction::ResolveEditEditConflict {
                path,
                local_source_path,
                conflict_copy_path,
                local_hash,
                remote_hash,
            }) if path == &f.nfc_path
                && local_source_path.as_deref() == Some(f.nfd_path.as_str())
                && is_nfc(conflict_copy_path)
                && local_hash == &f.local_hash
                && remote_hash == &f.remote_hash
        );
    Ok((ok, format!("actions={:?}", plan.actions)))
}

#[derive(Debug, Deserialize)]
struct UnicodeTwoLocalFixture {
    nfc_path: String,
    nfd_path: String,
    nfc_hash: String,
    nfd_hash: String,
    host_name: String,
}

fn eval_unicode_two_local_files_preserved(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: UnicodeTwoLocalFixture = serde_json::from_value(fixture)?;
    let mut local = TreeSnapshot::new();
    local.insert(
        f.nfc_path.clone(),
        SyncEntry::file(&f.nfc_path, &f.nfc_hash, 100),
    );
    local.insert(
        f.nfd_path.clone(),
        SyncEntry::file(&f.nfd_path, &f.nfd_hash, 200),
    );

    let cfg = SyncConfig {
        host_name: f.host_name.clone(),
        ..SyncConfig::default()
    };
    let plan = plan_three_way_sync(&TreeSnapshot::new(), &local, &TreeSnapshot::new(), &cfg);

    let has_preserve = plan.actions.iter().any(|a| {
        matches!(
            a,
            SyncAction::ResolveUnicodeCollision {
                source_path,
                canonical_path,
                preserved_copy_path,
                hash,
                ..
            } if source_path == &f.nfd_path
                && canonical_path == &f.nfc_path
                && is_nfc(preserved_copy_path)
                && hash == &f.nfd_hash
        )
    });
    let has_winner = plan.actions.iter().any(|a| {
        matches!(
            a,
            SyncAction::Upload { path, hash, .. } if path == &f.nfc_path && hash == &f.nfc_hash
        )
    });
    let ok = has_preserve && has_winner && plan.validation.unicode_collisions.len() == 1;
    Ok((
        ok,
        format!(
            "preserved_nfd={has_preserve} winner_upload={has_winner} actions={}",
            plan.actions.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct UnicodeLiveTwoClientFixture {
    nfd_path: String,
    nfc_path: String,
    v1_body: String,
    v2_body: String,
    v3_body: String,
    idle_cycles: usize,
}

fn eval_unicode_live_two_client_no_pingpong(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: UnicodeLiveTwoClientFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("uni-live-2c")?;
    let dir_mac = guard.path().join("macos_nfd");
    let dir_win = guard.path().join("windows_nfc");

    // Client A writes NFD filename (simulating macOS APFS/HFS+).
    write_disk_file(&dir_mac, &f.nfd_path, f.v1_body.as_bytes())?;

    let mut mac_client =
        DiskSyncClient::open(fast_config(dir_mac.clone(), "macbook", server.base_url()))?;
    let mut win_client =
        DiskSyncClient::open(fast_config(dir_win.clone(), "win11", server.base_url()))?;

    // Cycle 1: macOS uploads NFD -> server stores canonical NFC -> Windows downloads NFC.
    let r_mac1 = mac_client.sync_once()?;
    let r_win1 = win_client.sync_once()?;
    let win_got_v1 = fs::read(dir_win.join(&f.nfc_path))? == f.v1_body.as_bytes();

    // Alternating idle cycles must emit ZERO actions on BOTH clients (zero rename ping-pong!).
    let mut idle_actions = 0usize;
    for _ in 0..f.idle_cycles {
        idle_actions += mac_client.sync_once()?.plan.actions.len();
        idle_actions += win_client.sync_once()?.plan.actions.len();
    }

    // Windows edits NFC file -> macOS pulls update seamlessly without duplicating or renaming.
    write_disk_file(&dir_win, &f.nfc_path, f.v2_body.as_bytes())?;
    win_client.sync_once()?;
    let r_mac_v2 = mac_client.sync_once()?;
    let mac_got_v2 = fs::read(dir_mac.join(&f.nfd_path))? == f.v2_body.as_bytes();

    // macOS edits NFD file -> Windows pulls v3 seamlessly.
    write_disk_file(&dir_mac, &f.nfd_path, f.v3_body.as_bytes())?;
    mac_client.sync_once()?;
    win_client.sync_once()?;
    let win_got_v3 = fs::read(dir_win.join(&f.nfc_path))? == f.v3_body.as_bytes();

    // Final idle verification -> still 0 actions!
    let final_idle =
        mac_client.sync_once()?.plan.actions.len() + win_client.sync_once()?.plan.actions.len();

    let ok = r_mac1.applied_actions >= 1
        && r_win1.applied_actions >= 1
        && win_got_v1
        && idle_actions == 0
        && r_mac_v2.applied_actions == 1
        && mac_got_v2
        && win_got_v3
        && final_idle == 0;
    Ok((
        ok,
        format!(
            "win_v1={win_got_v1} idle_actions={idle_actions} mac_v2={mac_got_v2} win_v3={win_got_v3} final_idle={final_idle}"
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct UnicodeLiveCollidingDiskFixture {
    nfc_path: String,
    nfd_path: String,
    nfc_body: String,
    nfd_body: String,
}

fn eval_unicode_live_colliding_disk_sync(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: UnicodeLiveCollidingDiskFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("uni-live-col")?;
    let dir_a = guard.path().join("client_a");
    let dir_b = guard.path().join("client_b");

    // Write TWO distinct colliding files (NFC + NFD) in the same directory on Linux ext4!
    write_disk_file(&dir_a, &f.nfc_path, f.nfc_body.as_bytes())?;
    write_disk_file(&dir_a, &f.nfd_path, f.nfd_body.as_bytes())?;

    let mut client_a =
        DiskSyncClient::open(fast_config(dir_a.clone(), "linux-a", server.base_url()))?;
    let mut client_b =
        DiskSyncClient::open(fast_config(dir_b.clone(), "win-b", server.base_url()))?;

    let rep_a = client_a.sync_once()?;
    let preserved_path = rep_a.plan.actions.iter().find_map(|a| {
        if let SyncAction::ResolveUnicodeCollision {
            preserved_copy_path,
            ..
        } = a
        {
            Some(preserved_copy_path.clone())
        } else {
            None
        }
    });
    let Some(preserved_path) = preserved_path else {
        return Ok((false, "expected ResolveUnicodeCollision action".into()));
    };

    let _rep_b = client_b.sync_once()?;
    let a_nfc_ok = fs::read(dir_a.join(&f.nfc_path))? == f.nfc_body.as_bytes();
    let a_pres_ok = fs::read(dir_a.join(&preserved_path))? == f.nfd_body.as_bytes();
    let b_nfc_ok = fs::read(dir_b.join(&f.nfc_path))? == f.nfc_body.as_bytes();
    let b_pres_ok = fs::read(dir_b.join(&preserved_path))? == f.nfd_body.as_bytes();

    // Next cycle on both clients must converge cleanly to 0 actions!
    let settled = client_a.sync_once()?.plan.actions.is_empty()
        && client_b.sync_once()?.plan.actions.is_empty();

    let ok = a_nfc_ok && a_pres_ok && b_nfc_ok && b_pres_ok && settled;
    Ok((
        ok,
        format!(
            "preserved='{preserved_path}' both_files_on_a=({a_nfc_ok},{a_pres_ok}) both_files_on_b=({b_nfc_ok},{b_pres_ok}) settled={settled}"
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct UnicodeDirCaseFixture {
    nfc_dir_file: String,
    nfd_dir_file: String,
    host_name: String,
}

fn eval_unicode_dir_and_case_collision(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: UnicodeDirCaseFixture = serde_json::from_value(fixture)?;
    let mut local = TreeSnapshot::new();
    local.insert(
        f.nfc_dir_file.clone(),
        SyncEntry::file(&f.nfc_dir_file, "h-dir-1", 50),
    );
    local.insert(
        f.nfd_dir_file.clone(),
        SyncEntry::file(&f.nfd_dir_file, "h-dir-2", 60),
    );

    let cfg = SyncConfig {
        host_name: f.host_name.clone(),
        ..SyncConfig::default()
    };
    let plan = plan_three_way_sync(&TreeSnapshot::new(), &local, &TreeSnapshot::new(), &cfg);

    let preserved_nfd = plan.actions.iter().any(|a| {
        matches!(
            a,
            SyncAction::ResolveUnicodeCollision {
                source_path,
                preserved_copy_path,
                ..
            } if source_path == &f.nfd_dir_file && is_nfc(preserved_copy_path)
        )
    });
    let kept_nfc = plan
        .actions
        .iter()
        .any(|a| matches!(a, SyncAction::Upload { path, .. } if path == &f.nfc_dir_file));
    let ok = !plan.validation.unicode_collisions.is_empty() && preserved_nfd && kept_nfc;
    Ok((
        ok,
        format!(
            "dir_unicode_collisions={} preserved_nfd={preserved_nfd} kept_nfc={kept_nfc}",
            plan.validation.unicode_collisions.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 147-154. Multi-Account Concurrent Orchestrator (`sync-all`, `status --all`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AccountsTomlFixture {
    toml_content: String,
    expected_account_count: usize,
}

fn eval_accounts_toml_parse_validate(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: AccountsTomlFixture = serde_json::from_value(fixture)?;
    let parsed = AccountsConfig::parse_toml(&f.toml_content)?;
    parsed.validate()?;
    let roundtrip = AccountsConfig::parse_toml(&parsed.to_toml())?;

    // Negative isolation checks
    let mut dup_name = parsed.clone();
    if dup_name.accounts.len() >= 2 {
        dup_name.accounts[1].name = dup_name.accounts[0].name.clone();
    }
    let rej_dup_name = dup_name.validate().is_err();

    let mut nested_root = parsed.clone();
    if nested_root.accounts.len() >= 2 {
        nested_root.accounts[1].local_root = nested_root.accounts[0].local_root.join("nested");
    }
    let rej_nested = nested_root.validate().is_err();

    let mut shared_db = parsed.clone();
    if shared_db.accounts.len() >= 2 {
        shared_db.accounts[1].db_path = Some(shared_db.accounts[0].effective_db_path());
    }
    let rej_shared_db = shared_db.validate().is_err();

    let mut shared_cred = parsed.clone();
    if shared_cred.accounts.len() >= 2 {
        shared_cred.accounts[1].credentials_path = shared_cred.accounts[0].credentials_path.clone();
    }
    let rej_shared_cred = shared_cred.validate().is_err();

    let ok = parsed.accounts.len() == f.expected_account_count
        && roundtrip == parsed
        && rej_dup_name
        && rej_nested
        && rej_shared_db
        && rej_shared_cred;
    Ok((
        ok,
        format!(
            "accounts={} roundtrip_eq={} isolation_rejects=({rej_dup_name},{rej_nested},{rej_shared_db},{rej_shared_cred})",
            parsed.accounts.len(),
            roundtrip == parsed
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct MultiAccountIsolatedFixture {
    personal_file: String,
    business_file: String,
    sharepoint_file: String,
    max_concurrent: usize,
}

fn eval_multi_account_isolated_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MultiAccountIsolatedFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("multi-acc-iso")?;

    let srv_personal = LiveMockGraphServer::start()?;
    let srv_business = LiveMockGraphServer::start()?;
    let srv_sp = LiveMockGraphServer::start()?;
    srv_sp.create_drive("drv-eng", Some("site-eng"), "Engineering Docs");

    let _ = srv_personal.put_file_direct("cloud-personal.txt", b"personal-remote-data".to_vec());
    let _ = srv_business.put_file_direct("cloud-biz.txt", b"biz-remote-data".to_vec());
    let _ = srv_sp.put_file_direct_in_drive("drv-eng", "cloud-sp.txt", b"sp-remote-data".to_vec());

    let root_p = guard.path().join("roots/personal");
    let root_b = guard.path().join("roots/business");
    let root_s = guard.path().join("roots/sharepoint");
    write_disk_file(&root_p, &f.personal_file, b"local-personal-bytes")?;
    write_disk_file(&root_b, &f.business_file, b"local-business-bytes")?;
    write_disk_file(&root_s, &f.sharepoint_file, b"local-sharepoint-bytes")?;

    let cred_p = guard.path().join("creds/personal.json");
    let cred_b = guard.path().join("creds/business.json");
    let cred_s = guard.path().join("creds/sharepoint.json");
    CredentialStore::save_token(&cred_p, &OAuth2Token::new("tok-personal-secret", None))?;
    CredentialStore::save_token(&cred_b, &OAuth2Token::new("tok-business-secret", None))?;
    CredentialStore::save_token(&cred_s, &OAuth2Token::new("tok-sharepoint-secret", None))?;

    let db_p = guard.path().join("dbs/personal.db");
    let db_b = guard.path().join("dbs/business.db");
    let db_s = guard.path().join("dbs/sharepoint.db");

    let mut acc_p = AccountConfig::new(
        "personal",
        AccountType::Personal,
        &root_p,
        srv_personal.base_url(),
    );
    acc_p.db_path = Some(db_p.clone());
    acc_p.credentials_path = Some(cred_p.clone());

    let mut acc_b = AccountConfig::new(
        "business",
        AccountType::Business,
        &root_b,
        srv_business.base_url(),
    );
    acc_b.db_path = Some(db_b.clone());
    acc_b.credentials_path = Some(cred_b.clone());

    let mut acc_s = AccountConfig::new(
        "sharepoint",
        AccountType::SharePoint,
        &root_s,
        srv_sp.base_url(),
    );
    acc_s.db_path = Some(db_s.clone());
    acc_s.credentials_path = Some(cred_s.clone());
    acc_s.site_id = Some("site-eng".into());
    acc_s.drive_id = Some("drv-eng".into());

    let cfg = AccountsConfig {
        max_concurrent_accounts: f.max_concurrent,
        default_host: "multi-host".into(),
        accounts: vec![acc_s, acc_p, acc_b],
    };
    let toml_path = guard.path().join("accounts.toml");
    fs::write(&toml_path, cfg.to_toml())?;

    let orch = MultiAccountOrchestrator::from_file(&toml_path)?;
    let rep = orch.sync_all(SyncAllOptions::default())?;

    let p_dl = fs::read(root_p.join("cloud-personal.txt"))? == b"personal-remote-data";
    let b_dl = fs::read(root_b.join("cloud-biz.txt"))? == b"biz-remote-data";
    let s_dl = fs::read(root_s.join("cloud-sp.txt"))? == b"sp-remote-data";
    let p_up = srv_personal.active_files().get(&f.personal_file)
        == Some(&b"local-personal-bytes".to_vec());
    let b_up = srv_business.active_files().get(&f.business_file)
        == Some(&b"local-business-bytes".to_vec());
    let s_up = srv_sp
        .active_files_in_drive("drv-eng")
        .get(&f.sharepoint_file)
        == Some(&b"local-sharepoint-bytes".to_vec());

    // Strict DB isolation: 3 distinct SQLite files, zero cross-bleed!
    let dbs_distinct = db_p.is_file() && db_b.is_file() && db_s.is_file();
    let sorted_names: Vec<&str> = rep.outcomes.iter().map(|o| o.name.as_str()).collect();
    let deterministic_order = sorted_names == vec!["business", "personal", "sharepoint"];

    let ok = rep.all_succeeded
        && rep.succeeded_accounts == 3
        && p_dl
        && b_dl
        && s_dl
        && p_up
        && b_up
        && s_up
        && dbs_distinct
        && deterministic_order;
    Ok((
        ok,
        format!(
            "succeeded={}/{} dbs_isolated={dbs_distinct} deterministic_order={deterministic_order}",
            rep.succeeded_accounts, rep.total_accounts
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct MultiAccountFaultFixture {
    secret_token: String,
}

fn eval_multi_account_fault_isolation_0644(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MultiAccountFaultFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("multi-acc-fault")?;
    let srv1 = LiveMockGraphServer::start()?;
    let srv2 = LiveMockGraphServer::start()?;
    let srv3 = LiveMockGraphServer::start()?;

    let _ = srv1.put_file_direct("ok1.txt", b"account-1-ok".to_vec());
    let _ = srv3.put_file_direct("ok3.txt", b"account-3-ok".to_vec());

    let cred1 = guard.path().join("creds/c1.json");
    let cred2 = guard.path().join("creds/c2_insecure.json");
    let cred3 = guard.path().join("creds/c3.json");
    CredentialStore::save_token(&cred1, &OAuth2Token::new("tok-ok-1", None))?;
    CredentialStore::save_token(&cred2, &OAuth2Token::new(&f.secret_token, None))?;
    CredentialStore::save_token(&cred3, &OAuth2Token::new("tok-ok-3", None))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cred2, fs::Permissions::from_mode(0o644))?;
    }

    let mut a1 = AccountConfig::new(
        "acct-1",
        AccountType::Personal,
        guard.path().join("r1"),
        srv1.base_url(),
    );
    a1.credentials_path = Some(cred1);
    let mut a2 = AccountConfig::new(
        "acct-2-bad",
        AccountType::Business,
        guard.path().join("r2"),
        srv2.base_url(),
    );
    a2.credentials_path = Some(cred2);
    let mut a3 = AccountConfig::new(
        "acct-3",
        AccountType::Personal,
        guard.path().join("r3"),
        srv3.base_url(),
    );
    a3.credentials_path = Some(cred3);

    let cfg = AccountsConfig {
        max_concurrent_accounts: 3,
        default_host: "fault-host".into(),
        accounts: vec![a1, a2, a3],
    };
    let orch = MultiAccountOrchestrator::new(cfg)?;
    let rep = orch.sync_all(SyncAllOptions::default())?;

    let err_json = serde_json::to_string(&rep)?;
    let no_secret_leak = !err_json.contains(&f.secret_token);
    let a1_ok = fs::read(guard.path().join("r1/ok1.txt"))? == b"account-1-ok";
    let a3_ok = fs::read(guard.path().join("r3/ok3.txt"))? == b"account-3-ok";

    #[cfg(unix)]
    let fault_isolated =
        !rep.all_succeeded && rep.succeeded_accounts == 2 && rep.failed_accounts == 1;
    #[cfg(not(unix))]
    let fault_isolated = rep.succeeded_accounts >= 2;

    let ok = fault_isolated && a1_ok && a3_ok && no_secret_leak;
    Ok((
        ok,
        format!(
            "succeeded={} failed={} siblings_ok=({a1_ok},{a3_ok}) no_secret_leak={no_secret_leak}",
            rep.succeeded_accounts, rep.failed_accounts
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct MultiAccountConflictPolicyFixture {
    path: String,
    local_body: String,
    remote_body: String,
}

fn eval_multi_account_conflict_policies(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MultiAccountConflictPolicyFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("multi-acc-pol")?;

    let srv_local = LiveMockGraphServer::start()?;
    let srv_remote = LiveMockGraphServer::start()?;
    let srv_both = LiveMockGraphServer::start()?;

    let _ = srv_local.put_file_direct(&f.path, f.remote_body.as_bytes().to_vec());
    let _ = srv_remote.put_file_direct(&f.path, f.remote_body.as_bytes().to_vec());
    let _ = srv_both.put_file_direct(&f.path, f.remote_body.as_bytes().to_vec());

    let r_local = guard.path().join("keep_local");
    let r_remote = guard.path().join("keep_remote");
    let r_both = guard.path().join("keep_both");
    write_disk_file(&r_local, &f.path, f.local_body.as_bytes())?;
    write_disk_file(&r_remote, &f.path, f.local_body.as_bytes())?;
    write_disk_file(&r_both, &f.path, f.local_body.as_bytes())?;

    let mut a_local = AccountConfig::new(
        "acct-keep-local",
        AccountType::Personal,
        &r_local,
        srv_local.base_url(),
    );
    a_local.conflict_policy = AccountConflictPolicy::KeepLocal;

    let mut a_remote = AccountConfig::new(
        "acct-keep-remote",
        AccountType::Business,
        &r_remote,
        srv_remote.base_url(),
    );
    a_remote.conflict_policy = AccountConflictPolicy::KeepRemote;

    let mut a_both = AccountConfig::new(
        "acct-keep-both",
        AccountType::Personal,
        &r_both,
        srv_both.base_url(),
    );
    a_both.conflict_policy = AccountConflictPolicy::KeepBoth;

    let cfg = AccountsConfig {
        max_concurrent_accounts: 3,
        default_host: "pol-host".into(),
        accounts: vec![a_local, a_remote, a_both],
    };
    let orch = MultiAccountOrchestrator::new(cfg)?;
    let rep = orch.sync_all(SyncAllOptions::default())?;

    let local_won = fs::read(r_local.join(&f.path))? == f.local_body.as_bytes()
        && srv_local.active_files().get(&f.path) == Some(&f.local_body.as_bytes().to_vec());
    let remote_won = fs::read(r_remote.join(&f.path))? == f.remote_body.as_bytes()
        && srv_remote.active_files().get(&f.path) == Some(&f.remote_body.as_bytes().to_vec());
    let both_kept = fs::read(r_both.join(&f.path))? == f.remote_body.as_bytes()
        && r_both.join("notes-pol-host-conflict.txt").is_file()
        && fs::read(r_both.join("notes-pol-host-conflict.txt"))? == f.local_body.as_bytes();
    let all_auto_resolved = rep.outcomes.iter().all(|o| o.auto_resolved_conflicts == 1);

    let ok = rep.all_succeeded && local_won && remote_won && both_kept && all_auto_resolved;
    Ok((
        ok,
        format!(
            "local_won={local_won} remote_won={remote_won} both_kept={both_kept} auto_resolved_all={all_auto_resolved}"
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct MultiAccountBandwidthFixture {
    payload_bytes: usize,
    throttled_bps: u64,
    min_throttled_ms: u64,
}

fn eval_multi_account_bandwidth_policies(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MultiAccountBandwidthFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("multi-acc-bw")?;
    let srv_slow = LiveMockGraphServer::start()?;
    let srv_fast = LiveMockGraphServer::start()?;

    let r_slow = guard.path().join("personal_throttled");
    let r_fast = guard.path().join("business_fast");
    let payload = deterministic_bytes(f.payload_bytes, 0xBEEF);
    write_disk_file(&r_slow, "blob.bin", &payload)?;
    write_disk_file(&r_fast, "blob.bin", &payload)?;

    let mut a_slow = AccountConfig::new(
        "personal-slow",
        AccountType::Personal,
        &r_slow,
        srv_slow.base_url(),
    );
    a_slow.max_upload_bps = Some(f.throttled_bps);
    a_slow.bandwidth_schedule = Some(format!(
        "daily@00:00-24:00={}/unlimited;default=unlimited",
        f.throttled_bps
    ));

    let a_fast = AccountConfig::new(
        "business-fast",
        AccountType::Business,
        &r_fast,
        srv_fast.base_url(),
    );

    let cfg = AccountsConfig {
        max_concurrent_accounts: 2,
        default_host: "bw-host".into(),
        accounts: vec![a_slow, a_fast],
    };
    let orch = MultiAccountOrchestrator::new(cfg)?;
    let rep = orch.sync_all(SyncAllOptions::default())?;

    let slow_out = rep.outcomes.iter().find(|o| o.name == "personal-slow");
    let fast_out = rep.outcomes.iter().find(|o| o.name == "business-fast");
    let slow_ms = slow_out.map_or(0, |o| o.elapsed_ms);
    let fast_ms = fast_out.map_or(0, |o| o.elapsed_ms);

    let ok = rep.all_succeeded
        && slow_ms >= f.min_throttled_ms
        && srv_slow.active_files().get("blob.bin") == Some(&payload)
        && srv_fast.active_files().get("blob.bin") == Some(&payload);
    Ok((ok, format!("throttled_ms={slow_ms} unlimited_ms={fast_ms}")))
}

#[derive(Debug, Deserialize)]
struct MultiAccountStatusFixture {
    files_per_account: usize,
}

fn eval_multi_account_status_all_json(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MultiAccountStatusFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("multi-acc-status")?;
    let srv1 = LiveMockGraphServer::start()?;
    let srv2 = LiveMockGraphServer::start()?;
    let srv3 = LiveMockGraphServer::start()?;

    for i in 0..f.files_per_account {
        let _ = srv1.put_file_direct(&format!("p_{i}.txt"), b"personal-item".to_vec());
        let _ = srv2.put_file_direct(&format!("b_{i}.txt"), b"business-item".to_vec());
    }
    let _ = srv3.put_file_direct("conflict.txt", b"remote-v".to_vec());

    let r1 = guard.path().join("r1");
    let r2 = guard.path().join("r2");
    let r3 = guard.path().join("r3");
    write_disk_file(&r3, "conflict.txt", b"local-v")?;

    let c1 = guard.path().join("creds/c1.json");
    let c2 = guard.path().join("creds/c2.json");
    let c3 = guard.path().join("creds/c3.json");
    CredentialStore::save_token(&c1, &OAuth2Token::new("t1", None))?;
    CredentialStore::save_token(&c2, &OAuth2Token::new("t2", None))?;
    CredentialStore::save_token(&c3, &OAuth2Token::new("t3", None))?;

    let mut a1 = AccountConfig::new("a1-personal", AccountType::Personal, &r1, srv1.base_url());
    a1.credentials_path = Some(c1);
    let mut a2 = AccountConfig::new(
        "a2-business-fod",
        AccountType::Business,
        &r2,
        srv2.base_url(),
    );
    a2.credentials_path = Some(c2);
    a2.files_on_demand = true;
    let mut a3 = AccountConfig::new("a3-conflict", AccountType::Personal, &r3, srv3.base_url());
    a3.credentials_path = Some(c3);
    a3.conflict_policy = AccountConflictPolicy::Manual;

    let cfg = AccountsConfig {
        max_concurrent_accounts: 3,
        default_host: "st-host".into(),
        accounts: vec![a1, a2, a3],
    };
    let orch = MultiAccountOrchestrator::new(cfg.clone())?;
    let _ = orch.sync_all(SyncAllOptions::default())?;

    let status = collect_all_accounts_status(&cfg)?;
    let ok = status.total_accounts == 3
        && status.enabled_accounts == 3
        && status.healthy_accounts == 2
        && status.unhealthy_accounts == 1
        && !status.all_healthy
        && status.total_active_conflicts == 1
        && status.total_cloud_only_bytes > 0
        && status.total_hydrated_bytes > 0
        && status
            .accounts
            .iter()
            .all(|a| a.credentials_0600_ok == Some(true));
    Ok((
        ok,
        format!(
            "accounts={} healthy={} unhealthy={} conflicts={} hydrated_B={} cloud_only_B={}",
            status.total_accounts,
            status.healthy_accounts,
            status.unhealthy_accounts,
            status.total_active_conflicts,
            status.total_hydrated_bytes,
            status.total_cloud_only_bytes
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct MultiAccountSharedCasFixture {
    shared_payload_bytes: usize,
    seed: u64,
}

fn eval_multi_account_shared_cas_dedup(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MultiAccountSharedCasFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("multi-acc-cas")?;
    let srv1 = LiveMockGraphServer::start()?;
    let srv2 = LiveMockGraphServer::start()?;

    let payload = deterministic_bytes(f.shared_payload_bytes, f.seed);
    let r1 = guard.path().join("r1");
    let r2 = guard.path().join("r2");
    write_disk_file(&r1, "shared/dataset.bin", &payload)?;
    write_disk_file(&r2, "shared/dataset.bin", &payload)?;

    let shared_cas = guard.path().join("shared-cas");
    let mut a1 = AccountConfig::new("acct-one", AccountType::Personal, &r1, srv1.base_url());
    a1.db_path = Some(guard.path().join("dbs/one.db"));
    a1.cas_dir = Some(shared_cas.clone());

    let mut a2 = AccountConfig::new("acct-two", AccountType::Business, &r2, srv2.base_url());
    a2.db_path = Some(guard.path().join("dbs/two.db"));
    a2.cas_dir = Some(shared_cas.clone());

    let cfg = AccountsConfig {
        max_concurrent_accounts: 2,
        default_host: "cas-host".into(),
        accounts: vec![a1, a2],
    };
    let orch = MultiAccountOrchestrator::new(cfg)?;
    let rep = orch.sync_all(SyncAllOptions::default())?;

    // Also store FastCDC chunked versions of payload + prepended copy into the shared CAS!
    let cas = ContentAddressedStore::open_standalone(&shared_cas)?;
    let cdc_cfg = FastCdcConfig::default();
    let r_cdc1 = store_chunked_bytes(&cas, "acct-one", "shared/dataset.bin", &payload, &cdc_cfg)?;
    let mut payload2 = deterministic_bytes(4096, f.seed + 5);
    payload2.extend_from_slice(&payload);
    let r_cdc2 = store_chunked_bytes(
        &cas,
        "acct-two",
        "shared/dataset-v2.bin",
        &payload2,
        &cdc_cfg,
    )?;
    let rec2 = reconstruct_bytes(&cas, &r_cdc2.manifest)?;

    let ok = rep.all_succeeded
        && r_cdc1.total_chunks > 0
        && r_cdc2.deduplicated_chunks > 0
        && rec2 == payload2;
    Ok((
        ok,
        format!(
            "sync_all_ok={} cdc_reused={}/{} ({:.1}%)",
            rep.all_succeeded,
            r_cdc2.deduplicated_chunks,
            r_cdc2.total_chunks,
            r_cdc2.chunk_reuse_pct
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct CliPass8Fixture {
    cdc_file_bytes: usize,
    seed: u64,
}

fn eval_cli_pass8_sync_all_status_cdc_e2e(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CliPass8Fixture = serde_json::from_value(fixture)?;
    let bin = find_cli_binary()?;
    let guard = TempDirGuard::new("cli-pass8")?;

    // 1. Setup 2 isolated live accounts + accounts.toml
    let srv1 = LiveMockGraphServer::start()?;
    let srv2 = LiveMockGraphServer::start()?;
    let _ = srv1.put_file_direct("from-cloud-1.txt", b"hello-personal".to_vec());
    let _ = srv2.put_file_direct("from-cloud-2.txt", b"hello-business".to_vec());

    let r1 = guard.path().join("acc1");
    let r2 = guard.path().join("acc2");
    write_disk_file(&r1, "local-1.txt", b"local-one")?;
    write_disk_file(&r2, "local-2.txt", b"local-two")?;

    let c1 = guard.path().join("creds/acc1.json");
    let c2 = guard.path().join("creds/acc2.json");
    CredentialStore::save_token(&c1, &OAuth2Token::new("cli-tok-1", None))?;
    CredentialStore::save_token(&c2, &OAuth2Token::new("cli-tok-2", None))?;

    let mut a1 = AccountConfig::new("personal", AccountType::Personal, &r1, srv1.base_url());
    a1.credentials_path = Some(c1);
    let mut a2 = AccountConfig::new("business", AccountType::Business, &r2, srv2.base_url());
    a2.credentials_path = Some(c2);

    let cfg = AccountsConfig {
        max_concurrent_accounts: 2,
        default_host: "cli-host".into(),
        accounts: vec![a1, a2],
    };
    let cfg_path = guard.path().join("accounts.toml");
    fs::write(&cfg_path, cfg.to_toml())?;

    // 2. Run `onedrive-rs sync-all --config accounts.toml --json`
    let sync_out = Command::new(&bin)
        .args(["sync-all", "--config"])
        .arg(&cfg_path)
        .arg("--json")
        .output()?;
    if !sync_out.status.success() {
        return Ok((
            false,
            format!(
                "sync-all failed: {}",
                String::from_utf8_lossy(&sync_out.stderr)
            ),
        ));
    }
    let sync_json: serde_json::Value = serde_json::from_slice(&sync_out.stdout)?;
    let sync_ok = sync_json["all_succeeded"].as_bool() == Some(true)
        && sync_json["succeeded_accounts"].as_u64() == Some(2);

    // 3. Run `onedrive-rs status --all --config accounts.toml --json`
    let status_out = Command::new(&bin)
        .args(["status", "--all", "--config"])
        .arg(&cfg_path)
        .arg("--json")
        .output()?;
    if !status_out.status.success() {
        return Ok((
            false,
            format!(
                "status --all failed: {}",
                String::from_utf8_lossy(&status_out.stderr)
            ),
        ));
    }
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout)?;
    let status_ok = status_json["all_healthy"].as_bool() == Some(true)
        && status_json["total_accounts"].as_u64() == Some(2)
        && status_json["total_tracked_files"].as_u64() == Some(4);

    // 4. Run `onedrive-rs validate-tree` on NFC + NFD colliding folder
    let uni_dir = guard.path().join("unicode_tree");
    write_disk_file(&uni_dir, "caf\u{00e9}.txt", b"nfc")?;
    write_disk_file(&uni_dir, "cafe\u{0301}.txt", b"nfd")?;
    let val_out = Command::new(&bin)
        .arg("validate-tree")
        .arg(&uni_dir)
        .arg("--json")
        .output()?;
    let val_json: serde_json::Value = serde_json::from_slice(&val_out.stdout)?;
    let val_ok = !val_out.status.success()
        && val_json["unicode_collisions"]
            .as_array()
            .is_some_and(|a| a.len() == 1);

    // 5. Run `onedrive-rs cdc-store` & `onedrive-rs cdc-reconstruct`
    let cas_dir = guard.path().join("cli-cas");
    let raw_bytes = deterministic_bytes(f.cdc_file_bytes, f.seed);
    let src_bin = guard.path().join("payload.bin");
    let rec_bin = guard.path().join("reconstructed.bin");
    fs::write(&src_bin, &raw_bytes)?;

    let cdc_store_out = Command::new(&bin)
        .arg("cdc-store")
        .arg(&src_bin)
        .args(["--logical-path", "archive/payload.bin", "--cas-dir"])
        .arg(&cas_dir)
        .arg("--json")
        .output()?;
    let cdc_rec_out = Command::new(&bin)
        .args(["cdc-reconstruct", "archive/payload.bin", "--output"])
        .arg(&rec_bin)
        .arg("--cas-dir")
        .arg(&cas_dir)
        .arg("--json")
        .output()?;
    let cdc_ok = cdc_store_out.status.success()
        && cdc_rec_out.status.success()
        && fs::read(&rec_bin)? == raw_bytes;

    let ok = sync_ok && status_ok && val_ok && cdc_ok;
    Ok((
        ok,
        format!(
            "sync_all={sync_ok} status_all={status_ok} validate_unicode={val_ok} cdc_cli={cdc_ok}"
        ),
    ))
}

// ---------------------------------------------------------------------------
// 155. 100,000-File Three-Way Sync Planning + Mass-Delete Circuit Breaker Scale
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct Scale100000Fixture {
    pub file_count: usize,
    pub local_modifies: usize,
    pub remote_modifies: usize,
    pub local_renames: usize,
    pub conflicts: usize,
    pub mass_delete_probe_count: usize,
    pub max_plan_ms: u128,
}

#[derive(Debug, Clone)]
pub struct Scale100000Result {
    pub build_ms: u128,
    pub plan_ms: u128,
    pub guard_ms: u128,
    pub actions: usize,
    pub mass_delete_tripped: bool,
    pub ok: bool,
}

pub fn run_scale_100000_plan_and_guard(f: &Scale100000Fixture) -> Scale100000Result {
    let t_build = Instant::now();
    let mut base = TreeSnapshot::new();
    let mut local = TreeSnapshot::new();
    let mut remote = TreeSnapshot::new();
    let buckets = 250usize;

    for i in 0..f.file_count {
        let p = format!("b_{:03}/f_{i:06}.txt", i % buckets);
        let mut entry = SyncEntry::file(&p, format!("qxh-base-{i:06}"), 4096);
        entry.item_id = Some(format!("id-{i:06}"));
        entry.inode = Some(100_000 + i as u64);
        base.insert(p.clone(), entry.clone());
        local.insert(p.clone(), entry.clone());
        remote.insert(p, entry);
    }

    let mut cursor = 0usize;
    for _ in 0..f.local_modifies {
        let p = format!("b_{:03}/f_{cursor:06}.txt", cursor % buckets);
        if let Some(e) = local.get_mut(&p) {
            e.hash = Some(format!("qxh-local-{cursor}"));
        }
        cursor += 1;
    }
    for _ in 0..f.remote_modifies {
        let p = format!("b_{:03}/f_{cursor:06}.txt", cursor % buckets);
        if let Some(e) = remote.get_mut(&p) {
            e.hash = Some(format!("qxh-remote-{cursor}"));
        }
        cursor += 1;
    }
    for _ in 0..f.local_renames {
        let old_p = format!("b_{:03}/f_{cursor:06}.txt", cursor % buckets);
        let new_p = format!("b_{:03}/ren_{cursor:06}.txt", cursor % buckets);
        if let Some(mut e) = local.remove(&old_p) {
            e.path = new_p.clone();
            local.insert(new_p, e);
        }
        cursor += 1;
    }
    for _ in 0..f.conflicts {
        let p = format!("b_{:03}/f_{cursor:06}.txt", cursor % buckets);
        if let Some(e) = local.get_mut(&p) {
            e.hash = Some(format!("qxh-cl-{cursor}"));
        }
        if let Some(e) = remote.get_mut(&p) {
            e.hash = Some(format!("qxh-cr-{cursor}"));
        }
        cursor += 1;
    }
    let build_ms = t_build.elapsed().as_millis();

    let cfg = SyncConfig {
        validate_paths: true,
        ..SyncConfig::default()
    };
    let t_plan = Instant::now();
    let plan = plan_three_way_sync(&base, &local, &remote, &cfg);
    let plan_ms = t_plan.elapsed().as_millis();

    // Probe mass-delete circuit breaker over 100,000-file scale
    let mut mass_del_local = base.clone();
    for i in 0..f.mass_delete_probe_count {
        let p = format!("b_{:03}/f_{i:06}.txt", i % buckets);
        mass_del_local.remove(&p);
    }
    let mass_plan = plan_three_way_sync(&base, &mass_del_local, &base, &cfg);
    let t_guard = Instant::now();
    let policy = MassDeletePolicy::enabled(20, 5);
    let alert = evaluate_mass_delete_guard(&mass_plan, &base, &policy);
    let guard_ms = t_guard.elapsed().as_millis();

    let expected_actions = f.local_modifies + f.remote_modifies + f.local_renames + f.conflicts;
    let mass_delete_tripped = alert.as_ref().is_some_and(|a| {
        a.direction == MassDeleteDirection::RemoteDeletes
            && a.planned_remote_deletes == f.mass_delete_probe_count
            && a.baseline_files == f.file_count
    });
    let ok =
        plan.actions.len() == expected_actions && plan_ms <= f.max_plan_ms && mass_delete_tripped;

    Scale100000Result {
        build_ms,
        plan_ms,
        guard_ms,
        actions: plan.actions.len(),
        mass_delete_tripped,
        ok,
    }
}

fn eval_scale_100000_files_plan_and_guard(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Scale100000Fixture = serde_json::from_value(fixture)?;
    let r = run_scale_100000_plan_and_guard(&f);
    Ok((
        r.ok,
        format!(
            "files={} actions={} build={}ms plan={}ms guard={}ms breaker_tripped={}",
            f.file_count, r.actions, r.build_ms, r.plan_ms, r.guard_ms, r.mass_delete_tripped
        ),
    ))
}

// ---------------------------------------------------------------------------
// 156. Combined Pass 8 Invariant Stress Test (FastCDC + Unicode + Multi-Account)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Pass8CombinedFixture {
    accounts: usize,
    payload_bytes: usize,
    seed: u64,
}

fn eval_pass8_combined_invariants(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Pass8CombinedFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("pass8-combined")?;
    let shared_cas_dir = guard.path().join("cas");
    let cas = ContentAddressedStore::open_standalone(&shared_cas_dir)?;
    let cdc_cfg = FastCdcConfig::default();

    let base_blob = deterministic_bytes(f.payload_bytes, f.seed);
    let _ = store_chunked_bytes(&cas, "base", "template.bin", &base_blob, &cdc_cfg)?;

    let mut servers = Vec::new();
    let mut acc_cfgs = Vec::new();
    let mut expected_names = BTreeSet::new();

    for idx in 0..f.accounts {
        let srv = LiveMockGraphServer::start()?;
        let root = guard.path().join(format!("root_{idx}"));
        let cred = guard.path().join(format!("creds/c_{idx}.json"));
        CredentialStore::save_token(&cred, &OAuth2Token::new(format!("tok-{idx}"), None))?;

        // Write a macOS NFD filename AND a distinct NFC colliding filename in account 0!
        if idx == 0 {
            write_disk_file(&root, "caf\u{00e9}.txt", b"nfc-0")?;
            write_disk_file(&root, "cafe\u{0301}.txt", b"nfd-0")?;
        } else {
            write_disk_file(
                &root,
                &format!("Re\u{0301}sume\u{0301}_{idx}.txt"),
                format!("body-{idx}").as_bytes(),
            )?;
        }

        let name = format!("acct-{idx:02}");
        expected_names.insert(name.clone());
        let mut acc = AccountConfig::new(name, AccountType::Personal, &root, srv.base_url());
        acc.credentials_path = Some(cred);
        acc.cas_dir = Some(shared_cas_dir.clone());
        acc_cfgs.push(acc);
        servers.push(srv);
    }

    let cfg = AccountsConfig {
        max_concurrent_accounts: f.accounts.clamp(1, 4),
        default_host: "comb-host".into(),
        accounts: acc_cfgs,
    };
    let orch = MultiAccountOrchestrator::new(cfg.clone())?;
    let rep1 = orch.sync_all(SyncAllOptions::default())?;
    // Second run must be completely idempotent (0 actions on every account, zero Unicode ping-pong!).
    let rep2 = orch.sync_all(SyncAllOptions::default())?;
    let second_cycle_actions: usize = rep2
        .outcomes
        .iter()
        .filter_map(|o| o.report.as_ref())
        .map(|r| r.plan.actions.len())
        .sum();

    // FastCDC shift-invariant chunk reuse check
    let mut shifted = deterministic_bytes(2048, f.seed + 77);
    shifted.extend_from_slice(&base_blob);
    let r_cdc = store_chunked_bytes(&cas, "shifted", "template-v2.bin", &shifted, &cdc_cfg)?;
    let rec = reconstruct_bytes(&cas, &r_cdc.manifest)?;

    let status = collect_all_accounts_status(&cfg)?;
    let ok = rep1.all_succeeded
        && rep2.all_succeeded
        && second_cycle_actions == 0
        && r_cdc.chunk_reuse_pct > 90.0
        && rec == shifted
        && status.all_healthy
        && status.total_accounts == expected_names.len();
    Ok((
        ok,
        format!(
            "accounts={} idempotent_cycle2_actions={second_cycle_actions} cdc_reuse={:.1}% all_healthy={}",
            status.total_accounts, r_cdc.chunk_reuse_pct, status.all_healthy
        ),
    ))
}
