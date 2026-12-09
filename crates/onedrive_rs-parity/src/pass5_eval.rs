use onedrive_rs_core::{
    aes256_gcm_decrypt, aes256_gcm_encrypt, collect_status_report, hmac_sha256,
    plan_three_way_sync, redact_secrets, render_prometheus_metrics, run_doctor,
    scan_directory_tree, ConflictResolutionStrategy, CoreError, DiskSyncClient, DiskSyncConfig,
    DriveTarget, EntryKind, IgnoreRules, MetricsHttpServer, MultiDriveManager, PendingDownload,
    PlaceholderState, SyncConfig, SyncDb, SyncRunOptions, TokenManager, TrackedItem, VaultKey,
    VaultKeyRing, REDACTED_MARKER, UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass5-parity-{label}-{}-{idx}",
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

fn collect_disk_files(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, std::io::Error> {
    fn walk(
        root: &Path,
        cur: &Path,
        out: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<(), std::io::Error> {
        let mut entries: Vec<PathBuf> = Vec::new();
        for e in fs::read_dir(cur)? {
            entries.push(e?.path());
        }
        entries.sort();
        for p in entries {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.starts_with(".onedrive-rs-state.db")
                || name.starts_with(".onedrive-rs-tmp-")
                || name.ends_with(".part")
            {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                walk(root, &p, out)?;
            } else if meta.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .map_err(std::io::Error::other)?
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&p)?);
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

fn hex_decode(s: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in 0..(s.len() / 2) {
        let byte = u8::from_str_radix(std::str::from_utf8(&b[i * 2..i * 2 + 2])?, 16)?;
        out.push(byte);
    }
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn eval_pass5_fixture(
    kind: &str,
    fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "three_client_chaos_convergence" => Some(eval_three_client_chaos_convergence(fixture)),
        "three_client_chunked_crash_412_race" => {
            Some(eval_three_client_chunked_crash_412_race(fixture))
        }
        "conflict_resolve_keep_local" => Some(eval_conflict_resolve_strategy(
            fixture,
            ConflictResolutionStrategy::KeepLocal,
        )),
        "conflict_resolve_keep_remote" => Some(eval_conflict_resolve_strategy(
            fixture,
            ConflictResolutionStrategy::KeepRemote,
        )),
        "conflict_resolve_keep_both" => Some(eval_conflict_resolve_strategy(
            fixture,
            ConflictResolutionStrategy::KeepBoth,
        )),
        "vault_nist_vectors_and_hmac_names" => {
            Some(eval_vault_nist_vectors_and_hmac_names(fixture))
        }
        "vault_two_client_zero_knowledge_sync" => {
            Some(eval_vault_two_client_zero_knowledge_sync(fixture))
        }
        "vault_tamper_detection_rejection" => Some(eval_vault_tamper_detection_rejection(fixture)),
        "vault_key_rotation_live" => Some(eval_vault_key_rotation_live(fixture)),
        "vault_zero_key_leak" => Some(eval_vault_zero_key_leak(fixture)),
        "observability_status_json" => Some(eval_observability_status_json(fixture)),
        "observability_doctor_repair" => Some(eval_observability_doctor_repair(fixture)),
        "observability_prometheus_metrics" => Some(eval_observability_prometheus_metrics(fixture)),
        "cli_conflicts_vault_doctor_metrics_live" => {
            Some(eval_cli_conflicts_vault_doctor_metrics_live(fixture))
        }
        "vault_three_client_conflict_and_rename" => {
            Some(eval_vault_three_client_conflict_and_rename(fixture))
        }
        "scale_20000_disk_sqlite" => Some(eval_scale_20000_disk_sqlite(fixture)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 57. 3-Client Real-Disk Concurrent Chaos Convergence
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ThreeClientChaosFixture {
    delta_page_size: usize,
    seed_files: BTreeMap<String, String>,
    edit_a: String,
    edit_b: String,
    edit_c: String,
    surviving_delete_edit: String,
}

fn eval_three_client_chaos_convergence(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ThreeClientChaosFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.set_delta_page_size(f.delta_page_size.max(1));
    let g = TempDirGuard::new("3c-chaos")?;
    let dir_a = g.path().join("a");
    let dir_b = g.path().join("b");
    let dir_c = g.path().join("c");

    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    let mut cb = DiskSyncClient::open(fast_config(dir_b.clone(), "host-b", server.base_url()))?;
    let mut cc = DiskSyncClient::open(fast_config(dir_c.clone(), "host-c", server.base_url()))?;

    for (p, content) in &f.seed_files {
        write_disk_file(&dir_a, p, content.as_bytes())?;
    }
    ca.sync_once()?;
    cb.sync_once()?;
    cc.sync_once()?;

    // Interleaved chaos: 3-way conflict, rename, move, edit-vs-delete, clean delete, 410, 429, crash!
    write_disk_file(&dir_a, "shared/doc.md", f.edit_a.as_bytes())?;
    write_disk_file(&dir_b, "shared/doc.md", f.edit_b.as_bytes())?;
    write_disk_file(&dir_c, "shared/doc.md", f.edit_c.as_bytes())?;

    fs::rename(
        dir_a.join("shared/rename_me.txt"),
        dir_a.join("shared/renamed_by_a.txt"),
    )?;
    fs::create_dir_all(dir_b.join("moved"))?;
    fs::rename(
        dir_b.join("shared/move_me.txt"),
        dir_b.join("moved/moved_by_b.txt"),
    )?;
    fs::remove_file(dir_a.join("shared/del_race.txt"))?;
    write_disk_file(
        &dir_c,
        "shared/del_race.txt",
        f.surviving_delete_edit.as_bytes(),
    )?;
    fs::remove_file(dir_b.join("shared/drop_me.txt"))?;

    let crash = ca.sync_once_with_options(SyncRunOptions {
        crash_after_actions: Some(2),
        ..SyncRunOptions::default()
    })?;
    server.expire_all_delta_tokens();
    server.inject_http_errors(vec![(429, Some("1".into()))]);
    let rep_b = cb.sync_once()?;
    server.force_next_delta_resync_required(410);
    server.inject_http_errors(vec![(429, Some("1".into()))]);
    let rep_c = cc.sync_once()?;

    for _ in 0..3 {
        ca.sync_once()?;
        cb.sync_once()?;
        cc.sync_once()?;
    }

    let da = collect_disk_files(&dir_a)?;
    let db = collect_disk_files(&dir_b)?;
    let dc = collect_disk_files(&dir_c)?;
    let rem = server.active_files();

    let converged = da == db && db == dc && dc == rem;
    let blobs: BTreeSet<Vec<u8>> = rem.values().cloned().collect();
    let zero_loss = blobs.contains(f.edit_a.as_bytes())
        && blobs.contains(f.edit_b.as_bytes())
        && blobs.contains(f.edit_c.as_bytes())
        && blobs.contains(f.surviving_delete_edit.as_bytes())
        && rem.contains_key("shared/renamed_by_a.txt")
        && rem.contains_key("moved/moved_by_b.txt")
        && !rem.contains_key("shared/drop_me.txt");
    let idem = ca.sync_once()?.plan.is_empty()
        && cb.sync_once()?.plan.is_empty()
        && cc.sync_once()?.plan.is_empty();

    let ok = crash.crashed
        && rep_b.resync_410_recovered
        && rep_c.resync_410_recovered
        && converged
        && zero_loss
        && idem;

    Ok((
        ok,
        format!(
            "converged={converged} zero_loss={zero_loss} idempotent={idem} resync_410={}/{} files={}",
            rep_b.resync_410_recovered,
            rep_c.resync_410_recovered,
            rem.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 58. 3-Client Chunked Upload + Range Download Crash & 412 Race
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ThreeClientChunkRaceFixture {
    blob_bytes: usize,
    crash_after_chunks: usize,
    crash_after_download_bytes: u64,
}

fn eval_three_client_chunked_crash_412_race(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ThreeClientChunkRaceFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("3c-chunk-race")?;
    let dir_a = g.path().join("a");
    let dir_b = g.path().join("b");
    let dir_c = g.path().join("c");

    let blob_a: Vec<u8> = (0..f.blob_bytes)
        .map(|i| ((i.wrapping_mul(17) + 3) & 0xFF) as u8)
        .collect();
    let blob_b: Vec<u8> = (0..f.blob_bytes)
        .map(|i| ((i.wrapping_mul(29) + 7) & 0xFF) as u8)
        .collect();

    write_disk_file(&dir_a, "media/video.bin", &blob_a)?;
    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    let cr1 = ca.sync_once_with_options(SyncRunOptions {
        crash_after_chunks: Some(f.crash_after_chunks),
        ..SyncRunOptions::default()
    })?;
    drop(ca);

    // Reopen A and finish resumed upload
    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    let res_up = ca.sync_once()?;

    // Client B downloads with mid-stream crash + Range resume
    let mut cb = DiskSyncClient::open(fast_config(dir_b.clone(), "host-b", server.base_url()))?;
    let cr_dl = cb.sync_once_with_options(SyncRunOptions {
        crash_after_download_bytes: Some(f.crash_after_download_bytes),
        ..SyncRunOptions::default()
    })?;
    let res_dl = cb.sync_once()?;

    // Client C syncs initial state, then B and C concurrently overwrite video.bin!
    let mut cc = DiskSyncClient::open(fast_config(dir_c.clone(), "host-c", server.base_url()))?;
    cc.sync_once()?;

    write_disk_file(&dir_b, "media/video.bin", &blob_b)?;
    write_disk_file(&dir_c, "media/video.bin", b"client-c-concurrent-small-edit")?;

    cb.sync_once()?;
    // Expire delta before C pushes to combine 410 + conflict handling
    server.expire_all_delta_tokens();
    let rc = cc.sync_once()?;

    for _ in 0..2 {
        ca.sync_once()?;
        cb.sync_once()?;
        cc.sync_once()?;
    }

    let da = collect_disk_files(&dir_a)?;
    let db = collect_disk_files(&dir_b)?;
    let dc = collect_disk_files(&dir_c)?;
    let rem = server.active_files();
    let converged = da == db && db == dc && dc == rem;
    let blobs: BTreeSet<Vec<u8>> = rem.values().cloned().collect();
    let zero_loss =
        blobs.contains(&blob_b) && blobs.contains(b"client-c-concurrent-small-edit".as_slice());

    let ok = cr1.crashed
        && res_up.uploads_resumed >= 1
        && cr_dl.crashed
        && res_dl.downloads_resumed >= 1
        && rc.resync_410_recovered
        && converged
        && zero_loss;

    Ok((
        ok,
        format!(
            "up_resumed={} dl_resumed={} resync_410={} converged={converged} zero_loss={zero_loss}",
            res_up.uploads_resumed, res_dl.downloads_resumed, rc.resync_410_recovered
        ),
    ))
}

// ---------------------------------------------------------------------------
// 59, 60, 61. Conflict Resolution CLI / API (`keep-local`, `keep-remote`, `keep-both`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ConflictResolveFixture {
    path: String,
    base_content: String,
    local_content: String,
    remote_content: String,
}

fn eval_conflict_resolve_strategy(
    fixture: serde_json::Value,
    strategy: ConflictResolutionStrategy,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ConflictResolveFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("conflict-resolve")?;
    let dir_a = g.path().join("a");
    let dir_b = g.path().join("b");

    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    let mut cb = DiskSyncClient::open(fast_config(dir_b.clone(), "host-b", server.base_url()))?;

    write_disk_file(&dir_a, &f.path, f.base_content.as_bytes())?;
    ca.sync_once()?;
    cb.sync_once()?;

    // Divergent edit on both sides -> conflict recorded in SQLite on Client A
    write_disk_file(&dir_a, &f.path, f.local_content.as_bytes())?;
    write_disk_file(&dir_b, &f.path, f.remote_content.as_bytes())?;
    cb.sync_once()?;
    ca.sync_once()?;

    let before_conflicts = ca.list_conflicts()?;
    let rep = ca.resolve_conflict(&f.path, strategy)?;
    let after_conflicts = ca.list_conflicts()?;

    // Converge both clients after resolution!
    ca.sync_once()?;
    cb.sync_once()?;
    ca.sync_once()?;

    let da = collect_disk_files(&dir_a)?;
    let db = collect_disk_files(&dir_b)?;
    let rem = server.active_files();
    let converged = da == db && db == rem;

    let content_ok = match strategy {
        ConflictResolutionStrategy::KeepLocal => {
            rem.len() == 1
                && rem.get(&f.path).map(Vec::as_slice) == Some(f.local_content.as_bytes())
        }
        ConflictResolutionStrategy::KeepRemote => {
            rem.len() == 1
                && rem.get(&f.path).map(Vec::as_slice) == Some(f.remote_content.as_bytes())
        }
        ConflictResolutionStrategy::KeepBoth => {
            rem.len() == 2
                && rem.get(&f.path).map(Vec::as_slice) == Some(f.remote_content.as_bytes())
                && rem.get(&rep.conflict_copy_path).map(Vec::as_slice)
                    == Some(f.local_content.as_bytes())
        }
    };

    let ok = before_conflicts.len() == 1
        && after_conflicts.is_empty()
        && rep.strategy == strategy
        && converged
        && content_ok;

    Ok((
        ok,
        format!(
            "strategy={} before_conflicts={} after_conflicts={} files={} converged={converged}",
            strategy.as_str(),
            before_conflicts.len(),
            after_conflicts.len(),
            rem.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 62. Vault AES-256-GCM NIST Vectors + HMAC-SHA256 + Deterministic Filenames
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct GcmVectorSpec {
    key_hex: String,
    nonce_hex: String,
    aad_hex: String,
    pt_hex: String,
    expected_ct_hex: String,
    expected_tag_hex: String,
}

#[derive(Debug, Deserialize)]
struct HmacVectorSpec {
    key_hex: String,
    msg_utf8: String,
    expected_hex: String,
}

#[derive(Debug, Deserialize)]
struct VaultVectorsFixture {
    gcm_vectors: Vec<GcmVectorSpec>,
    hmac_vectors: Vec<HmacVectorSpec>,
    sample_paths: Vec<String>,
    stream_payload_bytes: usize,
    chunk_size: u32,
}

fn eval_vault_nist_vectors_and_hmac_names(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VaultVectorsFixture = serde_json::from_value(fixture)?;

    for v in &f.gcm_vectors {
        let key: [u8; 32] = hex_decode(&v.key_hex)?
            .try_into()
            .map_err(|_| "invalid key len")?;
        let nonce: [u8; 12] = hex_decode(&v.nonce_hex)?
            .try_into()
            .map_err(|_| "invalid nonce len")?;
        let aad = hex_decode(&v.aad_hex)?;
        let pt = hex_decode(&v.pt_hex)?;
        let (ct, tag) = aes256_gcm_encrypt(&key, &nonce, &aad, &pt);
        if hex_encode(&ct) != v.expected_ct_hex || hex_encode(&tag) != v.expected_tag_hex {
            return Ok((false, "AES-256-GCM NIST vector mismatch".into()));
        }
        let dec = aes256_gcm_decrypt(&key, &nonce, &aad, &ct, &tag)?;
        if dec != pt {
            return Ok((false, "AES-256-GCM decrypt mismatch".into()));
        }
    }

    for h in &f.hmac_vectors {
        let key = hex_decode(&h.key_hex)?;
        let mac = hmac_sha256(&key, h.msg_utf8.as_bytes());
        if hex_encode(&mac) != h.expected_hex {
            return Ok((false, "HMAC-SHA256 RFC 4231 vector mismatch".into()));
        }
    }

    let key =
        VaultKey::from_hex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")?;
    let ring = VaultKeyRing::new(key.clone(), Some("Vault".into()));
    let mut paths_ok = true;
    for p in &f.sample_paths {
        let enc1 = ring.encrypt_rel_path(p)?;
        let enc2 = ring.encrypt_rel_path(p)?;
        let dec = ring.decrypt_rel_path(&enc1)?;
        if enc1 != enc2 || dec != *p {
            paths_ok = false;
        }
        if p.starts_with("Vault/") && (enc1.contains("secret") || !enc1.starts_with("Vault/odv1_"))
        {
            paths_ok = false;
        }
    }

    let payload: Vec<u8> = (0..f.stream_payload_bytes)
        .map(|i| ((i.wrapping_mul(41) + 9) & 0xFF) as u8)
        .collect();
    let ct = key.encrypt_bytes_with_params(
        &payload,
        "Vault/odv1_stream",
        f.chunk_size,
        [9, 8, 7, 6, 5, 4, 3, 2],
    )?;
    let dec = ring.decrypt_bytes(&ct, "Vault/odv1_stream")?;
    let stream_ok = dec == payload;

    let ok = paths_ok && stream_ok;
    Ok((
        ok,
        format!(
            "gcm_vectors={} hmac_vectors={} paths_ok={paths_ok} stream_ok={stream_ok}",
            f.gcm_vectors.len(),
            f.hmac_vectors.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 63. Vault Two-Client Zero-Knowledge Sync
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VaultSyncFixture {
    vault_key_hex: String,
    vault_folder: String,
    secret_files: BTreeMap<String, String>,
    public_files: BTreeMap<String, String>,
    forbidden_server_substrings: Vec<String>,
}

fn eval_vault_two_client_zero_knowledge_sync(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VaultSyncFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vault-2c")?;
    let dir_a = g.path().join("a");
    let dir_b = g.path().join("b");

    let key = VaultKey::from_hex(&f.vault_key_hex)?;
    let mut ca = DiskSyncClient::open(
        fast_config(dir_a.clone(), "host-a", server.base_url())
            .with_vault(VaultKeyRing::new(key.clone(), Some(f.vault_folder.clone()))),
    )?;
    let mut cb = DiskSyncClient::open(
        fast_config(dir_b.clone(), "host-b", server.base_url())
            .with_vault(VaultKeyRing::new(key, Some(f.vault_folder.clone()))),
    )?;

    for (p, body) in &f.secret_files {
        write_disk_file(&dir_a, p, body.as_bytes())?;
    }
    for (p, body) in &f.public_files {
        write_disk_file(&dir_a, p, body.as_bytes())?;
    }
    ca.sync_once()?;

    // Verify server NEVER sees any forbidden plaintext filename or payload substring inside vault!
    let rem = server.active_files();
    let mut zero_knowledge = true;
    for (rpath, rbytes) in &rem {
        if rpath.starts_with(&format!("{}/", f.vault_folder)) {
            if !rbytes.starts_with(b"ODV1") {
                zero_knowledge = false;
            }
            let body_lossy = String::from_utf8_lossy(rbytes);
            for forbidden in &f.forbidden_server_substrings {
                if rpath.contains(forbidden) || body_lossy.contains(forbidden) {
                    zero_knowledge = false;
                }
            }
        }
    }

    // Client B downloads and decrypts seamlessly!
    cb.sync_once()?;
    let da = collect_disk_files(&dir_a)?;
    let db = collect_disk_files(&dir_b)?;
    let converged = da == db;
    let idem = ca.sync_once()?.plan.is_empty() && cb.sync_once()?.plan.is_empty();

    let ok = zero_knowledge && converged && idem;
    Ok((
        ok,
        format!(
            "zero_knowledge={zero_knowledge} converged={converged} idempotent={idem} files={}",
            da.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 64. Vault Tamper Detection Rejection
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VaultTamperFixture {
    vault_key_hex: String,
    rel_path: String,
    plaintext: String,
}

fn eval_vault_tamper_detection_rejection(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VaultTamperFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vault-tamper")?;
    let dir_a = g.path().join("a");
    let dir_b = g.path().join("b");

    let key = VaultKey::from_hex(&f.vault_key_hex)?;
    let mut ca = DiskSyncClient::open(
        fast_config(dir_a.clone(), "host-a", server.base_url())
            .with_vault(VaultKeyRing::new(key.clone(), Some("Vault".into()))),
    )?;
    let mut cb = DiskSyncClient::open(
        fast_config(dir_b.clone(), "host-b", server.base_url())
            .with_vault(VaultKeyRing::new(key, Some("Vault".into()))),
    )?;

    write_disk_file(&dir_a, &f.rel_path, f.plaintext.as_bytes())?;
    ca.sync_once()?;
    cb.sync_once()?;

    let (enc_path, orig_ct) = server
        .active_files()
        .into_iter()
        .find(|(p, _)| p.starts_with("Vault/"))
        .ok_or("missing remote vault file")?;

    // Test 3 server-side tamper modes (header bit flip, payload bit flip, truncation)
    let mut rejected = 0usize;
    let tamper_cases: Vec<Vec<u8>> = vec![
        {
            let mut v = orig_ct.clone();
            v[14] ^= 0x01;
            v
        },
        {
            let mut v = orig_ct.clone();
            let mid = v.len() - 8;
            v[mid] ^= 0x80;
            v
        },
        orig_ct[..orig_ct.len().saturating_sub(5)].to_vec(),
    ];

    for bad_ct in tamper_cases {
        server.put_file_direct(&enc_path, bad_ct);
        if matches!(cb.sync_once(), Err(CoreError::VaultCrypto(_))) {
            rejected += 1;
        }
    }

    // Local disk file on Client B MUST remain clean & untouched!
    let intact = fs::read(dir_b.join(&f.rel_path))? == f.plaintext.as_bytes();

    // Restore clean ciphertext -> sync succeeds cleanly!
    server.put_file_direct(&enc_path, orig_ct);
    let clean_ok = cb.sync_once().is_ok();

    let ok = rejected == 3 && intact && clean_ok;
    Ok((
        ok,
        format!(
            "tamper_modes_rejected={rejected}/3 local_intact={intact} clean_recovery={clean_ok}"
        ),
    ))
}

// ---------------------------------------------------------------------------
// 65. Vault Live Key Rotation
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VaultRotateFixture {
    old_key_hex: String,
    new_key_hex: String,
    files: BTreeMap<String, String>,
}

fn eval_vault_key_rotation_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VaultRotateFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vault-rotate")?;
    let dir_a = g.path().join("a");
    let dir_b = g.path().join("b");

    let k1 = VaultKey::from_hex(&f.old_key_hex)?;
    let k2 = VaultKey::from_hex(&f.new_key_hex)?;

    let mut ca = DiskSyncClient::open(
        fast_config(dir_a.clone(), "host-a", server.base_url())
            .with_vault(VaultKeyRing::new(k1.clone(), Some("Vault".into()))),
    )?;
    let mut cb = DiskSyncClient::open(
        fast_config(dir_b.clone(), "host-b", server.base_url())
            .with_vault(VaultKeyRing::new(k1.clone(), Some("Vault".into()))),
    )?;

    for (p, body) in &f.files {
        write_disk_file(&dir_a, p, body.as_bytes())?;
    }
    ca.sync_once()?;
    cb.sync_once()?;
    let old_remote_keys: BTreeSet<String> = server.active_files().keys().cloned().collect();

    let rot = ca.rotate_vault_key(k2.clone())?;
    let new_remote_keys: BTreeSet<String> = server.active_files().keys().cloned().collect();
    let paths_rotated = old_remote_keys.is_disjoint(&new_remote_keys);

    // Client B updates keyring with new active key + legacy k1, syncs, and stays 100% converged!
    let mut ring_b = VaultKeyRing::new(k2, Some("Vault".into()));
    ring_b.add_legacy_key(k1);
    cb.set_vault_keyring(Some(ring_b));
    cb.sync_once()?;
    ca.sync_once()?;

    let da = collect_disk_files(&dir_a)?;
    let db = collect_disk_files(&dir_b)?;
    let ok = rot.files_reencrypted == f.files.len()
        && rot.old_remote_objects_deleted == f.files.len()
        && paths_rotated
        && da == db;

    Ok((
        ok,
        format!(
            "reencrypted={} old_deleted={} paths_rotated={paths_rotated} converged={}",
            rot.files_reencrypted,
            rot.old_remote_objects_deleted,
            da == db
        ),
    ))
}

// ---------------------------------------------------------------------------
// 66. Vault Zero-Key-Leak Redaction
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VaultZeroLeakFixture {
    raw_hex_key: String,
    raw_passphrase: String,
}

fn eval_vault_zero_key_leak(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VaultZeroLeakFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("vault-zero-leak")?;
    let k_hex = VaultKey::from_hex(&f.raw_hex_key)?;
    let k_pass = VaultKey::from_passphrase(&f.raw_passphrase)?;
    let ring = VaultKeyRing::new(k_hex.clone(), Some("Vault".into()));
    let cfg =
        fast_config(g.path().to_path_buf(), "host", "http://127.0.0.1:9").with_vault(ring.clone());

    let dbg_str = format!("{k_hex:?} {k_pass:?} {ring:?} {cfg:?}");
    let json_cfg = serde_json::to_string(&cfg)?;
    let redacted_cli = redact_secrets(&format!(
        "onedrive-rs sync --vault-key {} --vault-key {} vault_key={}",
        f.raw_hex_key, f.raw_passphrase, f.raw_passphrase
    ));

    let mut db = SyncDb::open(&g.path().join(".onedrive-rs-state.db"))?;
    db.append_audit(
        "vault_check",
        None,
        None,
        &format!(
            "invoked --vault-key {} with {{\"vault_key\":\"{}\"}}",
            f.raw_hex_key, f.raw_passphrase
        ),
    )?;
    let audit_dump = format!("{:?}", db.list_audit_log(0)?);

    let all_outputs = format!("{dbg_str}\n{json_cfg}\n{redacted_cli}\n{audit_dump}");
    let no_hex_leak = !all_outputs.contains(&f.raw_hex_key);
    let no_pass_leak = !all_outputs.contains(&f.raw_passphrase);
    let has_marker = dbg_str.contains(REDACTED_MARKER)
        && redacted_cli.contains(REDACTED_MARKER)
        && audit_dump.contains(REDACTED_MARKER);

    let ok = no_hex_leak && no_pass_leak && has_marker;
    Ok((
        ok,
        format!(
            "no_hex_leak={no_hex_leak} no_pass_leak={no_pass_leak} redacted_marker={has_marker}"
        ),
    ))
}

// ---------------------------------------------------------------------------
// 67. Observability: `status --json` Multi-Drive
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct StatusJsonFixture {
    personal_files: BTreeMap<String, String>,
    sp_site_id: String,
    sp_drive_id: String,
    sp_files: BTreeMap<String, String>,
}

fn eval_observability_status_json(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: StatusJsonFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.create_drive(&f.sp_drive_id, Some(&f.sp_site_id), "Engineering");
    for (p, body) in &f.personal_files {
        server.put_file_direct(p, body.as_bytes().to_vec());
    }
    for (p, body) in &f.sp_files {
        server.put_file_direct_in_drive(&f.sp_drive_id, p, body.as_bytes().to_vec());
    }

    let g = TempDirGuard::new("obs-status")?;
    let db_path = g.path().join("shared.db");
    let tm = Arc::new(TokenManager::new(None, None));
    let mut mgr = MultiDriveManager::new(&db_path, tm, None, None);

    let mut cfg_me = DiskSyncConfig::for_drive(
        g.path().join("me"),
        &db_path,
        "obs-host",
        server.base_url(),
        DriveTarget::Me,
    );
    cfg_me.files_on_demand = false;
    mgr.add_drive(cfg_me)?;

    let mut cfg_sp = DiskSyncConfig::for_drive(
        g.path().join("sp"),
        &db_path,
        "obs-host",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: f.sp_site_id.clone(),
            drive_id: f.sp_drive_id.clone(),
        },
    );
    cfg_sp.files_on_demand = true;
    let sp_db_id = mgr.add_drive(cfg_sp)?;

    mgr.sync_all()?;

    let db = SyncDb::open(&db_path)?;
    let status = collect_status_report(&db)?;
    let me = status.drives.iter().find(|d| d.drive_id == "me");
    let sp = status.drives.iter().find(|d| d.drive_id == sp_db_id);

    let expected_me_bytes: u64 = f.personal_files.values().map(|s| s.len() as u64).sum();
    let expected_sp_bytes: u64 = f.sp_files.values().map(|s| s.len() as u64).sum();

    let me_ok = me.is_some_and(|d| {
        d.hydrated_files == f.personal_files.len()
            && d.hydrated_bytes == expected_me_bytes
            && d.delta_link_present
            && d.last_delta_timestamp_ns.is_some()
    });
    let sp_ok = sp.is_some_and(|d| {
        d.cloud_only_files == f.sp_files.len()
            && d.cloud_only_bytes == expected_sp_bytes
            && d.hydrated_files == 0
            && d.delta_link_present
    });

    let ok = status.total_drives == 2 && status.healthy && me_ok && sp_ok;
    Ok((
        ok,
        format!(
            "drives={} me_ok={me_ok} (hydrated={}B) sp_ok={sp_ok} (cloud_only={}B)",
            status.total_drives, expected_me_bytes, expected_sp_bytes
        ),
    ))
}

// ---------------------------------------------------------------------------
// 68. Observability: `doctor` Integrity Check + Orphan `.part` Cleanup + Symlink/Policy Scan
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct DoctorFixture {
    orphan_files: Vec<String>,
    active_part_name: String,
    bad_policy_name: String,
}

fn eval_observability_doctor_repair(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: DoctorFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("obs-doctor")?;
    let root = g.path().join("sync");
    fs::create_dir_all(&root)?;
    let db_path = root.join(".onedrive-rs-state.db");
    let mut db = SyncDb::open(&db_path)?;

    for orphan in &f.orphan_files {
        write_disk_file(&root, orphan, b"orphan-partial-bytes")?;
    }
    let active_part = root.join(&f.active_part_name);
    fs::write(&active_part, b"active-resumable-bytes")?;
    db.upsert_pending_download(&PendingDownload {
        local_path: "active.bin".into(),
        item_id: "id-active".into(),
        etag: Some("\"e1\"".into()),
        total_size: Some(1024),
        bytes_downloaded: 22,
        expected_quickxorhash: None,
        part_path: active_part.display().to_string(),
        updated_at_ns: 100,
    })?;

    // Add a stale pending download row whose `.part` file does not exist!
    db.upsert_pending_download(&PendingDownload {
        local_path: "ghost.bin".into(),
        item_id: "id-ghost".into(),
        etag: None,
        total_size: Some(500),
        bytes_downloaded: 10,
        expected_quickxorhash: None,
        part_path: root
            .join("ghost.bin.onedrive-rs.part")
            .display()
            .to_string(),
        updated_at_ns: 99,
    })?;

    // Add a broken symlink + a policy-violating file
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/nonexistent/target/broken_link", root.join("broken_link"))?;
    }
    write_disk_file(&root, &f.bad_policy_name, b"invalid name")?;

    let rep = run_doctor(&mut db, &root, true)?;
    let active_preserved = active_part.is_file();
    let orphans_gone = f.orphan_files.iter().all(|o| !root.join(o).exists());
    let symlink_detected = cfg!(not(unix)) || rep.broken_symlinks.len() == 1;

    let ok = rep.sqlite_integrity_ok
        && rep.orphan_part_files_found.len() == f.orphan_files.len()
        && rep.orphan_part_files_removed.len() == f.orphan_files.len()
        && rep.stale_pending_downloads_removed == 1
        && active_preserved
        && orphans_gone
        && symlink_detected
        && rep.policy_violations >= 1;

    Ok((
        ok,
        format!(
            "integrity={} orphans_removed={} stale_dl_removed={} broken_symlinks={} policy_violations={} active_part_kept={active_preserved}",
            rep.sqlite_integrity_ok,
            rep.orphan_part_files_removed.len(),
            rep.stale_pending_downloads_removed,
            rep.broken_symlinks.len(),
            rep.policy_violations
        ),
    ))
}

// ---------------------------------------------------------------------------
// 69. Observability: Prometheus `/metrics` & `/healthz` Exposition
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct PrometheusFixture {
    required_metrics: Vec<String>,
}

fn eval_observability_prometheus_metrics(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: PrometheusFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct("a.txt", b"hello-metrics".to_vec());
    server.put_file_direct("b.bin", vec![0x42u8; 4096]);

    let g = TempDirGuard::new("obs-prom")?;
    let mut client = DiskSyncClient::open(fast_config(
        g.path().to_path_buf(),
        "prom-host",
        server.base_url(),
    ))?;
    client.sync_once()?;

    let db_path = g.path().join(".onedrive-rs-state.db");
    let prom_srv = MetricsHttpServer::start("127.0.0.1:0", db_path)?;

    let fetch = |path: &str| -> Result<String, std::io::Error> {
        let mut s = TcpStream::connect(prom_srv.addr())?;
        s.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )?;
        let mut buf = String::new();
        s.read_to_string(&mut buf)?;
        Ok(buf)
    };

    let metrics_resp = fetch("/metrics")?;
    let healthz_resp = fetch("/healthz")?;
    let not_found_resp = fetch("/unknown")?;
    prom_srv.shutdown();

    let status_ok = metrics_resp.starts_with("HTTP/1.1 200 OK")
        && metrics_resp.contains("text/plain; version=0.0.4")
        && healthz_resp.starts_with("HTTP/1.1 200 OK")
        && healthz_resp.contains("\"healthy\": true")
        && not_found_resp.starts_with("HTTP/1.1 404");

    let direct_text = render_prometheus_metrics(&client.status_report()?);
    let metrics_present = f
        .required_metrics
        .iter()
        .all(|m| metrics_resp.contains(m) && direct_text.contains(m));

    let ok = status_ok && metrics_present;
    Ok((
        ok,
        format!(
            "http_endpoints_ok={status_ok} required_metrics_ok={metrics_present} count={}",
            f.required_metrics.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 70. End-to-End CLI: `--vault-key`, `conflicts`, `resolve`, `status`, `doctor`, `metrics`
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CliPass5Fixture {
    vault_key_hex: String,
    vault_file: String,
    vault_content: String,
    conflict_file: String,
    local_edit: String,
    remote_edit: String,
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

fn eval_cli_conflicts_vault_doctor_metrics_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CliPass5Fixture = serde_json::from_value(fixture)?;
    let bin = find_cli_binary()?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("cli-pass5")?;
    let dir_a = g.path().join("cli-a");
    let dir_b = g.path().join("cli-b");
    fs::create_dir_all(&dir_a)?;
    fs::create_dir_all(&dir_b)?;

    // 1. Seed encrypted vault file + normal file via CLI `sync --vault-key --vault-folder Vault`
    write_disk_file(&dir_a, &f.vault_file, f.vault_content.as_bytes())?;
    write_disk_file(&dir_a, &f.conflict_file, b"base-v1")?;

    let out_sync_a = Command::new(&bin)
        .args([
            "sync",
            "--local",
            dir_a.to_str().ok_or("utf8")?,
            "--graph-url",
            server.base_url(),
            "--host",
            "cli-a",
            "--vault-key",
            &format!("hex:{}", f.vault_key_hex),
            "--vault-folder",
            "Vault",
            "--json",
        ])
        .output()?;
    if !out_sync_a.status.success() {
        return Ok((
            false,
            format!(
                "cli sync a failed: {}",
                String::from_utf8_lossy(&out_sync_a.stderr)
            ),
        ));
    }

    // 2. Client B syncs via CLI with same --vault-key and decrypts Vault file!
    let out_sync_b = Command::new(&bin)
        .args([
            "sync",
            "--local",
            dir_b.to_str().ok_or("utf8")?,
            "--graph-url",
            server.base_url(),
            "--host",
            "cli-b",
            "--vault-key",
            &format!("hex:{}", f.vault_key_hex),
            "--vault-folder",
            "Vault",
            "--json",
        ])
        .output()?;
    let vault_decrypted_ok = out_sync_b.status.success()
        && fs::read(dir_b.join(&f.vault_file))? == f.vault_content.as_bytes();

    // 3. Create edit-edit conflict on conflict_file and verify `conflicts --json` + `resolve --strategy keep-local --json`
    write_disk_file(&dir_a, &f.conflict_file, f.local_edit.as_bytes())?;
    write_disk_file(&dir_b, &f.conflict_file, f.remote_edit.as_bytes())?;
    let _ = Command::new(&bin)
        .args([
            "sync",
            "--local",
            dir_b.to_str().ok_or("utf8")?,
            "--graph-url",
            server.base_url(),
            "--host",
            "cli-b",
            "--vault-key",
            &format!("hex:{}", f.vault_key_hex),
            "--vault-folder",
            "Vault",
        ])
        .output()?;
    let _ = Command::new(&bin)
        .args([
            "sync",
            "--local",
            dir_a.to_str().ok_or("utf8")?,
            "--graph-url",
            server.base_url(),
            "--host",
            "cli-a",
            "--vault-key",
            &format!("hex:{}", f.vault_key_hex),
            "--vault-folder",
            "Vault",
        ])
        .output()?;

    let out_conflicts = Command::new(&bin)
        .args([
            "conflicts",
            "--local",
            dir_a.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    let conflicts_json: serde_json::Value = serde_json::from_slice(&out_conflicts.stdout)?;
    let has_one_conflict = conflicts_json.as_array().is_some_and(|a| a.len() == 1);

    let out_resolve = Command::new(&bin)
        .args([
            "resolve",
            &f.conflict_file,
            "--strategy",
            "keep-local",
            "--local",
            dir_a.to_str().ok_or("utf8")?,
            "--graph-url",
            server.base_url(),
            "--json",
        ])
        .output()?;
    let resolved_ok = out_resolve.status.success()
        && fs::read(dir_a.join(&f.conflict_file))? == f.local_edit.as_bytes();

    // 4. `status --json`, `doctor --json` (cleaning an orphan .part), and `metrics`
    write_disk_file(&dir_a, "orphan.part", b"stale")?;
    let out_status = Command::new(&bin)
        .args(["status", "--local", dir_a.to_str().ok_or("utf8")?, "--json"])
        .output()?;
    let status_json: serde_json::Value = serde_json::from_slice(&out_status.stdout)?;
    let status_ok = out_status.status.success()
        && status_json["total_active_conflicts"].as_u64() == Some(0)
        && status_json["healthy"].as_bool() == Some(true);

    let out_doctor = Command::new(&bin)
        .args(["doctor", "--local", dir_a.to_str().ok_or("utf8")?, "--json"])
        .output()?;
    let doctor_json: serde_json::Value = serde_json::from_slice(&out_doctor.stdout)?;
    let doctor_ok = out_doctor.status.success()
        && doctor_json["sqlite_integrity_ok"].as_bool() == Some(true)
        && doctor_json["orphan_part_files_removed"]
            .as_array()
            .is_some_and(|a| a.len() == 1)
        && !dir_a.join("orphan.part").exists();

    let out_metrics = Command::new(&bin)
        .args(["metrics", "--local", dir_a.to_str().ok_or("utf8")?])
        .output()?;
    let metrics_txt = String::from_utf8_lossy(&out_metrics.stdout);
    let metrics_ok = out_metrics.status.success()
        && metrics_txt.contains("onedrive_rs_up 1")
        && metrics_txt.contains("onedrive_rs_conflicts_resolved_total{drive_id=\"me\"} 1")
        && !metrics_txt.contains(&f.vault_key_hex);

    let ok = vault_decrypted_ok
        && has_one_conflict
        && resolved_ok
        && status_ok
        && doctor_ok
        && metrics_ok;
    Ok((
        ok,
        format!(
            "vault_ok={vault_decrypted_ok} conflict={has_one_conflict} resolved={resolved_ok} status={status_ok} doctor={doctor_ok} metrics={metrics_ok}"
        ),
    ))
}

// ---------------------------------------------------------------------------
// 71. Vault 3-Client Conflict, Rename & Move Convergence
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Vault3ClientFixture {
    vault_key_hex: String,
    edit_a: String,
    edit_b: String,
    edit_c: String,
}

fn eval_vault_three_client_conflict_and_rename(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Vault3ClientFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("vault-3c")?;
    let dir_a = g.path().join("a");
    let dir_b = g.path().join("b");
    let dir_c = g.path().join("c");

    let key = VaultKey::from_hex(&f.vault_key_hex)?;
    let make_client = |dir: PathBuf, host: &str| {
        DiskSyncClient::open(
            fast_config(dir, host, server.base_url())
                .with_vault(VaultKeyRing::new(key.clone(), Some("Vault".into()))),
        )
    };
    let mut ca = make_client(dir_a.clone(), "va")?;
    let mut cb = make_client(dir_b.clone(), "vb")?;
    let mut cc = make_client(dir_c.clone(), "vc")?;

    write_disk_file(&dir_a, "Vault/secret.txt", b"base-secret")?;
    write_disk_file(&dir_a, "Vault/move_me.txt", b"secret-movable")?;
    ca.sync_once()?;
    cb.sync_once()?;
    cc.sync_once()?;

    // Concurrent 3-way edit on Vault/secret.txt + rename/move inside Vault!
    write_disk_file(&dir_a, "Vault/secret.txt", f.edit_a.as_bytes())?;
    write_disk_file(&dir_b, "Vault/secret.txt", f.edit_b.as_bytes())?;
    write_disk_file(&dir_c, "Vault/secret.txt", f.edit_c.as_bytes())?;
    fs::create_dir_all(dir_b.join("Vault/Archive"))?;
    fs::rename(
        dir_b.join("Vault/move_me.txt"),
        dir_b.join("Vault/Archive/moved_secret.txt"),
    )?;

    for _ in 0..3 {
        ca.sync_once()?;
        cb.sync_once()?;
        cc.sync_once()?;
    }

    let da = collect_disk_files(&dir_a)?;
    let db = collect_disk_files(&dir_b)?;
    let dc = collect_disk_files(&dir_c)?;
    let converged = da == db && db == dc;
    let blobs: BTreeSet<Vec<u8>> = da.values().cloned().collect();
    let zero_loss = blobs.contains(f.edit_a.as_bytes())
        && blobs.contains(f.edit_b.as_bytes())
        && blobs.contains(f.edit_c.as_bytes())
        && da.get("Vault/Archive/moved_secret.txt").map(Vec::as_slice)
            == Some(b"secret-movable".as_slice());

    // Ensure server has zero plaintext leaks!
    let zero_leak = server
        .active_files()
        .iter()
        .all(|(p, b)| !p.contains("secret") && !p.contains("Archive") && b.starts_with(b"ODV1"));

    let ok = converged && zero_loss && zero_leak;
    Ok((
        ok,
        format!(
            "converged={converged} zero_loss={zero_loss} zero_leak={zero_leak} files={}",
            da.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 72. 20,000-File Real-Disk + SQLite WAL Scale Benchmark
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct Scale20000DiskSqliteFixture {
    pub file_count: usize,
    pub dir_buckets: usize,
    pub local_modifies: usize,
    pub remote_modifies: usize,
    pub local_renames: usize,
    pub conflicts: usize,
    pub max_total_ms: u128,
}

pub struct Scale20000Result {
    pub scan_ms: u128,
    pub sqlite_write_ms: u128,
    pub sqlite_read_ms: u128,
    pub plan_ms: u128,
    pub total_ms: u128,
    pub actions: usize,
    pub ok: bool,
}

pub fn run_scale_20000_disk_sqlite(
    f: &Scale20000DiskSqliteFixture,
) -> Result<Scale20000Result, Box<dyn std::error::Error>> {
    let guard = TempDirGuard::new("scale-20k-disk")?;
    let root = guard.path().join("tree");
    let db_path = guard.path().join("state.db");
    let buckets = f.dir_buckets.max(1);

    for b in 0..buckets {
        fs::create_dir_all(root.join(format!("b_{b:03}")))?;
    }
    for i in 0..f.file_count {
        let b = i % buckets;
        let file_path = root.join(format!("b_{b:03}/f_{i:05}.txt"));
        fs::write(file_path, format!("payload-20k-{i:05}"))?;
    }

    let t_scan = Instant::now();
    let scanned = scan_directory_tree(&root, &IgnoreRules::default())?;
    let scan_ms = t_scan.elapsed().as_millis();

    let tracked_rows: Vec<TrackedItem> = scanned
        .values()
        .enumerate()
        .map(|(idx, e)| TrackedItem {
            item_id: format!("id-{idx:05}"),
            path: e.path.clone(),
            parent_id: Some("root".into()),
            etag: Some(format!("\"e-{idx}\"")),
            ctag: Some(format!("\"c-{idx}\"")),
            quickxorhash: e.hash.clone(),
            size: e.size,
            mtime_ns: e.mtime_secs.map(|s| s * 1_000_000_000),
            is_dir: e.kind == EntryKind::Folder,
            placeholder_state: PlaceholderState::Hydrated,
            local_inode: e.inode,
            is_executable: e.is_executable,
            last_accessed_ns: e.mtime_secs.map(|s| s * 1_000_000_000),
        })
        .collect();

    let t_db_write = Instant::now();
    let mut db = SyncDb::open(&db_path)?;
    db.upsert_items_atomic(&tracked_rows)?;
    db.set_delta_link(Some("delta-20k-v1"))?;
    let sqlite_write_ms = t_db_write.elapsed().as_millis();

    let t_db_read = Instant::now();
    let baseline = db.to_tree_snapshot()?;
    let sqlite_read_ms = t_db_read.elapsed().as_millis();

    let mut local = baseline.clone();
    let mut remote = baseline.clone();
    let mut cursor = 0usize;

    for _ in 0..f.local_modifies {
        let p = format!("b_{:03}/f_{cursor:05}.txt", cursor % buckets);
        if let Some(e) = local.get_mut(&p) {
            e.hash = Some(format!("qxh-local-{cursor}"));
        }
        cursor += 1;
    }
    for _ in 0..f.remote_modifies {
        let p = format!("b_{:03}/f_{cursor:05}.txt", cursor % buckets);
        if let Some(e) = remote.get_mut(&p) {
            e.hash = Some(format!("qxh-remote-{cursor}"));
        }
        cursor += 1;
    }
    for _ in 0..f.local_renames {
        let old_p = format!("b_{:03}/f_{cursor:05}.txt", cursor % buckets);
        let new_p = format!("b_{:03}/ren_{cursor:05}.txt", cursor % buckets);
        if let Some(mut e) = local.remove(&old_p) {
            e.path = new_p.clone();
            local.insert(new_p, e);
        }
        cursor += 1;
    }
    for _ in 0..f.conflicts {
        let p = format!("b_{:03}/f_{cursor:05}.txt", cursor % buckets);
        if let Some(e) = local.get_mut(&p) {
            e.hash = Some(format!("qxh-cl-{cursor}"));
        }
        if let Some(e) = remote.get_mut(&p) {
            e.hash = Some(format!("qxh-cr-{cursor}"));
        }
        cursor += 1;
    }

    let t_plan = Instant::now();
    let plan = plan_three_way_sync(&baseline, &local, &remote, &SyncConfig::default());
    let plan_ms = t_plan.elapsed().as_millis();
    let total_ms = scan_ms + sqlite_write_ms + sqlite_read_ms + plan_ms;

    let expected_actions = f.local_modifies + f.remote_modifies + f.local_renames + f.conflicts;
    let file_entries_in_db = baseline
        .values()
        .filter(|e| e.kind == EntryKind::File)
        .count();
    let ok = file_entries_in_db == f.file_count
        && plan.actions.len() == expected_actions
        && total_ms <= f.max_total_ms;

    Ok(Scale20000Result {
        scan_ms,
        sqlite_write_ms,
        sqlite_read_ms,
        plan_ms,
        total_ms,
        actions: plan.actions.len(),
        ok,
    })
}

fn eval_scale_20000_disk_sqlite(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Scale20000DiskSqliteFixture = serde_json::from_value(fixture)?;
    let r = run_scale_20000_disk_sqlite(&f)?;
    Ok((
        r.ok,
        format!(
            "files={} actions={} scan={}ms db_write={}ms db_read={}ms plan={}ms total={}ms",
            f.file_count,
            r.actions,
            r.scan_ms,
            r.sqlite_write_ms,
            r.sqlite_read_ms,
            r.plan_ms,
            r.total_ms
        ),
    ))
}
