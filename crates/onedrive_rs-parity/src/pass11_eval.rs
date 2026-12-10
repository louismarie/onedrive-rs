use onedrive_rs_core::{
    compute_compliance_entry_hash, export_compliance_audit, format_timestamp_rfc3339, hex_encode,
    parse_csv_rfc4180, parse_rfc3339_ns, parse_since_timestamp_ns, query_compliance_audit,
    quickxorhash_base64, read_raw_odlp_frame, record_compliance_event_at,
    record_compliance_event_redacted, record_compliance_events_batch, sanitize_csv_formula_cell,
    store_chunked_bytes, verify_audit_chain, verify_audit_chain_with_expected_head,
    write_raw_odlp_frame, AuditExportFormat, AuditQueryFilter, CasKey, ChainTamperKind,
    ComplianceAction, ComplianceAuditEntry, ComplianceEventInput, ContentAddressedStore, CoreError,
    DiskSyncClient, DiskSyncConfig, FastCdcConfig, LanPeerClient, LanPeerEndpoint, LanPeerServer,
    LanPeerServerConfig, LanWorkspaceKey, PlaceholderState, SyncDb, TrackedItem, VaultInitOptions,
    ALL_COMPLIANCE_ACTIONS, AUDIT_GENESIS_PREV_HASH, DB_SCHEMA_VERSION, REDACTED_MARKER,
    UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass11-parity-{label}-{}-{idx}",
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
    if candidate.is_file()
        && Command::new(&candidate)
            .args(["lan-serve", "--help"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    {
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

pub fn eval_pass11_fixture(
    kind: &str,
    fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "lan_sync_psk_mutual_auth" => Some(eval_lan_sync_psk_mutual_auth(fixture)),
        "lan_sync_wrong_psk_rejected" => Some(eval_lan_sync_wrong_psk_rejected(fixture)),
        "lan_sync_unauthenticated_skip_rejected" => {
            Some(eval_lan_sync_unauthenticated_skip_rejected(fixture))
        }
        "lan_sync_full_pull_100pct_wan_offload" => {
            Some(eval_lan_sync_full_pull_100pct_wan_offload(fixture))
        }
        "lan_sync_delta_pull_prepend_4kib" => Some(eval_lan_sync_delta_pull_prepend_4kib(fixture)),
        "lan_sync_delta_pull_mid_edit_append" => {
            Some(eval_lan_sync_delta_pull_mid_edit_append(fixture))
        }
        "lan_sync_corrupt_chunk_rejected" => Some(eval_lan_sync_corrupt_chunk_rejected(fixture)),
        "lan_sync_corrupt_manifest_qxh_rejected" => {
            Some(eval_lan_sync_corrupt_manifest_qxh_rejected(fixture))
        }
        "lan_sync_partial_peer_wan_fallback" => {
            Some(eval_lan_sync_partial_peer_wan_fallback(fixture))
        }
        "lan_sync_concurrent_multi_peer_pull" => {
            Some(eval_lan_sync_concurrent_multi_peer_pull(fixture))
        }
        "lan_sync_edge_sizes_and_unicode_paths" => {
            Some(eval_lan_sync_edge_sizes_and_unicode_paths(fixture))
        }
        "lan_sync_disk_sync_live_wan_offload" => {
            Some(eval_lan_sync_disk_sync_live_wan_offload(fixture))
        }
        "lan_sync_disk_sync_wrong_key_fallback" => {
            Some(eval_lan_sync_disk_sync_wrong_key_fallback(fixture))
        }
        "lan_sync_oversized_and_malformed_frames" => {
            Some(eval_lan_sync_oversized_and_malformed_frames(fixture))
        }
        "audit_chain_genesis_and_formula" => Some(eval_audit_chain_genesis_and_formula(fixture)),
        "audit_chain_all_10_governance_events" => {
            Some(eval_audit_chain_all_10_governance_events(fixture))
        }
        "audit_chain_detects_modified_every_field" => {
            Some(eval_audit_chain_detects_modified_every_field(fixture))
        }
        "audit_chain_detects_deleted_genesis_mid_tail" => {
            Some(eval_audit_chain_detects_deleted_genesis_mid_tail(fixture))
        }
        "audit_chain_detects_reordered_swapped_rows" => {
            Some(eval_audit_chain_detects_reordered_swapped_rows(fixture))
        }
        "audit_chain_detects_full_rewrite_expected_head" => {
            Some(eval_audit_chain_detects_full_rewrite_expected_head(fixture))
        }
        "audit_chain_query_since_and_action_filters" => {
            Some(eval_audit_chain_query_since_and_action_filters(fixture))
        }
        "audit_chain_export_json_jsonl_roundtrip" => {
            Some(eval_audit_chain_export_json_jsonl_roundtrip(fixture))
        }
        "audit_chain_export_csv_formula_injection_safe" => {
            Some(eval_audit_chain_export_csv_formula_injection_safe(fixture))
        }
        "audit_chain_secret_redaction_zero_leak" => {
            Some(eval_audit_chain_secret_redaction_zero_leak(fixture))
        }
        "audit_chain_concurrent_wal_appends" => {
            Some(eval_audit_chain_concurrent_wal_appends(fixture))
        }
        "audit_chain_restart_persistence_and_empty" => {
            Some(eval_audit_chain_restart_persistence_and_empty(fixture))
        }
        "audit_chain_rfc3339_leap_year_and_invalid_since" => Some(
            eval_audit_chain_rfc3339_leap_year_and_invalid_since(fixture),
        ),
        "audit_chain_scale_2000_entries_perf" => {
            Some(eval_audit_chain_scale_2000_entries_perf(fixture))
        }
        "sqlite_v8_to_v9_and_cli_pass11_e2e" => {
            Some(eval_sqlite_v8_to_v9_and_cli_pass11_e2e(fixture))
        }
        "pass11_combined_lan_sync_and_compliance_audit" => {
            Some(eval_pass11_combined_lan_sync_and_compliance_audit(fixture))
        }
        _ => None,
    }
}

// ===========================================================================
// Part A: Authenticated LAN Peer-to-Peer FastCDC Block Sync (Fixtures 217-230)
// ===========================================================================

#[derive(Debug, Deserialize)]
struct MutualAuthFixture {
    workspace_id: String,
    passphrase: String,
    sample_path: String,
    sample_size: usize,
}

fn eval_lan_sync_psk_mutual_auth(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MutualAuthFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("217")?;
    let cas = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas"),
    )?);
    let data = pseudo_random_bytes(f.sample_size, 0x217);
    store_chunked_bytes(&cas, "me", &f.sample_path, &data, &FastCdcConfig::default())?;

    let psk = LanWorkspaceKey::from_passphrase(&f.workspace_id, &f.passphrase)?;
    let dbg_redacted =
        !format!("{psk:?}").contains(&f.passphrase) && format!("{psk:?}").contains(REDACTED_MARKER);

    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", &f.workspace_id, psk.clone()),
        Arc::clone(&cas),
    )?;
    let addr = srv.addr().to_string();

    // Two distinct authenticated sessions must negotiate fresh unique client & server nonces!
    let mut c1 = LanPeerClient::connect(LanPeerEndpoint::new(&addr, &f.workspace_id, psk.clone()))?;
    let h1 = c1.handshake_info().clone();
    let list1 = c1.list_manifests()?;
    c1.close();

    let c2 = LanPeerClient::connect(LanPeerEndpoint::new(&addr, &f.workspace_id, psk))?;
    let h2 = c2.handshake_info().clone();
    c2.close();
    let stats = srv.shutdown();

    let nonces_unique = h1.client_nonce_hex != h2.client_nonce_hex
        && h1.server_nonce_hex != h2.server_nonce_hex
        && h1.client_nonce_hex.len() == 64
        && h1.server_nonce_hex.len() == 64;
    let manifests_ok = list1.len() == 1 && list1[0].logical_path == f.sample_path;
    let stats_ok = stats.auth_succeeded == 2 && stats.auth_rejected == 0;

    let ok = dbg_redacted && nonces_unique && manifests_ok && stats_ok;
    Ok((
        ok,
        format!(
            "auth_ok={} nonces_unique={nonces_unique} manifests={} redacted={dbg_redacted}",
            stats.auth_succeeded,
            list1.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct WrongPskFixture {
    workspace_id: String,
    right_psk: String,
    wrong_psk: String,
    wrong_workspace: String,
}

fn eval_lan_sync_wrong_psk_rejected(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: WrongPskFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("218")?;
    let cas = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas"),
    )?);
    let data = pseudo_random_bytes(128 * 1024, 0x218);
    store_chunked_bytes(
        &cas,
        "me",
        "secret/doc.bin",
        &data,
        &FastCdcConfig::default(),
    )?;

    let right_key = LanWorkspaceKey::from_passphrase(&f.workspace_id, &f.right_psk)?;
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", &f.workspace_id, right_key),
        cas,
    )?;
    let addr = srv.addr().to_string();

    // 1. Wrong passphrase
    let wrong_key = LanWorkspaceKey::from_passphrase(&f.workspace_id, &f.wrong_psk)?;
    let r1 = LanPeerClient::connect(LanPeerEndpoint::new(&addr, &f.workspace_id, wrong_key));
    let r1_ok = matches!(r1, Err(CoreError::LanPeerAuth { ref reason }) if !reason.contains(&f.right_psk) && !reason.contains(&f.wrong_psk));

    // 2. 1-bit flipped hex key
    let mut raw = [0x42u8; 32];
    raw[0] ^= 0x01;
    let bit_key = LanWorkspaceKey::from_raw(raw);
    let r2 = LanPeerClient::connect(LanPeerEndpoint::new(&addr, &f.workspace_id, bit_key));
    let r2_ok = matches!(r2, Err(CoreError::LanPeerAuth { .. }));

    // 3. Wrong workspace_id (even with same passphrase!)
    let ws_key = LanWorkspaceKey::from_passphrase(&f.wrong_workspace, &f.right_psk)?;
    let r3 = LanPeerClient::connect(LanPeerEndpoint::new(&addr, &f.wrong_workspace, ws_key));
    let r3_ok = matches!(r3, Err(CoreError::LanPeerAuth { .. }));

    let stats = srv.shutdown();
    let zero_served =
        stats.chunks_served == 0 && stats.bytes_served == 0 && stats.auth_succeeded == 0;
    let ok = r1_ok && r2_ok && r3_ok && zero_served && stats.auth_rejected >= 3;
    Ok((
        ok,
        format!(
            "wrong_pass={r1_ok} bit_flip={r2_ok} wrong_ws={r3_ok} rejected={} bytes_served={}",
            stats.auth_rejected, stats.bytes_served
        ),
    ))
}

fn eval_lan_sync_unauthenticated_skip_rejected(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("219")?;
    let cas = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas"),
    )?);
    let data = pseudo_random_bytes(64 * 1024, 0x219);
    store_chunked_bytes(
        &cas,
        "me",
        "vault/file.bin",
        &data,
        &FastCdcConfig::default(),
    )?;

    let psk = LanWorkspaceKey::from_passphrase("ws-219", "strict-psk")?;
    let srv = LanPeerServer::start(LanPeerServerConfig::new("127.0.0.1:0", "ws-219", psk), cas)?;
    let addr = srv.addr().to_string();

    // Send 4 unauthenticated commands directly without completing HELLO/AUTH!
    let cmds: &[(u8, &[u8])] = &[
        (0x10, b""),
        (
            0x12,
            br#"{"drive_id":"me","logical_path":"vault/file.bin"}"#,
        ),
        (0x14, br#"{"sha256_list":[]}"#),
        (0x16, br#"{"keys":[]}"#),
    ];

    let mut rejected_all = true;
    for &(kind, body) in cmds {
        let mut s = TcpStream::connect(&addr)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        write_raw_odlp_frame(&mut s, kind, body)?;
        let (rk, rp) = read_raw_odlp_frame(&mut s)?;
        let txt = String::from_utf8_lossy(&rp);
        if rk != 0xFF || !txt.contains("AUTH_REQUIRED") {
            rejected_all = false;
        }
    }

    let stats = srv.shutdown();
    let ok = rejected_all
        && stats.unauthenticated_rejected == 4
        && stats.auth_succeeded == 0
        && stats.chunks_served == 0
        && stats.bytes_served == 0;
    Ok((
        ok,
        format!(
            "rejected_all={rejected_all} unauth_rejected={} bytes_served={}",
            stats.unauthenticated_rejected, stats.bytes_served
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct FullPullFixture {
    file_size_bytes: usize,
    logical_path: String,
    seed: u64,
}

fn eval_lan_sync_full_pull_100pct_wan_offload(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: FullPullFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("220")?;
    let cas_a = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas-a"),
    )?);
    let cas_b = ContentAddressedStore::open_standalone(g.path().join("cas-b"))?;
    let payload = pseudo_random_bytes(f.file_size_bytes, f.seed);
    let expected_qxh = quickxorhash_base64(&payload);

    store_chunked_bytes(
        &cas_a,
        "me",
        &f.logical_path,
        &payload,
        &FastCdcConfig::default(),
    )?;
    let psk = LanWorkspaceKey::from_passphrase("lan-220", "psk-220")?;
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "lan-220", psk.clone()),
        Arc::clone(&cas_a),
    )?;

    let out_path = g.path().join("reconstructed.bin");
    let mut client =
        LanPeerClient::connect(LanPeerEndpoint::new(srv.addr().to_string(), "lan-220", psk))?;
    let rep = client.pull_file(
        "me",
        &f.logical_path,
        &cas_b,
        Some(&out_path),
        Some(&expected_qxh),
        None,
        None,
    )?;
    client.close();
    let stats = srv.shutdown();

    let got_bytes = fs::read(&out_path)?;
    let exact = got_bytes == payload && rep.file_quickxorhash == expected_qxh;
    let ok = rep.complete
        && rep.wan_bytes_needed == 0
        && (rep.wan_offload_pct - 100.0).abs() < 1e-6
        && rep.local_reused_chunks == 0
        && rep.lan_pulled_chunks == rep.unique_chunks
        && exact
        && stats.chunks_served as usize == rep.unique_chunks;
    Ok((
        ok,
        format!(
            "size={} chunks={} lan_bytes={} wan_offload={:.1}% exact={exact}",
            rep.total_size, rep.lan_pulled_chunks, rep.lan_pulled_bytes, rep.wan_offload_pct
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct DeltaPrependFixture {
    base_size_bytes: usize,
    prepend_bytes: usize,
    min_local_reuse_pct: f64,
    seed: u64,
}

fn eval_lan_sync_delta_pull_prepend_4kib(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: DeltaPrependFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("221")?;
    let cas_a = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas-a"),
    )?);
    let cas_b = ContentAddressedStore::open_standalone(g.path().join("cas-b"))?;
    let cdc = FastCdcConfig::default();

    let v1 = pseudo_random_bytes(f.base_size_bytes, f.seed);
    let mut v2 = vec![0x7Eu8; f.prepend_bytes];
    v2.extend_from_slice(&v1);
    let v2_qxh = quickxorhash_base64(&v2);

    // Peer B already has v1; Peer A has v2!
    store_chunked_bytes(&cas_b, "me", "releases/app.bin", &v1, &cdc)?;
    store_chunked_bytes(&cas_a, "me", "releases/app.bin", &v2, &cdc)?;

    let psk = LanWorkspaceKey::from_passphrase("lan-221", "psk-221")?;
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "lan-221", psk.clone()),
        Arc::clone(&cas_a),
    )?;

    let out_v2 = g.path().join("app-v2.bin");
    let mut client =
        LanPeerClient::connect(LanPeerEndpoint::new(srv.addr().to_string(), "lan-221", psk))?;
    let rep = client.pull_file(
        "me",
        "releases/app.bin",
        &cas_b,
        Some(&out_v2),
        Some(&v2_qxh),
        None,
        None,
    )?;
    client.close();
    let stats = srv.shutdown();

    let local_reuse_pct = if rep.total_chunks == 0 {
        0.0
    } else {
        (rep.local_reused_chunks as f64) * 100.0 / (rep.total_chunks as f64)
    };
    let exact = fs::read(&out_v2)? == v2;
    let ok = rep.complete
        && rep.wan_bytes_needed == 0
        && (rep.wan_offload_pct - 100.0).abs() < 1e-6
        && local_reuse_pct >= f.min_local_reuse_pct
        && (stats.chunks_served as usize) == rep.lan_pulled_chunks
        && rep.lan_pulled_chunks <= 3
        && exact;
    Ok((
        ok,
        format!(
            "reused={}/{} ({local_reuse_pct:.2}%) lan_delta_chunks={} lan_bytes={} wan_offload={:.1}%",
            rep.local_reused_chunks, rep.total_chunks, rep.lan_pulled_chunks, rep.lan_pulled_bytes, rep.wan_offload_pct
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct DeltaMidEditFixture {
    base_size_bytes: usize,
    patch_offset: usize,
    patch_len: usize,
    append_len: usize,
    seed: u64,
}

fn eval_lan_sync_delta_pull_mid_edit_append(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: DeltaMidEditFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("222")?;
    let cas_a = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas-a"),
    )?);
    let cas_b = ContentAddressedStore::open_standalone(g.path().join("cas-b"))?;
    let cdc = FastCdcConfig::default();

    let v1 = pseudo_random_bytes(f.base_size_bytes, f.seed);
    let mut v2 = v1.clone();
    let end = (f.patch_offset + f.patch_len).min(v2.len());
    for b in &mut v2[f.patch_offset..end] {
        *b ^= 0xAA;
    }
    v2.extend_from_slice(&pseudo_random_bytes(f.append_len, f.seed ^ 0xFFFF));

    store_chunked_bytes(&cas_b, "me", "vm/disk.img", &v1, &cdc)?;
    store_chunked_bytes(&cas_a, "me", "vm/disk.img", &v2, &cdc)?;

    let psk = LanWorkspaceKey::from_passphrase("lan-222", "psk-222")?;
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "lan-222", psk.clone()),
        Arc::clone(&cas_a),
    )?;

    let out_v2 = g.path().join("disk-v2.img");
    let mut client =
        LanPeerClient::connect(LanPeerEndpoint::new(srv.addr().to_string(), "lan-222", psk))?;
    let rep = client.pull_file(
        "me",
        "vm/disk.img",
        &cas_b,
        Some(&out_v2),
        Some(&quickxorhash_base64(&v2)),
        None,
        None,
    )?;
    client.close();
    srv.shutdown();

    let exact = fs::read(&out_v2)? == v2;
    let cas_ok = cas_b.verify_integrity()?.corrupted_blobs.is_empty();
    let ok = rep.complete
        && rep.wan_bytes_needed == 0
        && rep.local_reused_chunks > rep.lan_pulled_chunks
        && rep.lan_pulled_bytes < (v2.len() as u64) / 2
        && exact
        && cas_ok;
    Ok((
        ok,
        format!(
            "reused={} pulled={} pulled_bytes={}/{} exact={exact}",
            rep.local_reused_chunks,
            rep.lan_pulled_chunks,
            rep.lan_pulled_bytes,
            v2.len()
        ),
    ))
}

fn eval_lan_sync_corrupt_chunk_rejected(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("223")?;
    let cas_a = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas-a"),
    )?);
    let cas_b = ContentAddressedStore::open_standalone(g.path().join("cas-b"))?;
    let data = pseudo_random_bytes(320 * 1024, 0x223);
    store_chunked_bytes(
        &cas_a,
        "me",
        "critical/firmware.bin",
        &data,
        &FastCdcConfig::default(),
    )?;

    let psk = LanWorkspaceKey::from_passphrase("lan-223", "psk-223")?;
    let mut cfg = LanPeerServerConfig::new("127.0.0.1:0", "lan-223", psk.clone());
    // Flip 1 bit on the 2nd chunk transmitted over TCP!
    cfg.corrupt_wire_chunk_index = Some(1);
    let srv = LanPeerServer::start(cfg, Arc::clone(&cas_a))?;

    // Pre-existing sentinel file at destination must remain completely untouched!
    let dest = g.path().join("firmware.bin");
    fs::write(&dest, b"EXISTING_GOOD_FIRMWARE")?;

    let mut client =
        LanPeerClient::connect(LanPeerEndpoint::new(srv.addr().to_string(), "lan-223", psk))?;
    let err = client.pull_file(
        "me",
        "critical/firmware.bin",
        &cas_b,
        Some(&dest),
        None,
        None,
        None,
    );
    client.close();
    srv.shutdown();

    let rejected = matches!(err, Err(CoreError::LanPeerCorruptChunk { .. }));
    let dest_intact = fs::read(&dest)? == b"EXISTING_GOOD_FIRMWARE";
    let cas_clean = cas_b.verify_integrity()?.corrupted_blobs.is_empty();
    let ok = rejected && dest_intact && cas_clean;
    Ok((
        ok,
        format!("corrupt_rejected={rejected} dest_intact={dest_intact} cas_clean={cas_clean}"),
    ))
}

fn eval_lan_sync_corrupt_manifest_qxh_rejected(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("224")?;
    let cas_a = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas-a"),
    )?);
    let cas_b = ContentAddressedStore::open_standalone(g.path().join("cas-b"))?;
    let data = pseudo_random_bytes(192 * 1024, 0x224);
    let rep_a = store_chunked_bytes(
        &cas_a,
        "me",
        "signed/pkg.tar",
        &data,
        &FastCdcConfig::default(),
    )?;

    let psk = LanWorkspaceKey::from_passphrase("lan-224", "psk-224")?;
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "lan-224", psk.clone()),
        Arc::clone(&cas_a),
    )?;
    let addr = srv.addr().to_string();

    // Case 1: Caller expects a different full-file QuickXorHash -> rejected BEFORE transferring chunks!
    let dest1 = g.path().join("pkg1.tar");
    let mut c1 = LanPeerClient::connect(LanPeerEndpoint::new(&addr, "lan-224", psk.clone()))?;
    let e1 = c1.pull_file(
        "me",
        "signed/pkg.tar",
        &cas_b,
        Some(&dest1),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAA="),
        None,
        None,
    );
    c1.close();
    let e1_ok = matches!(e1, Err(CoreError::HashMismatch { .. })) && !dest1.exists();

    // Case 2: Forged manifest whose individual chunks are valid but declared file_quickxorhash is wrong!
    let mut forged = rep_a.manifest.clone();
    forged.file_quickxorhash = "BBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string();
    let dest2 = g.path().join("pkg2.tar");
    let mut c2 = LanPeerClient::connect(LanPeerEndpoint::new(&addr, "lan-224", psk))?;
    let e2 = c2.pull_with_manifest(
        "me",
        "signed/pkg.tar",
        &forged,
        &cas_b,
        Some(&dest2),
        None,
        None,
        None,
    );
    c2.close();
    srv.shutdown();
    let e2_ok = matches!(e2, Err(CoreError::HashMismatch { .. })) && !dest2.exists();

    let ok = e1_ok && e2_ok;
    Ok((
        ok,
        format!("expected_qxh_rejected={e1_ok} forged_manifest_rejected={e2_ok}"),
    ))
}

fn eval_lan_sync_partial_peer_wan_fallback(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("225")?;
    let cas_a = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas-a"),
    )?);
    let cas_b = ContentAddressedStore::open_standalone(g.path().join("cas-b"))?;
    let data = pseudo_random_bytes(512 * 1024, 0x225);
    let rep_a = store_chunked_bytes(
        &cas_a,
        "me",
        "partial/archive.bin",
        &data,
        &FastCdcConfig::default(),
    )?;

    // Delete 2 physical chunk blobs from Peer A to simulate partial peer chunk availability.
    let all_keys: Vec<CasKey> = rep_a.manifest.unique_chunk_keys().into_values().collect();
    let removed_count = 2usize.min(all_keys.len());
    for k in all_keys.iter().take(removed_count) {
        let p = cas_a.blob_path(k)?;
        let _ = fs::remove_file(p);
    }

    let psk = LanWorkspaceKey::from_passphrase("lan-225", "psk-225")?;
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "lan-225", psk.clone()),
        Arc::clone(&cas_a),
    )?;
    let mut client =
        LanPeerClient::connect(LanPeerEndpoint::new(srv.addr().to_string(), "lan-225", psk))?;
    let pull = client.pull_file("me", "partial/archive.bin", &cas_b, None, None, None, None)?;
    client.close();
    srv.shutdown();

    let ok = !pull.complete
        && pull.missing_on_peer_keys.len() == removed_count
        && pull.lan_pulled_chunks == all_keys.len() - removed_count
        && pull.wan_bytes_needed > 0
        && pull.wan_offload_pct > 10.0
        && pull.wan_offload_pct < 100.0;
    Ok((
        ok,
        format!(
            "pulled={}/{} missing={} wan_offload={:.2}%",
            pull.lan_pulled_chunks,
            all_keys.len(),
            pull.missing_on_peer_keys.len(),
            pull.wan_offload_pct
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct ConcurrentMultiPeerFixture {
    peer_count: usize,
    file_size_bytes: usize,
}

fn eval_lan_sync_concurrent_multi_peer_pull(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ConcurrentMultiPeerFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("226")?;
    let cas_srv = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas-srv"),
    )?);
    let cdc = FastCdcConfig::default();

    let mut expected_files = Vec::new();
    for i in 0..f.peer_count {
        let bytes = pseudo_random_bytes(f.file_size_bytes, 0x2260 + i as u64);
        let rel = format!("team/bundle-{i}.bin");
        store_chunked_bytes(&cas_srv, "me", &rel, &bytes, &cdc)?;
        expected_files.push((rel, bytes));
    }

    let psk = LanWorkspaceKey::from_passphrase("lan-226", "psk-226")?;
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "lan-226", psk.clone()),
        Arc::clone(&cas_srv),
    )?;
    let addr = srv.addr().to_string();

    let mut handles = Vec::new();
    for (idx, (rel, expected_bytes)) in expected_files.into_iter().enumerate() {
        let peer_dir = g.path().join(format!("peer-{idx}"));
        let a = addr.clone();
        let k = psk.clone();
        handles.push(thread::spawn(move || -> Result<bool, String> {
            let cas = ContentAddressedStore::open_standalone(peer_dir.join("cas"))
                .map_err(|e| e.to_string())?;
            let out = peer_dir.join("out.bin");
            let mut ep = LanPeerEndpoint::new(a, "lan-226", k);
            ep.peer_id = format!("receiver-{idx}");
            let mut cli = LanPeerClient::connect(ep).map_err(|e| e.to_string())?;
            let rep = cli
                .pull_file(
                    "me",
                    &rel,
                    &cas,
                    Some(&out),
                    Some(&quickxorhash_base64(&expected_bytes)),
                    None,
                    None,
                )
                .map_err(|e| e.to_string())?;
            cli.close();
            let got = fs::read(&out).map_err(|e| e.to_string())?;
            Ok(rep.complete && rep.wan_bytes_needed == 0 && got == expected_bytes)
        }));
    }

    let mut all_ok = true;
    for h in handles {
        match h.join() {
            Ok(Ok(true)) => {}
            _ => all_ok = false,
        }
    }
    let stats = srv.shutdown();
    let ok = all_ok && stats.auth_succeeded as usize == f.peer_count && stats.auth_rejected == 0;
    Ok((
        ok,
        format!(
            "peers={} all_ok={all_ok} auth_ok={} chunks_served={}",
            f.peer_count, stats.auth_succeeded, stats.chunks_served
        ),
    ))
}

fn eval_lan_sync_edge_sizes_and_unicode_paths(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("227")?;
    let cas_a = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas-a"),
    )?);
    let cas_b = ContentAddressedStore::open_standalone(g.path().join("cas-b"))?;
    let cdc = FastCdcConfig::default();

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("edge/empty.bin", Vec::new()),
        ("edge/one-byte.bin", vec![0x7F]),
        (
            "edge/exact-min-16k.bin",
            pseudo_random_bytes(16 * 1024, 0x2271),
        ),
        (
            "edge/exact-max-256k.bin",
            pseudo_random_bytes(256 * 1024, 0x2272),
        ),
        (
            "données/café/日本語/résumé-2026.bin",
            pseudo_random_bytes(48 * 1024, 0x2273),
        ),
    ];
    for (p, data) in &cases {
        store_chunked_bytes(&cas_a, "me", p, data, &cdc)?;
    }

    let psk = LanWorkspaceKey::from_passphrase("lan-227", "psk-227")?;
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "lan-227", psk.clone()),
        Arc::clone(&cas_a),
    )?;
    let mut client =
        LanPeerClient::connect(LanPeerEndpoint::new(srv.addr().to_string(), "lan-227", psk))?;

    let mut matched = 0usize;
    for (idx, (rel, expected)) in cases.iter().enumerate() {
        let out = g.path().join(format!("out-{idx}.bin"));
        let rep = client.pull_file(
            "me",
            rel,
            &cas_b,
            Some(&out),
            Some(&quickxorhash_base64(expected)),
            None,
            None,
        )?;
        if rep.complete && rep.wan_bytes_needed == 0 && fs::read(&out)? == *expected {
            matched += 1;
        }
    }
    client.close();
    srv.shutdown();

    let ok = matched == cases.len();
    Ok((ok, format!("edge_cases={matched}/{}", cases.len())))
}

fn eval_lan_sync_disk_sync_live_wan_offload(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("228")?;
    let root_a = g.path().join("client-a");
    let cas_a_dir = g.path().join("cas-a");
    let root_b = g.path().join("client-b");
    let cas_b_dir = g.path().join("cas-b");

    let mut cfg_a = fast_config(root_a.clone(), "host-a", server.base_url());
    cfg_a.cas_dir = Some(cas_a_dir.clone());
    cfg_a.enable_lan_fastcdc_publish = true;
    let mut client_a = DiskSyncClient::open(cfg_a)?;

    let payload = pseudo_random_bytes(384 * 1024, 0x228);
    write_disk_file(&root_a, "assets/design.bin", &payload)?;
    client_a.sync_once()?;

    let psk = LanWorkspaceKey::from_passphrase("office-228", "lan-secret-228")?;
    let cas_a = Arc::new(ContentAddressedStore::open(
        &cas_a_dir,
        root_a.join(".onedrive-rs-state.db"),
    )?);
    let lan_srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "office-228", psk.clone()),
        cas_a,
    )?;

    let wan_gets_before = server.content_get_count();
    let mut cfg_b = fast_config(root_b.clone(), "host-b", server.base_url());
    cfg_b.cas_dir = Some(cas_b_dir);
    cfg_b.lan_peer = Some(LanPeerEndpoint::new(
        lan_srv.addr().to_string(),
        "office-228",
        psk,
    ));
    let mut client_b = DiskSyncClient::open(cfg_b)?;
    let rep_b = client_b.sync_once()?;
    let wan_gets_after = server.content_get_count();
    lan_srv.shutdown();

    let exact = fs::read(root_b.join("assets/design.bin"))? == payload;
    let chain_ok = verify_audit_chain(client_b.db())?.valid;
    let lan_logged = query_compliance_audit(
        client_b.db(),
        &AuditQueryFilter {
            actions: vec!["lan_peer_pull".into()],
            ..AuditQueryFilter::default()
        },
    )?
    .len()
        == 1;

    let ok = wan_gets_after == wan_gets_before
        && rep_b.lan_peer_pulls == 1
        && rep_b.lan_peer_bytes_offloaded == payload.len() as u64
        && exact
        && chain_ok
        && lan_logged;
    Ok((
        ok,
        format!(
            "wan_gets_delta={} lan_pulls={} offloaded={}B chain_ok={chain_ok} lan_logged={lan_logged}",
            wan_gets_after - wan_gets_before,
            rep_b.lan_peer_pulls,
            rep_b.lan_peer_bytes_offloaded
        ),
    ))
}

fn eval_lan_sync_disk_sync_wrong_key_fallback(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("229")?;
    let root_a = g.path().join("client-a");
    let cas_a_dir = g.path().join("cas-a");
    let root_b = g.path().join("client-b");

    let mut cfg_a = fast_config(root_a.clone(), "host-a", server.base_url());
    cfg_a.cas_dir = Some(cas_a_dir.clone());
    cfg_a.enable_lan_fastcdc_publish = true;
    let mut client_a = DiskSyncClient::open(cfg_a)?;
    let payload = pseudo_random_bytes(96 * 1024, 0x229);
    write_disk_file(&root_a, "fallback/file.bin", &payload)?;
    client_a.sync_once()?;

    let srv_psk = LanWorkspaceKey::from_passphrase("office-229", "real-key")?;
    let wrong_psk = LanWorkspaceKey::from_passphrase("office-229", "wrong-key")?;
    let cas_a = Arc::new(ContentAddressedStore::open(
        &cas_a_dir,
        root_a.join(".onedrive-rs-state.db"),
    )?);
    let lan_srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "office-229", srv_psk),
        cas_a,
    )?;

    let wan_before = server.content_get_count();
    let mut cfg_b = fast_config(root_b.clone(), "host-b", server.base_url());
    cfg_b.lan_peer = Some(LanPeerEndpoint::new(
        lan_srv.addr().to_string(),
        "office-229",
        wrong_psk,
    ));
    let mut client_b = DiskSyncClient::open(cfg_b)?;
    let rep_b = client_b.sync_once()?;
    let wan_after = server.content_get_count();
    let stats = lan_srv.shutdown();

    let exact = fs::read(root_b.join("fallback/file.bin"))? == payload;
    let ok = stats.auth_rejected >= 1
        && stats.chunks_served == 0
        && rep_b.lan_peer_pulls == 0
        && wan_after == wan_before + 1
        && exact;
    Ok((
        ok,
        format!(
            "lan_rejected={} wan_fallback_gets={} exact={exact}",
            stats.auth_rejected,
            wan_after - wan_before
        ),
    ))
}

fn eval_lan_sync_oversized_and_malformed_frames(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("230")?;
    let cas = Arc::new(ContentAddressedStore::open_standalone(
        g.path().join("cas"),
    )?);
    let psk = LanWorkspaceKey::from_passphrase("ws-230", "psk-230")?;
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "ws-230", psk.clone()),
        cas,
    )?;
    let addr = srv.addr().to_string();

    // 1. Oversized frame length header (256 MiB > 16 MiB cap)
    {
        let mut s = TcpStream::connect(&addr)?;
        s.write_all(&[0x10, 0x00, 0x00, 0x00, 0x01])?;
        s.flush()?;
    }
    // 2. Truncated 2-byte header
    {
        let mut s = TcpStream::connect(&addr)?;
        s.write_all(&[0x00, 0x01])?;
        s.flush()?;
    }
    // 3. Malformed JSON in HELLO frame
    {
        let mut s = TcpStream::connect(&addr)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        write_raw_odlp_frame(&mut s, 0x01, b"{not-valid-json")?;
        let (k, _) = read_raw_odlp_frame(&mut s)?;
        if k != 0xFF {
            return Ok((false, "expected FRAME_ERROR on bad HELLO JSON".into()));
        }
    }

    // Legitimate peer still connects cleanly right after adversarial traffic!
    let mut cli = LanPeerClient::connect(LanPeerEndpoint::new(&addr, "ws-230", psk))?;
    let manifests = cli.list_manifests()?;
    cli.close();
    let stats = srv.shutdown();

    let ok = stats.protocol_errors >= 3 && stats.auth_succeeded == 1 && manifests.is_empty();
    Ok((
        ok,
        format!(
            "protocol_errors={} survived_auth_ok={}",
            stats.protocol_errors, stats.auth_succeeded
        ),
    ))
}

// ===========================================================================
// Part B: Tamper-Evident Hash-Chained Compliance Audit Log (Fixtures 231-244)
// ===========================================================================

fn eval_audit_chain_genesis_and_formula(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let e1 = record_compliance_event_at(
        &mut db,
        Some("me"),
        1_700_000_000_000_000_000,
        "alice",
        ComplianceAction::Upload,
        "docs/a.txt",
        "qxh-a",
        "first",
    )?;
    let e2 = record_compliance_event_at(
        &mut db,
        Some("me"),
        1_700_000_001_000_000_000,
        "bob",
        ComplianceAction::Download,
        "docs/a.txt",
        "qxh-a",
        "second",
    )?;

    let f1 = compute_compliance_entry_hash(
        AUDIT_GENESIS_PREV_HASH,
        1,
        1_700_000_000_000_000_000,
        "alice",
        "upload",
        "docs/a.txt",
        "qxh-a",
    );
    let f2 = compute_compliance_entry_hash(
        &f1,
        2,
        1_700_000_001_000_000_000,
        "bob",
        "download",
        "docs/a.txt",
        "qxh-a",
    );
    // Domain/length-prefix ambiguity defense: ("ab", "c") != ("a", "bc")
    let ambig_a = compute_compliance_entry_hash(AUDIT_GENESIS_PREV_HASH, 1, 0, "ab", "c", "p", "h");
    let ambig_b = compute_compliance_entry_hash(AUDIT_GENESIS_PREV_HASH, 1, 0, "a", "bc", "p", "h");

    let rep = verify_audit_chain(&db)?;
    let ok = e1.seq == 1
        && e1.prev_hash == AUDIT_GENESIS_PREV_HASH
        && e1.entry_hash == f1
        && e2.seq == 2
        && e2.prev_hash == e1.entry_hash
        && e2.entry_hash == f2
        && ambig_a != ambig_b
        && rep.valid
        && rep.head_hash == e2.entry_hash;
    Ok((
        ok,
        format!(
            "genesis_ok={} formula_exact={} non_ambig={}",
            e1.prev_hash == AUDIT_GENESIS_PREV_HASH,
            e2.entry_hash == f2,
            ambig_a != ambig_b
        ),
    ))
}

fn eval_audit_chain_all_10_governance_events(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("232")?;
    let root_a = g.path().join("client-a");
    let cas_a_dir = g.path().join("cas-a");
    let root_b = g.path().join("client-b");
    let cas_b_dir = g.path().join("cas-b");

    // Client A seeds files:
    // - `shared/config.json` (for semantic_merge)
    // - `shared/conflict.txt` (for conflict_copy)
    // - `shared/delete_me.txt` (for delete)
    // - `shared/locked_sp.txt` (for sharepoint_checkout_blocked)
    // - `shared/retained.txt` (for retention_delete_blocked)
    // - `shared/lan_blob.bin` (for lan_peer_pull)
    let mut cfg_a = fast_config(root_a.clone(), "host-a", server.base_url());
    cfg_a.cas_dir = Some(cas_a_dir.clone());
    cfg_a.enable_lan_fastcdc_publish = true;
    cfg_a.semantic_merge = true;
    cfg_a.current_user_id = Some("alice@contoso.com".into());
    let mut client_a = DiskSyncClient::open(cfg_a)?;

    write_disk_file(&root_a, "shared/config.json", br#"{"a":1,"b":2}"#)?;
    write_disk_file(&root_a, "shared/conflict.txt", b"line1\n")?;
    write_disk_file(&root_a, "shared/delete_me.txt", b"bye")?;
    write_disk_file(&root_a, "shared/locked_sp.txt", b"sp-doc")?;
    write_disk_file(&root_a, "shared/retained.txt", b"keep-forever")?;
    let lan_blob = pseudo_random_bytes(128 * 1024, 0x232);
    write_disk_file(&root_a, "shared/lan_blob.bin", &lan_blob)?;
    client_a.sync_once()?;

    // Client B downloads initial baseline (`download` event!).
    let mut cfg_b = fast_config(root_b.clone(), "host-b", server.base_url());
    cfg_b.cas_dir = Some(cas_b_dir.clone());
    cfg_b.semantic_merge = true;
    cfg_b.defer_office_locks = true;
    cfg_b.current_user_id = Some("bob@contoso.com".into());
    let mut client_b = DiskSyncClient::open(cfg_b)?;
    client_b.sync_once()?;

    // 1. Trigger `semantic_merge`: Client A edits key "a", Client B edits key "b".
    write_disk_file(&root_a, "shared/config.json", br#"{"a":10,"b":2}"#)?;
    // 2. Trigger `conflict_copy`: both edit same line of `conflict.txt`.
    write_disk_file(&root_a, "shared/conflict.txt", b"alice-edit\n")?;
    // 3. Trigger `delete`: Client A deletes `delete_me.txt` remotely.
    fs::remove_file(root_a.join("shared/delete_me.txt"))?;
    client_a.sync_once()?;

    // 4. Trigger `sharepoint_checkout_blocked` & `retention_delete_blocked` on server.
    server.check_out_item_in_drive("me", "shared/locked_sp.txt", "carol@contoso.com", "Carol");
    server.apply_retention_label_in_drive(
        "me",
        "shared/retained.txt",
        "SOX-7-Year",
        false,
        Some(false),
        Some(false),
        Some("retain"),
    );

    // Client B performs local mutations (create new files before deleting retained.txt so Linux
    // tmpfs/ext4 cannot recycle retained.txt's inode into a newly created file):
    write_disk_file(&root_b, "shared/config.json", br#"{"a":1,"b":20}"#)?;
    write_disk_file(&root_b, "shared/conflict.txt", b"bob-edit\n")?;
    write_disk_file(&root_b, "shared/locked_sp.txt", b"bob-overwrite")?;
    // 5. Trigger `office_lock_deferred`:
    write_disk_file(&root_b, "shared/report.docx", b"draft-docx")?;
    write_disk_file(&root_b, "shared/~$report.docx", b"office-lock")?;
    // 6. Trigger `upload`:
    write_disk_file(&root_b, "shared/bob_new.txt", b"uploaded-by-bob")?;
    fs::remove_file(root_b.join("shared/retained.txt"))?;
    client_b.sync_once()?;

    // 7. Trigger `vault_locked`:
    client_b.init_personal_vault(
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            kdf_iterations: 32,
            ..VaultInitOptions::default()
        },
        "vault-232",
        1_700_000_000_000_000_000,
    )?;
    client_b.lock_personal_vault("policy_lock", 1_700_000_005_000_000_000)?;

    // 8. Trigger `lan_peer_pull`: Client B pulls `shared/lan_blob.bin` over authenticated LAN TCP from Client A!
    let psk = LanWorkspaceKey::from_passphrase("ws-232", "psk-232")?;
    let cas_a = Arc::new(ContentAddressedStore::open(
        &cas_a_dir,
        root_a.join(".onedrive-rs-state.db"),
    )?);
    let srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "ws-232", psk.clone()),
        cas_a,
    )?;
    let cas_b = ContentAddressedStore::open(&cas_b_dir, root_b.join(".onedrive-rs-state.db"))?;
    let mut lan_cli =
        LanPeerClient::connect(LanPeerEndpoint::new(srv.addr().to_string(), "ws-232", psk))?;
    lan_cli.pull_file(
        "me",
        "shared/lan_blob.bin",
        &cas_b,
        None,
        None,
        Some(client_b.db_mut()),
        Some("bob@contoso.com"),
    )?;
    lan_cli.close();
    srv.shutdown();

    let entries = query_compliance_audit(client_b.db(), &AuditQueryFilter::default())?;
    let seen: BTreeSet<String> = entries.iter().map(|e| e.action.clone()).collect();
    let missing: Vec<&str> = ALL_COMPLIANCE_ACTIONS
        .iter()
        .map(|a| a.as_str())
        .filter(|a| !seen.contains(*a))
        .collect();
    let verify = verify_audit_chain(client_b.db())?;

    let ok = missing.is_empty() && verify.valid;
    Ok((
        ok,
        format!(
            "recorded_actions={}/10 missing={missing:?} entries={} chain_valid={}",
            seen.len(),
            entries.len(),
            verify.valid
        ),
    ))
}

fn eval_audit_chain_detects_modified_every_field(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("233")?;
    let base_db = g.path().join("base.db");
    {
        let mut db = SyncDb::open(&base_db)?;
        for i in 0..8 {
            record_compliance_event_at(
                &mut db,
                Some("me"),
                1_700_000_000_000_000_000 + i * 1_000_000_000,
                "user@example.com",
                ComplianceAction::Upload,
                &format!("docs/f{i}.txt"),
                &format!("qxh-{i}"),
                "ok",
            )?;
        }
    }

    let mutations = [
        ("actor", "UPDATE compliance_audit_chain SET actor = 'evil' WHERE seq = 4"),
        ("action", "UPDATE compliance_audit_chain SET action = 'delete' WHERE seq = 4"),
        ("path", "UPDATE compliance_audit_chain SET path = 'docs/forged.txt' WHERE seq = 4"),
        ("content_hash", "UPDATE compliance_audit_chain SET content_hash = 'forged' WHERE seq = 4"),
        ("timestamp_ns", "UPDATE compliance_audit_chain SET timestamp_ns = 999 WHERE seq = 4"),
        (
            "prev_hash",
            "UPDATE compliance_audit_chain SET prev_hash = 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' WHERE seq = 4",
        ),
        (
            "entry_hash",
            "UPDATE compliance_audit_chain SET entry_hash = 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee' WHERE seq = 4",
        ),
    ];

    let mut caught = 0usize;
    for (field, sql) in mutations {
        let copy = g.path().join(format!("mod-{field}.db"));
        fs::copy(&base_db, &copy)?;
        {
            let conn = rusqlite::Connection::open(&copy)?;
            conn.execute(sql, [])?;
        }
        let db = SyncDb::open(&copy)?;
        let rep = verify_audit_chain(&db)?;
        if !rep.valid && !rep.violations.is_empty() {
            caught += 1;
        }
    }

    let ok = caught == mutations.len();
    Ok((
        ok,
        format!("detected={caught}/{} mutated fields", mutations.len()),
    ))
}

fn eval_audit_chain_detects_deleted_genesis_mid_tail(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("234")?;
    let base_db = g.path().join("base.db");
    {
        let mut db = SyncDb::open(&base_db)?;
        for i in 0..6 {
            record_compliance_event_at(
                &mut db,
                Some("me"),
                1_700_000_000_000_000_000 + i * 1_000_000_000,
                "alice",
                ComplianceAction::Download,
                &format!("data/{i}.bin"),
                &format!("h-{i}"),
                "",
            )?;
        }
    }

    let attacks = [
        (
            "genesis",
            "DELETE FROM compliance_audit_chain WHERE seq = 1",
            ChainTamperKind::MissingGenesisRow,
        ),
        (
            "middle",
            "DELETE FROM compliance_audit_chain WHERE seq = 3",
            ChainTamperKind::SequenceGapOrReorder,
        ),
        (
            "tail",
            "DELETE FROM compliance_audit_chain WHERE seq = 6",
            ChainTamperKind::TailTruncated,
        ),
        (
            "wipe_all",
            "DELETE FROM compliance_audit_chain",
            ChainTamperKind::TailTruncated,
        ),
    ];

    let mut caught = 0usize;
    for (label, sql, expected_kind) in attacks {
        let copy = g.path().join(format!("del-{label}.db"));
        fs::copy(&base_db, &copy)?;
        {
            let conn = rusqlite::Connection::open(&copy)?;
            conn.execute(sql, [])?;
        }
        let db = SyncDb::open(&copy)?;
        let rep = verify_audit_chain(&db)?;
        if !rep.valid && rep.violations.iter().any(|v| v.kind == expected_kind) {
            caught += 1;
        }
    }

    let ok = caught == attacks.len();
    Ok((
        ok,
        format!("deletion_attacks_caught={caught}/{}", attacks.len()),
    ))
}

fn eval_audit_chain_detects_reordered_swapped_rows(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("235")?;
    let db_path = g.path().join("reorder.db");
    {
        let mut db = SyncDb::open(&db_path)?;
        for i in 0..5 {
            record_compliance_event_at(
                &mut db,
                Some("me"),
                1_700_000_000_000_000_000 + i * 1_000_000_000,
                "actor",
                ComplianceAction::Upload,
                &format!("seq-{i}.txt"),
                &format!("qxh-{i}"),
                "",
            )?;
        }
    }

    // Swap seq 2 and seq 4 directly in SQLite.
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        conn.execute_batch(
            "UPDATE compliance_audit_chain SET seq = 999 WHERE seq = 2;
             UPDATE compliance_audit_chain SET seq = 2 WHERE seq = 4;
             UPDATE compliance_audit_chain SET seq = 4 WHERE seq = 999;",
        )?;
    }

    let db = SyncDb::open(&db_path)?;
    let rep = verify_audit_chain(&db)?;
    let has_hash_err = rep
        .violations
        .iter()
        .any(|v| v.kind == ChainTamperKind::EntryHashMismatch);
    let has_link_err = rep
        .violations
        .iter()
        .any(|v| v.kind == ChainTamperKind::BrokenPrevHashLink);
    let ok = !rep.valid && has_hash_err && has_link_err;
    Ok((
        ok,
        format!(
            "valid={} violations={} hash_err={has_hash_err} link_err={has_link_err}",
            rep.valid,
            rep.violations.len()
        ),
    ))
}

fn eval_audit_chain_detects_full_rewrite_expected_head(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("236")?;
    let db_path = g.path().join("rewrite.db");
    let trusted_head = {
        let mut db = SyncDb::open(&db_path)?;
        record_compliance_event_at(
            &mut db,
            Some("me"),
            1_700_000_000_000_000_000,
            "alice",
            ComplianceAction::Delete,
            "secret/audit.pdf",
            "qxh-orig",
            "deleted",
        )?;
        verify_audit_chain(&db)?.head_hash
    };

    // Attacker wipes entire DB file and rebuilds an internally consistent fake chain!
    let _ = fs::remove_file(&db_path);
    let _ = fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = fs::remove_file(format!("{}-shm", db_path.display()));
    {
        let mut fake_db = SyncDb::open(&db_path)?;
        record_compliance_event_at(
            &mut fake_db,
            Some("me"),
            1_700_000_000_000_000_000,
            "alice",
            ComplianceAction::Upload,
            "innocent.txt",
            "qxh-fake",
            "benign",
        )?;
    }

    let db = SyncDb::open(&db_path)?;
    let internal_ok = verify_audit_chain(&db)?.valid;
    let pinned = verify_audit_chain_with_expected_head(&db, Some(&trusted_head))?;
    let ok = internal_ok
        && !pinned.valid
        && pinned
            .violations
            .iter()
            .any(|v| v.kind == ChainTamperKind::AnchorMismatch);
    Ok((
        ok,
        format!(
            "internal_valid={internal_ok} pinned_valid={} violations={}",
            pinned.valid,
            pinned.violations.len()
        ),
    ))
}

fn eval_audit_chain_query_since_and_action_filters(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let t1 = parse_rfc3339_ns("2026-12-01T10:00:00Z")?;
    let t2 = parse_rfc3339_ns("2026-12-05T12:00:00Z")?;
    let t3 = parse_rfc3339_ns("2026-12-10T08:30:00Z")?;

    record_compliance_event_at(
        &mut db,
        Some("me"),
        t1,
        "alice",
        ComplianceAction::Upload,
        "a/1.txt",
        "h1",
        "",
    )?;
    record_compliance_event_at(
        &mut db,
        Some("me"),
        t2,
        "bob",
        ComplianceAction::Delete,
        "b/2.txt",
        "h2",
        "",
    )?;
    record_compliance_event_at(
        &mut db,
        Some("me"),
        t3,
        "alice",
        ComplianceAction::VaultLocked,
        "vault",
        "h3",
        "",
    )?;

    let since_dec05 = parse_since_timestamp_ns("2026-12-05", t3)?;
    let q_since = query_compliance_audit(
        &db,
        &AuditQueryFilter {
            since_ns: Some(since_dec05),
            ..AuditQueryFilter::default()
        },
    )?;

    let q_rel_24h = query_compliance_audit(
        &db,
        &AuditQueryFilter {
            since_ns: Some(parse_since_timestamp_ns("24h", t3)?),
            ..AuditQueryFilter::default()
        },
    )?;

    let q_act = query_compliance_audit(
        &db,
        &AuditQueryFilter {
            actions: vec!["delete".into(), "vault_locked".into()],
            ..AuditQueryFilter::default()
        },
    )?;

    let q_actor_prefix = query_compliance_audit(
        &db,
        &AuditQueryFilter {
            actor: Some("alice".into()),
            path_prefix: Some("a/".into()),
            ..AuditQueryFilter::default()
        },
    )?;

    let ok = q_since.len() == 2
        && q_rel_24h.len() == 1
        && q_rel_24h[0].action == "vault_locked"
        && q_act.len() == 2
        && q_actor_prefix.len() == 1
        && q_actor_prefix[0].path == "a/1.txt";
    Ok((
        ok,
        format!(
            "since={} rel_24h={} multi_action={} actor_prefix={}",
            q_since.len(),
            q_rel_24h.len(),
            q_act.len(),
            q_actor_prefix.len()
        ),
    ))
}

fn eval_audit_chain_export_json_jsonl_roundtrip(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let mut inserted = Vec::new();
    for (idx, &action) in ALL_COMPLIANCE_ACTIONS.iter().enumerate() {
        inserted.push(record_compliance_event_at(
            &mut db,
            Some("me"),
            1_700_000_000_000_000_000 + (idx as i64) * 500_000_000,
            "compliance-bot",
            action,
            &format!("corp/file-{idx}.dat"),
            &format!("digest-{idx}"),
            &format!("event #{idx}"),
        )?);
    }

    let json_s = export_compliance_audit(&inserted, AuditExportFormat::Json)?;
    let from_json: Vec<ComplianceAuditEntry> = serde_json::from_str(&json_s)?;

    let jsonl_s = export_compliance_audit(&inserted, AuditExportFormat::Jsonl)?;
    let from_jsonl: Vec<ComplianceAuditEntry> = jsonl_s
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;

    let ok = from_json == inserted
        && from_jsonl == inserted
        && jsonl_s.lines().count() == inserted.len();
    Ok((
        ok,
        format!(
            "json_roundtrip={} jsonl_lines={}",
            from_json == inserted,
            from_jsonl.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct CsvInjectionFixture {
    payloads: Vec<String>,
}

fn eval_audit_chain_export_csv_formula_injection_safe(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CsvInjectionFixture = serde_json::from_value(fixture)?;
    let mut db = SyncDb::open_in_memory()?;
    for (i, payload) in f.payloads.iter().enumerate() {
        record_compliance_event_at(
            &mut db,
            Some("me"),
            1_700_000_000_000_000_000 + (i as i64) * 1_000_000,
            payload,
            ComplianceAction::Upload,
            payload,
            payload,
            payload,
        )?;
    }

    let entries = query_compliance_audit(&db, &AuditQueryFilter::default())?;
    let csv = export_compliance_audit(&entries, AuditExportFormat::Csv)?;
    let parsed = parse_csv_rfc4180(&csv)?;

    let mut all_safe = parsed.headers.len() == 11 && parsed.rows.len() == f.payloads.len();
    for row in &parsed.rows {
        if row.len() != 11 {
            all_safe = false;
            break;
        }
        for cell in &row[2..] {
            let t = cell.trim_start_matches([' ', '\t', '\r', '\n']);
            let bad = cell
                .chars()
                .next()
                .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r' | '|'))
                || t.chars()
                    .next()
                    .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '|'));
            if bad {
                all_safe = false;
            }
        }
    }
    let clean_unchanged =
        sanitize_csv_formula_cell("docs/quarterly-report.pdf") == "docs/quarterly-report.pdf";
    let chain_ok = verify_audit_chain(&db)?.valid;

    let ok = all_safe && clean_unchanged && chain_ok;
    Ok((
        ok,
        format!(
            "payloads={} all_neutralized={all_safe} chain_ok={chain_ok}",
            f.payloads.len()
        ),
    ))
}

fn eval_audit_chain_secret_redaction_zero_leak(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let bearer = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.secretSig999";
    let lan_psk = "ULTRA_SECRET_WORKSPACE_PSK_2026";
    let vault_pass = "MY_PERSONAL_VAULT_PASSPHRASE_XYZ";

    record_compliance_event_redacted(
        &mut db,
        Some("me"),
        1_700_000_000_000_000_000,
        &format!("Authorization: Bearer {bearer}"),
        ComplianceAction::LanPeerPull,
        &format!("docs/{vault_pass}/file.bin"),
        &format!("client_secret={lan_psk}"),
        &format!("access_token={bearer} psk={lan_psk} pass={vault_pass}"),
        &[lan_psk, vault_pass],
    )?;

    let entries = query_compliance_audit(&db, &AuditQueryFilter::default())?;
    let json = export_compliance_audit(&entries, AuditExportFormat::Json)?;
    let jsonl = export_compliance_audit(&entries, AuditExportFormat::Jsonl)?;
    let csv = export_compliance_audit(&entries, AuditExportFormat::Csv)?;
    let combined = format!("{json}\n{jsonl}\n{csv}");

    let zero_leak = !combined.contains(bearer)
        && !combined.contains(lan_psk)
        && !combined.contains(vault_pass)
        && combined.contains(REDACTED_MARKER);
    let chain_ok = verify_audit_chain(&db)?.valid;

    let ok = zero_leak && chain_ok;
    Ok((ok, format!("zero_leak={zero_leak} chain_valid={chain_ok}")))
}

#[derive(Debug, Deserialize)]
struct ConcurrentWalFixture {
    threads: usize,
    entries_per_thread: usize,
}

fn eval_audit_chain_concurrent_wal_appends(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ConcurrentWalFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("241")?;
    let db_path = g.path().join("concurrent.db");
    // Pre-initialize schema once before spawning threads.
    let _ = SyncDb::open(&db_path)?;

    let mut handles = Vec::new();
    for tid in 0..f.threads {
        let p = db_path.clone();
        let count = f.entries_per_thread;
        handles.push(thread::spawn(move || -> Result<(), String> {
            let mut db = SyncDb::open(&p).map_err(|e| e.to_string())?;
            for i in 0..count {
                record_compliance_event_at(
                    &mut db,
                    Some("me"),
                    1_700_000_000_000_000_000 + ((tid * 1000 + i) as i64) * 1_000,
                    &format!("thread-{tid}"),
                    ComplianceAction::Upload,
                    &format!("t{tid}/item-{i}.bin"),
                    &format!("h-{tid}-{i}"),
                    "",
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(())
        }));
    }

    let mut all_ok = true;
    for h in handles {
        if !matches!(h.join(), Ok(Ok(()))) {
            all_ok = false;
        }
    }

    let db = SyncDb::open(&db_path)?;
    let rep = verify_audit_chain(&db)?;
    let expected_total = f.threads * f.entries_per_thread;
    let ok = all_ok
        && rep.valid
        && rep.total_entries == expected_total
        && rep.head_seq == expected_total as u64;
    Ok((
        ok,
        format!(
            "threads={} total={}/{} valid={}",
            f.threads, rep.total_entries, expected_total, rep.valid
        ),
    ))
}

fn eval_audit_chain_restart_persistence_and_empty(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("242")?;
    let db_path = g.path().join("restart.db");

    // 1. Fresh empty DB verifies valid with genesis head_hash.
    let empty_ok = {
        let db = SyncDb::open(&db_path)?;
        let r = verify_audit_chain(&db)?;
        r.valid && r.total_entries == 0 && r.head_seq == 0 && r.head_hash == AUDIT_GENESIS_PREV_HASH
    };

    // 2. Append across 3 separate DB open/checkpoint/close restart cycles!
    let mut last_hash = AUDIT_GENESIS_PREV_HASH.to_string();
    for cycle in 1..=3u64 {
        let mut db = SyncDb::open(&db_path)?;
        let e = record_compliance_event_at(
            &mut db,
            Some("me"),
            1_700_000_000_000_000_000 + (cycle as i64) * 1_000_000_000,
            "daemon",
            ComplianceAction::Upload,
            &format!("cycle-{cycle}.txt"),
            &format!("qxh-{cycle}"),
            "persisted",
        )?;
        if e.seq != cycle || e.prev_hash != last_hash {
            return Ok((false, format!("chain discontinuity on cycle {cycle}")));
        }
        last_hash = e.entry_hash;
        db.checkpoint_wal()?;
    }

    let db = SyncDb::open(&db_path)?;
    let rep = verify_audit_chain(&db)?;
    let ok = empty_ok && rep.valid && rep.total_entries == 3 && rep.head_hash == last_hash;
    Ok((
        ok,
        format!(
            "empty_ok={empty_ok} persisted_entries={} valid={}",
            rep.total_entries, rep.valid
        ),
    ))
}

fn eval_audit_chain_rfc3339_leap_year_and_invalid_since(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let epoch0 = format_timestamp_rfc3339(0) == "1970-01-01T00:00:00Z";
    let leap2024 = parse_rfc3339_ns("2024-02-29T23:59:59.123456789Z")
        .map(format_timestamp_rfc3339)
        .ok()
        .as_deref()
        == Some("2024-02-29T23:59:59.123456789Z");
    let leap2000 = parse_rfc3339_ns("2000-02-29").is_ok();
    let non_leap_rejected = parse_rfc3339_ns("2025-02-29T00:00:00Z").is_err()
        && parse_rfc3339_ns("1900-02-29").is_err();
    let tz_eq =
        parse_rfc3339_ns("2026-07-04T15:30:00+05:30")? == parse_rfc3339_ns("2026-07-04T10:00:00Z")?;
    let invalid_since_rejected = parse_since_timestamp_ns("", 0).is_err()
        && parse_since_timestamp_ns("not-a-timestamp", 0).is_err()
        && parse_since_timestamp_ns("2026-13-01", 0).is_err()
        && parse_since_timestamp_ns("2026-01-01T25:00:00Z", 0).is_err()
        && AuditExportFormat::parse("xml").is_err()
        && ComplianceAction::parse("invalid_action").is_err();

    let ok = epoch0 && leap2024 && leap2000 && non_leap_rejected && tz_eq && invalid_since_rejected;
    Ok((
        ok,
        format!(
            "epoch0={epoch0} leap={leap2024}/{leap2000} non_leap_rej={non_leap_rejected} tz_eq={tz_eq} bad_rej={invalid_since_rejected}"
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct Scale2000AuditFixture {
    entry_count: usize,
    max_total_ms: u128,
}

fn eval_audit_chain_scale_2000_entries_perf(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Scale2000AuditFixture = serde_json::from_value(fixture)?;
    let g = TempDirGuard::new("244")?;
    let db_path = g.path().join("scale2000.db");
    let mut db = SyncDb::open(&db_path)?;

    let t0 = Instant::now();
    let batch: Vec<ComplianceEventInput> = (0..f.entry_count)
        .map(|i| ComplianceEventInput {
            drive_id: Some("me".into()),
            timestamp_ns: 1_700_000_000_000_000_000 + (i as i64) * 1_000_000,
            actor: format!("user-{}@example.com", i % 16),
            action: ALL_COMPLIANCE_ACTIONS[i % ALL_COMPLIANCE_ACTIONS.len()],
            path: format!("org/bucket-{}/file-{i}.dat", i % 32),
            content_hash: hex_encode(&[(i & 0xFF) as u8; 16]),
            detail: String::new(),
        })
        .collect();
    record_compliance_events_batch(&mut db, &batch)?;
    let write_ms = t0.elapsed().as_millis();

    let t1 = Instant::now();
    let rep = verify_audit_chain(&db)?;
    let verify_ms = t1.elapsed().as_millis();

    let t2 = Instant::now();
    let all = query_compliance_audit(&db, &AuditQueryFilter::default())?;
    let jsonl = export_compliance_audit(&all, AuditExportFormat::Jsonl)?;
    let csv = export_compliance_audit(&all, AuditExportFormat::Csv)?;
    let export_ms = t2.elapsed().as_millis();
    let total_ms = t0.elapsed().as_millis();

    let ok = rep.valid
        && rep.total_entries == f.entry_count
        && jsonl.lines().count() == f.entry_count
        && csv.lines().count() == f.entry_count + 1
        && total_ms <= f.max_total_ms;
    Ok((
        ok,
        format!(
            "entries={} write={}ms verify={}ms export={}ms total={}ms (budget={}ms)",
            f.entry_count, write_ms, verify_ms, export_ms, total_ms, f.max_total_ms
        ),
    ))
}

// ===========================================================================
// Part C: SQLite v8->v9 Migration, CLI E2E, & Combined Invariants (245-246)
// ===========================================================================

fn eval_sqlite_v8_to_v9_and_cli_pass11_e2e(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let g = TempDirGuard::new("245")?;
    let peer_a = g.path().join("peer-a");
    let peer_b = g.path().join("peer-b");
    let cas_a = peer_a.join("cas");
    let cas_b = peer_b.join("cas");
    fs::create_dir_all(&peer_a)?;
    fs::create_dir_all(&peer_b)?;
    let db_b = peer_b.join(".onedrive-rs-state.db");

    // 1. Seed a SQLite v8 DB and prove non-destructive migration to v9!
    {
        let mut db = SyncDb::open(&db_b)?;
        db.upsert_item(&TrackedItem {
            item_id: "legacy-v8-item".into(),
            path: "archive/keep-v8.txt".into(),
            parent_id: Some("root".into()),
            etag: Some("\"e8\"".into()),
            ctag: None,
            quickxorhash: Some("q8".into()),
            size: 128,
            mtime_ns: Some(2_000),
            is_dir: false,
            placeholder_state: PlaceholderState::Hydrated,
            local_inode: None,
            is_executable: false,
            last_accessed_ns: Some(2_000),
        })?;
        db.set_meta("schema_version", Some("8"))?;
    }
    let v9_ok = {
        let db = SyncDb::open(&db_b)?;
        db.get_meta("schema_version")?.as_deref() == Some(DB_SCHEMA_VERSION.to_string().as_str())
            && db.get_item_by_path("archive/keep-v8.txt")?.is_some()
    };

    // 2. Run compiled CLI end-to-end: cdc-store -> lan-serve -> lan-pull (wrong fails, right ok) -> audit-log -> verify-chain (ok, then tamper fails)!
    let bin = find_cli_binary()?;
    let payload = pseudo_random_bytes(160 * 1024, 0x245);
    let src_file = peer_a.join("dataset.bin");
    fs::write(&src_file, &payload)?;

    let cdc = Command::new(&bin)
        .args([
            "cdc-store",
            src_file.to_str().ok_or("utf8")?,
            "--logical-path",
            "datasets/245.bin",
            "--cas-dir",
            cas_a.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;

    let port_file = g.path().join("lan.port");
    let mut srv_child = Command::new(&bin)
        .args([
            "lan-serve",
            "--listen",
            "127.0.0.1:0",
            "--cas-dir",
            cas_a.to_str().ok_or("utf8")?,
            "--workspace-id",
            "ws-245",
            "--psk",
            "cli-secret-245",
            "--max-requests",
            "2",
            "--port-file",
            port_file.to_str().ok_or("utf8")?,
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut addr = String::new();
    for _ in 0..750 {
        if let Ok(s) = fs::read_to_string(&port_file) {
            if !s.trim().is_empty() {
                addr = s.trim().to_string();
                break;
            }
        }
        if let Ok(Some(status)) = srv_child.try_wait() {
            let out = srv_child.wait_with_output()?;
            return Ok((
                false,
                format!(
                    "lan-serve exited early ({status}): {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
    if addr.is_empty() {
        let _ = srv_child.kill();
        return Ok((false, "lan-serve port file timed out".into()));
    }

    let out_file = peer_b.join("restored-245.bin");
    let bad_pull = Command::new(&bin)
        .args([
            "lan-pull",
            "--peer",
            &addr,
            "--logical-path",
            "datasets/245.bin",
            "--cas-dir",
            cas_b.to_str().ok_or("utf8")?,
            "--db",
            db_b.to_str().ok_or("utf8")?,
            "--output",
            out_file.to_str().ok_or("utf8")?,
            "--workspace-id",
            "ws-245",
            "--psk",
            "wrong-psk-245",
        ])
        .output()?;

    let good_pull = Command::new(&bin)
        .args([
            "lan-pull",
            "--peer",
            &addr,
            "--logical-path",
            "datasets/245.bin",
            "--cas-dir",
            cas_b.to_str().ok_or("utf8")?,
            "--db",
            db_b.to_str().ok_or("utf8")?,
            "--output",
            out_file.to_str().ok_or("utf8")?,
            "--workspace-id",
            "ws-245",
            "--psk",
            "cli-secret-245",
            "--actor",
            "cli-e2e@example.com",
            "--json",
        ])
        .output()?;
    let srv_res = srv_child.wait_with_output()?;

    let audit_csv = Command::new(&bin)
        .args([
            "audit-log",
            "--db",
            db_b.to_str().ok_or("utf8")?,
            "--action",
            "lan_peer_pull",
            "--export",
            "csv",
        ])
        .output()?;
    let verify_ok = Command::new(&bin)
        .args([
            "verify-chain",
            "--db",
            db_b.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;

    // Tamper directly in SQLite -> verify-chain MUST exit non-zero!
    {
        let conn = rusqlite::Connection::open(&db_b)?;
        conn.execute(
            "UPDATE compliance_audit_chain SET path = 'tampered.bin' WHERE seq = 1",
            [],
        )?;
    }
    let verify_tampered = Command::new(&bin)
        .args([
            "verify-chain",
            "--db",
            db_b.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;

    let pulled_exact = out_file.is_file() && fs::read(&out_file)? == payload;
    let csv_ok = String::from_utf8_lossy(&audit_csv.stdout).contains("lan_peer_pull");
    let cli_ok = cdc.status.success()
        && !bad_pull.status.success()
        && good_pull.status.success()
        && srv_res.status.success()
        && audit_csv.status.success()
        && verify_ok.status.success()
        && !verify_tampered.status.success()
        && pulled_exact
        && csv_ok;

    let ok = v9_ok && cli_ok;
    Ok((
        ok,
        format!(
            "v{DB_SCHEMA_VERSION}_ok={v9_ok} cli_ok={cli_ok} wrong_psk_rejected={} tamper_rejected={}",
            !bad_pull.status.success(),
            !verify_tampered.status.success()
        ),
    ))
}

fn eval_pass11_combined_lan_sync_and_compliance_audit(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("246")?;
    let root_a = g.path().join("client-a");
    let cas_a_dir = g.path().join("cas-a");
    let root_b = g.path().join("client-b");
    let cas_b_dir = g.path().join("cas-b");

    // 1. Client A uploads v1 of a 512 KiB binary + JSON config + SharePoint retained file.
    let mut cfg_a = fast_config(root_a.clone(), "host-a", server.base_url());
    cfg_a.cas_dir = Some(cas_a_dir.clone());
    cfg_a.enable_lan_fastcdc_publish = true;
    cfg_a.semantic_merge = true;
    cfg_a.current_user_id = Some("alice@contoso.com".into());
    let mut client_a = DiskSyncClient::open(cfg_a)?;

    let v1_bin = pseudo_random_bytes(512 * 1024, 0x246);
    write_disk_file(&root_a, "data/model.bin", &v1_bin)?;
    write_disk_file(
        &root_a,
        "data/settings.json",
        br#"{"theme":"light","lang":"en"}"#,
    )?;
    write_disk_file(&root_a, "legal/record.txt", b"immutable-record")?;
    client_a.sync_once()?;

    // Start Client A's authenticated LAN peer server.
    let psk = LanWorkspaceKey::from_passphrase("hq-lan", "combined-secret-246")?;
    let cas_a = Arc::new(ContentAddressedStore::open(
        &cas_a_dir,
        root_a.join(".onedrive-rs-state.db"),
    )?);
    let lan_srv = LanPeerServer::start(
        LanPeerServerConfig::new("127.0.0.1:0", "hq-lan", psk.clone()),
        Arc::clone(&cas_a),
    )?;
    let lan_addr = lan_srv.addr().to_string();

    // 2. Client B syncs initial state pulling `data/model.bin` + siblings 100% over LAN (0 WAN content GETs!).
    let wan_before_b1 = server.content_get_count();
    let mut cfg_b = fast_config(root_b.clone(), "host-b", server.base_url());
    cfg_b.cas_dir = Some(cas_b_dir.clone());
    cfg_b.enable_lan_fastcdc_publish = true;
    cfg_b.semantic_merge = true;
    cfg_b.defer_office_locks = true;
    cfg_b.current_user_id = Some("bob@contoso.com".into());
    cfg_b.lan_peer = Some(LanPeerEndpoint::new(&lan_addr, "hq-lan", psk.clone()));
    let mut client_b = DiskSyncClient::open(cfg_b)?;
    let r_b1 = client_b.sync_once()?;
    let wan_after_b1 = server.content_get_count();

    // 3. Client A prepends 4 KiB onto `data/model.bin` (v2) + edits `theme` in `settings.json`.
    let mut v2_bin = vec![0x3Cu8; 4096];
    v2_bin.extend_from_slice(&v1_bin);
    write_disk_file(&root_a, "data/model.bin", &v2_bin)?;
    write_disk_file(
        &root_a,
        "data/settings.json",
        br#"{"theme":"dark","lang":"en"}"#,
    )?;
    client_a.sync_once()?;

    // Protect `legal/record.txt` with Retention Label on server.
    server.apply_retention_label_in_drive(
        "me",
        "legal/record.txt",
        "LegalHold-2026",
        true,
        Some(false),
        Some(false),
        Some("retain"),
    );

    // 4. Client B edits `lang` in `settings.json` (semantic merge!), attempts to delete `legal/record.txt`
    //    (blocked by retention label!), creates Office-locked doc, and pulls v2 of `model.bin` via LAN delta!
    write_disk_file(
        &root_b,
        "data/settings.json",
        br#"{"theme":"light","lang":"fr"}"#,
    )?;
    write_disk_file(&root_b, "docs/memo.docx", b"in-progress")?;
    write_disk_file(&root_b, "docs/~$memo.docx", b"lock")?;
    fs::remove_file(root_b.join("legal/record.txt"))?;
    let wan_before_b2 = server.content_get_count();
    let r_b2 = client_b.sync_once()?;
    let wan_after_b2 = server.content_get_count();

    // Lock Personal Vault on Client B.
    client_b.init_personal_vault(
        VaultInitOptions {
            folders: vec!["Personal Vault".into()],
            kdf_iterations: 32,
            ..VaultInitOptions::default()
        },
        "vault-246",
        1_700_000_000_000_000_000,
    )?;
    client_b.lock_personal_vault("combined_lock", 1_700_000_001_000_000_000)?;
    lan_srv.shutdown();

    // Verify all invariants!
    let v2_exact = fs::read(root_b.join("data/model.bin"))? == v2_bin;
    let merged_json: serde_json::Value =
        serde_json::from_slice(&fs::read(root_b.join("data/settings.json"))?)?;
    let merge_ok = merged_json["theme"] == "dark" && merged_json["lang"] == "fr";

    let entries = query_compliance_audit(client_b.db(), &AuditQueryFilter::default())?;
    let acts: BTreeSet<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    let csv = export_compliance_audit(&entries, AuditExportFormat::Csv)?;
    let csv_ok = parse_csv_rfc4180(&csv)?.rows.len() == entries.len();
    let verify_clean = verify_audit_chain(client_b.db())?;

    let ok = wan_after_b1 == wan_before_b1
        && r_b1.lan_peer_pulls == 3
        && r_b2.lan_peer_pulls >= 1
        && wan_after_b2 == wan_before_b2 + 1 // only the tiny settings.json fetched for 3-way semantic merge!
        && v2_exact
        && merge_ok
        && acts.contains("lan_peer_pull")
        && acts.contains("semantic_merge")
        && acts.contains("retention_delete_blocked")
        && acts.contains("office_lock_deferred")
        && acts.contains("vault_locked")
        && csv_ok
        && verify_clean.valid;
    Ok((
        ok,
        format!(
            "b1_lan_pulls={} b2_lan_pulls={} v2_exact={v2_exact} merge_ok={merge_ok} audit_entries={} chain_valid={}",
            r_b1.lan_peer_pulls,
            r_b2.lan_peer_pulls,
            entries.len(),
            verify_clean.valid
        ),
    ))
}
