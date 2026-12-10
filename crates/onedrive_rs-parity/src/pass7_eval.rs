use onedrive_rs_core::{
    evaluate_mass_delete_guard, plan_three_way_sync, quickxorhash_base64, sha256_file,
    BandwidthSchedule, CoreError, DiskSyncClient, DiskSyncConfig, HttpGraphClient, HttpGraphConfig,
    MassDeleteDirection, MassDeletePolicy, ScrubIssueKind, ScrubOptions, SyncConfig, SyncDb,
    SyncEntry, SyncRunOptions, TreeSnapshot, VaultKey, VaultKeyRing, Weekday, DB_SCHEMA_VERSION,
    UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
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
            "onedrive-rs-pass7-parity-{label}-{}-{idx}",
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

pub fn eval_pass7_fixture(
    kind: &str,
    fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "mass_delete_local_wipe_trip" => Some(eval_mass_delete_local_wipe_trip(fixture)),
        "mass_delete_remote_wipe_trip" => Some(eval_mass_delete_remote_wipe_trip(fixture)),
        "mass_delete_threshold_boundaries" => Some(eval_mass_delete_threshold_boundaries(fixture)),
        "mass_delete_allow_override" => Some(eval_mass_delete_allow_override(fixture)),
        "mass_delete_dry_run_preview" => Some(eval_mass_delete_dry_run_preview(fixture)),
        "trash_list_and_restore" => Some(eval_trash_list_and_restore(fixture)),
        "trash_restore_collision_disambig" => Some(eval_trash_restore_collision_disambig(fixture)),
        "trash_restore_missing_parent" => Some(eval_trash_restore_missing_parent(fixture)),
        "trash_restore_vault_encrypted" => Some(eval_trash_restore_vault_encrypted(fixture)),
        "versions_list_and_download" => Some(eval_versions_list_and_download(fixture)),
        "versions_restore_and_converge" => Some(eval_versions_restore_and_converge(fixture)),
        "versions_restore_dirty_backup" => Some(eval_versions_restore_dirty_backup(fixture)),
        "versions_restore_423_locked" => Some(eval_versions_restore_423_locked(fixture)),
        "versions_vault_download_restore" => Some(eval_versions_vault_download_restore(fixture)),
        "scrub_clean_and_cloud_only" => Some(eval_scrub_clean_and_cloud_only(fixture)),
        "scrub_bitrot_detect_and_repair" => Some(eval_scrub_bitrot_detect_and_repair(fixture)),
        "scrub_queue_prevents_bad_upload" => Some(eval_scrub_queue_prevents_bad_upload(fixture)),
        "scrub_remote_drift_and_vault" => Some(eval_scrub_remote_drift_and_vault(fixture)),
        "bandwidth_schedule_work_hours" => Some(eval_bandwidth_schedule_work_hours(fixture)),
        "bandwidth_schedule_midnight_wrap" => Some(eval_bandwidth_schedule_midnight_wrap(fixture)),
        "bandwidth_schedule_live_http" => Some(eval_bandwidth_schedule_live_http(fixture)),
        "cli_pass7_e2e_v6_migration" => Some(eval_cli_pass7_e2e_v6_migration(fixture)),
        "governance_randomized_state_machine" => {
            Some(eval_governance_randomized_state_machine(fixture))
        }
        "scale_50000_files_plan_and_guard" => Some(eval_scale_50000_files_plan_and_guard(fixture)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 103. Mass-Delete Circuit Breaker trips on local wipe (unmounted volume / rogue script)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct MassDeleteLocalTripFixture {
    file_count: usize,
    delete_count: usize,
    max_delete_percent: u8,
    min_files_threshold: usize,
}

fn eval_mass_delete_local_wipe_trip(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MassDeleteLocalTripFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("md-103")?;
    let local_dir = g.path().join("local");

    for i in 0..f.file_count {
        server.put_file_direct(
            &format!("data/file_{i:02}.txt"),
            format!("payload-{i}").into_bytes(),
        );
    }

    let cfg = fast_config(local_dir.clone(), "host-a", server.base_url())
        .with_mass_delete_policy(f.max_delete_percent, f.min_files_threshold);
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    let delta_before = client.db().get_delta_link()?;
    // Simulate rogue script deleting files locally
    for i in 0..f.delete_count {
        fs::remove_file(local_dir.join(format!("data/file_{i:02}.txt")))?;
    }

    let res = client.sync_once();
    let tripped_ok = matches!(
        res,
        Err(CoreError::MassDeleteTripped {
            ref direction,
            planned_remote_deletes,
            baseline_files,
            max_delete_percent,
            ..
        }) if direction == "remote_deletes"
            && planned_remote_deletes == f.delete_count
            && baseline_files == f.file_count
            && max_delete_percent == f.max_delete_percent
    );

    let zero_remote_deletes = server.delete_request_count() == 0;
    let remote_intact = server.active_files().len() == f.file_count;
    let delta_unchanged = client.db().get_delta_link()? == delta_before;
    let audit_logged = client
        .db()
        .list_audit_log(20)?
        .iter()
        .any(|e| e.event_kind == "mass_delete_circuit_breaker_tripped");

    let ok = tripped_ok && zero_remote_deletes && remote_intact && delta_unchanged && audit_logged;
    Ok((
        ok,
        format!(
            "tripped={tripped_ok} remote_del_reqs={} remote_intact={remote_intact} audit={audit_logged}",
            server.delete_request_count()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 104. Mass-Delete Circuit Breaker trips on remote mass wipe
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct MassDeleteRemoteTripFixture {
    file_count: usize,
    remote_delete_count: usize,
    max_delete_percent: u8,
    min_files_threshold: usize,
}

fn eval_mass_delete_remote_wipe_trip(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MassDeleteRemoteTripFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("md-104")?;
    let local_dir = g.path().join("local");

    for i in 0..f.file_count {
        server.put_file_direct(
            &format!("docs/doc_{i:02}.txt"),
            format!("doc-body-{i}").into_bytes(),
        );
    }

    let cfg = fast_config(local_dir.clone(), "host-a", server.base_url())
        .with_mass_delete_policy(f.max_delete_percent, f.min_files_threshold);
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    // Remote deletes exceed threshold
    for i in 0..f.remote_delete_count {
        server.delete_file_direct(&format!("docs/doc_{i:02}.txt"));
    }

    let res = client.sync_once();
    let tripped_ok = matches!(
        res,
        Err(CoreError::MassDeleteTripped {
            ref direction,
            planned_local_deletes,
            baseline_files,
            ..
        }) if direction == "local_deletes"
            && planned_local_deletes == f.remote_delete_count
            && baseline_files == f.file_count
    );

    let all_local_intact =
        (0..f.file_count).all(|i| local_dir.join(format!("docs/doc_{i:02}.txt")).is_file());
    let audit_logged = client
        .db()
        .list_audit_log(20)?
        .iter()
        .any(|e| e.event_kind == "mass_delete_circuit_breaker_tripped");

    let ok = tripped_ok && all_local_intact && audit_logged;
    Ok((
        ok,
        format!("tripped={tripped_ok} all_local_intact={all_local_intact} audit={audit_logged}"),
    ))
}

// ---------------------------------------------------------------------------
// 105. Mass-Delete minimum file threshold & exact integer boundary semantics
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct MassDeleteBoundaryFixture {
    max_delete_percent: u8,
    min_files_threshold: usize,
}

fn eval_mass_delete_threshold_boundaries(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MassDeleteBoundaryFixture = serde_json::from_value(fixture)?;
    let policy = MassDeletePolicy::enabled(f.max_delete_percent, f.min_files_threshold);

    let build_pair = |total: usize, deleted: usize| -> (TreeSnapshot, TreeSnapshot) {
        let mut base = TreeSnapshot::new();
        let mut local = TreeSnapshot::new();
        for i in 0..total {
            let p = format!("f_{i:03}.txt");
            let e = SyncEntry::file(&p, format!("h-{i}"), 16);
            base.insert(p.clone(), e.clone());
            if i >= deleted {
                local.insert(p, e);
            }
        }
        (base, local)
    };

    // Case A: Below min_files_threshold (e.g. 3 files, delete 2 = 66% -> must NOT trip)
    let small_total = f.min_files_threshold.saturating_sub(2).max(2);
    let (b_small, l_small) = build_pair(small_total, small_total - 1);
    let plan_small = plan_three_way_sync(&b_small, &l_small, &b_small, &SyncConfig::default());
    let below_min_ok = evaluate_mass_delete_guard(&plan_small, &b_small, &policy).is_none();

    // Case B: Exact boundary (10 files, delete 2 = exactly 20% with max=20% -> must NOT trip)
    let (b_eq, l_eq) = build_pair(10, 2);
    let plan_eq = plan_three_way_sync(&b_eq, &l_eq, &b_eq, &SyncConfig::default());
    let exact_boundary_ok = evaluate_mass_delete_guard(&plan_eq, &b_eq, &policy).is_none();

    // Case C: One above boundary (10 files, delete 3 = 30% > 20% -> MUST trip)
    let (b_over, l_over) = build_pair(10, 3);
    let plan_over = plan_three_way_sync(&b_over, &l_over, &b_over, &SyncConfig::default());
    let over_alert = evaluate_mass_delete_guard(&plan_over, &b_over, &policy);
    let over_ok = over_alert.as_ref().is_some_and(|a| {
        a.direction == MassDeleteDirection::RemoteDeletes
            && a.planned_remote_deletes == 3
            && a.remote_delete_bps == 3000
    });

    let ok = below_min_ok && exact_boundary_ok && over_ok;
    Ok((
        ok,
        format!("below_min_ok={below_min_ok} exact_20pct_ok={exact_boundary_ok} over_30pct_tripped={over_ok}"),
    ))
}

// ---------------------------------------------------------------------------
// 106. Mass-Delete explicit --allow-mass-delete override
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct MassDeleteOverrideFixture {
    file_count: usize,
    delete_count: usize,
    max_delete_percent: u8,
}

fn eval_mass_delete_allow_override(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MassDeleteOverrideFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("md-106")?;
    let local_dir = g.path().join("local");

    for i in 0..f.file_count {
        server.put_file_direct(
            &format!("items/f_{i:02}.txt"),
            format!("body-{i}").into_bytes(),
        );
    }

    let cfg = fast_config(local_dir.clone(), "host-a", server.base_url())
        .with_mass_delete_policy(f.max_delete_percent, 5);
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    for i in 0..f.delete_count {
        fs::remove_file(local_dir.join(format!("items/f_{i:02}.txt")))?;
    }

    // First run without override trips
    let tripped = matches!(client.sync_once(), Err(CoreError::MassDeleteTripped { .. }));

    // Re-run with explicit allow_mass_delete succeeds and logs override audit
    let rep = client.sync_once_with_options(SyncRunOptions {
        allow_mass_delete: true,
        ..SyncRunOptions::default()
    })?;
    let expected_remaining = f.file_count - f.delete_count;
    let remaining_ok = server.active_files().len() == expected_remaining;
    let audit_override = client
        .db()
        .list_audit_log(30)?
        .iter()
        .any(|e| e.event_kind == "mass_delete_circuit_breaker_overridden");

    let ok = tripped
        && rep.mass_delete_override_used
        && rep.mass_delete_alert.is_some()
        && remaining_ok
        && audit_override;
    Ok((
        ok,
        format!(
            "tripped_first={tripped} override_used={} remote_remaining={} audit_override={audit_override}",
            rep.mass_delete_override_used,
            server.active_files().len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 107. Mass-Delete --dry-run preview returns structured alert without mutating
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct MassDeleteDryRunFixture {
    file_count: usize,
    delete_count: usize,
    max_delete_percent: u8,
}

fn eval_mass_delete_dry_run_preview(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MassDeleteDryRunFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("md-107")?;
    let local_dir = g.path().join("local");

    for i in 0..f.file_count {
        server.put_file_direct(
            &format!("dry/f_{i:02}.txt"),
            format!("dry-{i}").into_bytes(),
        );
    }

    let cfg = fast_config(local_dir.clone(), "host-a", server.base_url())
        .with_mass_delete_policy(f.max_delete_percent, 5);
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    for i in 0..f.delete_count {
        fs::remove_file(local_dir.join(format!("dry/f_{i:02}.txt")))?;
    }

    let rep = client.sync_once_with_options(SyncRunOptions {
        dry_run: true,
        ..SyncRunOptions::default()
    })?;
    let alert_ok = rep.mass_delete_alert.as_ref().is_some_and(|a| {
        a.direction == MassDeleteDirection::RemoteDeletes
            && a.planned_remote_deletes == f.delete_count
    });
    let zero_mutations = rep.applied_actions == 0
        && server.delete_request_count() == 0
        && server.active_files().len() == f.file_count;

    let ok = rep.dry_run && alert_ok && zero_mutations;
    Ok((
        ok,
        format!("dry_run_alert={alert_ok} zero_mutations={zero_mutations}"),
    ))
}

// ---------------------------------------------------------------------------
// 108. Recycle Bin list & restore to original path + 2-client convergence
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct TrashRestoreFixture {
    path: String,
    payload: String,
}

fn eval_trash_list_and_restore(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: TrashRestoreFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("trash-108")?;
    let dir_a = g.path().join("a");
    let dir_b = g.path().join("b");

    let item = server
        .put_file_direct(&f.path, f.payload.as_bytes().to_vec())
        .ok_or("seed failed")?;
    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    let mut cb = DiskSyncClient::open(fast_config(dir_b.clone(), "host-b", server.base_url()))?;
    ca.sync_once()?;
    cb.sync_once()?;

    // Delete locally on A and sync -> moves to remote Recycle Bin
    fs::remove_file(dir_a.join(&f.path))?;
    ca.sync_once()?;
    cb.sync_once()?;

    let trash = ca.list_trash()?;
    let listed_ok = trash
        .iter()
        .any(|t| t.id == item.id && t.original_path == f.path);

    // Restore from Recycle Bin
    let rep = ca.restore_trash_item(&item.id, None)?;
    cb.sync_once()?;

    let a_bytes = fs::read(dir_a.join(&f.path))?;
    let b_bytes = fs::read(dir_b.join(&f.path))?;
    let trash_after = ca.list_trash()?;

    let ok = listed_ok
        && !rep.disambiguated
        && rep.restored_path == f.path
        && a_bytes == f.payload.as_bytes()
        && b_bytes == f.payload.as_bytes()
        && trash_after.is_empty()
        && server.trash_restore_count() == 1;
    Ok((
        ok,
        format!(
            "listed={listed_ok} restored='{}' disambiguated={} b_converged={} trash_empty={}",
            rep.restored_path,
            rep.disambiguated,
            b_bytes == f.payload.as_bytes(),
            trash_after.is_empty()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 109. Recycle Bin restore collision disambiguation (-restored / -restored-2)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct TrashCollisionFixture {
    path: String,
    original_body: String,
    occupant_body: String,
    expected_disambiguated_1: String,
    expected_disambiguated_2: String,
}

fn eval_trash_restore_collision_disambig(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: TrashCollisionFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("trash-109")?;
    let dir_a = g.path().join("a");

    let item1 = server
        .put_file_direct(&f.path, f.original_body.as_bytes().to_vec())
        .ok_or("seed1 failed")?;
    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    ca.sync_once()?;

    // Delete item1 -> goes to trash
    fs::remove_file(dir_a.join(&f.path))?;
    ca.sync_once()?;

    // Create a second file at the same path, sync, delete it too so two deleted items share the original path!
    write_disk_file(&dir_a, &f.path, b"second-deleted-copy")?;
    ca.sync_once()?;
    let item2 = server.active_item_by_path(&f.path).ok_or("item2 missing")?;
    fs::remove_file(dir_a.join(&f.path))?;
    ca.sync_once()?;

    // Now create a brand-new active occupant at the original path!
    write_disk_file(&dir_a, &f.path, f.occupant_body.as_bytes())?;
    ca.sync_once()?;

    // Restore item1 -> must disambiguate to *-restored.* without touching occupant!
    let r1 = ca.restore_trash_item(&item1.id, None)?;
    // Restore item2 -> must disambiguate to *-restored-2.* without touching either!
    let r2 = ca.restore_trash_item(&item2.id, None)?;

    let occupant_intact = fs::read(dir_a.join(&f.path))? == f.occupant_body.as_bytes();
    let r1_bytes_ok = fs::read(dir_a.join(&r1.restored_path))? == f.original_body.as_bytes();
    let r2_bytes_ok = fs::read(dir_a.join(&r2.restored_path))? == b"second-deleted-copy";

    let ok = r1.disambiguated
        && r2.disambiguated
        && r1.restored_path == f.expected_disambiguated_1
        && r2.restored_path == f.expected_disambiguated_2
        && occupant_intact
        && r1_bytes_ok
        && r2_bytes_ok;
    Ok((
        ok,
        format!(
            "r1='{}' r2='{}' occupant_intact={occupant_intact}",
            r1.restored_path, r2.restored_path
        ),
    ))
}

// ---------------------------------------------------------------------------
// 110. Recycle Bin restore when parent directory was also deleted
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct TrashMissingParentFixture {
    nested_path: String,
    parent_dir: String,
    payload: String,
}

fn eval_trash_restore_missing_parent(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: TrashMissingParentFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("trash-110")?;
    let dir_a = g.path().join("a");

    let item = server
        .put_file_direct(&f.nested_path, f.payload.as_bytes().to_vec())
        .ok_or("seed failed")?;
    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    ca.sync_once()?;

    // Delete entire parent directory remotely (file + folder both enter trash)
    server.delete_file_direct(&f.parent_dir);
    ca.sync_once()?;

    let rep = ca.restore_trash_item(&item.id, None)?;
    let restored_ok = fs::read(dir_a.join(&f.nested_path))? == f.payload.as_bytes();
    let remote_ok =
        server.active_files().get(&f.nested_path) == Some(&f.payload.as_bytes().to_vec());

    let ok = !rep.disambiguated && rep.restored_path == f.nested_path && restored_ok && remote_ok;
    Ok((
        ok,
        format!(
            "restored='{}' parent_recreated={restored_ok} remote_ok={remote_ok}",
            rep.restored_path
        ),
    ))
}

// ---------------------------------------------------------------------------
// 111. Recycle Bin restore of AES-256-GCM encrypted vault file
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct TrashVaultFixture {
    vault_key_hex: String,
    vault_folder: String,
    file_name: String,
    secret_body: String,
}

fn eval_trash_restore_vault_encrypted(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: TrashVaultFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("trash-111")?;
    let dir_a = g.path().join("a");
    let key = VaultKey::from_hex(&f.vault_key_hex)?;
    let ring = VaultKeyRing::new(key, Some(f.vault_folder.clone()));
    let rel = format!("{}/{}", f.vault_folder, f.file_name);

    let cfg = fast_config(dir_a.clone(), "host-a", server.base_url()).with_vault(ring);
    let mut ca = DiskSyncClient::open(cfg)?;
    write_disk_file(&dir_a, &rel, f.secret_body.as_bytes())?;
    ca.sync_once()?;

    // Delete encrypted file and sync
    fs::remove_file(dir_a.join(&rel))?;
    ca.sync_once()?;

    let trash = ca.list_trash()?;
    let found = trash
        .iter()
        .find(|t| t.original_path == rel)
        .cloned()
        .ok_or("encrypted item missing from decrypted trash listing")?;

    let rep = ca.restore_trash_item(&found.id, None)?;
    let decrypted_ok = fs::read(dir_a.join(&rel))? == f.secret_body.as_bytes();
    let remote_zero_knowledge = server
        .active_files()
        .values()
        .all(|v| v.starts_with(b"ODV1") && !String::from_utf8_lossy(v).contains(&f.secret_body));

    let ok = rep.restored_path == rel && decrypted_ok && remote_zero_knowledge;
    Ok((
        ok,
        format!("decrypted_ok={decrypted_ok} zero_knowledge={remote_zero_knowledge}"),
    ))
}

// ---------------------------------------------------------------------------
// 112. Version History list (newest-first) & historical version content download
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VersionsListFixture {
    path: String,
    revisions: Vec<String>,
}

fn eval_versions_list_and_download(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VersionsListFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("ver-112")?;
    let dir_a = g.path().join("a");

    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    for rev in &f.revisions {
        write_disk_file(&dir_a, &f.path, rev.as_bytes())?;
        ca.sync_once()?;
    }

    let versions = ca.list_versions(&f.path)?;
    let expected_ids: Vec<String> = (1..=f.revisions.len())
        .rev()
        .map(|n| format!("{n}.0"))
        .collect();
    let got_ids: Vec<String> = versions.iter().map(|v| v.id.clone()).collect();

    let mut downloads_ok = true;
    for (idx, expected_body) in f.revisions.iter().enumerate() {
        let vid = format!("{}.0", idx + 1);
        let out_path = g.path().join(format!("dl_{vid}.txt"));
        let dl_rep = ca.download_version(&f.path, &vid, &out_path)?;
        let got = fs::read(&out_path)?;
        if got != expected_body.as_bytes()
            || dl_rep.quickxorhash != quickxorhash_base64(expected_body.as_bytes())
        {
            downloads_ok = false;
        }
    }

    // Current working copy must remain unchanged at latest revision
    let latest_intact = fs::read(dir_a.join(&f.path))?
        == f.revisions.last().map(String::as_bytes).unwrap_or_default();

    let ok = got_ids == expected_ids && downloads_ok && latest_intact;
    Ok((
        ok,
        format!("versions={got_ids:?} downloads_ok={downloads_ok} latest_intact={latest_intact}"),
    ))
}

// ---------------------------------------------------------------------------
// 113. Point-in-time version restore & 2-client delta convergence
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VersionsRestoreFixture {
    path: String,
    revisions: Vec<String>,
    restore_version_id: String,
    expected_restored_body: String,
}

fn eval_versions_restore_and_converge(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VersionsRestoreFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("ver-113")?;
    let dir_a = g.path().join("a");
    let dir_b = g.path().join("b");

    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    let mut cb = DiskSyncClient::open(fast_config(dir_b.clone(), "host-b", server.base_url()))?;

    for rev in &f.revisions {
        write_disk_file(&dir_a, &f.path, rev.as_bytes())?;
        ca.sync_once()?;
    }
    cb.sync_once()?;

    // Restore older version cleanly
    let rep = ca.restore_version(&f.path, &f.restore_version_id)?;
    // Second client pulls restored version via delta feed!
    cb.sync_once()?;

    let versions_after = ca.list_versions(&f.path)?;
    let a_ok = fs::read(dir_a.join(&f.path))? == f.expected_restored_body.as_bytes();
    let b_ok = fs::read(dir_b.join(&f.path))? == f.expected_restored_body.as_bytes();
    let history_preserved = versions_after.len() == f.revisions.len() + 1;

    let ok = rep.dirty_local_backup_path.is_none()
        && a_ok
        && b_ok
        && history_preserved
        && server.version_restore_count() == 1;
    Ok((
        ok,
        format!(
            "restored_v={} history_len={} a_ok={a_ok} b_ok={b_ok}",
            rep.restored_version_id,
            versions_after.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 114. Version restore protects dirty unsynced local edits via atomic pre-restore backup
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VersionsDirtyBackupFixture {
    path: String,
    v1_body: String,
    v2_body: String,
    dirty_local_body: String,
    expected_backup_path: String,
}

fn eval_versions_restore_dirty_backup(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VersionsDirtyBackupFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("ver-114")?;
    let dir_a = g.path().join("a");

    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "laptop", server.base_url()))?;
    write_disk_file(&dir_a, &f.path, f.v1_body.as_bytes())?;
    ca.sync_once()?;
    write_disk_file(&dir_a, &f.path, f.v2_body.as_bytes())?;
    ca.sync_once()?;

    // User makes unsynced local edits, then restores version 1.0!
    write_disk_file(&dir_a, &f.path, f.dirty_local_body.as_bytes())?;

    let rep = ca.restore_version(&f.path, "1.0")?;
    let backup_path_ok =
        rep.dirty_local_backup_path.as_deref() == Some(f.expected_backup_path.as_str());
    let backup_bytes_ok =
        fs::read(dir_a.join(&f.expected_backup_path))? == f.dirty_local_body.as_bytes();
    let restored_bytes_ok = fs::read(dir_a.join(&f.path))? == f.v1_body.as_bytes();
    let audit_ok = ca
        .db()
        .list_audit_log(20)?
        .iter()
        .any(|e| e.event_kind == "version_restore_dirty_backup");

    let ok = backup_path_ok && backup_bytes_ok && restored_bytes_ok && audit_ok;
    Ok((
        ok,
        format!(
            "backup={:?} backup_bytes_ok={backup_bytes_ok} restored_v1_ok={restored_bytes_ok} audit={audit_ok}",
            rep.dirty_local_backup_path
        ),
    ))
}

// ---------------------------------------------------------------------------
// 115. Version restore against HTTP 423 Locked leaves local dirty edits untouched
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VersionsLockedFixture {
    path: String,
    v1_body: String,
    v2_body: String,
    dirty_body: String,
}

fn eval_versions_restore_423_locked(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VersionsLockedFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("ver-115")?;
    let dir_a = g.path().join("a");

    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    write_disk_file(&dir_a, &f.path, f.v1_body.as_bytes())?;
    ca.sync_once()?;
    write_disk_file(&dir_a, &f.path, f.v2_body.as_bytes())?;
    ca.sync_once()?;

    // Dirty local edit + remote file locked by Office co-author
    write_disk_file(&dir_a, &f.path, f.dirty_body.as_bytes())?;
    server.lock_item(&f.path, Some(10));

    let res = ca.restore_version(&f.path, "1.0");
    let locked_err = matches!(res, Err(CoreError::ItemLocked { .. }));
    let dirty_untouched = fs::read(dir_a.join(&f.path))? == f.dirty_body.as_bytes();
    let no_restore_applied = server.version_restore_count() == 0;

    let ok = locked_err && dirty_untouched && no_restore_applied;
    Ok((
        ok,
        format!("locked_err={locked_err} dirty_untouched={dirty_untouched}"),
    ))
}

// ---------------------------------------------------------------------------
// 116. Version History download & restore inside AES-256-GCM encrypted vault
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VersionsVaultFixture {
    vault_key_hex: String,
    vault_folder: String,
    file_name: String,
    v1_secret: String,
    v2_secret: String,
}

fn eval_versions_vault_download_restore(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: VersionsVaultFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("ver-116")?;
    let dir_a = g.path().join("a");
    let key = VaultKey::from_hex(&f.vault_key_hex)?;
    let ring = VaultKeyRing::new(key, Some(f.vault_folder.clone()));
    let rel = format!("{}/{}", f.vault_folder, f.file_name);

    let cfg = fast_config(dir_a.clone(), "host-a", server.base_url()).with_vault(ring);
    let mut ca = DiskSyncClient::open(cfg)?;
    write_disk_file(&dir_a, &rel, f.v1_secret.as_bytes())?;
    ca.sync_once()?;
    write_disk_file(&dir_a, &rel, f.v2_secret.as_bytes())?;
    ca.sync_once()?;

    // Download v1.0 transparently decrypted
    let dl_out = g.path().join("v1_decrypted.txt");
    let _ = ca.download_version(&rel, "1.0", &dl_out)?;
    let dl_v1_ok = fs::read(&dl_out)? == f.v1_secret.as_bytes();

    // Restore v1.0 transparently decrypted
    let _ = ca.restore_version(&rel, "1.0")?;
    let restored_ok = fs::read(dir_a.join(&rel))? == f.v1_secret.as_bytes();
    let server_opaque = server
        .active_files()
        .values()
        .all(|v| v.starts_with(b"ODV1") && !String::from_utf8_lossy(v).contains(&f.v1_secret));

    let ok = dl_v1_ok && restored_ok && server_opaque;
    Ok((
        ok,
        format!("dl_v1_ok={dl_v1_ok} restored_ok={restored_ok} zero_knowledge={server_opaque}"),
    ))
}

// ---------------------------------------------------------------------------
// 117. Scrub clean hydrated + AlwaysKeep + CloudOnly skip with --verify-remote
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ScrubCleanFixture {
    hydrated_files: BTreeMap<String, String>,
    cloud_only_files: BTreeMap<String, String>,
}

fn eval_scrub_clean_and_cloud_only(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ScrubCleanFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("scrub-117")?;
    let dir_a = g.path().join("a");

    for (p, body) in &f.hydrated_files {
        server.put_file_direct(p, body.as_bytes().to_vec());
    }
    for (p, body) in &f.cloud_only_files {
        server.put_file_direct(p, body.as_bytes().to_vec());
    }

    let mut cfg = fast_config(dir_a.clone(), "host-a", server.base_url());
    cfg.files_on_demand = true;
    let mut ca = DiskSyncClient::open(cfg)?;
    ca.sync_once()?;

    // Hydrate the hydrated_files set (pin the first one as AlwaysKeep)
    for (idx, p) in f.hydrated_files.keys().enumerate() {
        if idx == 0 {
            ca.pin_file(p)?;
        } else {
            ca.hydrate_file(p)?;
        }
    }

    let rep = ca.scrub(ScrubOptions {
        verify_remote: true,
        repair: false,
    })?;
    let ok = rep.is_healthy()
        && rep.files_scanned == f.hydrated_files.len()
        && rep.files_verified_ok == f.hydrated_files.len()
        && rep.cloud_only_skipped == f.cloud_only_files.len()
        && rep.remote_checked == f.hydrated_files.len()
        && rep.corrupted_count == 0;
    Ok((
        ok,
        format!(
            "scanned={} ok={} cloud_only_skipped={} remote_checked={}",
            rep.files_scanned, rep.files_verified_ok, rep.cloud_only_skipped, rep.remote_checked
        ),
    ))
}

// ---------------------------------------------------------------------------
// 118. Scrub detects silent bit-rot (same file size!) and auto-repairs cleanly
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ScrubBitrotFixture {
    path: String,
    clean_payload: String,
    flip_offset: usize,
}

fn eval_scrub_bitrot_detect_and_repair(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ScrubBitrotFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("scrub-118")?;
    let dir_a = g.path().join("a");

    server.put_file_direct(&f.path, f.clean_payload.as_bytes().to_vec());
    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    ca.sync_once()?;

    // Inject 1-byte silent bit-rot preserving exact file length!
    let mut rotted = fs::read(dir_a.join(&f.path))?;
    let off = f.flip_offset % rotted.len();
    rotted[off] ^= 0xFF;
    fs::write(dir_a.join(&f.path), &rotted)?;

    // 1. Detect without repair -> BitRot finding + queued for clean re-download
    let det = ca.scrub(ScrubOptions {
        verify_remote: true,
        repair: false,
    })?;
    let detected_ok = !det.is_healthy()
        && det.corrupted_count == 1
        && det.queued_redownloads == 1
        && det
            .findings
            .first()
            .is_some_and(|fi| fi.issue == ScrubIssueKind::BitRot && fi.queued_for_redownload);

    // 2. Repair -> cleanly re-downloads pristine copy and verifies SHA-256 + QuickXorHash
    let rep = ca.scrub(ScrubOptions {
        verify_remote: true,
        repair: true,
    })?;
    let repaired_ok = rep.is_healthy()
        && rep.repaired_count == 1
        && fs::read(dir_a.join(&f.path))? == f.clean_payload.as_bytes();

    // 3. Subsequent scrub is 100% clean
    let post = ca.scrub(ScrubOptions {
        verify_remote: true,
        repair: false,
    })?;
    let sha_ok = sha256_file(&dir_a.join(&f.path))?
        == ca
            .db()
            .list_item_digests()?
            .first()
            .map(|d| d.sha256_hex.clone())
            .unwrap_or_default();

    let ok = detected_ok && repaired_ok && post.is_healthy() && post.corrupted_count == 0 && sha_ok;
    Ok((
        ok,
        format!(
            "detected_bitrot={detected_ok} repaired={repaired_ok} post_clean={}",
            post.is_healthy()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 119. Scrub detects truncated + missing files and queued re-download prevents uploading corruption
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ScrubTruncatedFixture {
    trunc_path: String,
    trunc_body: String,
    missing_path: String,
    missing_body: String,
}

fn eval_scrub_queue_prevents_bad_upload(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ScrubTruncatedFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("scrub-119")?;
    let dir_a = g.path().join("a");

    server.put_file_direct(&f.trunc_path, f.trunc_body.as_bytes().to_vec());
    server.put_file_direct(&f.missing_path, f.missing_body.as_bytes().to_vec());
    let mut ca = DiskSyncClient::open(fast_config(dir_a.clone(), "host-a", server.base_url()))?;
    ca.sync_once()?;

    // Truncate one file and delete the other directly on disk
    fs::write(dir_a.join(&f.trunc_path), &f.trunc_body.as_bytes()[..4])?;
    fs::remove_file(dir_a.join(&f.missing_path))?;

    // Scrub (without --repair) detects both & queues clean re-downloads
    let det = ca.scrub(ScrubOptions {
        verify_remote: false,
        repair: false,
    })?;
    let issues_ok = det.corrupted_count == 2
        && det.queued_redownloads == 2
        && det
            .findings
            .iter()
            .any(|x| x.issue == ScrubIssueKind::Truncated)
        && det
            .findings
            .iter()
            .any(|x| x.issue == ScrubIssueKind::MissingOnDisk);

    // Next sync_once() MUST honor the scrub repair queue instead of uploading truncated bytes or deleting missing file remotely!
    let puts_before = server.put_request_paths().len();
    let dels_before = server.delete_request_count();
    let sync_rep = ca.sync_once()?;

    let no_bad_uploads = server.put_request_paths().len() == puts_before;
    let no_bad_deletes = server.delete_request_count() == dels_before;
    let both_restored = fs::read(dir_a.join(&f.trunc_path))? == f.trunc_body.as_bytes()
        && fs::read(dir_a.join(&f.missing_path))? == f.missing_body.as_bytes();
    let queue_drained = ca.db().list_scrub_repairs()?.is_empty();

    let ok = issues_ok
        && sync_rep.scrub_repairs_applied == 2
        && no_bad_uploads
        && no_bad_deletes
        && both_restored
        && queue_drained;
    Ok((
        ok,
        format!(
            "repairs_applied={} no_bad_uploads={no_bad_uploads} no_bad_deletes={no_bad_deletes} restored={both_restored}",
            sync_rep.scrub_repairs_applied
        ),
    ))
}

// ---------------------------------------------------------------------------
// 120. Scrub detects remote metadata drift and encrypted vault local bit-rot
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ScrubRemoteVaultFixture {
    vault_key_hex: String,
    vault_folder: String,
    vault_file: String,
    vault_secret: String,
    plain_file: String,
    plain_v1: String,
    plain_v2_remote: String,
}

fn eval_scrub_remote_drift_and_vault(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ScrubRemoteVaultFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("scrub-120")?;
    let dir_a = g.path().join("a");
    let key = VaultKey::from_hex(&f.vault_key_hex)?;
    let ring = VaultKeyRing::new(key, Some(f.vault_folder.clone()));
    let vault_rel = format!("{}/{}", f.vault_folder, f.vault_file);

    let cfg = fast_config(dir_a.clone(), "host-a", server.base_url()).with_vault(ring);
    let mut ca = DiskSyncClient::open(cfg)?;
    write_disk_file(&dir_a, &vault_rel, f.vault_secret.as_bytes())?;
    write_disk_file(&dir_a, &f.plain_file, f.plain_v1.as_bytes())?;
    ca.sync_once()?;

    // 1. Corrupt local vault plaintext (same size bit-rot)
    let mut vbytes = fs::read(dir_a.join(&vault_rel))?;
    vbytes[0] ^= 0x55;
    fs::write(dir_a.join(&vault_rel), &vbytes)?;

    // 2. Silently mutate plain_file remotely so --verify-remote detects RemoteMetadataMismatch
    server.put_file_direct(&f.plain_file, f.plain_v2_remote.as_bytes().to_vec());

    let rep = ca.scrub(ScrubOptions {
        verify_remote: true,
        repair: true,
    })?;
    let found_bitrot = rep
        .findings
        .iter()
        .any(|fi| fi.path == vault_rel && fi.issue == ScrubIssueKind::BitRot && fi.repaired);
    let found_remote = rep.findings.iter().any(|fi| {
        fi.path == f.plain_file && fi.issue == ScrubIssueKind::RemoteMetadataMismatch && fi.repaired
    });
    let vault_restored = fs::read(dir_a.join(&vault_rel))? == f.vault_secret.as_bytes();
    let plain_updated = fs::read(dir_a.join(&f.plain_file))? == f.plain_v2_remote.as_bytes();

    let ok = rep.is_healthy() && found_bitrot && found_remote && vault_restored && plain_updated;
    Ok((
        ok,
        format!(
            "vault_bitrot_repaired={found_bitrot} remote_drift_repaired={found_remote} healthy={}",
            rep.is_healthy()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 121. Bandwidth Quiet-Hours Schedule: work-hours throttle vs off-peak full speed
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct BandwidthScheduleFixture {
    spec: String,
    expected_work_upload_bps: u64,
    expected_work_download_bps: u64,
}

fn eval_bandwidth_schedule_work_hours(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: BandwidthScheduleFixture = serde_json::from_value(fixture)?;
    let sched = BandwidthSchedule::parse(&f.spec)?;

    let before_work = sched.resolve_at(Weekday::Mon, 8 * 60 + 59);
    let start_work = sched.resolve_at(Weekday::Mon, 9 * 60);
    let mid_work = sched.resolve_at(Weekday::Wed, 14 * 60 + 30);
    let end_edge = sched.resolve_at(Weekday::Fri, 17 * 60 + 59);
    let after_work = sched.resolve_at(Weekday::Fri, 18 * 60);
    let weekend_noon = sched.resolve_at(Weekday::Sat, 12 * 60);

    let ok = before_work.upload_bps.is_none()
        && before_work.download_bps.is_none()
        && start_work.upload_bps == Some(f.expected_work_upload_bps)
        && start_work.download_bps == Some(f.expected_work_download_bps)
        && mid_work.upload_bps == Some(f.expected_work_upload_bps)
        && end_edge.download_bps == Some(f.expected_work_download_bps)
        && after_work.upload_bps.is_none()
        && after_work.download_bps.is_none()
        && weekend_noon.upload_bps.is_none()
        && weekend_noon.download_bps.is_none();
    Ok((
        ok,
        format!(
            "work={:?}/{:?} off_peak={:?}/{:?} weekend={:?}/{:?}",
            start_work.upload_bps,
            start_work.download_bps,
            after_work.upload_bps,
            after_work.download_bps,
            weekend_noon.upload_bps,
            weekend_noon.download_bps
        ),
    ))
}

// ---------------------------------------------------------------------------
// 122. Bandwidth Quiet-Hours Schedule: overnight midnight-wrapping window + parser validation
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct BandwidthWrapFixture {
    spec: String,
    invalid_specs: Vec<String>,
    expected_day_upload_bps: u64,
    expected_day_download_bps: u64,
}

fn eval_bandwidth_schedule_midnight_wrap(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: BandwidthWrapFixture = serde_json::from_value(fixture)?;
    let sched = BandwidthSchedule::parse(&f.spec)?;

    // 22:00-06:00 unlimited, daytime default throttled
    let at_2159 = sched.resolve_at(Weekday::Tue, 21 * 60 + 59);
    let at_2200 = sched.resolve_at(Weekday::Tue, 22 * 60);
    let at_0000 = sched.resolve_at(Weekday::Wed, 0);
    let at_0559 = sched.resolve_at(Weekday::Wed, 5 * 60 + 59);
    let at_0600 = sched.resolve_at(Weekday::Wed, 6 * 60);

    let all_invalid_rejected = f
        .invalid_specs
        .iter()
        .all(|bad| BandwidthSchedule::parse(bad).is_err());

    let ok = at_2159.upload_bps == Some(f.expected_day_upload_bps)
        && at_2159.download_bps == Some(f.expected_day_download_bps)
        && at_2200.upload_bps.is_none()
        && at_0000.upload_bps.is_none()
        && at_0559.upload_bps.is_none()
        && at_0600.upload_bps == Some(f.expected_day_upload_bps)
        && all_invalid_rejected;
    Ok((
        ok,
        format!(
            "wrap_unlimited_ok={} day_throttled_ok={} invalid_rejected={all_invalid_rejected}",
            at_2200.upload_bps.is_none()
                && at_0000.upload_bps.is_none()
                && at_0559.upload_bps.is_none(),
            at_2159.upload_bps == Some(f.expected_day_upload_bps)
                && at_0600.upload_bps == Some(f.expected_day_upload_bps)
        ),
    ))
}

// ---------------------------------------------------------------------------
// 123. Bandwidth Schedule applied dynamically to live HttpGraphClient transfers
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct BandwidthLiveHttpFixture {
    schedule_spec: String,
    payload_bytes: usize,
}

fn eval_bandwidth_schedule_live_http(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: BandwidthLiveHttpFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let sched = BandwidthSchedule::parse(&f.schedule_spec)?;

    let mut cfg = HttpGraphConfig::with_base_url(server.base_url());
    cfg.bandwidth_schedule = Some(sched);
    let client = HttpGraphClient::new(cfg)?;

    let payload = vec![0x42u8; f.payload_bytes];

    // 1. Peak work-hours window (Mon 10:00) -> throttled (burst smaller than 2x payload -> triggers throttle event)
    let peak = client
        .apply_bandwidth_schedule_at(Weekday::Mon, 10 * 60)
        .ok_or("missing schedule")?;
    client.simple_upload_bytes("bw/peak1.bin", &payload, None)?;
    client.simple_upload_bytes("bw/peak2.bin", &payload, None)?;
    let stats_peak = client.bandwidth_stats();

    // 2. Off-peak window (Sat 23:00) -> unlimited (0 new throttle events!)
    let off_peak = client
        .apply_bandwidth_schedule_at(Weekday::Sat, 23 * 60)
        .ok_or("missing schedule")?;
    client.simple_upload_bytes("bw/off1.bin", &payload, None)?;
    client.simple_upload_bytes("bw/off2.bin", &payload, None)?;
    let stats_after = client.bandwidth_stats();

    let ok = peak.upload_bps.is_some()
        && off_peak.upload_bps.is_none()
        && stats_peak.upload.throttle_events >= 1
        && stats_after.upload.throttle_events == stats_peak.upload.throttle_events
        && stats_after.upload.total_bytes == (f.payload_bytes as u64) * 4;
    Ok((
        ok,
        format!(
            "peak_throttles={} after_offpeak_throttles={} bytes={}",
            stats_peak.upload.throttle_events,
            stats_after.upload.throttle_events,
            stats_after.upload.total_bytes
        ),
    ))
}

// ---------------------------------------------------------------------------
// 124. End-to-end CLI workflow (mass-delete, trash, versions, scrub, schedule) + SQLite v5 -> v6 migration
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CliPass7Fixture {
    file_count: usize,
    bandwidth_schedule: String,
}

fn eval_cli_pass7_e2e_v6_migration(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CliPass7Fixture = serde_json::from_value(fixture)?;
    let bin = find_cli_binary()?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("cli-124")?;
    let local = g.path().join("local");
    let db_path = g.path().join("state-v5.db");

    // 1. Seed a legacy v5 SQLite WAL DB and verify non-destructive migration to v6!
    {
        let mut db = SyncDb::open(&db_path)?;
        db.set_meta("schema_version", Some("5"))?;
        db.set_meta("custom_v5_marker", Some("preserved"))?;
    }
    let migrated_db = SyncDb::open(&db_path)?;
    let v6_ok = migrated_db.get_meta("schema_version")?.as_deref()
        == Some(DB_SCHEMA_VERSION.to_string().as_str())
        && migrated_db.get_meta("custom_v5_marker")?.as_deref() == Some("preserved");
    drop(migrated_db);

    for i in 0..f.file_count {
        server.put_file_direct(
            &format!("work/f_{i:02}.txt"),
            format!("v1-content-{i}").into_bytes(),
        );
    }

    // 2. Initial CLI sync with --bandwidth-schedule and --max-delete-percent 20
    let sync1 = Command::new(&bin)
        .args([
            "sync",
            "--local",
            local.to_str().ok_or("non-utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("non-utf8")?,
            "--max-delete-percent",
            "20",
            "--bandwidth-schedule",
            &f.bandwidth_schedule,
            "--json",
        ])
        .output()?;
    let sync1_ok = sync1.status.success();

    // 3. Create v2 of work/f_00.txt via CLI sync, then verify `versions list` and `versions restore`
    fs::write(local.join("work/f_00.txt"), b"v2-updated-content")?;
    let sync2 = Command::new(&bin)
        .args([
            "sync",
            "--local",
            local.to_str().ok_or("non-utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("non-utf8")?,
            "--json",
        ])
        .output()?;
    let sync2_ok = sync2.status.success();

    let vlist = Command::new(&bin)
        .args([
            "versions",
            "list",
            "work/f_00.txt",
            "--local",
            local.to_str().ok_or("non-utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("non-utf8")?,
            "--json",
        ])
        .output()?;
    let vlist_json: serde_json::Value = serde_json::from_slice(&vlist.stdout)?;
    let vlist_ok = vlist.status.success() && vlist_json.as_array().is_some_and(|a| a.len() == 2);

    let vrest = Command::new(&bin)
        .args([
            "versions",
            "restore",
            "work/f_00.txt",
            "1.0",
            "--local",
            local.to_str().ok_or("non-utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("non-utf8")?,
            "--json",
        ])
        .output()?;
    let vrest_ok =
        vrest.status.success() && fs::read(local.join("work/f_00.txt"))? == b"v1-content-0";

    // 4. Inject bit-rot on work/f_01.txt, run `scrub --verify-remote` (exit 1), then `scrub --verify-remote --repair` (exit 0)
    let mut rot = fs::read(local.join("work/f_01.txt"))?;
    rot[0] ^= 0xFF;
    fs::write(local.join("work/f_01.txt"), &rot)?;

    let scrub_det = Command::new(&bin)
        .args([
            "scrub",
            "--local",
            local.to_str().ok_or("non-utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("non-utf8")?,
            "--verify-remote",
            "--json",
        ])
        .output()?;
    let scrub_det_ok = !scrub_det.status.success();

    let scrub_rep = Command::new(&bin)
        .args([
            "scrub",
            "--local",
            local.to_str().ok_or("non-utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("non-utf8")?,
            "--verify-remote",
            "--repair",
            "--json",
        ])
        .output()?;
    let scrub_rep_ok =
        scrub_rep.status.success() && fs::read(local.join("work/f_01.txt"))? == b"v1-content-1";

    // 5. Delete 4 files (>20%) -> CLI sync trips circuit breaker (non-zero exit), then --allow-mass-delete succeeds!
    for i in 0..4 {
        fs::remove_file(local.join(format!("work/f_{i:02}.txt")))?;
    }
    let trip_out = Command::new(&bin)
        .args([
            "sync",
            "--local",
            local.to_str().ok_or("non-utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("non-utf8")?,
            "--max-delete-percent",
            "20",
        ])
        .output()?;
    let trip_ok = !trip_out.status.success() && server.active_files().len() == f.file_count;

    let allow_out = Command::new(&bin)
        .args([
            "sync",
            "--local",
            local.to_str().ok_or("non-utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("non-utf8")?,
            "--max-delete-percent",
            "20",
            "--allow-mass-delete",
            "--json",
        ])
        .output()?;
    let allow_ok = allow_out.status.success() && server.active_files().len() == f.file_count - 4;

    // 6. CLI `trash list` & `trash restore <id>` recovers a deleted file cleanly!
    let tlist = Command::new(&bin)
        .args(["trash", "list", "--graph-url", server.base_url(), "--json"])
        .output()?;
    let tlist_json: serde_json::Value = serde_json::from_slice(&tlist.stdout)?;
    let first_trash_id = tlist_json
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v.get("id"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let tlist_ok = tlist.status.success() && !first_trash_id.is_empty();

    let trest = Command::new(&bin)
        .args([
            "trash",
            "restore",
            &first_trash_id,
            "--local",
            local.to_str().ok_or("non-utf8")?,
            "--graph-url",
            server.base_url(),
            "--db",
            db_path.to_str().ok_or("non-utf8")?,
            "--json",
        ])
        .output()?;
    let trest_ok = trest.status.success();

    let ok = v6_ok
        && sync1_ok
        && sync2_ok
        && vlist_ok
        && vrest_ok
        && scrub_det_ok
        && scrub_rep_ok
        && trip_ok
        && allow_ok
        && tlist_ok
        && trest_ok;
    Ok((
        ok,
        format!(
            "v{DB_SCHEMA_VERSION}_ok={v6_ok} versions={vlist_ok}/{vrest_ok} scrub={scrub_det_ok}/{scrub_rep_ok} breaker={trip_ok}/{allow_ok} trash={tlist_ok}/{trest_ok}"
        ),
    ))
}

// ---------------------------------------------------------------------------
// 125. Deterministic randomized governance trace (versions + mass-delete + trash + bit-rot)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct GovernanceTraceFixture {
    seed: u64,
    initial_files: usize,
    steps: usize,
}

fn eval_governance_randomized_state_machine(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: GovernanceTraceFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let g = TempDirGuard::new("gov-125")?;
    let dir_a = g.path().join("a");

    for i in 0..f.initial_files {
        server.put_file_direct(
            &format!("gov/item_{i:02}.txt"),
            format!("init-body-{i:02}-seed{}", f.seed).into_bytes(),
        );
    }

    let cfg =
        fast_config(dir_a.clone(), "host-a", server.base_url()).with_mass_delete_policy(25, 5);
    let mut ca = DiskSyncClient::open(cfg)?;
    ca.sync_once()?;

    let mut rng = f.seed;
    let mut next_u64 = || -> u64 {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        rng
    };

    let mut version_restores = 0usize;
    let mut scrub_repairs = 0usize;
    let mut trash_restores = 0usize;
    let mut breaker_trips = 0usize;

    for step in 0..f.steps {
        let op = (next_u64() >> 32) % 4;
        let idx = ((next_u64() >> 32) as usize) % f.initial_files;
        let rel = format!("gov/item_{idx:02}.txt");

        match op {
            0 => {
                // Edit + sync + optionally restore v1.0
                write_disk_file(
                    &dir_a,
                    &rel,
                    format!("step-{step}-item-{idx}-v2").as_bytes(),
                )?;
                ca.sync_once()?;
                if step % 3 == 0 {
                    let _ = ca.restore_version(&rel, "1.0")?;
                    version_restores += 1;
                }
            }
            1 => {
                // Inject silent bit-rot and repair via scrub
                let full = dir_a.join(&rel);
                if full.is_file() {
                    let mut bytes = fs::read(&full)?;
                    if !bytes.is_empty() {
                        bytes[0] ^= 0xAA;
                        fs::write(&full, &bytes)?;
                        let s = ca.scrub(ScrubOptions {
                            verify_remote: true,
                            repair: true,
                        })?;
                        if !s.is_healthy() {
                            return Ok((false, format!("scrub failed at step {step}")));
                        }
                        scrub_repairs += s.repaired_count;
                    }
                }
            }
            2 => {
                // Delete single file (<25%), sync, then restore from Recycle Bin
                let full = dir_a.join(&rel);
                if full.is_file() {
                    fs::remove_file(&full)?;
                    ca.sync_once()?;
                    let trash = ca.list_trash()?;
                    if let Some(ti) = trash.iter().find(|t| t.original_path == rel) {
                        let _ = ca.restore_trash_item(&ti.id, None)?;
                        trash_restores += 1;
                    }
                }
            }
            _ => {
                // Attempt catastrophic mass delete (>50%) -> verify circuit breaker trips & restores intact state!
                let mut backups = Vec::new();
                for k in 0..(f.initial_files / 2 + 1) {
                    let p = format!("gov/item_{k:02}.txt");
                    let fp = dir_a.join(&p);
                    if fp.is_file() {
                        backups.push((fp.clone(), fs::read(&fp)?));
                        fs::remove_file(&fp)?;
                    }
                }
                if matches!(ca.sync_once(), Err(CoreError::MassDeleteTripped { .. })) {
                    breaker_trips += 1;
                } else {
                    return Ok((false, format!("breaker failed to trip at step {step}")));
                }
                for (fp, data) in backups {
                    fs::write(fp, data)?;
                }
            }
        }
    }

    let final_scrub = ca.scrub(ScrubOptions {
        verify_remote: true,
        repair: false,
    })?;
    let ok = final_scrub.is_healthy()
        && final_scrub.files_verified_ok == f.initial_files
        && version_restores >= 1
        && scrub_repairs >= 1
        && trash_restores >= 1
        && breaker_trips >= 1;
    Ok((
        ok,
        format!(
            "steps={} ver_restores={version_restores} scrub_repairs={scrub_repairs} trash_restores={trash_restores} breaker_trips={breaker_trips} final_clean={}",
            f.steps,
            final_scrub.is_healthy()
        ),
    ))
}

// ---------------------------------------------------------------------------
// 126. 50,000-File Sync Planning + Mass-Delete Circuit Breaker Scale Benchmark
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct Scale50000Fixture {
    pub file_count: usize,
    pub local_modifies: usize,
    pub remote_modifies: usize,
    pub local_renames: usize,
    pub conflicts: usize,
    pub mass_delete_probe_count: usize,
    pub max_plan_ms: u128,
}

#[derive(Debug, Clone)]
pub struct Scale50000Result {
    pub build_ms: u128,
    pub plan_ms: u128,
    pub guard_ms: u128,
    pub actions: usize,
    pub mass_delete_tripped: bool,
    pub ok: bool,
}

pub fn run_scale_50000_plan_and_guard(f: &Scale50000Fixture) -> Scale50000Result {
    let t_build = Instant::now();
    let mut base = TreeSnapshot::new();
    let mut local = TreeSnapshot::new();
    let mut remote = TreeSnapshot::new();
    let buckets = 200usize;

    for i in 0..f.file_count {
        let p = format!("b_{:03}/f_{i:05}.txt", i % buckets);
        let mut entry = SyncEntry::file(&p, format!("qxh-base-{i:05}"), 4096);
        entry.item_id = Some(format!("id-{i:05}"));
        entry.inode = Some(10_000 + i as u64);
        base.insert(p.clone(), entry.clone());
        local.insert(p.clone(), entry.clone());
        remote.insert(p, entry);
    }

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
    let build_ms = t_build.elapsed().as_millis();

    let cfg = SyncConfig {
        validate_paths: true,
        ..SyncConfig::default()
    };
    let t_plan = Instant::now();
    let plan = plan_three_way_sync(&base, &local, &remote, &cfg);
    let plan_ms = t_plan.elapsed().as_millis();

    // Probe mass-delete circuit breaker evaluation on 50,000-file scale
    let mut mass_del_local = base.clone();
    for i in 0..f.mass_delete_probe_count {
        let p = format!("b_{:03}/f_{i:05}.txt", i % buckets);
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

    Scale50000Result {
        build_ms,
        plan_ms,
        guard_ms,
        actions: plan.actions.len(),
        mass_delete_tripped,
        ok,
    }
}

fn eval_scale_50000_files_plan_and_guard(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Scale50000Fixture = serde_json::from_value(fixture)?;
    let r = run_scale_50000_plan_and_guard(&f);
    Ok((
        r.ok,
        format!(
            "files={} actions={} build={}ms plan={}ms guard={}ms breaker_tripped={}",
            f.file_count, r.actions, r.build_ms, r.plan_ms, r.guard_ms, r.mass_delete_tripped
        ),
    ))
}
