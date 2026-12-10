use onedrive_rs_core::{
    classify_office_lock_file, evaluate_checkout_guard, evaluate_retention_guard,
    find_active_office_locks, is_office_lock_or_temp_file, load_chunked_manifest, merge_csv_3way,
    merge_json_3way, merge_text_3way, office_lock_matches_target, parse_csv_rfc4180,
    plan_three_way_sync, quickxorhash_base64, run_mode_migration, sha256_file,
    three_way_semantic_merge, ContentAddressedStore, CoreError, DiskSyncClient, DiskSyncConfig,
    DriveTarget, GovernanceOperation, MigrationOptions, OfficeLockKind, PlaceholderState,
    SemanticMergeFormat, SemanticMergeOptions, SemanticMergeOutcome, SharePointLibraryBinding,
    SharePointOrgBinder, SyncAction, SyncConfig, SyncDb, SyncEntry, SyncStorageMode, TokenManager,
    TrackedItem, TreeSnapshot, DB_SCHEMA_VERSION, UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "onedrive-rs-pass9-parity-{label}-{}-{idx}",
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

pub fn eval_pass9_fixture(
    kind: &str,
    fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "semantic_merge_json" => Some(eval_semantic_merge_json(fixture)),
        "semantic_merge_json_conflict" => Some(eval_semantic_merge_json_conflict(fixture)),
        "semantic_merge_csv" => Some(eval_semantic_merge_csv(fixture)),
        "semantic_merge_csv_conflict" => Some(eval_semantic_merge_csv_conflict(fixture)),
        "semantic_merge_markdown" => Some(eval_semantic_merge_markdown(fixture)),
        "semantic_merge_markdown_conflict" => Some(eval_semantic_merge_markdown_conflict(fixture)),
        "live_semantic_merge_zero_spam" => Some(eval_live_semantic_merge_zero_spam(fixture)),
        "live_semantic_conflict_fallback" => Some(eval_live_semantic_conflict_fallback(fixture)),
        "office_lock_file_deferral_matrix" => Some(eval_office_lock_file_deferral_matrix(fixture)),
        "live_office_lock_deferral_unlock" => Some(eval_live_office_lock_deferral_unlock(fixture)),
        "migrate_mirror_to_ondemand_cas" => Some(eval_migrate_mirror_to_ondemand_cas(fixture)),
        "migrate_mirror_to_ondemand_pins" => Some(eval_migrate_mirror_to_ondemand_pins(fixture)),
        "migrate_mirror_to_ondemand_lru" => Some(eval_migrate_mirror_to_ondemand_lru(fixture)),
        "migrate_dirty_never_evicted" => Some(eval_migrate_dirty_never_evicted(fixture)),
        "migrate_ondemand_to_mirror_verified" => {
            Some(eval_migrate_ondemand_to_mirror_verified(fixture))
        }
        "migrate_crash_recovery_to_ondemand" => {
            Some(eval_migrate_crash_recovery_to_ondemand(fixture))
        }
        "migrate_crash_recovery_to_mirror" => Some(eval_migrate_crash_recovery_to_mirror(fixture)),
        "migrate_roundtrip_bit_exact" => Some(eval_migrate_roundtrip_bit_exact(fixture)),
        "migrate_tampered_cas_rejected" => Some(eval_migrate_tampered_cas_rejected(fixture)),
        "sharepoint_multi_library_binding" => Some(eval_sharepoint_multi_library_binding(fixture)),
        "sharepoint_checkout_blocks_other" => Some(eval_sharepoint_checkout_blocks_other(fixture)),
        "sharepoint_checkout_same_user_and_checkin" => {
            Some(eval_sharepoint_checkout_same_user_and_checkin(fixture))
        }
        "sharepoint_checkout_blocks_delete_rename" => {
            Some(eval_sharepoint_checkout_blocks_delete_rename(fixture))
        }
        "sharepoint_retention_blocks_delete" => {
            Some(eval_sharepoint_retention_blocks_delete(fixture))
        }
        "sharepoint_record_lock_blocks_all" => {
            Some(eval_sharepoint_record_lock_blocks_all(fixture))
        }
        "sharepoint_server_403_retention_race" => {
            Some(eval_sharepoint_server_403_retention_race(fixture))
        }
        "sharepoint_multi_library_mixed_live" => {
            Some(eval_sharepoint_multi_library_mixed_live(fixture))
        }
        "sharepoint_sqlite_v6_to_v7_migration" => {
            Some(eval_sharepoint_sqlite_v6_to_v7_migration(fixture))
        }
        "cli_pass9_e2e" => Some(eval_cli_pass9_e2e(fixture)),
        "pass9_combined_invariants" => Some(eval_pass9_combined_invariants(fixture)),
        _ => None,
    }
}

// ===========================================================================
// 1. Semantic 3-Way Conflict Merge & Office Lock Deferral (157 - 166)
// ===========================================================================

#[derive(Debug, Deserialize)]
struct JsonMergeFixture {
    path: String,
    base: serde_json::Value,
    local: serde_json::Value,
    remote: serde_json::Value,
    expected_merged: serde_json::Value,
}

fn eval_semantic_merge_json(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: JsonMergeFixture = serde_json::from_value(fixture)?;
    let b = serde_json::to_vec_pretty(&f.base)?;
    let l = serde_json::to_vec_pretty(&f.local)?;
    let r = serde_json::to_vec_pretty(&f.remote)?;
    let out1 = three_way_semantic_merge(&f.path, &b, &l, &r, &SemanticMergeOptions::default());
    let out2 = three_way_semantic_merge(&f.path, &b, &l, &r, &SemanticMergeOptions::default());
    let det_ok = out1 == out2;
    match out1 {
        SemanticMergeOutcome::Merged {
            merged_bytes,
            format,
            stats,
        } => {
            let parsed: serde_json::Value = serde_json::from_slice(&merged_bytes)?;
            let eq_ok = parsed == f.expected_merged;
            let qxh_ok = stats.merged_quickxorhash == quickxorhash_base64(&merged_bytes);
            let ok = det_ok && eq_ok && qxh_ok && format == SemanticMergeFormat::Json;
            Ok((
                ok,
                format!(
                    "format={} det={det_ok} eq={eq_ok} qxh={qxh_ok} local_edits={} remote_edits={} converged={}",
                    format.as_str(),
                    stats.local_edits_applied,
                    stats.remote_edits_applied,
                    stats.identical_edits_converged
                ),
            ))
        }
        other => Ok((false, format!("expected Merged, got {other:?}"))),
    }
}

#[derive(Debug, Deserialize)]
struct JsonConflictFixture {
    base: serde_json::Value,
    local: serde_json::Value,
    remote: serde_json::Value,
    expected_locations: Vec<String>,
}

fn eval_semantic_merge_json_conflict(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: JsonConflictFixture = serde_json::from_value(fixture)?;
    let b = serde_json::to_vec(&f.base)?;
    let l = serde_json::to_vec(&f.local)?;
    let r = serde_json::to_vec(&f.remote)?;
    match merge_json_3way(&b, &l, &r, true) {
        SemanticMergeOutcome::Conflict {
            format, conflicts, ..
        } => {
            let mut got_locs: Vec<String> = conflicts.iter().map(|c| c.location.clone()).collect();
            got_locs.sort();
            let mut exp = f.expected_locations;
            exp.sort();
            let ok = format == SemanticMergeFormat::Json && got_locs == exp;
            Ok((ok, format!("conflicts={got_locs:?} expected={exp:?}")))
        }
        other => Ok((false, format!("expected Conflict, got {other:?}"))),
    }
}

#[derive(Debug, Deserialize)]
struct CsvMergeFixture {
    primary_key: Option<String>,
    base: String,
    local: String,
    remote: String,
    expected_row_count: usize,
    expected_cells: BTreeMap<String, BTreeMap<String, String>>,
    expected_deleted_keys: Vec<String>,
}

fn eval_semantic_merge_csv(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CsvMergeFixture = serde_json::from_value(fixture)?;
    let out = merge_csv_3way(
        f.base.as_bytes(),
        f.local.as_bytes(),
        f.remote.as_bytes(),
        f.primary_key.as_deref(),
    );
    match out {
        SemanticMergeOutcome::Merged {
            merged_bytes,
            format,
            stats,
        } => {
            let text = std::str::from_utf8(&merged_bytes)?;
            let table = parse_csv_rfc4180(text)?;
            let pk_idx = f
                .primary_key
                .as_deref()
                .and_then(|k| table.headers.iter().position(|h| h == k))
                .unwrap_or(0);
            let mut by_pk: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
            for row in &table.rows {
                let mut cols = BTreeMap::new();
                for (h, v) in table.headers.iter().zip(row.iter()) {
                    cols.insert(h.clone(), v.clone());
                }
                if let Some(pk) = row.get(pk_idx) {
                    by_pk.insert(pk.clone(), cols);
                }
            }
            let count_ok = table.rows.len() == f.expected_row_count;
            let mut cells_ok = true;
            for (pk, exp_cols) in &f.expected_cells {
                let Some(got_cols) = by_pk.get(pk) else {
                    cells_ok = false;
                    break;
                };
                for (col, exp_v) in exp_cols {
                    if got_cols.get(col) != Some(exp_v) {
                        cells_ok = false;
                    }
                }
            }
            let deleted_ok = f
                .expected_deleted_keys
                .iter()
                .all(|k| !by_pk.contains_key(k));
            let ok = format == SemanticMergeFormat::Csv && count_ok && cells_ok && deleted_ok;
            Ok((
                ok,
                format!(
                    "rows={} count_ok={count_ok} cells_ok={cells_ok} deleted_ok={deleted_ok} local={} remote={}",
                    table.rows.len(),
                    stats.local_edits_applied,
                    stats.remote_edits_applied
                ),
            ))
        }
        other => Ok((false, format!("expected Merged CSV, got {other:?}"))),
    }
}

#[derive(Debug, Deserialize)]
struct CsvConflictFixture {
    primary_key: Option<String>,
    base: String,
    local: String,
    remote: String,
    expected_locations: Vec<String>,
}

fn eval_semantic_merge_csv_conflict(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: CsvConflictFixture = serde_json::from_value(fixture)?;
    match merge_csv_3way(
        f.base.as_bytes(),
        f.local.as_bytes(),
        f.remote.as_bytes(),
        f.primary_key.as_deref(),
    ) {
        SemanticMergeOutcome::Conflict {
            format, conflicts, ..
        } => {
            let mut got: Vec<String> = conflicts.iter().map(|c| c.location.clone()).collect();
            got.sort();
            let mut exp = f.expected_locations;
            exp.sort();
            let ok = format == SemanticMergeFormat::Csv && got == exp;
            Ok((ok, format!("conflicts={got:?} expected={exp:?}")))
        }
        other => Ok((false, format!("expected Conflict CSV, got {other:?}"))),
    }
}

#[derive(Debug, Deserialize)]
struct MarkdownMergeFixture {
    base: String,
    local: String,
    remote: String,
    expected_merged: String,
}

fn eval_semantic_merge_markdown(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MarkdownMergeFixture = serde_json::from_value(fixture)?;
    match merge_text_3way(
        f.base.as_bytes(),
        f.local.as_bytes(),
        f.remote.as_bytes(),
        SemanticMergeFormat::Markdown,
    ) {
        SemanticMergeOutcome::Merged {
            merged_bytes,
            format,
            stats,
        } => {
            let got = String::from_utf8(merged_bytes)?;
            let eq_ok = got == f.expected_merged;
            let ok = format == SemanticMergeFormat::Markdown && eq_ok;
            Ok((
                ok,
                format!(
                    "eq={eq_ok} local_hunks={} remote_hunks={} converged={}",
                    stats.local_edits_applied,
                    stats.remote_edits_applied,
                    stats.identical_edits_converged
                ),
            ))
        }
        other => Ok((false, format!("expected Merged Markdown, got {other:?}"))),
    }
}

#[derive(Debug, Deserialize)]
struct MarkdownConflictFixture {
    base: String,
    local: String,
    remote: String,
    min_conflicts: usize,
}

fn eval_semantic_merge_markdown_conflict(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MarkdownConflictFixture = serde_json::from_value(fixture)?;
    match merge_text_3way(
        f.base.as_bytes(),
        f.local.as_bytes(),
        f.remote.as_bytes(),
        SemanticMergeFormat::Markdown,
    ) {
        SemanticMergeOutcome::Conflict {
            format, conflicts, ..
        } => {
            let ok = format == SemanticMergeFormat::Markdown
                && conflicts.len() >= f.min_conflicts
                && conflicts.iter().all(|c| c.location.starts_with("lines "));
            Ok((
                ok,
                format!(
                    "conflicts={} locs={:?}",
                    conflicts.len(),
                    conflicts.iter().map(|c| &c.location).collect::<Vec<_>>()
                ),
            ))
        }
        other => Ok((false, format!("expected Markdown Conflict, got {other:?}"))),
    }
}

fn eval_live_semantic_merge_zero_spam(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("live-sem-merge")?;

    server.put_file_direct("cfg/app.json", br#"{"a":1,"b":2}"#.to_vec());
    server.put_file_direct(
        "data/items.csv",
        b"sku,qty,price\nA1,10,5.00\nB2,20,9.50\n".to_vec(),
    );
    server.put_file_direct(
        "docs/notes.md",
        b"# Notes\n\n## Alpha\nbase-a\n\n## Beta\nbase-b\n".to_vec(),
    );

    let mut cfg_a = fast_config(guard.path().join("a"), "host-a", server.base_url());
    cfg_a.semantic_merge = true;
    let mut cfg_b = fast_config(guard.path().join("b"), "host-b", server.base_url());
    cfg_b.semantic_merge = true;

    let mut a = DiskSyncClient::open(cfg_a)?;
    let mut b = DiskSyncClient::open(cfg_b)?;
    a.sync_once()?;
    b.sync_once()?;

    write_disk_file(a.root_dir(), "cfg/app.json", br#"{"a":99,"b":2}"#)?;
    write_disk_file(
        a.root_dir(),
        "data/items.csv",
        b"sku,qty,price\nA1,15,5.00\nB2,20,9.50\n",
    )?;
    write_disk_file(
        a.root_dir(),
        "docs/notes.md",
        b"# Notes\n\n## Alpha\na-edited\n\n## Beta\nbase-b\n",
    )?;
    a.sync_once()?;

    write_disk_file(b.root_dir(), "cfg/app.json", br#"{"a":1,"b":42}"#)?;
    write_disk_file(
        b.root_dir(),
        "data/items.csv",
        b"sku,qty,price\nA1,10,6.25\nB2,20,9.50\n",
    )?;
    write_disk_file(
        b.root_dir(),
        "docs/notes.md",
        b"# Notes\n\n## Alpha\nbase-a\n\n## Beta\nb-edited\n",
    )?;
    let rep_b = b.sync_once()?;
    a.sync_once()?;

    let active = server.active_files();
    let zero_spam = active.len() == 3 && !active.keys().any(|k| k.contains("-conflict"));
    let json_val: serde_json::Value = serde_json::from_slice(&active["cfg/app.json"])?;
    let json_ok = json_val["a"] == 99 && json_val["b"] == 42;
    let csv_ok = String::from_utf8_lossy(&active["data/items.csv"]).contains("A1,15,6.25");
    let md_s = String::from_utf8_lossy(&active["docs/notes.md"]);
    let md_ok = md_s.contains("a-edited") && md_s.contains("b-edited");
    let ok = rep_b.semantic_merges == 3 && zero_spam && json_ok && csv_ok && md_ok;
    Ok((
        ok,
        format!(
            "semantic_merges={} zero_spam={zero_spam} json={json_ok} csv={csv_ok} md={md_ok}",
            rep_b.semantic_merges
        ),
    ))
}

fn eval_live_semantic_conflict_fallback(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("live-sem-fallback")?;
    server.put_file_direct("cfg/app.json", br#"{"mode":"standard"}"#.to_vec());

    let mut cfg_a = fast_config(guard.path().join("a"), "host-a", server.base_url());
    cfg_a.semantic_merge = true;
    let mut cfg_b = fast_config(guard.path().join("b"), "host-b", server.base_url());
    cfg_b.semantic_merge = true;

    let mut a = DiskSyncClient::open(cfg_a)?;
    let mut b = DiskSyncClient::open(cfg_b)?;
    a.sync_once()?;
    b.sync_once()?;

    write_disk_file(a.root_dir(), "cfg/app.json", br#"{"mode":"fast"}"#)?;
    a.sync_once()?;
    write_disk_file(b.root_dir(), "cfg/app.json", br#"{"mode":"strict"}"#)?;
    let rep_b = b.sync_once()?;

    let active = server.active_files();
    let conflict_copy_exists = active.contains_key("cfg/app-host-b-conflict.json");
    let conflicts = b.list_conflicts()?;
    let ok = rep_b.semantic_merges == 0 && conflict_copy_exists && conflicts.len() == 1;
    Ok((
        ok,
        format!(
            "semantic_merges={} conflict_copy={conflict_copy_exists} active_conflicts={}",
            rep_b.semantic_merges,
            conflicts.len()
        ),
    ))
}

fn eval_office_lock_file_deferral_matrix(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let pairs = [
        (
            "docs/~$arterlyReport.docx",
            "docs/QuarterlyReport.docx",
            OfficeLockKind::WordLock,
        ),
        (
            "docs/~$eport7.docx",
            "docs/Report7.docx",
            OfficeLockKind::WordLock,
        ),
        (
            "docs/~$Plan.docx",
            "docs/Plan.docx",
            OfficeLockKind::WordLock,
        ),
        (
            "fin/~$Q4_Budget.xlsx",
            "fin/Q4_Budget.xlsx",
            OfficeLockKind::ExcelLock,
        ),
        (
            "decks/~$Roadmap.pptx",
            "decks/Roadmap.pptx",
            OfficeLockKind::PowerPointLock,
        ),
        (
            "sheets/.~lock.Model.xlsx#",
            "sheets/Model.xlsx",
            OfficeLockKind::LibreOfficeLock,
        ),
    ];
    let mut pairs_ok = true;
    let mut paths = BTreeSet::new();
    for (lock, target, expected_kind) in &pairs {
        if classify_office_lock_file(lock) != Some(*expected_kind)
            || !office_lock_matches_target(lock, target)
            || office_lock_matches_target(lock, "other/Unrelated.docx")
        {
            pairs_ok = false;
        }
        paths.insert((*lock).to_string());
        paths.insert((*target).to_string());
    }
    paths.insert("docs/autosave.tmp".to_string());
    let tmp_ok = is_office_lock_or_temp_file("docs/autosave.tmp");
    let active = find_active_office_locks(&paths);
    let active_ok = pairs.iter().all(|(_, t, _)| active.contains_key(*t));

    // Verify planner emits DeferOfficeLocked and ZERO Upload/Conflict for all 6 locked files + ignores .tmp
    let mut local = TreeSnapshot::new();
    for p in &paths {
        local.insert(p.clone(), SyncEntry::file(p, "h_loc", 128));
    }
    let mut remote = TreeSnapshot::new();
    remote.insert(
        "docs/QuarterlyReport.docx".into(),
        SyncEntry::file("docs/QuarterlyReport.docx", "h_rem", 128),
    );
    let cfg = SyncConfig {
        defer_office_locks: true,
        ..SyncConfig::default()
    };
    let plan = plan_three_way_sync(&TreeSnapshot::new(), &local, &remote, &cfg);
    let deferred_count = plan
        .actions
        .iter()
        .filter(|a| matches!(a, SyncAction::DeferOfficeLocked { .. }))
        .count();
    let zero_uploads = !plan.actions.iter().any(|a| {
        matches!(
            a,
            SyncAction::Upload { .. } | SyncAction::ResolveEditEditConflict { .. }
        )
    });
    let ok = pairs_ok && tmp_ok && active_ok && deferred_count == 6 && zero_uploads;
    Ok((
        ok,
        format!("pairs={pairs_ok} tmp={tmp_ok} active={active_ok} deferred={deferred_count} zero_uploads={zero_uploads}"),
    ))
}

fn eval_live_office_lock_deferral_unlock(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("live-office-lock")?;
    server.put_file_direct("fin/Forecast.xlsx", b"excel-v1".to_vec());

    let mut cfg = fast_config(guard.path().join("c"), "office-ws", server.base_url());
    cfg.defer_office_locks = true;
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    // Simulate Excel active edit + concurrent remote edit while locked locally
    server.put_file_direct("fin/Forecast.xlsx", b"excel-v2-remote".to_vec());
    write_disk_file(
        client.root_dir(),
        "fin/Forecast.xlsx",
        b"excel-v2-local-wip",
    )?;
    write_disk_file(client.root_dir(), "fin/~$Forecast.xlsx", b"excel-lock")?;
    write_disk_file(client.root_dir(), "fin/temp_save.tmp", b"tmp")?;

    let rep_locked = client.sync_once()?;
    let deferred_ok = rep_locked.office_lock_deferrals == 1
        && rep_locked.office_deferred_paths == vec!["fin/Forecast.xlsx"]
        && !server.active_files().contains_key("fin/~$Forecast.xlsx")
        && !server.active_files().contains_key("fin/temp_save.tmp")
        && !server
            .active_files()
            .keys()
            .any(|k| k.contains("-conflict"));

    // Release lock -> next sync runs cleanly
    fs::remove_file(client.root_dir().join("fin/~$Forecast.xlsx"))?;
    fs::remove_file(client.root_dir().join("fin/temp_save.tmp"))?;
    let rep_unlocked = client.sync_once()?;
    let unlocked_ok = rep_unlocked.office_lock_deferrals == 0
        && server
            .active_files()
            .contains_key("fin/Forecast-office-ws-conflict.xlsx");

    let ok = deferred_ok && unlocked_ok;
    Ok((
        ok,
        format!("deferred_ok={deferred_ok} unlocked_ok={unlocked_ok}"),
    ))
}

// ===========================================================================
// 2. Crash-Safe Mirror <-> Files-On-Demand Placeholder Migration (167 - 175)
// ===========================================================================

fn seed_mirror_client(
    server: &LiveMockGraphServer,
    guard: &TempDirGuard,
    files: &[(&str, Vec<u8>)],
) -> Result<(DiskSyncClient, PathBuf), Box<dyn std::error::Error>> {
    for (p, bytes) in files {
        server.put_file_direct(p, bytes.clone());
    }
    let cas_dir = guard.path().join("cas");
    let mut cfg = fast_config(guard.path().join("mirror-root"), "ws", server.base_url());
    cfg.cas_dir = Some(cas_dir.clone());
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;
    Ok((client, cas_dir))
}

fn eval_migrate_mirror_to_ondemand_cas(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("mig-to-fod")?;
    let files = vec![
        ("docs/a.bin", vec![0x11_u8; 24 * 1024]),
        ("docs/b.bin", vec![0x22_u8; 24 * 1024]),
    ];
    let (mut client, cas_dir) = seed_mirror_client(&server, &guard, &files)?;
    let report = client.migrate_mode(&MigrationOptions::new(SyncStorageMode::OnDemand))?;
    let cas = ContentAddressedStore::open(&cas_dir, &client.config().db_path)?;
    let m_a = load_chunked_manifest(&cas, client.drive_id(), "docs/a.bin")?;
    let m_b = load_chunked_manifest(&cas, client.drive_id(), "docs/b.bin")?;
    let ok = report.files_dehydrated == 2
        && report.bytes_reclaimed_on_disk == 48 * 1024
        && !client.root_dir().join("docs/a.bin").exists()
        && !client.root_dir().join("docs/b.bin").exists()
        && m_a.is_some()
        && m_b.is_some()
        && server.delete_request_count() == 0;
    Ok((
        ok,
        format!(
            "dehydrated={} reclaimed={}B chunks={} remote_deletes={}",
            report.files_dehydrated,
            report.bytes_reclaimed_on_disk,
            report.cas_chunks_stored,
            server.delete_request_count()
        ),
    ))
}

fn eval_migrate_mirror_to_ondemand_pins(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("mig-pins")?;
    let files = vec![
        ("Active/spec.md", b"always-here-spec".to_vec()),
        ("Active/sub/data.txt", b"nested-pinned".to_vec()),
        ("Archive/old.bin", vec![0x55_u8; 8192]),
    ];
    let (mut client, _cas_dir) = seed_mirror_client(&server, &guard, &files)?;
    let mut opts = MigrationOptions::new(SyncStorageMode::OnDemand);
    opts.pin_paths = vec!["Active".into()];
    let rep = client.migrate_mode(&opts)?;
    let pinned_ok = client.root_dir().join("Active/spec.md").is_file()
        && client.root_dir().join("Active/sub/data.txt").is_file()
        && !client.root_dir().join("Archive/old.bin").exists();
    let states_ok = client
        .db()
        .get_item_by_path("Active/spec.md")?
        .is_some_and(|i| i.placeholder_state == PlaceholderState::ALWAYS_KEEP)
        && client
            .db()
            .get_item_by_path("Archive/old.bin")?
            .is_some_and(|i| i.placeholder_state == PlaceholderState::CLOUD_ONLY);
    let ok = pinned_ok && states_ok && rep.files_pinned == 2 && rep.files_dehydrated == 1;
    Ok((
        ok,
        format!(
            "pinned={} dehydrated={} states_ok={states_ok}",
            rep.files_pinned, rep.files_dehydrated
        ),
    ))
}

fn eval_migrate_mirror_to_ondemand_lru(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("mig-lru")?;
    let files = vec![
        ("a_oldest.bin", vec![0x01_u8; 4096]),
        ("b_middle.bin", vec![0x02_u8; 4096]),
        ("c_newest.bin", vec![0x03_u8; 4096]),
    ];
    let (mut client, _cas_dir) = seed_mirror_client(&server, &guard, &files)?;
    // Set deterministic last_accessed_ns ordering: a_oldest < b_middle < c_newest
    for (p, ts) in [
        ("a_oldest.bin", 10_i64),
        ("b_middle.bin", 20_i64),
        ("c_newest.bin", 30_i64),
    ] {
        if let Some(mut it) = client.db().get_item_by_path(p)? {
            it.last_accessed_ns = Some(ts);
            client.db_mut().upsert_item(&it)?;
        }
    }
    let mut opts = MigrationOptions::new(SyncStorageMode::OnDemand);
    opts.max_cache_bytes = Some(4096); // Enough for exactly 1 file (c_newest.bin)
    let rep = client.migrate_mode(&opts)?;
    let ok = rep.files_evicted_lru == 2
        && !client.root_dir().join("a_oldest.bin").exists()
        && !client.root_dir().join("b_middle.bin").exists()
        && client.root_dir().join("c_newest.bin").is_file();
    Ok((
        ok,
        format!(
            "evicted_lru={} dehydrated={:?}",
            rep.files_evicted_lru, rep.dehydrated_paths
        ),
    ))
}

fn eval_migrate_dirty_never_evicted(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("mig-dirty")?;
    let files = vec![
        ("clean.txt", b"clean-bytes".to_vec()),
        ("dirty.txt", b"original-synced".to_vec()),
    ];
    let (mut client, _cas_dir) = seed_mirror_client(&server, &guard, &files)?;
    write_disk_file(
        client.root_dir(),
        "dirty.txt",
        b"UNSYNCED-LOCAL-MODIFICATION",
    )?;

    let rep = client.migrate_mode(&MigrationOptions::new(SyncStorageMode::OnDemand))?;
    let ok = rep.files_skipped_dirty == 1
        && rep.skipped_dirty_paths == vec!["dirty.txt"]
        && client.root_dir().join("dirty.txt").is_file()
        && fs::read(client.root_dir().join("dirty.txt"))? == b"UNSYNCED-LOCAL-MODIFICATION"
        && !client.root_dir().join("clean.txt").exists();
    Ok((
        ok,
        format!(
            "skipped_dirty={:?} dehydrated={:?}",
            rep.skipped_dirty_paths, rep.dehydrated_paths
        ),
    ))
}

fn eval_migrate_ondemand_to_mirror_verified(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("mig-to-mirror")?;
    let files = vec![
        ("cas_backed.bin", vec![0x77_u8; 32 * 1024]),
        ("remote_fallback.txt", b"remote-only-placeholder".to_vec()),
    ];
    let (mut client, cas_dir) = seed_mirror_client(&server, &guard, &files)?;
    client.migrate_mode(&MigrationOptions::new(SyncStorageMode::OnDemand))?;

    // Detach remote_fallback.txt from CAS so it tests HTTP Graph fallback while cas_backed.bin hydrates from FastCDC CAS!
    let cas = ContentAddressedStore::open(&cas_dir, &client.config().db_path)?;
    onedrive_rs_core::detach_chunked_file(&cas, client.drive_id(), "remote_fallback.txt")?;

    let rep = client.migrate_mode(&MigrationOptions::new(SyncStorageMode::Mirror))?;
    let ok = rep.files_hydrated == 2
        && rep.files_hydrated_from_cas == 1
        && rep.files_hydrated_from_remote == 1
        && rep.hashes_verified == 2
        && fs::read(client.root_dir().join("cas_backed.bin"))? == vec![0x77_u8; 32 * 1024]
        && fs::read(client.root_dir().join("remote_fallback.txt"))? == b"remote-only-placeholder";
    Ok((
        ok,
        format!(
            "hydrated={} (cas={}, remote={}) verified={}",
            rep.files_hydrated,
            rep.files_hydrated_from_cas,
            rep.files_hydrated_from_remote,
            rep.hashes_verified
        ),
    ))
}

fn eval_migrate_crash_recovery_to_ondemand(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("mig-crash-fod")?;
    let files = vec![
        ("f1.bin", vec![0xA1_u8; 4096]),
        ("f2.bin", vec![0xA2_u8; 4096]),
        ("f3.bin", vec![0xA3_u8; 4096]),
        ("f4.bin", vec![0xA4_u8; 4096]),
    ];
    let (mut client, _cas_dir) = seed_mirror_client(&server, &guard, &files)?;

    let mut crash_opts = MigrationOptions::new(SyncStorageMode::OnDemand);
    crash_opts.fail_after_files = Some(2);
    let crashed = matches!(
        client.migrate_mode(&crash_opts),
        Err(CoreError::MigrationInterrupted { .. })
    );
    let in_prog = client.db().get_in_progress_migration()?.is_some();

    let rep = client.migrate_mode(&MigrationOptions::new(SyncStorageMode::OnDemand))?;
    let done = client.db().get_in_progress_migration()?.is_none();
    let all_gone = files
        .iter()
        .all(|(p, _)| !client.root_dir().join(p).exists());
    let ok = crashed
        && in_prog
        && rep.resumed_from_crash
        && rep.files_replayed_on_recovery == 2
        && done
        && all_gone;
    Ok((
        ok,
        format!(
            "crashed={crashed} resumed={} replayed={} done={done}",
            rep.resumed_from_crash, rep.files_replayed_on_recovery
        ),
    ))
}

fn eval_migrate_crash_recovery_to_mirror(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("mig-crash-mirror")?;
    let files = vec![
        ("m1.bin", vec![0xB1_u8; 4096]),
        ("m2.bin", vec![0xB2_u8; 4096]),
        ("m3.bin", vec![0xB3_u8; 4096]),
        ("m4.bin", vec![0xB4_u8; 4096]),
    ];
    let (mut client, _cas_dir) = seed_mirror_client(&server, &guard, &files)?;
    client.migrate_mode(&MigrationOptions::new(SyncStorageMode::OnDemand))?;

    let mut crash_opts = MigrationOptions::new(SyncStorageMode::Mirror);
    crash_opts.fail_after_files = Some(2);
    let crashed = matches!(
        client.migrate_mode(&crash_opts),
        Err(CoreError::MigrationInterrupted { .. })
    );

    let rep = client.migrate_mode(&MigrationOptions::new(SyncStorageMode::Mirror))?;
    let all_exact = files
        .iter()
        .all(|(p, b)| fs::read(client.root_dir().join(p)).ok().as_ref() == Some(b));
    let ok = crashed && rep.resumed_from_crash && rep.files_replayed_on_recovery == 2 && all_exact;
    Ok((
        ok,
        format!(
            "crashed={crashed} resumed={} replayed={} all_exact={all_exact}",
            rep.resumed_from_crash, rep.files_replayed_on_recovery
        ),
    ))
}

fn eval_migrate_roundtrip_bit_exact(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("mig-roundtrip")?;
    let files = vec![
        ("bin/tool.sh", b"#!/bin/sh\necho ok\n".to_vec()),
        (
            "data/payload.bin",
            (0..65536_usize).map(|i| (i % 251) as u8).collect(),
        ),
    ];
    let (mut client, _cas_dir) = seed_mirror_client(&server, &guard, &files)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            client.root_dir().join("bin/tool.sh"),
            fs::Permissions::from_mode(0o755),
        )?;
    }
    let sha_before = sha256_file(&client.root_dir().join("data/payload.bin"))?;
    let qxh_before = quickxorhash_base64(&files[1].1);

    let r1 = client.migrate_mode(&MigrationOptions::new(SyncStorageMode::OnDemand))?;
    let r2 = client.migrate_mode(&MigrationOptions::new(SyncStorageMode::Mirror))?;
    let sha_after = sha256_file(&client.root_dir().join("data/payload.bin"))?;
    let qxh_after = quickxorhash_base64(&fs::read(client.root_dir().join("data/payload.bin"))?);
    #[cfg(unix)]
    let exec_ok = {
        use std::os::unix::fs::PermissionsExt;
        (fs::metadata(client.root_dir().join("bin/tool.sh"))?
            .permissions()
            .mode()
            & 0o111)
            != 0
    };
    #[cfg(not(unix))]
    let exec_ok = true;

    let ok = r1.files_dehydrated == 2
        && r2.files_hydrated_from_cas == 2
        && sha_before == sha_after
        && qxh_before == qxh_after
        && exec_ok;
    Ok((
        ok,
        format!(
            "sha_eq={} qxh_eq={} exec_ok={exec_ok}",
            sha_before == sha_after,
            qxh_before == qxh_after
        ),
    ))
}

fn eval_migrate_tampered_cas_rejected(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let guard = TempDirGuard::new("mig-tamper")?;
    let root = guard.path().join("root");
    let cas_dir = guard.path().join("cas");
    let db_path = guard.path().join("state.db");
    fs::create_dir_all(&root)?;
    let bytes = vec![0x42_u8; 8192];
    write_disk_file(&root, "secret.bin", &bytes)?;

    let mut db = SyncDb::open(&db_path)?;
    db.upsert_item(&TrackedItem {
        item_id: "i-1".into(),
        path: "secret.bin".into(),
        parent_id: Some("root".into()),
        etag: Some("\"e1\"".into()),
        ctag: Some("\"c1\"".into()),
        quickxorhash: Some(quickxorhash_base64(&bytes)),
        size: bytes.len() as u64,
        mtime_ns: Some(100),
        is_dir: false,
        placeholder_state: PlaceholderState::Hydrated,
        local_inode: None,
        is_executable: false,
        last_accessed_ns: Some(100),
    })?;
    let cas = ContentAddressedStore::open(&cas_dir, &db_path)?;
    run_mode_migration(
        &root,
        &mut db,
        &cas,
        None,
        &MigrationOptions::new(SyncStorageMode::OnDemand),
    )?;

    // Flip 1 byte in the stored CAS chunk blob on disk!
    let manifest = load_chunked_manifest(&cas, "me", "secret.bin")?.ok_or("missing manifest")?;
    let first_chunk = manifest.chunks.first().ok_or("missing chunk")?;
    let chunk_key = first_chunk.key.clone();
    let blob_path = cas.blob_path(&chunk_key)?;
    let mut corrupted = fs::read(&blob_path)?;
    if let Some(b) = corrupted.first_mut() {
        *b ^= 0xFF;
    }
    fs::write(&blob_path, &corrupted)?;

    let mut opts = MigrationOptions::new(SyncStorageMode::Mirror);
    opts.strict_cas_verification = true;
    let rejected = run_mode_migration(&root, &mut db, &cas, None, &opts).is_err();
    let target_clean = !root.join("secret.bin").exists();
    let ok = rejected && target_clean;
    Ok((
        ok,
        format!("rejected={rejected} target_clean={target_clean}"),
    ))
}

// ===========================================================================
// 3. SharePoint Multi-Library Governance, Check-Out & Retention (176 - 184)
// ===========================================================================

fn eval_sharepoint_multi_library_binding(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sp-bind")?;
    server.create_drive("drv-a", Some("site-corp"), "Policies");
    server.create_drive("drv-b", Some("site-corp"), "Templates");
    server.put_file_direct_in_drive("drv-a", "policy.md", b"corp-policy".to_vec());
    server.put_file_direct_in_drive("drv-b", "tmpl.md", b"corp-template".to_vec());

    let db_path = guard.path().join("org.db");
    let binder = SharePointOrgBinder::new(&db_path);
    binder.bind_library(&SharePointLibraryBinding::new(
        "contoso",
        "site-corp",
        "drv-a",
        "Policies",
        guard.path().join("libs/policies"),
    ))?;
    binder.bind_library(&SharePointLibraryBinding::new(
        "contoso",
        "site-corp",
        "drv-b",
        "Templates",
        guard.path().join("libs/templates"),
    ))?;
    let overlap_rejected = binder
        .bind_library(&SharePointLibraryBinding::new(
            "contoso",
            "site-corp",
            "drv-overlap",
            "Overlap",
            guard.path().join("libs/policies/nested"),
        ))
        .is_err();

    let tm = Arc::new(TokenManager::new(None, None));
    let rep =
        binder.sync_org_libraries("contoso", server.base_url(), "ws", tm, None, false, false)?;
    let ok = overlap_rejected
        && rep.libraries_synced == 2
        && fs::read(guard.path().join("libs/policies/policy.md"))? == b"corp-policy"
        && fs::read(guard.path().join("libs/templates/tmpl.md"))? == b"corp-template";
    Ok((
        ok,
        format!(
            "libraries={} overlap_rejected={overlap_rejected}",
            rep.libraries_synced
        ),
    ))
}

fn eval_sharepoint_checkout_blocks_other(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sp-co-other")?;
    server.create_drive("drv-eng", Some("site-eng"), "Eng");
    server.put_file_direct_in_drive("drv-eng", "spec.docx", b"v1-original".to_vec());
    server.check_out_item_in_drive("drv-eng", "spec.docx", "alice@contoso.com", "Alice");

    let mut cfg = DiskSyncConfig::for_drive(
        guard.path().join("root"),
        guard.path().join("state.db"),
        "bob-pc",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "site-eng".into(),
            drive_id: "drv-eng".into(),
        },
    );
    cfg.current_user_id = Some("bob@contoso.com".into());
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    // Bob edits locally -> MUST be blocked by Alice's Check-Out lock!
    write_disk_file(client.root_dir(), "spec.docx", b"bob-overwrite-attempt")?;
    let rep = client.sync_once()?;
    let zero_puts = server.put_request_paths_in_drive("drv-eng").is_empty();
    let remote_intact = server.active_files_in_drive("drv-eng")["spec.docx"] == b"v1-original";
    let local_intact = fs::read(client.root_dir().join("spec.docx"))? == b"bob-overwrite-attempt";
    let ok = rep.checked_out_deferred_paths == vec!["spec.docx"]
        && zero_puts
        && remote_intact
        && local_intact;
    Ok((
        ok,
        format!(
            "blocked={:?} zero_puts={zero_puts} remote_intact={remote_intact}",
            rep.checked_out_deferred_paths
        ),
    ))
}

fn eval_sharepoint_checkout_same_user_and_checkin(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sp-co-same")?;
    server.create_drive("drv-eng", Some("site-eng"), "Eng");
    server.put_file_direct_in_drive("drv-eng", "mine.docx", b"v1-mine".to_vec());
    server.put_file_direct_in_drive("drv-eng", "theirs.docx", b"v1-theirs".to_vec());
    server.check_out_item_in_drive("drv-eng", "mine.docx", "bob@contoso.com", "Bob");
    server.check_out_item_in_drive("drv-eng", "theirs.docx", "alice@contoso.com", "Alice");

    let mut cfg = DiskSyncConfig::for_drive(
        guard.path().join("root"),
        guard.path().join("state.db"),
        "bob-pc",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "site-eng".into(),
            drive_id: "drv-eng".into(),
        },
    );
    cfg.current_user_id = Some("bob@contoso.com".into());
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    write_disk_file(client.root_dir(), "mine.docx", b"v2-by-bob")?;
    write_disk_file(client.root_dir(), "theirs.docx", b"v2-bob-waiting")?;
    let rep1 = client.sync_once()?;
    let mine_uploaded = server.active_files_in_drive("drv-eng")["mine.docx"] == b"v2-by-bob";
    let theirs_blocked = rep1.checked_out_deferred_paths == vec!["theirs.docx"]
        && server.active_files_in_drive("drv-eng")["theirs.docx"] == b"v1-theirs";

    // Alice checks in `theirs.docx` -> Bob's edit now uploads cleanly!
    server.check_in_item_in_drive("drv-eng", "theirs.docx");
    let rep2 = client.sync_once()?;
    let theirs_converged = rep2.checked_out_deferred_paths.is_empty()
        && server.active_files_in_drive("drv-eng")["theirs.docx"] == b"v2-bob-waiting";

    let ok = mine_uploaded && theirs_blocked && theirs_converged;
    Ok((
        ok,
        format!("mine_up={mine_uploaded} blocked={theirs_blocked} converged={theirs_converged}"),
    ))
}

fn eval_sharepoint_checkout_blocks_delete_rename(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sp-co-del")?;
    server.create_drive("drv-eng", Some("site-eng"), "Eng");
    server.put_file_direct_in_drive("drv-eng", "locked_del.docx", b"keep-me".to_vec());
    server.put_file_direct_in_drive("drv-eng", "locked_ren.docx", b"keep-name".to_vec());
    server.check_out_item_in_drive("drv-eng", "locked_del.docx", "alice@contoso.com", "Alice");
    server.check_out_item_in_drive("drv-eng", "locked_ren.docx", "alice@contoso.com", "Alice");

    let mut cfg = DiskSyncConfig::for_drive(
        guard.path().join("root"),
        guard.path().join("state.db"),
        "bob-pc",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "site-eng".into(),
            drive_id: "drv-eng".into(),
        },
    );
    cfg.current_user_id = Some("bob@contoso.com".into());
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    fs::remove_file(client.root_dir().join("locked_del.docx"))?;
    fs::rename(
        client.root_dir().join("locked_ren.docx"),
        client.root_dir().join("renamed.docx"),
    )?;
    let rep = client.sync_once()?;
    let zero_deletes = server.delete_request_count_in_drive("drv-eng") == 0;
    let both_intact = server
        .active_files_in_drive("drv-eng")
        .contains_key("locked_del.docx")
        && server
            .active_files_in_drive("drv-eng")
            .contains_key("locked_ren.docx");
    let ok = rep.checked_out_deferred_paths.len() == 2 && zero_deletes && both_intact;
    Ok((
        ok,
        format!(
            "blocked={:?} zero_deletes={zero_deletes} intact={both_intact}",
            rep.checked_out_deferred_paths
        ),
    ))
}

fn eval_sharepoint_retention_blocks_delete(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sp-ret-del")?;
    server.create_drive("drv-legal", Some("site-legal"), "Legal");
    server.put_file_direct_in_drive("drv-legal", "contracts/msa.pdf", b"legal-msa".to_vec());
    server.apply_retention_label_in_drive(
        "drv-legal",
        "contracts/msa.pdf",
        "Legal-Hold-7Years",
        false,
        Some(false),
        Some(true),
        Some("doNotDelete"),
    );

    let cfg = DiskSyncConfig::for_drive(
        guard.path().join("root"),
        guard.path().join("state.db"),
        "ws",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "site-legal".into(),
            drive_id: "drv-legal".into(),
        },
    );
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    // User deletes local file -> engine MUST surface RetentionLocked and send ZERO DELETEs!
    fs::remove_file(client.root_dir().join("contracts/msa.pdf"))?;
    let rep = client.sync_once()?;
    let has_action = rep.plan.actions.iter().any(|a| {
        matches!(
            a,
            SyncAction::RetentionLocked { path, label_name, .. }
            if path == "contracts/msa.pdf" && label_name == "Legal-Hold-7Years"
        )
    });
    let zero_deletes = server.delete_request_count_in_drive("drv-legal") == 0;
    let remote_safe =
        server.active_files_in_drive("drv-legal")["contracts/msa.pdf"] == b"legal-msa";
    let ok = has_action
        && rep.retention_locked_paths == vec!["contracts/msa.pdf"]
        && zero_deletes
        && remote_safe;
    Ok((
        ok,
        format!("has_action={has_action} zero_deletes={zero_deletes} remote_safe={remote_safe}"),
    ))
}

fn eval_sharepoint_record_lock_blocks_all(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sp-record")?;
    server.create_drive("drv-audit", Some("site-audit"), "Audit");
    server.put_file_direct_in_drive("drv-audit", "ledger.pdf", b"immutable-2026".to_vec());
    server.put_file_direct_in_drive("drv-audit", "scratch.txt", b"normal-v1".to_vec());
    server.apply_retention_label_in_drive(
        "drv-audit",
        "ledger.pdf",
        "Regulatory-Record",
        true,
        Some(false),
        Some(false),
        Some("retainAsRegulatoryRecord"),
    );

    let cfg = DiskSyncConfig::for_drive(
        guard.path().join("root"),
        guard.path().join("state.db"),
        "ws",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "site-audit".into(),
            drive_id: "drv-audit".into(),
        },
    );
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    // Attempt overwrite on immutable record AND normal edit on sibling file
    write_disk_file(client.root_dir(), "ledger.pdf", b"tampered-ledger")?;
    write_disk_file(client.root_dir(), "scratch.txt", b"normal-v2")?;
    let rep = client.sync_once()?;

    let record_safe = server.active_files_in_drive("drv-audit")["ledger.pdf"] == b"immutable-2026";
    let sibling_synced = server.active_files_in_drive("drv-audit")["scratch.txt"] == b"normal-v2";
    let ok = rep.retention_locked_paths == vec!["ledger.pdf"] && record_safe && sibling_synced;
    Ok((
        ok,
        format!("record_safe={record_safe} sibling_synced={sibling_synced}"),
    ))
}

fn eval_sharepoint_server_403_retention_race(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sp-403-race")?;
    server.create_drive("drv-legal", Some("site-legal"), "Legal");
    server.put_file_direct_in_drive("drv-legal", "hold.pdf", b"hold-bytes".to_vec());

    let mut cfg = DiskSyncConfig::for_drive(
        guard.path().join("root"),
        guard.path().join("state.db"),
        "ws",
        server.base_url(),
        DriveTarget::SharePointDrive {
            site_id: "site-legal".into(),
            drive_id: "drv-legal".into(),
        },
    );
    // Disable client-side pre-filtering so we explicitly exercise the server HTTP 403 `itemRetentionLocked` race path!
    cfg.enforce_retention_labels = false;
    let mut client = DiskSyncClient::open(cfg)?;
    client.sync_once()?;

    server.apply_retention_label_in_drive(
        "drv-legal",
        "hold.pdf",
        "MidSync-Legal-Hold",
        false,
        Some(false),
        Some(true),
        Some("doNotDelete"),
    );
    fs::remove_file(client.root_dir().join("hold.pdf"))?;
    let rep = client.sync_once()?;
    let ok = rep.retention_locked_paths == vec!["hold.pdf"]
        && server.retention_blocked_count() >= 1
        && server.active_files_in_drive("drv-legal")["hold.pdf"] == b"hold-bytes";
    Ok((
        ok,
        format!(
            "retention_locked={:?} server_403_blocks={}",
            rep.retention_locked_paths,
            server.retention_blocked_count()
        ),
    ))
}

fn eval_sharepoint_multi_library_mixed_live(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sp-mixed")?;
    server.create_drive("drv-legal", Some("site-legal"), "Legal");
    server.create_drive("drv-eng", Some("site-eng"), "Engineering");
    server.create_drive("drv-fin", Some("site-fin"), "Finance");

    server.put_file_direct_in_drive("drv-legal", "nda.pdf", b"nda-hold".to_vec());
    server.apply_retention_label_in_drive(
        "drv-legal",
        "nda.pdf",
        "Hold-7Y",
        false,
        Some(false),
        Some(true),
        Some("doNotDelete"),
    );
    server.put_file_direct_in_drive("drv-eng", "spec.docx", b"spec-v1".to_vec());
    server.check_out_item_in_drive("drv-eng", "spec.docx", "alice@contoso.com", "Alice");
    server.put_file_direct_in_drive("drv-fin", "budget.json", br#"{"q1":10,"q2":20}"#.to_vec());

    let db_path = guard.path().join("org.db");
    let binder = SharePointOrgBinder::new(&db_path);
    for (site, drv, name, sub) in [
        ("site-legal", "drv-legal", "Legal", "legal"),
        ("site-eng", "drv-eng", "Engineering", "eng"),
        ("site-fin", "drv-fin", "Finance", "fin"),
    ] {
        let mut b =
            SharePointLibraryBinding::new("contoso", site, drv, name, guard.path().join(sub));
        b.current_user_id = Some("bob@contoso.com".into());
        binder.bind_library(&b)?;
    }

    let tm = Arc::new(TokenManager::new(None, None));
    binder.sync_org_libraries(
        "contoso",
        server.base_url(),
        "bob-pc",
        Arc::clone(&tm),
        None,
        true,
        true,
    )?;

    // Concurrent mutations across all 3 SharePoint libraries!
    fs::remove_file(guard.path().join("legal/nda.pdf"))?;
    write_disk_file(&guard.path().join("eng"), "spec.docx", b"bob-edit")?;
    server.put_file_direct_in_drive("drv-fin", "budget.json", br#"{"q1":15,"q2":20}"#.to_vec());
    write_disk_file(
        &guard.path().join("fin"),
        "budget.json",
        br#"{"q1":10,"q2":35}"#,
    )?;

    let rep =
        binder.sync_org_libraries("contoso", server.base_url(), "bob-pc", tm, None, true, true)?;
    let merged_fin: serde_json::Value =
        serde_json::from_slice(&server.active_files_in_drive("drv-fin")["budget.json"])?;
    let ok = rep.libraries_synced == 3
        && rep.total_retention_locked == 1
        && rep.total_checked_out_blocked == 1
        && rep.total_semantic_merges == 1
        && merged_fin["q1"] == 15
        && merged_fin["q2"] == 35
        && server.active_files_in_drive("drv-legal")["nda.pdf"] == b"nda-hold"
        && server.active_files_in_drive("drv-eng")["spec.docx"] == b"spec-v1";
    Ok((
        ok,
        format!(
            "libs={} ret={} co={} sem_merges={}",
            rep.libraries_synced,
            rep.total_retention_locked,
            rep.total_checked_out_blocked,
            rep.total_semantic_merges
        ),
    ))
}

fn eval_sharepoint_sqlite_v6_to_v7_migration(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let guard = TempDirGuard::new("v6-to-v7")?;
    let db_path = guard.path().join("legacy-v6.db");
    {
        let mut db = SyncDb::open(&db_path)?;
        db.upsert_item(&TrackedItem {
            item_id: "legacy-1".into(),
            path: "docs/legacy.txt".into(),
            parent_id: Some("root".into()),
            etag: Some("\"e-legacy\"".into()),
            ctag: None,
            quickxorhash: Some("qxh-legacy".into()),
            size: 12,
            mtime_ns: Some(123),
            is_dir: false,
            placeholder_state: PlaceholderState::Hydrated,
            local_inode: None,
            is_executable: false,
            last_accessed_ns: Some(123),
        })?;
        db.set_meta("schema_version", Some("6"))?;
    }

    let db = SyncDb::open(&db_path)?;
    let version_ok =
        db.get_meta("schema_version")?.as_deref() == Some(DB_SCHEMA_VERSION.to_string().as_str());
    let preserved = db.get_item_by_path("docs/legacy.txt")?.is_some();
    let v7_tables_ok = db.get_in_progress_migration()?.is_none()
        && db.list_sharepoint_libraries(None)?.is_empty()
        && db.list_sharepoint_governance()?.is_empty();
    let ok = version_ok && preserved && v7_tables_ok;
    Ok((
        ok,
        format!(
            "v{DB_SCHEMA_VERSION}_ok={version_ok} preserved={preserved} v7_tables={v7_tables_ok}"
        ),
    ))
}

// ===========================================================================
// 4. End-to-End CLI & Combined Pass 9 Governance Invariants (185 - 186)
// ===========================================================================

fn eval_cli_pass9_e2e(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let bin = find_cli_binary()?;
    let guard = TempDirGuard::new("cli-pass9")?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct("Pinned/readme.md", b"keep-local".to_vec());
    server.put_file_direct("Cold/big.bin", vec![0xCD_u8; 8192]);

    let local_root = guard.path().join("local");
    let cas_dir = guard.path().join("cas");
    fs::create_dir_all(&local_root)?;

    // 1. CLI sync
    let sync_out = Command::new(&bin)
        .args([
            "sync",
            "--local",
            local_root.to_str().ok_or("utf8")?,
            "--graph-url",
            server.base_url(),
            "--cas-dir",
            cas_dir.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    let sync_ok = sync_out.status.success();

    // 2. CLI migrate-mode --to on-demand --pin Pinned --json
    let mig_fod_out = Command::new(&bin)
        .args([
            "migrate-mode",
            "--to",
            "on-demand",
            "--local",
            local_root.to_str().ok_or("utf8")?,
            "--cas-dir",
            cas_dir.to_str().ok_or("utf8")?,
            "--pin",
            "Pinned",
            "--graph-url",
            server.base_url(),
            "--json",
        ])
        .output()?;
    let fod_ok = mig_fod_out.status.success()
        && local_root.join("Pinned/readme.md").is_file()
        && !local_root.join("Cold/big.bin").exists();

    // 3. CLI migrate-mode --to mirror --json
    let mig_mir_out = Command::new(&bin)
        .args([
            "migrate-mode",
            "--to",
            "mirror",
            "--local",
            local_root.to_str().ok_or("utf8")?,
            "--cas-dir",
            cas_dir.to_str().ok_or("utf8")?,
            "--graph-url",
            server.base_url(),
            "--json",
        ])
        .output()?;
    let mir_ok = mig_mir_out.status.success()
        && fs::read(local_root.join("Cold/big.bin")).ok() == Some(vec![0xCD_u8; 8192]);

    // 4. CLI semantic-merge --json
    let base_f = guard.path().join("base.json");
    let loc_f = guard.path().join("local.json");
    let rem_f = guard.path().join("remote.json");
    let out_f = guard.path().join("merged.json");
    fs::write(&base_f, br#"{"x":1,"y":2}"#)?;
    fs::write(&loc_f, br#"{"x":10,"y":2}"#)?;
    fs::write(&rem_f, br#"{"x":1,"y":20}"#)?;
    let merge_out = Command::new(&bin)
        .args([
            "semantic-merge",
            "--base",
            base_f.to_str().ok_or("utf8")?,
            "--local",
            loc_f.to_str().ok_or("utf8")?,
            "--remote",
            rem_f.to_str().ok_or("utf8")?,
            "--output",
            out_f.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    let merged_val: serde_json::Value = serde_json::from_slice(&fs::read(&out_f)?)?;
    let merge_ok = merge_out.status.success() && merged_val["x"] == 10 && merged_val["y"] == 20;

    // 5. CLI sharepoint-bind + sharepoint-governance --json
    let sp_db = guard.path().join("sp.db");
    let bind_out = Command::new(&bin)
        .args([
            "sharepoint-bind",
            "--org",
            "contoso",
            "--site-id",
            "site-legal",
            "--drive-id",
            "drv-docs",
            "--local",
            guard.path().join("sp-docs").to_str().ok_or("utf8")?,
            "--user",
            "bob@contoso.com",
            "--db",
            sp_db.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    let gov_out = Command::new(&bin)
        .args([
            "sharepoint-governance",
            "--local",
            local_root.to_str().ok_or("utf8")?,
            "--db",
            sp_db.to_str().ok_or("utf8")?,
            "--json",
        ])
        .output()?;
    let gov_json: serde_json::Value = serde_json::from_slice(&gov_out.stdout)?;
    let sp_ok = bind_out.status.success()
        && gov_out.status.success()
        && gov_json["bound_libraries"].as_array().map(Vec::len) == Some(1);

    let ok = sync_ok && fod_ok && mir_ok && merge_ok && sp_ok;
    Ok((
        ok,
        format!("sync={sync_ok} fod={fod_ok} mir={mir_ok} merge={merge_ok} sp={sp_ok}"),
    ))
}

fn eval_pass9_combined_invariants(
    _fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    // 1. Deterministic semantic merge across 25 randomized disjoint cases (JSON + CSV + Markdown)
    let mut merge_ok = true;
    for i in 0..25_u32 {
        let jb = format!(r#"{{"k1":{i},"k2":{}}}"#, i * 2);
        let jl = format!(r#"{{"k1":{},"k2":{}}}"#, i + 100, i * 2);
        let jr = format!(r#"{{"k1":{i},"k2":{}}}"#, i * 2 + 50);
        if !merge_json_3way(jb.as_bytes(), jl.as_bytes(), jr.as_bytes(), false).is_merged() {
            merge_ok = false;
        }
        let cb = format!("id,a,b\n{i},v1,w1\n");
        let cl = format!("id,a,b\n{i},v2,w1\n");
        let cr = format!("id,a,b\n{i},v1,w2\n");
        if !merge_csv_3way(cb.as_bytes(), cl.as_bytes(), cr.as_bytes(), Some("id")).is_merged() {
            merge_ok = false;
        }
        let mb = format!("# H\nline-a-{i}\nsep1\nsep2\nline-b-{i}\n");
        let ml = format!("# H\nlocal-a-{i}\nsep1\nsep2\nline-b-{i}\n");
        let mr = format!("# H\nline-a-{i}\nsep1\nsep2\nremote-b-{i}\n");
        if !merge_text_3way(
            mb.as_bytes(),
            ml.as_bytes(),
            mr.as_bytes(),
            SemanticMergeFormat::Markdown,
        )
        .is_merged()
        {
            merge_ok = false;
        }
    }

    // 2. Office lock deferral invariant across all lock families
    let office_ok = office_lock_matches_target("a/~$nualReport.docx", "a/AnnualReport.docx")
        && office_lock_matches_target("a/.~lock.Sheet.xlsx#", "a/Sheet.xlsx")
        && is_office_lock_or_temp_file("a/draft.tmp");

    // 3. SharePoint Check-Out & Retention invariant
    let gov_ok = evaluate_checkout_guard(Some("alice"), Some("bob")).is_blocked()
        && !evaluate_checkout_guard(Some("alice"), Some("ALICE")).is_blocked()
        && evaluate_retention_guard(Some("Hold"), true, false, GovernanceOperation::DeleteRemote)
            .is_locked()
        && evaluate_retention_guard(
            Some("Record"),
            true,
            true,
            GovernanceOperation::OverwriteContent,
        )
        .is_locked();

    let ok = merge_ok && office_ok && gov_ok;
    Ok((
        ok,
        format!("merge_ok={merge_ok} office_ok={office_ok} gov_ok={gov_ok}"),
    ))
}
