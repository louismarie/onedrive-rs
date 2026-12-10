#![forbid(unsafe_code)]

mod pass10_eval;
mod pass11_eval;
mod pass4_eval;
mod pass5_eval;
mod pass6_eval;
mod pass7_eval;
mod pass8_eval;
mod pass9_eval;

use clap::{Parser, Subcommand};
use onedrive_rs_core::{
    compute_retry_delay, is_file_executable, plan_sync, plan_three_way_sync, quickxorhash_base64,
    quickxorhash_file, quickxorhash_hex, run_watch_loop, scan_directory_tree, validate_paths,
    validate_remote_drive_item, CoalescedEvent, CoreError, DeltaAccumulator, DeltaPage,
    DeltaPageStatus, DiskSyncClient, DiskSyncConfig, DriveItem, EventCoalescer, HttpGraphClient,
    HttpGraphConfig, IgnoreRules, LocalSpecialKind, MockClient, MockGraphServer, PendingUpload,
    PlaceholderState, QuickXorHash, RawFsEvent, RawFsEventKind, SyncAction, SyncConfig, SyncDb,
    SyncEntry, SyncList, SyncRunOptions, SyncState, TrackedItem, TreeSnapshot, UploadSessionState,
    WatchConfig, WatchShutdownToken, UPLOAD_CHUNK_ALIGNMENT,
};
use onedrive_rs_parity::LiveMockGraphServer;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Parser)]
#[command(name = "onedrive_rs-parity")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Verify {
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        live_oracle: bool,
    },
    Bench,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    repo: String,
    upstream: String,
    cases: Vec<ManifestCase>,
}

#[derive(Debug, Deserialize)]
struct ManifestCase {
    id: String,
    #[serde(default = "default_category")]
    category: String,
    description: String,
    fixture: String,
}

fn default_category() -> String {
    "sync".to_string()
}

#[derive(Debug, Serialize)]
struct CaseReport {
    id: String,
    category: String,
    description: String,
    passed: bool,
    elapsed_us: u128,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ParityReport {
    repo: String,
    upstream: String,
    passed: usize,
    total: usize,
    pass_rate_pct: f64,
    live_oracle: bool,
    cases: Vec<CaseReport>,
}

// ---------------------------------------------------------------------------
// Fixture evaluators
// ---------------------------------------------------------------------------

fn eval_fixture(fixture: serde_json::Value) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let kind = fixture
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("legacy_sync")
        .to_string();

    match kind.as_str() {
        "legacy_sync" => eval_legacy_sync(fixture),
        "quickxorhash" => eval_quickxorhash(fixture),
        "path_validation" => eval_path_validation(fixture),
        "three_way_sync" => eval_three_way_sync(fixture),
        "delta_pagination" => eval_delta_pagination(fixture),
        "chunked_upload_resume" => eval_chunked_upload_resume(fixture),
        "multi_client_crash_sim" => eval_multi_client_crash_sim(fixture),
        "scale_5000_tree" => eval_scale_5000_tree(fixture),
        "sqlite_wal_persistence" => eval_sqlite_wal_persistence(fixture),
        "sqlite_upload_recovery" => eval_sqlite_upload_recovery(fixture),
        "http_delta_live" => eval_http_delta_live(fixture),
        "http_etag_412" => eval_http_etag_412(fixture),
        "http_chunked_resume_live" => eval_http_chunked_resume_live(fixture),
        "http_rate_limit_backoff" => eval_http_rate_limit_backoff(fixture),
        "http_rename_move_delete" => eval_http_rename_move_delete(fixture),
        "http_download_qxh_atomic" => eval_http_download_qxh_atomic(fixture),
        "two_client_disk_sync" => eval_two_client_disk_sync(fixture),
        "two_client_disk_conflict" => eval_two_client_disk_conflict(fixture),
        "placeholder_lifecycle" => eval_placeholder_lifecycle(fixture),
        "onedriveignore_disk_live" => eval_onedriveignore_disk_live(fixture),
        "watch_coalescer" => eval_watch_coalescer(fixture),
        "watch_daemon_live" => eval_watch_daemon_live(fixture),
        "selective_sync_rules" => eval_selective_sync_rules(fixture),
        "selective_sync_toggle_live" => eval_selective_sync_toggle_live(fixture),
        "delta_410_live" => eval_delta_410_live(fixture),
        "delta_resync_code_live" => eval_delta_resync_code_live(fixture),
        "security_graph_traversal" => eval_security_graph_traversal(fixture),
        "security_graph_cycles" => eval_security_graph_cycles(fixture),
        "security_local_specials_live" => eval_security_local_specials_live(fixture),
        "security_exec_bit_live" => eval_security_exec_bit_live(fixture),
        "scale_10000_disk_sqlite" => eval_scale_10000_disk_sqlite(fixture),
        other => match pass4_eval::eval_pass4_fixture(other, fixture.clone()) {
            Some(res) => res,
            None => match pass5_eval::eval_pass5_fixture(other, fixture.clone()) {
                Some(res) => res,
                None => match pass6_eval::eval_pass6_fixture(other, fixture.clone()) {
                    Some(res) => res,
                    None => match pass7_eval::eval_pass7_fixture(other, fixture.clone()) {
                        Some(res) => res,
                        None => match pass8_eval::eval_pass8_fixture(other, fixture.clone()) {
                            Some(res) => res,
                            None => match pass9_eval::eval_pass9_fixture(other, fixture.clone()) {
                                Some(res) => res,
                                None => {
                                    match pass10_eval::eval_pass10_fixture(other, fixture.clone()) {
                                        Some(res) => res,
                                        None => {
                                            match pass11_eval::eval_pass11_fixture(other, fixture) {
                                                Some(res) => res,
                                                None => Err(format!(
                                                    "unknown parity fixture kind '{other}'"
                                                )
                                                .into()),
                                            }
                                        }
                                    }
                                }
                            },
                        },
                    },
                },
            },
        },
    }
}

fn eval_legacy_sync(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let st: SyncState = serde_json::from_value(fixture.clone())?;
    let acts = plan_sync(&st);
    let expected: Vec<String> = fixture["expected_actions"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let mut sorted_a = acts.clone();
    let mut sorted_e = expected;
    sorted_a.sort();
    sorted_e.sort();
    Ok((sorted_a == sorted_e, format!("actions={acts:?}")))
}

#[derive(Debug, Deserialize)]
struct QxhVector {
    label: String,
    #[serde(default)]
    input_utf8: Option<String>,
    #[serde(default)]
    repeat_byte: Option<u8>,
    #[serde(default)]
    repeat_len: Option<usize>,
    expected_base64: String,
    #[serde(default)]
    expected_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
struct QxhFixture {
    vectors: Vec<QxhVector>,
}

fn eval_quickxorhash(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: QxhFixture = serde_json::from_value(fixture)?;
    let mut verified = 0usize;
    for vec in &f.vectors {
        let bytes: Vec<u8> = if let Some(s) = &vec.input_utf8 {
            s.as_bytes().to_vec()
        } else if let (Some(b), Some(n)) = (vec.repeat_byte, vec.repeat_len) {
            vec![b; n]
        } else {
            return Err(format!("vector '{}' missing input", vec.label).into());
        };

        let got_b64 = quickxorhash_base64(&bytes);
        let got_hex = quickxorhash_hex(&bytes);

        // Also verify streaming chunked update matches single-shot.
        let mut streamed = QuickXorHash::new();
        for chunk in bytes.chunks(13) {
            streamed.update(chunk);
        }
        if streamed.finalize_base64() != got_b64 {
            return Ok((
                false,
                format!("streaming mismatch on vector '{}'", vec.label),
            ));
        }

        if got_b64 != vec.expected_base64 {
            return Ok((
                false,
                format!(
                    "vector '{}' b64 mismatch: got={}, expected={}",
                    vec.label, got_b64, vec.expected_base64
                ),
            ));
        }
        if let Some(exp_hex) = &vec.expected_hex {
            if &got_hex != exp_hex {
                return Ok((
                    false,
                    format!(
                        "vector '{}' hex mismatch: got={}, expected={}",
                        vec.label, got_hex, exp_hex
                    ),
                ));
            }
        }
        verified += 1;
    }
    Ok((
        true,
        format!("verified {verified} QuickXorHash vectors (single-shot + streaming)"),
    ))
}

#[derive(Debug, Deserialize)]
struct PathValidationFixture {
    paths: Vec<String>,
    #[serde(default)]
    expected_valid_paths: Vec<String>,
    #[serde(default)]
    expected_invalid_paths: Vec<String>,
    #[serde(default)]
    expected_collision_folded: Vec<String>,
}

fn eval_path_validation(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: PathValidationFixture = serde_json::from_value(fixture)?;
    let refs: Vec<&str> = f.paths.iter().map(String::as_str).collect();
    let report = validate_paths(refs);

    let got_invalid: BTreeSet<String> = report.violations.iter().map(|v| v.path.clone()).collect();
    let exp_invalid: BTreeSet<String> = f.expected_invalid_paths.into_iter().collect();

    let got_collisions: BTreeSet<String> = report
        .case_collisions
        .iter()
        .map(|c| c.folded_path.clone())
        .collect();
    let exp_collisions: BTreeSet<String> = f.expected_collision_folded.into_iter().collect();

    let valid_ok = f
        .expected_valid_paths
        .iter()
        .all(|p| !got_invalid.contains(p));

    let ok = valid_ok && got_invalid == exp_invalid && got_collisions == exp_collisions;
    Ok((
        ok,
        format!(
            "scanned={} violations={} collisions={}",
            report.scanned_paths,
            report.violations.len(),
            report.case_collisions.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct ThreeWayFixture {
    #[serde(default)]
    config: SyncConfig,
    #[serde(default)]
    onedriveignore: Option<String>,
    #[serde(default)]
    baseline: TreeSnapshot,
    #[serde(default)]
    local: TreeSnapshot,
    #[serde(default)]
    remote: TreeSnapshot,
    expected_actions: Vec<SyncAction>,
    #[serde(default)]
    expected_ignored: Option<Vec<String>>,
}

fn eval_three_way_sync(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut f: ThreeWayFixture = serde_json::from_value(fixture)?;
    if let Some(ign) = &f.onedriveignore {
        f.config.ignore_rules.add_onedriveignore(ign);
    }
    let plan = plan_three_way_sync(&f.baseline, &f.local, &f.remote, &f.config);
    let actions_ok = plan.actions == f.expected_actions;
    let ignored_ok = match &f.expected_ignored {
        Some(exp) => &plan.ignored == exp,
        None => true,
    };
    let ok = actions_ok && ignored_ok;
    Ok((
        ok,
        if ok {
            format!(
                "actions={} ignored={}",
                plan.actions.len(),
                plan.ignored.len()
            )
        } else {
            format!(
                "MISMATCH got_actions={:?} expected={:?} got_ignored={:?}",
                plan.actions, f.expected_actions, plan.ignored
            )
        },
    ))
}

#[derive(Debug, Deserialize)]
struct DeltaPaginationFixture {
    pages: Vec<DeltaPage>,
    expected_delta_link: String,
    expected_files: BTreeMap<String, String>,
}

fn eval_delta_pagination(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: DeltaPaginationFixture = serde_json::from_value(fixture)?;
    let mut acc = DeltaAccumulator::new();
    let mut next_links_seen = 0usize;
    let mut final_delta = None;

    for page in f.pages {
        match acc.apply_page(page)? {
            DeltaPageStatus::MorePages { .. } => next_links_seen += 1,
            DeltaPageStatus::Complete { delta_link } => final_delta = Some(delta_link),
        }
    }

    let snap = acc.to_tree_snapshot();
    let got_files: BTreeMap<String, String> = snap
        .into_iter()
        .map(|(p, e)| (p, e.hash.unwrap_or_default()))
        .collect();

    let ok = final_delta.as_deref() == Some(f.expected_delta_link.as_str())
        && got_files == f.expected_files;
    Ok((
        ok,
        format!(
            "pages={} nextLinks={} active_files={}",
            acc.pages_consumed,
            next_links_seen,
            got_files.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct ChunkedUploadFixture {
    target_path: String,
    total_size: u64,
    chunk_size: u64,
    crash_after_chunks: usize,
    expected_total_chunks: usize,
    expected_resume_ranges: Vec<String>,
}

fn eval_chunked_upload_resume(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: ChunkedUploadFixture = serde_json::from_value(fixture)?;
    let payload: Vec<u8> = (0..f.total_size)
        .map(|i| ((i.wrapping_mul(29) + 11) & 0xFF) as u8)
        .collect();
    let expected_hash = quickxorhash_base64(&payload);

    let mut server = MockGraphServer::new();
    let session = server.create_upload_session(&f.target_path, f.total_size);
    let mut state = UploadSessionState::start(
        f.target_path.clone(),
        &session,
        f.total_size,
        f.chunk_size,
        expected_hash.clone(),
    )?;

    let initial_chunks = state.pending_chunks.len();

    // Send `crash_after_chunks` chunks before simulating a crash.
    for _ in 0..f.crash_after_chunks {
        let range = state
            .next_chunk()
            .ok_or("unexpected empty chunk queue before crash")?;
        let slice = &payload[range.start as usize..=range.end_inclusive as usize];
        let resp = server.upload_chunk(&state.upload_url, range, slice)?;
        state.apply_response(resp)?;
    }

    // Round-trip through JSON to simulate disk journal persistence across crash.
    let saved = serde_json::to_string(&state)?;
    let mut resumed: UploadSessionState = serde_json::from_str(&saved)?;

    let status = server.get_upload_session_status(&resumed.upload_url)?;
    let resume_ranges_ok = status.next_expected_ranges == f.expected_resume_ranges;
    resumed.resume_from_status(&status)?;

    let resumed_chunks = resumed.pending_chunks.len();
    while let Some(range) = resumed.next_chunk() {
        let slice = &payload[range.start as usize..=range.end_inclusive as usize];
        let resp = server.upload_chunk(&resumed.upload_url, range, slice)?;
        resumed.apply_response(resp)?;
    }

    let remote_bytes = server.download_file(&f.target_path)?;
    let hash_ok = quickxorhash_base64(&remote_bytes) == expected_hash;
    let ok = initial_chunks == f.expected_total_chunks
        && resume_ranges_ok
        && resumed.is_completed()
        && hash_ok;

    Ok((
        ok,
        format!(
            "total_chunks={initial_chunks} crashed_after={} resumed_chunks={resumed_chunks} qxh_ok={hash_ok}",
            f.crash_after_chunks
        ),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum SimStep {
    Write {
        client: String,
        path: String,
        content: String,
    },
    Delete {
        client: String,
        path: String,
    },
    Rename {
        client: String,
        from: String,
        to: String,
    },
    Sync {
        client: String,
        #[serde(default = "default_page_size")]
        page_size: usize,
        #[serde(default)]
        crash_after: Option<usize>,
    },
}

fn default_page_size() -> usize {
    2
}

#[derive(Debug, Deserialize)]
struct MultiClientSimFixture {
    steps: Vec<SimStep>,
    required_contents: Vec<String>,
    #[serde(default)]
    forbidden_server_paths: Vec<String>,
}

fn eval_multi_client_crash_sim(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: MultiClientSimFixture = serde_json::from_value(fixture)?;
    let mut server = MockGraphServer::new();
    let mut clients: BTreeMap<String, MockClient> = BTreeMap::from([
        ("client-a".into(), MockClient::new("client-a")),
        ("client-b".into(), MockClient::new("client-b")),
    ]);

    let mut crashes = 0usize;
    let mut recoveries = 0usize;

    for step in f.steps {
        match step {
            SimStep::Write {
                client,
                path,
                content,
            } => {
                clients
                    .get_mut(&client)
                    .ok_or_else(|| format!("unknown client '{client}'"))?
                    .write_file(&path, content.into_bytes());
            }
            SimStep::Delete { client, path } => {
                clients
                    .get_mut(&client)
                    .ok_or_else(|| format!("unknown client '{client}'"))?
                    .delete_path(&path);
            }
            SimStep::Rename { client, from, to } => {
                clients
                    .get_mut(&client)
                    .ok_or_else(|| format!("unknown client '{client}'"))?
                    .rename_or_move(&from, &to);
            }
            SimStep::Sync {
                client,
                page_size,
                crash_after,
            } => {
                let outcome = clients
                    .get_mut(&client)
                    .ok_or_else(|| format!("unknown client '{client}'"))?
                    .sync_once(&mut server, page_size, crash_after)?;
                if outcome.crashed {
                    crashes += 1;
                }
                if outcome.recovery.had_unclean_shutdown {
                    recoveries += 1;
                }
            }
        }
    }

    // Converge cleanly
    for _ in 0..2 {
        for c in clients.values_mut() {
            let outcome = c.sync_once(&mut server, 2, None)?;
            if outcome.recovery.had_unclean_shutdown {
                recoveries += 1;
            }
        }
    }

    let server_files = server.active_files();
    let converged = clients.values().all(|c| c.synced_files() == server_files);

    let all_contents: BTreeSet<String> = server_files
        .values()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect();
    let no_loss = f
        .required_contents
        .iter()
        .all(|req| all_contents.contains(req));
    let no_forbidden = f
        .forbidden_server_paths
        .iter()
        .all(|p| !server_files.contains_key(p));

    // Verify idempotency
    let mut idempotent = true;
    for c in clients.values_mut() {
        let r = c.sync_once(&mut server, 2, None)?;
        if !r.plan.is_empty() {
            idempotent = false;
        }
    }

    let ok = converged && no_loss && no_forbidden && idempotent;
    Ok((
        ok,
        format!(
            "converged={converged} no_loss={no_loss} idempotent={idempotent} crashes={crashes} recoveries={recoveries} files={}",
            server_files.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct Scale5000Fixture {
    file_count: usize,
    local_modifies: usize,
    remote_modifies: usize,
    local_renames: usize,
    conflicts: usize,
    ignored_temp_files: usize,
    max_plan_ms: u128,
}

fn build_scale_snapshots(f: &Scale5000Fixture) -> (TreeSnapshot, TreeSnapshot, TreeSnapshot) {
    let mut baseline = TreeSnapshot::new();
    let mut local = TreeSnapshot::new();
    let mut remote = TreeSnapshot::new();

    for i in 0..f.file_count {
        let dir = i % 50;
        let path = format!("dept_{dir:02}/file_{i:04}.txt");
        let base_hash = format!("qxh_base_{i:04}");
        let mut entry = SyncEntry::file(&path, &base_hash, 4096);
        entry.item_id = Some(format!("id-{i:04}"));
        entry.inode = Some(10_000 + i as u64);

        baseline.insert(path.clone(), entry.clone());
        local.insert(path.clone(), entry.clone());
        remote.insert(path.clone(), entry);
    }

    // Apply disjoint mutations
    let mut cursor = 0usize;

    for _ in 0..f.local_modifies {
        let dir = cursor % 50;
        let path = format!("dept_{dir:02}/file_{cursor:04}.txt");
        if let Some(e) = local.get_mut(&path) {
            e.hash = Some(format!("qxh_local_mod_{cursor:04}"));
        }
        cursor += 1;
    }

    for _ in 0..f.remote_modifies {
        let dir = cursor % 50;
        let path = format!("dept_{dir:02}/file_{cursor:04}.txt");
        if let Some(e) = remote.get_mut(&path) {
            e.hash = Some(format!("qxh_remote_mod_{cursor:04}"));
        }
        cursor += 1;
    }

    for _ in 0..f.local_renames {
        let dir = cursor % 50;
        let old_path = format!("dept_{dir:02}/file_{cursor:04}.txt");
        let new_path = format!("dept_{dir:02}/renamed_{cursor:04}.txt");
        if let Some(mut e) = local.remove(&old_path) {
            e.path = new_path.clone();
            local.insert(new_path, e);
        }
        cursor += 1;
    }

    for _ in 0..f.conflicts {
        let dir = cursor % 50;
        let path = format!("dept_{dir:02}/file_{cursor:04}.txt");
        if let Some(e) = local.get_mut(&path) {
            e.hash = Some(format!("qxh_conflict_l_{cursor:04}"));
        }
        if let Some(e) = remote.get_mut(&path) {
            e.hash = Some(format!("qxh_conflict_r_{cursor:04}"));
        }
        cursor += 1;
    }

    for j in 0..f.ignored_temp_files {
        let path = format!("dept_00/~$lock_{j:03}.docx");
        local.insert(path.clone(), SyncEntry::file(path, "qxh_lock", 162));
    }

    (baseline, local, remote)
}

fn eval_scale_5000_tree(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Scale5000Fixture = serde_json::from_value(fixture)?;
    let (baseline, local, remote) = build_scale_snapshots(&f);
    let cfg = SyncConfig::default();

    let t0 = Instant::now();
    let plan = plan_three_way_sync(&baseline, &local, &remote, &cfg);
    let elapsed_ms = t0.elapsed().as_millis();

    let expected_actions = f.local_modifies + f.remote_modifies + f.local_renames + f.conflicts;
    let uploads = plan
        .actions
        .iter()
        .filter(|a| matches!(a, SyncAction::Upload { .. }))
        .count();
    let downloads = plan
        .actions
        .iter()
        .filter(|a| matches!(a, SyncAction::Download { .. }))
        .count();
    let renames = plan
        .actions
        .iter()
        .filter(|a| matches!(a, SyncAction::RenameRemote { .. }))
        .count();
    let conflicts = plan
        .actions
        .iter()
        .filter(|a| matches!(a, SyncAction::ResolveEditEditConflict { .. }))
        .count();

    let ok = plan.actions.len() == expected_actions
        && uploads == f.local_modifies
        && downloads == f.remote_modifies
        && renames == f.local_renames
        && conflicts == f.conflicts
        && plan.ignored.len() == f.ignored_temp_files
        && elapsed_ms <= f.max_plan_ms;

    Ok((
        ok,
        format!(
            "files={} actions={} (up={uploads}, dl={downloads}, ren={renames}, conf={conflicts}, ign={}) plan_ms={elapsed_ms}",
            f.file_count,
            plan.actions.len(),
            plan.ignored.len()
        ),
    ))
}

// ---------------------------------------------------------------------------
// Pass 2 Evaluators: SQLite WAL, Live HTTP Graph, 2-Client Disk Sync & Placeholders
// ---------------------------------------------------------------------------

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        static N: AtomicU64 = AtomicU64::new(0);
        let idx = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "onedrive-rs-parity-{label}-{}-{idx}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self(path))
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

fn make_fast_disk_config(root: PathBuf, host: &str, base_url: &str) -> DiskSyncConfig {
    let mut cfg = DiskSyncConfig::new(root, host, base_url);
    cfg.graph_config.initial_backoff_ms = 2;
    cfg.graph_config.max_backoff_ms = 20;
    cfg.graph_config.retry_after_cap_ms = Some(10);
    cfg.graph_config.simple_upload_max_bytes = 512 * 1024;
    cfg.graph_config.upload_chunk_size = UPLOAD_CHUNK_ALIGNMENT;
    cfg
}

fn collect_synced_disk_files(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, std::io::Error> {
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
            let lower = name.to_ascii_lowercase();
            if name.starts_with(".onedrive-rs-state.db")
                || name.starts_with(".onedrive-rs-tmp-")
                || name == ".onedriveignore"
                || name == "sync_list"
                || name == ".DS_Store"
                || name.starts_with("~$")
                || lower == "desktop.ini"
                || lower.ends_with(".part")
                || lower.ends_with(".crdownload")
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
    let mut map = BTreeMap::new();
    walk(root, root, &mut map)?;
    Ok(map)
}

#[derive(Debug, Deserialize)]
struct SqliteWalFixture {
    delta_link: String,
    items: Vec<TrackedItem>,
    expected_sorted_paths: Vec<String>,
}

fn eval_sqlite_wal_persistence(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SqliteWalFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("sqlite-wal")?;
    let db_path = guard.path().join(".onedrive-rs-state.db");

    let journal_mode;
    {
        let mut db = SyncDb::open(&db_path)?;
        journal_mode = db.journal_mode()?.to_lowercase();
        db.commit_sync_batch(
            &f.items,
            &[],
            Some(&f.delta_link),
            &[("sync_complete", None, None, "parity batch commit")],
        )?;
        db.checkpoint_wal()?;
    }

    let db2 = SyncDb::open(&db_path)?;
    let delta_ok = db2.get_delta_link()?.as_deref() == Some(f.delta_link.as_str());
    let reloaded = db2.list_items()?;
    let paths: Vec<String> = reloaded.iter().map(|i| i.path.clone()).collect();
    let audit = db2.list_audit_log(10)?;
    let placeholders_ok = f.items.iter().all(|orig| {
        reloaded
            .iter()
            .find(|r| r.item_id == orig.item_id)
            .is_some_and(|r| r.placeholder_state == orig.placeholder_state && r.etag == orig.etag)
    });

    let ok = journal_mode == "wal"
        && delta_ok
        && paths == f.expected_sorted_paths
        && placeholders_ok
        && audit.len() == 1;

    Ok((
        ok,
        format!(
            "journal={journal_mode} items={} delta_ok={delta_ok} audit={}",
            reloaded.len(),
            audit.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct SqliteUploadRecoveryFixture {
    local_path: String,
    upload_url: String,
    total_size: u64,
    chunk_size: u64,
    advance_offsets: Vec<u64>,
    quickxorhash: String,
    expected_resumed_offset: u64,
}

fn eval_sqlite_upload_recovery(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SqliteUploadRecoveryFixture = serde_json::from_value(fixture)?;
    let guard = TempDirGuard::new("sqlite-upload")?;
    let db_path = guard.path().join(".onedrive-rs-state.db");

    {
        let mut db = SyncDb::open(&db_path)?;
        db.upsert_pending_upload(&PendingUpload {
            upload_url: f.upload_url.clone(),
            local_path: f.local_path.clone(),
            total_size: f.total_size,
            next_offset: 0,
            chunk_size: f.chunk_size,
            quickxorhash: f.quickxorhash.clone(),
            expiration_date_time: "2099-01-01T00:00:00Z".into(),
            created_at_ns: 1,
            updated_at_ns: 1,
        })?;
        for &offset in &f.advance_offsets {
            db.update_pending_upload_offset(&f.local_path, offset)?;
        }
    }

    // Reopen fresh DB handle simulating crash restart
    let mut db2 = SyncDb::open(&db_path)?;
    let recovered = db2
        .get_pending_upload(&f.local_path)?
        .ok_or("missing persisted upload session after reopen")?;
    let offset_ok = recovered.next_offset == f.expected_resumed_offset
        && recovered.upload_url == f.upload_url
        && recovered.quickxorhash == f.quickxorhash;
    let removed = db2.remove_pending_upload(&f.local_path)?;
    let empty_after = db2.list_pending_uploads()?.is_empty();

    let ok = offset_ok && removed && empty_after;
    Ok((
        ok,
        format!(
            "resumed_offset={} removed={removed} empty_after={empty_after}",
            recovered.next_offset
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct HttpDeltaLiveFixture {
    page_size: usize,
    initial_files: BTreeMap<String, String>,
    update_path: String,
    update_content: String,
    delete_path: String,
    expected_min_initial_pages: usize,
    expected_final_files: BTreeMap<String, String>,
}

fn eval_http_delta_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpDeltaLiveFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.set_delta_page_size(f.page_size);

    for (path, content) in &f.initial_files {
        server.put_file_direct(path, content.as_bytes().to_vec());
    }

    let client = HttpGraphClient::new(HttpGraphConfig::with_base_url(server.base_url()))?;
    let (mut acc, init_summary) = client.fetch_all_delta(None)?;

    // Mutate remotely: update one file, delete another
    let _ = client.simple_upload_bytes(&f.update_path, f.update_content.as_bytes(), None)?;
    let del_item = client.get_item_by_path(&f.delete_path)?;
    client.delete_item(&del_item.id, None)?;

    // Incremental delta using persisted deltaLink
    let inc_summary = client.fetch_delta_into(&mut acc, Some(&init_summary.delta_link))?;

    let snap = acc.to_tree_snapshot();
    let mut got_hashes = BTreeMap::new();
    for (p, e) in &snap {
        if let Some(h) = &e.hash {
            got_hashes.insert(p.clone(), h.clone());
        }
    }
    let exp_hashes: BTreeMap<String, String> = f
        .expected_final_files
        .iter()
        .map(|(p, c)| (p.clone(), quickxorhash_base64(c.as_bytes())))
        .collect();

    let ok = init_summary.pages_fetched >= f.expected_min_initial_pages
        && inc_summary.tombstones_seen >= 1
        && got_hashes == exp_hashes;
    Ok((
        ok,
        format!(
            "init_pages={} inc_pages={} tombstones={} active_files={}",
            init_summary.pages_fetched,
            inc_summary.pages_fetched,
            inc_summary.tombstones_seen,
            got_hashes.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct HttpEtag412Fixture {
    path: String,
    v1_content: String,
    v2_content: String,
    stale_write_content: String,
}

fn eval_http_etag_412(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpEtag412Fixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let client = HttpGraphClient::new(HttpGraphConfig::with_base_url(server.base_url()))?;

    let v1 = client.simple_upload_bytes(&f.path, f.v1_content.as_bytes(), None)?;
    let v1_etag = v1.etag.ok_or("missing v1 eTag")?;

    let v2 = client.simple_upload_bytes(&f.path, f.v2_content.as_bytes(), Some(&v1_etag))?;
    let v2_etag = v2.etag.clone().ok_or("missing v2 eTag")?;

    let stale =
        client.simple_upload_bytes(&f.path, f.stale_write_content.as_bytes(), Some(&v1_etag));
    let rejected_412 = matches!(stale, Err(CoreError::PreconditionFailed { .. }));

    let final_bytes = client.download_item_bytes(&v2.id, v2.quick_xor_hash())?;
    let preserved_v2 = final_bytes == f.v2_content.as_bytes();
    let ok = v1_etag != v2_etag && rejected_412 && preserved_v2;
    Ok((
        ok,
        format!(
            "etag_changed={} rejected_412={rejected_412} v2_intact={preserved_v2}",
            v1_etag != v2_etag
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct HttpChunkedResumeLiveFixture {
    target_path: String,
    total_size: usize,
    chunk_size: u64,
    crash_after_chunks: usize,
    expected_resumed_chunks: usize,
    expected_total_server_chunks: u64,
}

fn eval_http_chunked_resume_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpChunkedResumeLiveFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("chunked-resume-live")?;
    let dir_a = guard.path().join("client_a");

    let payload: Vec<u8> = (0..f.total_size)
        .map(|i| ((i.wrapping_mul(41) + 13) & 0xFF) as u8)
        .collect();
    let expected_qxh = quickxorhash_base64(&payload);
    write_disk_file(&dir_a, &f.target_path, &payload)?;

    let mut cfg = make_fast_disk_config(dir_a.clone(), "host-a", server.base_url());
    cfg.graph_config.upload_chunk_size = f.chunk_size;

    let crashed_chunks;
    let persisted_offset;
    {
        let mut client = DiskSyncClient::open(cfg.clone())?;
        let rep = client.sync_once_with_options(SyncRunOptions {
            crash_after_chunks: Some(f.crash_after_chunks),
            ..SyncRunOptions::default()
        })?;
        crashed_chunks = rep.chunks_uploaded;
        persisted_offset = client
            .db()
            .get_pending_upload(&f.target_path)?
            .map(|p| p.next_offset)
            .unwrap_or(0);
        if !rep.crashed {
            return Ok((false, "expected crash mid-upload".into()));
        }
    }

    let resumed_rep;
    let pending_cleared;
    {
        let mut client = DiskSyncClient::open(cfg)?;
        resumed_rep = client.sync_once()?;
        pending_cleared = client.db().list_pending_uploads()?.is_empty();
    }

    let srv_bytes = server
        .active_files()
        .remove(&f.target_path)
        .unwrap_or_default();
    let qxh_ok = quickxorhash_base64(&srv_bytes) == expected_qxh;

    let ok = crashed_chunks == f.crash_after_chunks
        && persisted_offset == (f.crash_after_chunks as u64) * f.chunk_size
        && resumed_rep.uploads_resumed == 1
        && resumed_rep.chunks_uploaded == f.expected_resumed_chunks
        && server.chunk_put_count() == f.expected_total_server_chunks
        && pending_cleared
        && qxh_ok;

    Ok((
        ok,
        format!(
            "pre_crash_chunks={crashed_chunks} offset={persisted_offset} resumed_chunks={} srv_chunks={} qxh_ok={qxh_ok}",
            resumed_rep.chunks_uploaded,
            server.chunk_put_count()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct InjectedHttpErr {
    status: u16,
    retry_after: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HttpRateLimitFixture {
    injected_errors: Vec<InjectedHttpErr>,
    expected_429_count: u64,
    expected_503_count: u64,
    retry_after_check_secs: u64,
}

fn eval_http_rate_limit_backoff(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpRateLimitFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.put_file_direct("hello.txt", b"world".to_vec());
    server.inject_http_errors(
        f.injected_errors
            .iter()
            .map(|e| (e.status, e.retry_after.clone()))
            .collect(),
    );

    let mut cfg = HttpGraphConfig::with_base_url(server.base_url());
    cfg.initial_backoff_ms = 2;
    cfg.max_backoff_ms = 20;
    cfg.retry_after_cap_ms = Some(10);
    let client = HttpGraphClient::new(cfg)?;

    let (acc, _) = client.fetch_all_delta(None)?;
    let stats = client.retry_stats();

    let header_str = f.retry_after_check_secs.to_string();
    let exact_retry_after = compute_retry_delay(Some(&header_str), 0, 200, 30_000, None)
        == Duration::from_secs(f.retry_after_check_secs);

    let ok = stats.status_429_count == f.expected_429_count
        && stats.status_503_count == f.expected_503_count
        && acc.to_tree_snapshot().len() == 1
        && exact_retry_after;

    Ok((
        ok,
        format!(
            "retries={} (429={}, 503={}) retry_after_ok={exact_retry_after}",
            stats.total_retries, stats.status_429_count, stats.status_503_count
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct HttpRenameMoveDeleteFixture {
    initial_path: String,
    content: String,
    renamed_path: String,
    moved_path: String,
}

fn eval_http_rename_move_delete(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpRenameMoveDeleteFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let client = HttpGraphClient::new(HttpGraphConfig::with_base_url(server.base_url()))?;

    let created = client.simple_upload_bytes(&f.initial_path, f.content.as_bytes(), None)?;
    let (_, d1) = client.fetch_all_delta(None)?;

    let (_, rename_name) = f
        .renamed_path
        .rsplit_once('/')
        .unwrap_or(("", f.renamed_path.as_str()));
    let renamed = client.rename_or_move_item(
        &created.id,
        Some(rename_name),
        None,
        None,
        created.etag.as_deref(),
    )?;

    let (move_parent, move_name) = f
        .moved_path
        .rsplit_once('/')
        .unwrap_or(("", f.moved_path.as_str()));
    let moved = client.rename_or_move_item(
        &created.id,
        Some(move_name),
        None,
        Some(move_parent),
        renamed.etag.as_deref(),
    )?;

    let id_preserved = renamed.id == created.id && moved.id == created.id;
    let moved_path_ok = moved.relative_path().as_deref() == Some(f.moved_path.as_str());

    client.delete_item(&created.id, moved.etag.as_deref())?;
    let (mut acc, _) = client.fetch_all_delta(None)?;
    let del_summary = client.fetch_delta_into(&mut acc, Some(&d1.delta_link))?;

    let ok = id_preserved
        && moved_path_ok
        && del_summary.tombstones_seen >= 1
        && server.active_files().is_empty();
    Ok((
        ok,
        format!(
            "id_preserved={id_preserved} moved_ok={moved_path_ok} tombstones={}",
            del_summary.tombstones_seen
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct HttpDownloadQxhFixture {
    path: String,
    v1_content: String,
    v2_content: String,
}

fn eval_http_download_qxh_atomic(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: HttpDownloadQxhFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("dl-qxh-atomic")?;
    let client = HttpGraphClient::new(HttpGraphConfig::with_base_url(server.base_url()))?;

    let v1 = client.simple_upload_bytes(&f.path, f.v1_content.as_bytes(), None)?;
    let dest = guard.path().join(&f.path);
    let dl1 = client.download_item_to_file(&v1.id, &dest, v1.quick_xor_hash())?;

    let v2 = client.simple_upload_bytes(&f.path, f.v2_content.as_bytes(), None)?;
    server.corrupt_next_download();
    let corrupt_err = client.download_item_to_file(&v2.id, &dest, v2.quick_xor_hash());
    let rejected_corrupt = matches!(corrupt_err, Err(CoreError::HashMismatch { .. }));
    let v1_preserved_after_corrupt = fs::read(&dest)? == f.v1_content.as_bytes();

    let dl2 = client.download_item_to_file(&v2.id, &dest, v2.quick_xor_hash())?;
    let v2_after_retry = fs::read(&dest)? == f.v2_content.as_bytes();

    let ok = dl1.bytes_written == f.v1_content.len() as u64
        && rejected_corrupt
        && v1_preserved_after_corrupt
        && dl2.bytes_written == f.v2_content.len() as u64
        && v2_after_retry;
    Ok((
        ok,
        format!(
            "rejected_corrupt={rejected_corrupt} intact_on_err={v1_preserved_after_corrupt} v2_ok={v2_after_retry}"
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct TwoClientDiskSyncFixture {
    delta_page_size: usize,
    client_a_files: BTreeMap<String, String>,
    client_b_files: BTreeMap<String, String>,
    binary_path: String,
    binary_len: usize,
    large_file_path: String,
    large_file_len: usize,
}

fn eval_two_client_disk_sync(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: TwoClientDiskSyncFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.set_delta_page_size(f.delta_page_size);

    let guard = TempDirGuard::new("two-client-disk")?;
    let dir_a = guard.path().join("client_a");
    let dir_b = guard.path().join("client_b");

    let mut client_a = DiskSyncClient::open(make_fast_disk_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))?;
    let mut client_b = DiskSyncClient::open(make_fast_disk_config(
        dir_b.clone(),
        "host-b",
        server.base_url(),
    ))?;

    for (p, c) in &f.client_a_files {
        write_disk_file(&dir_a, p, c.as_bytes())?;
    }
    let bin_blob: Vec<u8> = (0..=255u8).cycle().take(f.binary_len).collect();
    write_disk_file(&dir_a, &f.binary_path, &bin_blob)?;

    let large_blob: Vec<u8> = (0..f.large_file_len)
        .map(|i| ((i.wrapping_mul(17) + 5) & 0xFF) as u8)
        .collect();
    let expected_large_qxh = quickxorhash_base64(&large_blob);
    write_disk_file(&dir_a, &f.large_file_path, &large_blob)?;

    for (p, c) in &f.client_b_files {
        write_disk_file(&dir_b, p, c.as_bytes())?;
    }

    let rep_a1 = client_a.sync_once()?;
    let rep_b1 = client_b.sync_once()?;
    let _ = client_a.sync_once()?;

    let files_a = collect_synced_disk_files(&dir_a)?;
    let files_b = collect_synced_disk_files(&dir_b)?;
    let files_srv = server.active_files();

    let converged = files_a == files_srv && files_b == files_srv;
    let qxh_ok = quickxorhash_file(&dir_b.join(&f.large_file_path))? == expected_large_qxh;
    let idempotent = client_a.sync_once()?.plan.is_empty() && client_b.sync_once()?.plan.is_empty();

    let ok = converged && qxh_ok && idempotent && rep_a1.chunks_uploaded >= 3;
    Ok((
        ok,
        format!(
            "files={} chunks={} delta_pages_b={} qxh_ok={qxh_ok} idempotent={idempotent}",
            files_srv.len(),
            rep_a1.chunks_uploaded,
            rep_b1.delta_pages_fetched
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct TwoClientConflictFixture {
    path: String,
    baseline_content: String,
    client_a_host: String,
    client_a_edit: String,
    client_b_host: String,
    client_b_edit: String,
    expected_conflict_copy_path: String,
}

fn eval_two_client_disk_conflict(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: TwoClientConflictFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("two-client-conflict")?;
    let dir_a = guard.path().join("client_a");
    let dir_b = guard.path().join("client_b");

    let mut client_a = DiskSyncClient::open(make_fast_disk_config(
        dir_a.clone(),
        &f.client_a_host,
        server.base_url(),
    ))?;
    let mut client_b = DiskSyncClient::open(make_fast_disk_config(
        dir_b.clone(),
        &f.client_b_host,
        server.base_url(),
    ))?;

    write_disk_file(&dir_a, &f.path, f.baseline_content.as_bytes())?;
    client_a.sync_once()?;
    client_b.sync_once()?;

    // Divergent offline edits on both real disks
    write_disk_file(&dir_a, &f.path, f.client_a_edit.as_bytes())?;
    write_disk_file(&dir_b, &f.path, f.client_b_edit.as_bytes())?;

    client_a.sync_once()?;
    client_b.sync_once()?;
    client_a.sync_once()?;

    let files_a = collect_synced_disk_files(&dir_a)?;
    let files_b = collect_synced_disk_files(&dir_b)?;
    let files_srv = server.active_files();

    let converged = files_a == files_srv && files_b == files_srv;
    let has_conflict_copy = files_srv.contains_key(&f.expected_conflict_copy_path);
    let contents: BTreeSet<Vec<u8>> = files_srv.values().cloned().collect();
    let zero_loss = contents.contains(f.client_a_edit.as_bytes())
        && contents.contains(f.client_b_edit.as_bytes());
    let idempotent = client_a.sync_once()?.plan.is_empty() && client_b.sync_once()?.plan.is_empty();

    let ok = converged && has_conflict_copy && zero_loss && idempotent;
    Ok((
        ok,
        format!(
            "converged={converged} conflict_copy={has_conflict_copy} zero_loss={zero_loss} idempotent={idempotent}"
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct PlaceholderLifecycleFixture {
    path: String,
    v1_content: String,
    v2_content: String,
}

fn eval_placeholder_lifecycle(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: PlaceholderLifecycleFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("placeholder-lifecycle")?;
    let dir_a = guard.path().join("client_a");
    let dir_b = guard.path().join("client_b");

    let mut client_a = DiskSyncClient::open(make_fast_disk_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))?;
    let mut client_b = DiskSyncClient::open(make_fast_disk_config(
        dir_b.clone(),
        "host-b",
        server.base_url(),
    ))?;

    write_disk_file(&dir_a, &f.path, f.v1_content.as_bytes())?;
    client_a.sync_once()?;
    client_b.sync_once()?;

    client_b.dehydrate_file(&f.path)?;
    let dehydrated_removed_local = !dir_b.join(&f.path).exists();
    let sync_no_delete =
        client_b.sync_once()?.plan.is_empty() && server.active_files().contains_key(&f.path);

    // Remote update while dehydrated refreshes metadata only
    write_disk_file(&dir_a, &f.path, f.v2_content.as_bytes())?;
    client_a.sync_once()?;
    client_b.sync_once()?;
    let stayed_dehydrated = !dir_b.join(&f.path).exists()
        && client_b
            .db()
            .get_item_by_path(&f.path)?
            .is_some_and(|t| t.placeholder_state == PlaceholderState::Dehydrated);

    // Hydrate restores v2 bytes
    let dl = client_b.hydrate_file(&f.path)?;
    let hydrated_v2_ok = fs::read(dir_b.join(&f.path))? == f.v2_content.as_bytes()
        && dl.quickxorhash == quickxorhash_base64(f.v2_content.as_bytes());

    // Pin refuses dehydration, unpin allows it again
    client_b.pin_file(&f.path)?;
    let pin_blocked_dehydrate = matches!(
        client_b.dehydrate_file(&f.path),
        Err(CoreError::PlaceholderState { .. })
    );
    client_b.unpin_file(&f.path)?;
    client_b.dehydrate_file(&f.path)?;
    let final_dehydrated = !dir_b.join(&f.path).exists();

    let ok = dehydrated_removed_local
        && sync_no_delete
        && stayed_dehydrated
        && hydrated_v2_ok
        && pin_blocked_dehydrate
        && final_dehydrated;
    Ok((
        ok,
        format!(
            "no_delete={sync_no_delete} meta_refresh={stayed_dehydrated} hydrate_v2={hydrated_v2_ok} pin_guard={pin_blocked_dehydrate}"
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct OnedriveignoreDiskFixture {
    onedriveignore: String,
    files: BTreeMap<String, String>,
    expected_synced_paths: Vec<String>,
}

fn eval_onedriveignore_disk_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: OnedriveignoreDiskFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("ignore-disk-live")?;
    let dir_a = guard.path().join("client_a");
    let dir_b = guard.path().join("client_b");

    let mut client_a = DiskSyncClient::open(make_fast_disk_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))?;
    let mut client_b = DiskSyncClient::open(make_fast_disk_config(
        dir_b.clone(),
        "host-b",
        server.base_url(),
    ))?;

    write_disk_file(&dir_a, ".onedriveignore", f.onedriveignore.as_bytes())?;
    for (p, content) in &f.files {
        write_disk_file(&dir_a, p, content.as_bytes())?;
    }

    client_a.sync_once()?;
    client_b.sync_once()?;

    let got_srv: Vec<String> = server.active_files().keys().cloned().collect();
    let got_b: Vec<String> = collect_synced_disk_files(&dir_b)?.keys().cloned().collect();

    let ok = got_srv == f.expected_synced_paths && got_b == f.expected_synced_paths;
    Ok((
        ok,
        format!(
            "synced={} filtered={}",
            got_srv.len(),
            f.files.len().saturating_sub(got_srv.len())
        ),
    ))
}

// ---------------------------------------------------------------------------
// Pass 3 Evaluators: Watch Daemon, Selective Sync, 410 Recovery, Security, 10k Disk+SQLite
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct RawEventSpec {
    rel_path: String,
    kind: String,
    #[serde(default)]
    to: Option<String>,
    timestamp_ms: u64,
    #[serde(default)]
    is_dir: bool,
}

#[derive(Debug, Deserialize)]
struct WatchCoalescerFixture {
    debounce_ms: u64,
    #[serde(default)]
    sync_list: Option<String>,
    events: Vec<RawEventSpec>,
    flush_at_ms: u64,
    expected_events: Vec<CoalescedEvent>,
}

fn eval_watch_coalescer(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: WatchCoalescerFixture = serde_json::from_value(fixture)?;
    let mut coalescer = EventCoalescer::new(f.debounce_ms);
    let ignore = IgnoreRules::default();
    let sync_list = f
        .sync_list
        .as_deref()
        .map(SyncList::parse)
        .unwrap_or_default();

    for ev in &f.events {
        let kind = match ev.kind.as_str() {
            "create" => RawFsEventKind::Create,
            "modify" => RawFsEventKind::Modify,
            "remove" => RawFsEventKind::Remove,
            "rename_from" => RawFsEventKind::RenameFrom,
            "rename_to" => RawFsEventKind::RenameTo,
            "rename_pair" => RawFsEventKind::RenamePair {
                to: ev.to.clone().unwrap_or_default(),
            },
            other => return Err(format!("unknown raw event kind '{other}'").into()),
        };
        coalescer.push(RawFsEvent {
            rel_path: ev.rel_path.clone(),
            kind,
            timestamp_ms: ev.timestamp_ms,
            is_dir: ev.is_dir,
        });
    }

    let got = coalescer.flush_ready(f.flush_at_ms, &ignore, &sync_list);
    let ok = got == f.expected_events;
    Ok((
        ok,
        format!(
            "raw_events={} coalesced={} (zero_tmp={})",
            f.events.len(),
            got.len(),
            got.iter().all(|e| !e.rel_path.ends_with(".tmp"))
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct WatchDaemonLiveFixture {
    debounce_ms: u64,
    poll_interval_ms: u64,
    temp_path: String,
    target_path: String,
    final_content: String,
    remote_path: String,
    remote_content: String,
}

fn eval_watch_daemon_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: WatchDaemonLiveFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("watch-daemon-live")?;
    let dir_a = guard.path().join("client_a");
    fs::create_dir_all(&dir_a)?;

    let mut client = DiskSyncClient::open(make_fast_disk_config(
        dir_a.clone(),
        "watch-host",
        server.base_url(),
    ))?;

    let shutdown = WatchShutdownToken::new();
    let shutdown_bg = shutdown.clone();
    let watch_cfg = WatchConfig {
        debounce_ms: f.debounce_ms,
        poll_interval_ms: f.poll_interval_ms,
        use_poll_fallback: false,
        initial_sync: true,
        max_cycles: None,
    };

    let handle = thread::spawn(move || run_watch_loop(&mut client, watch_cfg, shutdown_bg));
    thread::sleep(Duration::from_millis(60));

    // Real atomic editor save on disk: write .tmp -> update .tmp -> rename to target
    write_disk_file(&dir_a, &f.temp_path, b"partial-editor-buffer")?;
    write_disk_file(&dir_a, &f.temp_path, f.final_content.as_bytes())?;
    fs::rename(dir_a.join(&f.temp_path), dir_a.join(&f.target_path))?;
    // Push remote update to verify continuous remote polling
    server.put_file_direct(&f.remote_path, f.remote_content.as_bytes().to_vec());

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let up_ok = server
            .active_files()
            .get(&f.target_path)
            .is_some_and(|b| b == f.final_content.as_bytes());
        let dl_ok = dir_a.join(&f.remote_path).is_file();
        if up_ok && dl_ok {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    shutdown.trigger();
    let stats = handle.join().map_err(|_| "watch thread panicked")??;

    let uploaded = server.put_request_paths();
    let target_uploads = uploaded.iter().filter(|p| *p == &f.target_path).count();
    let zero_tmp = uploaded.iter().all(|p| !p.ends_with(".tmp"));
    let remote_pulled = fs::read(dir_a.join(&f.remote_path))
        .ok()
        .is_some_and(|b| b == f.remote_content.as_bytes());
    let server_exact = server
        .active_files()
        .get(&f.target_path)
        .is_some_and(|b| b == f.final_content.as_bytes());

    let ok =
        stats.stopped_cleanly && target_uploads == 1 && zero_tmp && remote_pulled && server_exact;
    Ok((
        ok,
        format!(
            "cycles={} target_uploads={target_uploads} zero_tmp={zero_tmp} remote_pulled={remote_pulled}",
            stats.sync_cycles
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct SelectiveRuleCase {
    path: String,
    is_dir: bool,
    expected_included: bool,
}

#[derive(Debug, Deserialize)]
struct SelectiveSyncRulesFixture {
    sync_list: String,
    cases: Vec<SelectiveRuleCase>,
}

fn eval_selective_sync_rules(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SelectiveSyncRulesFixture = serde_json::from_value(fixture)?;
    let list = SyncList::parse(&f.sync_list);
    let mut matched = 0usize;
    for case in &f.cases {
        let got = list.is_included(&case.path, case.is_dir);
        if got != case.expected_included {
            return Ok((
                false,
                format!(
                    "mismatch on '{}' (is_dir={}): got={got}, expected={}",
                    case.path, case.is_dir, case.expected_included
                ),
            ));
        }
        matched += 1;
    }
    Ok((true, format!("verified {matched} selective-sync rules")))
}

#[derive(Debug, Deserialize)]
struct SelectiveSyncToggleFixture {
    initial_files: BTreeMap<String, String>,
    restricted_sync_list: String,
    reexpanded_sync_list: String,
    expected_local_when_restricted: Vec<String>,
    expected_local_when_reexpanded: Vec<String>,
}

fn eval_selective_sync_toggle_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SelectiveSyncToggleFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("selective-toggle")?;
    let dir_a = guard.path().join("client_a");
    let mut client_a = DiskSyncClient::open(make_fast_disk_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))?;

    for (p, c) in &f.initial_files {
        write_disk_file(&dir_a, p, c.as_bytes())?;
    }
    client_a.sync_once()?;

    // Toggle folder/files OUT of sync_list
    client_a.set_sync_list(SyncList::parse(&f.restricted_sync_list));
    let rep_evict = client_a.sync_once()?;
    let local_restricted: Vec<String> =
        collect_synced_disk_files(&dir_a)?.keys().cloned().collect();
    let zero_remote_deletes = server.delete_request_count() == 0;
    let remote_intact = server.active_files().len() == f.initial_files.len();

    // Toggle folder BACK into sync_list
    client_a.set_sync_list(SyncList::parse(&f.reexpanded_sync_list));
    client_a.sync_once()?;
    let local_reexpanded: Vec<String> =
        collect_synced_disk_files(&dir_a)?.keys().cloned().collect();

    let ok = local_restricted == f.expected_local_when_restricted
        && zero_remote_deletes
        && remote_intact
        && local_reexpanded == f.expected_local_when_reexpanded;
    Ok((
        ok,
        format!(
            "evicted={} remote_deletes={} remote_files={} restored={}",
            rep_evict.selective_sync_evicted,
            server.delete_request_count(),
            server.active_files().len(),
            local_reexpanded.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct Delta410LiveFixture {
    delta_page_size: usize,
    baseline_files: BTreeMap<String, String>,
    remote_deletes: Vec<String>,
    remote_writes: BTreeMap<String, String>,
    local_writes: BTreeMap<String, String>,
    expected_conflict_copy: String,
}

fn eval_delta_410_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Delta410LiveFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.set_delta_page_size(f.delta_page_size);
    let guard = TempDirGuard::new("delta-410")?;
    let dir_a = guard.path().join("client_a");

    let mut client = DiskSyncClient::open(make_fast_disk_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))?;

    for (p, c) in &f.baseline_files {
        write_disk_file(&dir_a, p, c.as_bytes())?;
    }
    client.sync_once()?;

    // Remote out-of-band mutations + 410 Gone delta token expiration
    for p in &f.remote_deletes {
        let _ = server.delete_file_direct(p);
    }
    for (p, c) in &f.remote_writes {
        server.put_file_direct(p, c.as_bytes().to_vec());
    }
    server.expire_all_delta_tokens();

    // Concurrent local dirty edits
    for (p, c) in &f.local_writes {
        write_disk_file(&dir_a, p, c.as_bytes())?;
    }

    let rep = client.sync_once()?;
    let local_files = collect_synced_disk_files(&dir_a)?;
    let srv_files = server.active_files();

    let silent_del_applied = !local_files.contains_key("silent_remote_delete.txt");
    let dirty_edit_survived = srv_files
        .get("deleted_remote_dirty_local.txt")
        .is_some_and(|b| b == f.local_writes["deleted_remote_dirty_local.txt"].as_bytes());
    let conflict_preserved = srv_files.contains_key(&f.expected_conflict_copy);
    let converged = local_files == srv_files;
    let idempotent = client.sync_once()?.plan.is_empty();

    let ok = rep.resync_410_recovered
        && silent_del_applied
        && dirty_edit_survived
        && conflict_preserved
        && converged
        && idempotent;
    Ok((
        ok,
        format!(
            "recovered={} silent_del={silent_del_applied} dirty_kept={dirty_edit_survived} conflict={conflict_preserved} converged={converged}",
            rep.resync_410_recovered
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct DeltaResyncCodeFixture {
    forced_status: u16,
    delta_page_size: usize,
    baseline_files: BTreeMap<String, String>,
    remote_writes: BTreeMap<String, String>,
    local_writes: BTreeMap<String, String>,
}

fn eval_delta_resync_code_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: DeltaResyncCodeFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    server.set_delta_page_size(f.delta_page_size);
    let guard = TempDirGuard::new("delta-resync-code")?;
    let dir_a = guard.path().join("client_a");

    let mut client = DiskSyncClient::open(make_fast_disk_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))?;

    for (p, c) in &f.baseline_files {
        write_disk_file(&dir_a, p, c.as_bytes())?;
    }
    client.sync_once()?;

    for (p, c) in &f.remote_writes {
        server.put_file_direct(p, c.as_bytes().to_vec());
    }
    for (p, c) in &f.local_writes {
        write_disk_file(&dir_a, p, c.as_bytes())?;
    }
    server.force_next_delta_resync_required(f.forced_status);

    let rep = client.sync_once()?;
    let converged = collect_synced_disk_files(&dir_a)? == server.active_files();
    let ok = rep.resync_410_recovered && converged && rep.delta_pages_fetched >= 2;
    Ok((
        ok,
        format!(
            "status={} recovered={} pages={} converged={converged}",
            f.forced_status, rep.resync_410_recovered, rep.delta_pages_fetched
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct SecurityTraversalFixture {
    malicious_items: Vec<DriveItem>,
}

fn eval_security_graph_traversal(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SecurityTraversalFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sec-traversal")?;
    let dir_a = guard.path().join("client_a");
    let mut client = DiskSyncClient::open(make_fast_disk_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))?;

    let mut rejected = 0usize;
    for item in &f.malicious_items {
        if matches!(
            validate_remote_drive_item(item),
            Err(CoreError::SecurityViolation { .. })
        ) {
            rejected += 1;
        }
    }

    // Also inject the first malicious item over live HTTP delta and confirm DiskSyncClient rejects it!
    let mut live_rejected = false;
    if let Some(first) = f.malicious_items.first().cloned() {
        server.inject_raw_delta_page(DeltaPage {
            odata_context: None,
            odata_next_link: None,
            odata_delta_link: Some(format!("{}/me/drive/root/delta?token=1", server.base_url())),
            value: vec![first],
        });
        live_rejected = matches!(client.sync_once(), Err(CoreError::SecurityViolation { .. }));
    }

    let ok = rejected == f.malicious_items.len() && live_rejected;
    Ok((
        ok,
        format!(
            "rejected={rejected}/{} live_http_rejected={live_rejected}",
            f.malicious_items.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct SecurityCyclesFixture {
    self_cycle_page: DeltaPage,
    multi_node_cycle_page: DeltaPage,
}

fn eval_security_graph_cycles(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SecurityCyclesFixture = serde_json::from_value(fixture)?;
    let mut acc1 = DeltaAccumulator::new();
    let self_rejected = matches!(
        acc1.apply_page(f.self_cycle_page),
        Err(CoreError::SecurityViolation { .. })
    );

    let mut acc2 = DeltaAccumulator::new();
    let multi_rejected = matches!(
        acc2.apply_page(f.multi_node_cycle_page),
        Err(CoreError::SecurityViolation { .. })
    );

    let ok = self_rejected
        && multi_rejected
        && acc1.items_by_id.is_empty()
        && acc2.items_by_id.is_empty();
    Ok((
        ok,
        format!("self_cycle_rejected={self_rejected} multi_cycle_rejected={multi_rejected}"),
    ))
}

#[derive(Debug, Deserialize)]
struct SecurityLocalSpecialsFixture {
    valid_file: String,
    valid_content: String,
    outside_secret_content: String,
}

fn eval_security_local_specials_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SecurityLocalSpecialsFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sec-specials")?;
    let dir_a = guard.path().join("client_a");
    let outside = guard.path().join("outside");
    fs::create_dir_all(&dir_a)?;
    fs::create_dir_all(&outside)?;
    fs::write(
        outside.join("secret.txt"),
        f.outside_secret_content.as_bytes(),
    )?;
    write_disk_file(&dir_a, &f.valid_file, f.valid_content.as_bytes())?;

    #[cfg(unix)]
    let _sock_guard = {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;
        use std::process::Command;

        symlink(outside.join("secret.txt"), dir_a.join("escape_file.txt"))?;
        symlink(&outside, dir_a.join("escape_dir"))?;
        let sock = UnixListener::bind(dir_a.join("ipc.sock"))?;
        let _ = Command::new("mkfifo")
            .arg(dir_a.join("pipe.fifo"))
            .status()?;
        Some(sock)
    };

    let mut client = DiskSyncClient::open(make_fast_disk_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))?;
    let rep = client.sync_once()?;

    let srv = server.active_files();
    let only_valid_uploaded = srv.len() == 1
        && srv
            .get(&f.valid_file)
            .is_some_and(|b| b == f.valid_content.as_bytes());

    #[cfg(unix)]
    let specials_detected = {
        let kinds: BTreeSet<LocalSpecialKind> =
            rep.skipped_special_entries.iter().map(|s| s.kind).collect();
        kinds.contains(&LocalSpecialKind::SymlinkEscape)
            && kinds.contains(&LocalSpecialKind::Socket)
            && kinds.contains(&LocalSpecialKind::Fifo)
    };
    #[cfg(not(unix))]
    let specials_detected = true;

    let ok = only_valid_uploaded && specials_detected;
    Ok((
        ok,
        format!(
            "uploaded={} skipped_specials={} no_secret_leak={only_valid_uploaded}",
            srv.len(),
            rep.skipped_special_entries.len()
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct SecurityExecBitFixture {
    script_path: String,
    v1_content: String,
    v2_content: String,
}

fn eval_security_exec_bit_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: SecurityExecBitFixture = serde_json::from_value(fixture)?;
    let server = LiveMockGraphServer::start()?;
    let guard = TempDirGuard::new("sec-exec")?;
    let dir_a = guard.path().join("client_a");
    let dir_b = guard.path().join("client_b");

    write_disk_file(&dir_a, &f.script_path, f.v1_content.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            dir_a.join(&f.script_path),
            fs::Permissions::from_mode(0o755),
        )?;
    }

    let mut client_a = DiskSyncClient::open(make_fast_disk_config(
        dir_a.clone(),
        "host-a",
        server.base_url(),
    ))?;
    let mut client_b = DiskSyncClient::open(make_fast_disk_config(
        dir_b.clone(),
        "host-b",
        server.base_url(),
    ))?;

    client_a.sync_once()?;
    client_b.sync_once()?;
    write_disk_file(&dir_b, &f.script_path, f.v2_content.as_bytes())?;
    client_b.sync_once()?;
    client_a.sync_once()?;

    let updated_ok = fs::read(dir_a.join(&f.script_path))? == f.v2_content.as_bytes();
    #[cfg(unix)]
    let exec_after_update = is_file_executable(&fs::symlink_metadata(dir_a.join(&f.script_path))?);
    #[cfg(not(unix))]
    let exec_after_update = true;

    client_a.dehydrate_file(&f.script_path)?;
    client_a.hydrate_file(&f.script_path)?;
    #[cfg(unix)]
    let exec_after_hydrate = is_file_executable(&fs::symlink_metadata(dir_a.join(&f.script_path))?);
    #[cfg(not(unix))]
    let exec_after_hydrate = true;

    let ok = updated_ok && exec_after_update && exec_after_hydrate;
    Ok((
        ok,
        format!(
            "v2_ok={updated_ok} exec_after_update={exec_after_update} exec_after_hydrate={exec_after_hydrate}"
        ),
    ))
}

#[derive(Debug, Deserialize)]
struct Scale10000DiskSqliteFixture {
    file_count: usize,
    dir_buckets: usize,
    local_modifies: usize,
    remote_modifies: usize,
    local_renames: usize,
    conflicts: usize,
    max_total_ms: u128,
}

struct Scale10000Result {
    scan_ms: u128,
    sqlite_write_ms: u128,
    sqlite_read_ms: u128,
    plan_ms: u128,
    total_ms: u128,
    actions: usize,
    ok: bool,
}

fn run_scale_10000_disk_sqlite(
    f: &Scale10000DiskSqliteFixture,
) -> Result<Scale10000Result, Box<dyn std::error::Error>> {
    let guard = TempDirGuard::new("scale-10k-disk")?;
    let root = guard.path().join("tree");
    let db_path = guard.path().join("state.db");
    let buckets = f.dir_buckets.max(1);

    // Pre-create bucket directories and 10,000 real files on disk.
    for b in 0..buckets {
        fs::create_dir_all(root.join(format!("b_{b:03}")))?;
    }
    for i in 0..f.file_count {
        let b = i % buckets;
        let file_path = root.join(format!("b_{b:03}/f_{i:05}.txt"));
        fs::write(file_path, format!("payload-{i:05}"))?;
    }

    // 1. Real disk scan + QuickXorHash of all 10,000 files
    let t_scan = Instant::now();
    let scanned = scan_directory_tree(&root, &IgnoreRules::default())?;
    let scan_ms = t_scan.elapsed().as_millis();

    // 2. Persist all 10,000 tracked items + bucket dirs atomically in SQLite WAL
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
            is_dir: e.kind == onedrive_rs_core::EntryKind::Folder,
            placeholder_state: PlaceholderState::Hydrated,
            local_inode: e.inode,
            is_executable: e.is_executable,
            last_accessed_ns: e.mtime_secs.map(|s| s * 1_000_000_000),
        })
        .collect();

    let t_db_write = Instant::now();
    let mut db = SyncDb::open(&db_path)?;
    db.upsert_items_atomic(&tracked_rows)?;
    db.set_delta_link(Some("delta-10k-v1"))?;
    let sqlite_write_ms = t_db_write.elapsed().as_millis();

    // 3. Reload full 10,000-file baseline snapshot from SQLite WAL
    let t_db_read = Instant::now();
    let baseline = db.to_tree_snapshot()?;
    let sqlite_read_ms = t_db_read.elapsed().as_millis();

    // 4. Apply disjoint local/remote modifies, renames & conflicts and run 3-way sync planner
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
        .filter(|e| e.kind == onedrive_rs_core::EntryKind::File)
        .count();
    let ok = file_entries_in_db == f.file_count
        && plan.actions.len() == expected_actions
        && total_ms <= f.max_total_ms;

    Ok(Scale10000Result {
        scan_ms,
        sqlite_write_ms,
        sqlite_read_ms,
        plan_ms,
        total_ms,
        actions: plan.actions.len(),
        ok,
    })
}

fn eval_scale_10000_disk_sqlite(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let f: Scale10000DiskSqliteFixture = serde_json::from_value(fixture)?;
    let r = run_scale_10000_disk_sqlite(&f)?;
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

// ---------------------------------------------------------------------------
// Runner & Bench
// ---------------------------------------------------------------------------

fn run_verify(strict: bool, live_oracle: bool) -> Result<(), Box<dyn std::error::Error>> {
    let manifest_path = PathBuf::from("parity/manifest.json");
    let manifest: Manifest = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;
    let mut results = Vec::new();
    let mut passed = 0usize;

    for c in &manifest.cases {
        let fixture_str = fs::read_to_string(PathBuf::from("parity").join(&c.fixture))?;
        let fixture: serde_json::Value = serde_json::from_str(&fixture_str)?;
        let t0 = Instant::now();
        let (ok, detail) = eval_fixture(fixture)?;
        let elapsed_us = t0.elapsed().as_micros();
        if ok {
            passed += 1;
        }
        results.push(CaseReport {
            id: c.id.clone(),
            category: c.category.clone(),
            description: c.description.clone(),
            passed: ok,
            elapsed_us,
            detail,
        });
    }

    let total = results.len();
    let pass_rate_pct = if total == 0 {
        100.0
    } else {
        (passed as f64) * 100.0 / (total as f64)
    };
    let report = ParityReport {
        repo: manifest.repo.clone(),
        upstream: manifest.upstream.clone(),
        passed,
        total,
        pass_rate_pct,
        live_oracle,
        cases: results,
    };

    fs::write(
        "parity/parity-report.json",
        serde_json::to_string_pretty(&report)?,
    )?;

    let mut md = format!(
        "# Parity Scoreboard — {}\n\nUpstream target: `{}`\n\n**Recorded Corpus Score:** `{}/{}` ({:.1}%)\n\n| Case | Category | Status | Time (us) | Detail |\n|---|---|---|---:|---|\n",
        report.repo, report.upstream, report.passed, report.total, report.pass_rate_pct
    );
    for c in &report.cases {
        let icon = if c.passed { "PASS" } else { "FAIL" };
        md.push_str(&format!(
            "| `{}` | `{}` | {icon} | {} | {} |\n",
            c.id,
            c.category,
            c.elapsed_us,
            c.detail.replace('|', "\\|")
        ));
    }
    fs::write("PARITY.md", md)?;
    println!(
        "Parity: {}/{} ({:.1}%)",
        report.passed, report.total, report.pass_rate_pct
    );

    if passed < total {
        for c in report.cases.iter().filter(|c| !c.passed) {
            eprintln!("FAIL [{}] ({}us): {}", c.id, c.elapsed_us, c.detail);
        }
    }

    if strict && passed != total {
        return Err(format!("parity gate failed: {}/{}", passed, total).into());
    }
    Ok(())
}

fn run_bench() -> Result<(), Box<dyn std::error::Error>> {
    // 1. QuickXorHash throughput on 32 MiB buffer
    let payload = vec![0x5Au8; 32 * 1024 * 1024];
    let t_qxh = Instant::now();
    let qxh = quickxorhash_base64(&payload);
    let qxh_secs = t_qxh.elapsed().as_secs_f64();
    let qxh_mb_s = (payload.len() as f64 / (1024.0 * 1024.0)) / qxh_secs.max(1e-9);
    println!(
        "QuickXorHash (32 MiB): {:.2} ms ({:.1} MiB/s) [digest={qxh}]",
        qxh_secs * 1000.0,
        qxh_mb_s
    );

    // 2. 5,000-file three-way sync tree plan benchmark (10 iterations)
    let scale_spec = Scale5000Fixture {
        file_count: 5000,
        local_modifies: 50,
        remote_modifies: 50,
        local_renames: 25,
        conflicts: 10,
        ignored_temp_files: 15,
        max_plan_ms: 5000,
    };
    let (base, local, remote) = build_scale_snapshots(&scale_spec);
    let cfg = SyncConfig::default();
    let t_plan = Instant::now();
    let mut last_actions = 0usize;
    for _ in 0..10 {
        let plan = plan_three_way_sync(&base, &local, &remote, &cfg);
        last_actions = plan.actions.len();
    }
    let avg_plan_ms = (t_plan.elapsed().as_secs_f64() * 1000.0) / 10.0;
    println!(
        "5,000-file three-way sync plan (avg of 10 runs): {:.2} ms (actions={last_actions})",
        avg_plan_ms
    );

    // 3. 10,000-file real-disk scan + SQLite WAL persistence + 3-way sync plan benchmark
    let scale10k = Scale10000DiskSqliteFixture {
        file_count: 10_000,
        dir_buckets: 100,
        local_modifies: 50,
        remote_modifies: 50,
        local_renames: 25,
        conflicts: 10,
        max_total_ms: 15_000,
    };
    let r10k = run_scale_10000_disk_sqlite(&scale10k)?;
    println!(
        "10,000-file real-disk + SQLite WAL sync: total={} ms (scan={} ms, sqlite_write={} ms, sqlite_read={} ms, plan={} ms, actions={})",
        r10k.total_ms, r10k.scan_ms, r10k.sqlite_write_ms, r10k.sqlite_read_ms, r10k.plan_ms, r10k.actions
    );

    // 3b. 20,000-file real-disk scan + SQLite WAL persistence + 3-way sync plan benchmark
    let scale20k = pass5_eval::Scale20000DiskSqliteFixture {
        file_count: 20_000,
        dir_buckets: 100,
        local_modifies: 100,
        remote_modifies: 100,
        local_renames: 50,
        conflicts: 20,
        max_total_ms: 30_000,
    };
    let r20k = pass5_eval::run_scale_20000_disk_sqlite(&scale20k)?;
    println!(
        "20,000-file real-disk + SQLite WAL sync: total={} ms (scan={} ms, sqlite_write={} ms, sqlite_read={} ms, plan={} ms, actions={})",
        r20k.total_ms, r20k.scan_ms, r20k.sqlite_write_ms, r20k.sqlite_read_ms, r20k.plan_ms, r20k.actions
    );

    // 3c. 50,000-file three-way sync planning + mass-delete circuit breaker benchmark
    let scale50k = pass7_eval::Scale50000Fixture {
        file_count: 50_000,
        local_modifies: 250,
        remote_modifies: 250,
        local_renames: 100,
        conflicts: 50,
        mass_delete_probe_count: 15_000,
        max_plan_ms: 15_000,
    };
    let r50k = pass7_eval::run_scale_50000_plan_and_guard(&scale50k);
    println!(
        "50,000-file three-way sync plan + mass-delete guard: plan={} ms, guard={} ms (build={} ms, actions={}, breaker_tripped={})",
        r50k.plan_ms, r50k.guard_ms, r50k.build_ms, r50k.actions, r50k.mass_delete_tripped
    );

    // 3d. 100,000-file three-way sync planning + mass-delete circuit breaker benchmark
    let scale100k = pass8_eval::Scale100000Fixture {
        file_count: 100_000,
        local_modifies: 500,
        remote_modifies: 500,
        local_renames: 200,
        conflicts: 100,
        mass_delete_probe_count: 30_000,
        max_plan_ms: 30_000,
    };
    let r100k = pass8_eval::run_scale_100000_plan_and_guard(&scale100k);
    println!(
        "100,000-file three-way sync plan + mass-delete guard: plan={} ms, guard={} ms (build={} ms, actions={}, breaker_tripped={})",
        r100k.plan_ms, r100k.guard_ms, r100k.build_ms, r100k.actions, r100k.mass_delete_tripped
    );

    // 3e. FastCDC 10 MiB chunking throughput & 4 KiB prepend delta dedup ratio
    let cdc_spec = pass8_eval::FastCdcPrependFixture {
        file_size_bytes: 10 * 1024 * 1024,
        prepend_bytes: 4 * 1024,
        min_reuse_pct: 95.0,
        seed: 0x2026_0008,
    };
    let r_cdc = pass8_eval::run_fastcdc_10mib_prepend_bench(&cdc_spec)?;
    println!(
        "FastCDC (10 MiB + 4 KiB prepend): chunk={:.2} ms ({:.1} MiB/s), dedup={}/{} chunks ({:.2}% chunks, {:.2}% bytes, lossless_qxh={})",
        r_cdc.chunk_ms,
        r_cdc.throughput_mib_s,
        r_cdc.dedup_chunks_v2,
        r_cdc.total_chunks_v2,
        r_cdc.chunk_reuse_pct,
        r_cdc.byte_reuse_pct,
        r_cdc.lossless_qxh_ok
    );

    // 4. Full parity corpus (3 iterations)
    let corpus_iters = 3usize;
    let t_corpus = Instant::now();
    for _ in 0..corpus_iters {
        run_verify(true, false)?;
    }
    let corpus_ms = t_corpus.elapsed().as_secs_f64() * 1000.0;
    println!(
        "{corpus_iters} full parity corpus iterations completed in {:.2} ms ({:.2} ms/iter)",
        corpus_ms,
        corpus_ms / corpus_iters as f64
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Verify {
            strict,
            live_oracle,
        } => run_verify(strict, live_oracle),
        Command::Bench => run_bench(),
    }
}
