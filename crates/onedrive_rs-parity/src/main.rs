#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use onedrive_rs_core::{
    plan_sync, plan_three_way_sync, quickxorhash_base64, quickxorhash_hex, validate_paths,
    DeltaAccumulator, DeltaPage, DeltaPageStatus, MockClient, MockGraphServer, QuickXorHash,
    SyncAction, SyncConfig, SyncEntry, SyncState, TreeSnapshot, UploadSessionState,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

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
        .unwrap_or("legacy_sync");

    match kind {
        "legacy_sync" => eval_legacy_sync(fixture),
        "quickxorhash" => eval_quickxorhash(fixture),
        "path_validation" => eval_path_validation(fixture),
        "three_way_sync" => eval_three_way_sync(fixture),
        "delta_pagination" => eval_delta_pagination(fixture),
        "chunked_upload_resume" => eval_chunked_upload_resume(fixture),
        "multi_client_crash_sim" => eval_multi_client_crash_sim(fixture),
        "scale_5000_tree" => eval_scale_5000_tree(fixture),
        other => Err(format!("unknown parity fixture kind '{other}'").into()),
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

    // 3. Full parity corpus (10 iterations)
    let t_corpus = Instant::now();
    for _ in 0..10 {
        run_verify(true, false)?;
    }
    println!(
        "10 full parity corpus iterations completed in {:.2} ms ({:.2} ms/iter)",
        t_corpus.elapsed().as_secs_f64() * 1000.0,
        (t_corpus.elapsed().as_secs_f64() * 1000.0) / 10.0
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
