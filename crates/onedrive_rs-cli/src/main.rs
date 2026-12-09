#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use onedrive_rs_core::{
    load_ignore_rules, quickxorhash_file, run_watch_loop, sync_local_with_mock_remote,
    validate_directory_tree, DiskSyncClient, DiskSyncConfig, IgnoreRules, SyncAction, SyncConfig,
    SyncList, SyncRunOptions, WatchConfig, WatchShutdownToken,
};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "onedrive-rs",
    version,
    about = "Low-RAM native Rust OneDrive sync engine using Microsoft Graph delta queries and a verified sync state machine."
)]
struct Cli {
    /// Print target upstream compatibility info
    #[arg(long)]
    info: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compute the official Microsoft OneDrive Base64 QuickXorHash of a file
    Hash {
        /// Path to the file to hash
        file: PathBuf,

        /// Output JSON object with path and quickXorHash
        #[arg(long)]
        json: bool,
    },

    /// Validate a directory tree against Microsoft OneDrive filename, path, and case-collision rules
    ValidateTree {
        /// Directory tree root to validate
        dir: PathBuf,

        /// Output full validation report as JSON
        #[arg(long)]
        json: bool,
    },

    /// Run three-way sync between a local directory and either a Microsoft Graph HTTP endpoint or a mock remote directory
    Sync {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Mock remote directory (simulating OneDrive cloud store on local disk)
        #[arg(long, conflicts_with = "graph_url")]
        mock_remote: Option<PathBuf>,

        /// Microsoft Graph API base URL (e.g. https://graph.microsoft.com/v1.0 or local mock server)
        #[arg(long, conflicts_with = "mock_remote")]
        graph_url: Option<String>,

        /// Optional OAuth2 Bearer access token for Microsoft Graph HTTP requests
        #[arg(long)]
        token: Option<String>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional selective-sync `sync_list` file (defaults to `<local>/sync_list` if present)
        #[arg(long)]
        sync_list: Option<PathBuf>,

        /// Host label used for deterministic conflict copy filenames
        #[arg(long, default_value = "local")]
        host: String,

        /// Compute and display sync plan without mutating disk
        #[arg(long)]
        dry_run: bool,

        /// Output structured JSON report
        #[arg(long)]
        json: bool,
    },

    /// Continuously watch a local directory and sync bidirectionally with Microsoft Graph
    Watch {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Microsoft Graph API base URL (e.g. https://graph.microsoft.com/v1.0 or local mock server)
        #[arg(long)]
        graph_url: String,

        /// Optional OAuth2 Bearer access token for Microsoft Graph HTTP requests
        #[arg(long)]
        token: Option<String>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional selective-sync `sync_list` file (defaults to `<local>/sync_list` if present)
        #[arg(long)]
        sync_list: Option<PathBuf>,

        /// Host label used for deterministic conflict copy filenames
        #[arg(long, default_value = "local")]
        host: String,

        /// Debounce window in milliseconds for burst & atomic editor-save coalescing
        #[arg(long, default_value_t = 250)]
        debounce_ms: u64,

        /// Periodic Microsoft Graph delta polling interval in milliseconds
        #[arg(long, default_value_t = 2000)]
        poll_interval_ms: u64,

        /// Force deterministic polling watcher fallback instead of native OS notifications
        #[arg(long)]
        poll_fallback: bool,

        /// Optional maximum number of sync cycles before stopping cleanly
        #[arg(long)]
        max_cycles: Option<usize>,

        /// Output structured JSON watch summary upon clean shutdown
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct HashOutput {
    path: String,
    #[serde(rename = "quickXorHash")]
    quick_xor_hash: String,
}

fn run() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    if cli.info {
        println!(
            "onedrive-rs v{} targeting compatibility with Microsoft OneDrive Desktop Sync Client",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(ExitCode::SUCCESS);
    }

    match cli.command {
        Some(Command::Hash { file, json }) => {
            let hash = quickxorhash_file(&file)?;
            if json {
                let out = HashOutput {
                    path: file.display().to_string(),
                    quick_xor_hash: hash,
                };
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("{hash}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::ValidateTree { dir, json }) => {
            let rules = load_ignore_rules(&dir, &IgnoreRules::default())?;
            let report = validate_directory_tree(&dir, &rules)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.is_clean() {
                println!(
                    "OK: scanned {} paths in '{}' — 0 OneDrive policy violations, 0 case collisions.",
                    report.scanned_paths,
                    dir.display()
                );
            } else {
                println!(
                    "ISSUES FOUND in '{}' (scanned {} paths): {} path violation(s), {} case collision(s)",
                    dir.display(),
                    report.scanned_paths,
                    report.violations.len(),
                    report.case_collisions.len()
                );
                for v in &report.violations {
                    println!("  [VIOLATION] {}: {:?}", v.path, v.violation);
                }
                for c in &report.case_collisions {
                    println!(
                        "  [COLLISION] '{}' <= {:?}",
                        c.folded_path, c.colliding_paths
                    );
                }
            }
            if report.is_clean() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Some(Command::Sync {
            local,
            mock_remote,
            graph_url,
            token,
            db,
            sync_list,
            host,
            dry_run,
            json,
        }) => {
            let explicit_sync_list = match sync_list {
                Some(path) => SyncList::parse(&fs::read_to_string(&path)?),
                None => SyncList::default(),
            };

            if let Some(remote_dir) = mock_remote {
                let cfg = SyncConfig {
                    host_name: host,
                    sync_list: explicit_sync_list,
                    ..SyncConfig::default()
                };
                let report = sync_local_with_mock_remote(&local, &remote_dir, &cfg, dry_run)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    let mode = if dry_run { "DRY-RUN" } else { "SYNCED" };
                    println!(
                        "[{mode}] local='{}' <-> mock-remote='{}' | actions={} applied={} ignored={}",
                        report.local_root,
                        report.remote_root,
                        report.plan.actions.len(),
                        report.applied_actions,
                        report.plan.ignored.len()
                    );
                    for action in &report.plan.actions {
                        println!("  - {}", format_action(action));
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }

            if let Some(url) = graph_url {
                let mut cfg = DiskSyncConfig::new(&local, host, url);
                cfg.graph_config.access_token = token;
                cfg.sync_config.sync_list = explicit_sync_list;
                if let Some(db_path) = db {
                    cfg.db_path = db_path;
                }
                let mut client = DiskSyncClient::open(cfg)?;
                let report = client.sync_once_with_options(SyncRunOptions {
                    dry_run,
                    ..SyncRunOptions::default()
                })?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    let mode = if dry_run { "DRY-RUN" } else { "SYNCED" };
                    println!(
                        "[{mode}] local='{}' <-> graph | delta_pages={} actions={} applied={} chunks={} resumed={} resync_410={} evicted={} ignored={}",
                        report.root_dir,
                        report.delta_pages_fetched,
                        report.plan.actions.len(),
                        report.applied_actions,
                        report.chunks_uploaded,
                        report.uploads_resumed,
                        report.resync_410_recovered,
                        report.selective_sync_evicted,
                        report.plan.ignored.len()
                    );
                    for action in &report.plan.actions {
                        println!("  - {}", format_action(action));
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }

            Err("either --mock-remote <DIR> or --graph-url <URL> is required".into())
        }
        Some(Command::Watch {
            local,
            graph_url,
            token,
            db,
            sync_list,
            host,
            debounce_ms,
            poll_interval_ms,
            poll_fallback,
            max_cycles,
            json,
        }) => {
            let mut cfg = DiskSyncConfig::new(&local, host, graph_url);
            cfg.graph_config.access_token = token;
            if let Some(db_path) = db {
                cfg.db_path = db_path;
            }
            if let Some(sl_path) = sync_list {
                cfg.sync_config.sync_list = SyncList::parse(&fs::read_to_string(&sl_path)?);
            }
            let mut client = DiskSyncClient::open(cfg)?;
            let watch_cfg = WatchConfig {
                debounce_ms,
                poll_interval_ms,
                use_poll_fallback: poll_fallback,
                initial_sync: true,
                max_cycles,
            };
            let shutdown = WatchShutdownToken::new();
            let stats = run_watch_loop(&mut client, watch_cfg, shutdown)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                println!(
                    "[WATCH-STOPPED] cycles={} fs_events={} coalesced_batches={} uploads={} downloads={} resyncs_410={} poll_fallback={}",
                    stats.sync_cycles,
                    stats.fs_events_received,
                    stats.coalesced_batches,
                    stats.uploads_triggered,
                    stats.downloads_triggered,
                    stats.resyncs_410,
                    stats.used_poll_fallback
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        None => {
            println!(
                "onedrive-rs v{} — subcommands: `hash`, `validate-tree`, `sync`, `watch` (use `--help` for details).",
                env!("CARGO_PKG_VERSION")
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn format_action(action: &SyncAction) -> String {
    match action {
        SyncAction::CreateLocalDir { path } => format!("create-local-dir {path}"),
        SyncAction::CreateRemoteDir { path } => format!("create-remote-dir {path}"),
        SyncAction::Upload { path, size, .. } => format!("upload {path} ({size} bytes)"),
        SyncAction::Download { path, size, .. } => format!("download {path} ({size} bytes)"),
        SyncAction::RenameLocal {
            from,
            to,
            case_only,
        } => {
            let tag = if *case_only { " [case-only]" } else { "" };
            format!("rename-local {from} -> {to}{tag}")
        }
        SyncAction::RenameRemote {
            from,
            to,
            case_only,
            ..
        } => {
            let tag = if *case_only { " [case-only]" } else { "" };
            format!("rename-remote {from} -> {to}{tag}")
        }
        SyncAction::MoveLocal { from, to } => format!("move-local {from} -> {to}"),
        SyncAction::MoveRemote { from, to, .. } => format!("move-remote {from} -> {to}"),
        SyncAction::DeleteLocal { path, .. } => format!("delete-local {path}"),
        SyncAction::DeleteRemote { path, .. } => format!("delete-remote {path}"),
        SyncAction::ResolveEditEditConflict {
            path,
            conflict_copy_path,
            ..
        } => format!("conflict-edit-edit {path} (local preserved as {conflict_copy_path})"),
        SyncAction::ResolveEditDeleteConflict {
            path,
            surviving_side,
            ..
        } => format!("conflict-edit-delete {path} (preserved {surviving_side:?} edit)"),
        SyncAction::RejectInvalidPath { path, reason } => {
            format!("reject-invalid-path {path}: {reason}")
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}
