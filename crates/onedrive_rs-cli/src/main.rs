#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use onedrive_rs_core::{
    load_ignore_rules, quickxorhash_file, redact_secrets, run_watch_loop,
    sync_local_with_mock_remote, validate_directory_tree, CredentialStore, DiskSyncClient,
    DiskSyncConfig, DriveTarget, IgnoreRules, SyncAction, SyncConfig, SyncList, SyncRunOptions,
    WatchConfig, WatchShutdownToken, DEFAULT_GRAPH_BASE_URL, DEFAULT_MAX_CONCURRENT_TRANSFERS,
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

        /// Optional path to a 0600 OAuth2 credential JSON file
        #[arg(long)]
        credentials: Option<PathBuf>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID (personal drive or SharePoint document library)
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id (/sites/{site-id}/drives/{drive-id})
        #[arg(long)]
        site_id: Option<String>,

        /// Materialize new remote files as Files On-Demand CloudOnly placeholders (0 bytes on disk until hydrated)
        #[arg(long)]
        files_on_demand: bool,

        /// Optional upload bandwidth limit in bytes/sec
        #[arg(long)]
        max_upload_bps: Option<u64>,

        /// Optional download bandwidth limit in bytes/sec
        #[arg(long)]
        max_download_bps: Option<u64>,

        /// Maximum concurrent transfer worker threads
        #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_TRANSFERS)]
        max_concurrent: usize,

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

    /// Hydrate a Files On-Demand placeholder file from Microsoft Graph with QuickXorHash verification
    Hydrate {
        /// Drive-relative path to hydrate (e.g. docs/report.pdf)
        path: String,

        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Microsoft Graph API base URL
        #[arg(long, default_value = DEFAULT_GRAPH_BASE_URL)]
        graph_url: String,

        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        token: Option<String>,

        /// Optional path to a 0600 OAuth2 credential JSON file
        #[arg(long)]
        credentials: Option<PathBuf>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id
        #[arg(long)]
        site_id: Option<String>,

        /// Optional download bandwidth limit in bytes/sec
        #[arg(long)]
        max_download_bps: Option<u64>,

        /// Output structured JSON result
        #[arg(long)]
        json: bool,
    },

    /// Dehydrate a specific clean file or run safe LRU dehydration down to --max-cache-bytes
    Dehydrate {
        /// Optional drive-relative path to dehydrate (omit when using --max-cache-bytes)
        path: Option<String>,

        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Maximum local cache footprint in bytes; evicts clean Hydrated files in LRU order
        /// while guaranteeing locally dirty/unsynced and AlwaysKeep pinned files are never evicted
        #[arg(long)]
        max_cache_bytes: Option<u64>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id
        #[arg(long)]
        site_id: Option<String>,

        /// Output structured JSON result
        #[arg(long)]
        json: bool,
    },

    /// Pin a tracked file as AlwaysKeep on this device (hydrating first if needed)
    Pin {
        /// Drive-relative path to pin
        path: String,

        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Microsoft Graph API base URL (used if the file must be hydrated first)
        #[arg(long, default_value = DEFAULT_GRAPH_BASE_URL)]
        graph_url: String,

        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        token: Option<String>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id
        #[arg(long)]
        site_id: Option<String>,

        /// Output structured JSON result
        #[arg(long)]
        json: bool,
    },

    /// Unpin an AlwaysKeep file back to Hydrated so it may be dehydrated in the future
    Unpin {
        /// Drive-relative path to unpin
        path: String,

        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id
        #[arg(long)]
        site_id: Option<String>,

        /// Output structured JSON result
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

        /// Optional path to a 0600 OAuth2 credential JSON file
        #[arg(long)]
        credentials: Option<PathBuf>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id
        #[arg(long)]
        site_id: Option<String>,

        /// Materialize new remote files as Files On-Demand CloudOnly placeholders
        #[arg(long)]
        files_on_demand: bool,

        /// Optional upload bandwidth limit in bytes/sec
        #[arg(long)]
        max_upload_bps: Option<u64>,

        /// Optional download bandwidth limit in bytes/sec
        #[arg(long)]
        max_download_bps: Option<u64>,

        /// Maximum concurrent transfer worker threads
        #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_TRANSFERS)]
        max_concurrent: usize,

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

#[derive(Debug, Serialize)]
struct PlaceholderActionOutput {
    action: String,
    path: String,
    drive_id: String,
    state: String,
}

fn build_drive_target(
    site_id: Option<String>,
    drive_id: Option<String>,
) -> Result<DriveTarget, Box<dyn std::error::Error>> {
    match (site_id, drive_id) {
        (Some(site), Some(drive)) => Ok(DriveTarget::SharePointDrive {
            site_id: site,
            drive_id: drive,
        }),
        (Some(_), None) => Err("--site-id requires --drive-id".into()),
        (None, Some(drive)) => Ok(DriveTarget::Drive { drive_id: drive }),
        (None, None) => Ok(DriveTarget::Me),
    }
}

fn apply_credentials(
    cfg: &mut DiskSyncConfig,
    token: Option<String>,
    credentials: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(cred_path) = credentials {
        let loaded = CredentialStore::load_token(&cred_path, true)?;
        cfg.graph_config.access_token = Some(loaded.access_token);
        cfg.graph_config.refresh_token = loaded.refresh_token;
    }
    if let Some(tok) = token {
        cfg.graph_config.access_token = Some(tok);
    }
    Ok(())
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
            credentials,
            db,
            drive_id,
            site_id,
            files_on_demand,
            max_upload_bps,
            max_download_bps,
            max_concurrent,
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
                cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
                cfg.graph_config.max_upload_bps = max_upload_bps;
                cfg.graph_config.max_download_bps = max_download_bps;
                cfg.graph_config.max_concurrent_transfers = max_concurrent;
                cfg.files_on_demand = files_on_demand;
                cfg.sync_config.sync_list = explicit_sync_list;
                apply_credentials(&mut cfg, token, credentials)?;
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
                        "[{mode}] drive='{}' local='{}' <-> graph | delta_pages={} actions={} applied={} chunks={} uploads_resumed={} downloads_resumed={} concurrent={} cloud_only={} resync_410={} evicted={} ignored={}",
                        report.drive_id,
                        report.root_dir,
                        report.delta_pages_fetched,
                        report.plan.actions.len(),
                        report.applied_actions,
                        report.chunks_uploaded,
                        report.uploads_resumed,
                        report.downloads_resumed,
                        report.concurrent_transfers,
                        report.cloud_only_placeholders_created,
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
        Some(Command::Hydrate {
            path,
            local,
            graph_url,
            token,
            credentials,
            db,
            drive_id,
            site_id,
            max_download_bps,
            json,
        }) => {
            let mut cfg = DiskSyncConfig::new(&local, "local", graph_url);
            cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
            cfg.graph_config.max_download_bps = max_download_bps;
            apply_credentials(&mut cfg, token, credentials)?;
            if let Some(db_path) = db {
                cfg.db_path = db_path;
            }
            let mut client = DiskSyncClient::open(cfg)?;
            let res = client.hydrate_file_resumable(&path, None)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "[HYDRATED] drive='{}' path='{}' bytes={} qxh={} resumed_offset={}",
                    client.drive_id(),
                    path,
                    res.bytes_written,
                    res.quickxorhash,
                    res.resumed_from_offset
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Dehydrate {
            path,
            local,
            max_cache_bytes,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            let mut cfg = DiskSyncConfig::new(&local, "local", DEFAULT_GRAPH_BASE_URL);
            cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
            if let Some(db_path) = db {
                cfg.db_path = db_path;
            }
            let mut client = DiskSyncClient::open(cfg)?;
            if let Some(budget) = max_cache_bytes {
                let report = client.dehydrate_lru(budget)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "[DEHYDRATE-LRU] drive='{}' budget={} before={} after={} freed={} evicted={} skipped_dirty={} skipped_pinned={}",
                        client.drive_id(),
                        report.max_cache_bytes,
                        report.bytes_before,
                        report.bytes_after,
                        report.bytes_freed,
                        report.evicted_paths.len(),
                        report.skipped_dirty_paths.len(),
                        report.skipped_pinned_paths.len()
                    );
                }
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(rel_path) = path {
                client.dehydrate_file(&rel_path)?;
                if json {
                    let out = PlaceholderActionOutput {
                        action: "dehydrate".into(),
                        path: rel_path,
                        drive_id: client.drive_id().to_string(),
                        state: "CloudOnly".into(),
                    };
                    println!("{}", serde_json::to_string_pretty(&out)?);
                } else {
                    println!(
                        "[DEHYDRATED] drive='{}' path='{}' state=CloudOnly",
                        client.drive_id(),
                        rel_path
                    );
                }
                return Ok(ExitCode::SUCCESS);
            }
            Err("either <PATH> or --max-cache-bytes <N> is required".into())
        }
        Some(Command::Pin {
            path,
            local,
            graph_url,
            token,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            let mut cfg = DiskSyncConfig::new(&local, "local", graph_url);
            cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
            cfg.graph_config.access_token = token;
            if let Some(db_path) = db {
                cfg.db_path = db_path;
            }
            let mut client = DiskSyncClient::open(cfg)?;
            client.pin_file(&path)?;
            if json {
                let out = PlaceholderActionOutput {
                    action: "pin".into(),
                    path,
                    drive_id: client.drive_id().to_string(),
                    state: "AlwaysKeep".into(),
                };
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "[PINNED] drive='{}' path='{}' state=AlwaysKeep",
                    client.drive_id(),
                    path
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Unpin {
            path,
            local,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            let mut cfg = DiskSyncConfig::new(&local, "local", DEFAULT_GRAPH_BASE_URL);
            cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
            if let Some(db_path) = db {
                cfg.db_path = db_path;
            }
            let mut client = DiskSyncClient::open(cfg)?;
            client.unpin_file(&path)?;
            if json {
                let out = PlaceholderActionOutput {
                    action: "unpin".into(),
                    path,
                    drive_id: client.drive_id().to_string(),
                    state: "Hydrated".into(),
                };
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "[UNPINNED] drive='{}' path='{}' state=Hydrated",
                    client.drive_id(),
                    path
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Watch {
            local,
            graph_url,
            token,
            credentials,
            db,
            drive_id,
            site_id,
            files_on_demand,
            max_upload_bps,
            max_download_bps,
            max_concurrent,
            sync_list,
            host,
            debounce_ms,
            poll_interval_ms,
            poll_fallback,
            max_cycles,
            json,
        }) => {
            let mut cfg = DiskSyncConfig::new(&local, host, graph_url);
            cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
            cfg.graph_config.max_upload_bps = max_upload_bps;
            cfg.graph_config.max_download_bps = max_download_bps;
            cfg.graph_config.max_concurrent_transfers = max_concurrent;
            cfg.files_on_demand = files_on_demand;
            apply_credentials(&mut cfg, token, credentials)?;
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
                "onedrive-rs v{} — subcommands: `hash`, `validate-tree`, `sync`, `hydrate`, `dehydrate`, `pin`, `unpin`, `watch` (use `--help` for details).",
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
            eprintln!("error: {}", redact_secrets(&err.to_string()));
            ExitCode::from(2)
        }
    }
}
