#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use onedrive_rs_core::{
    collect_all_accounts_status, collect_status_report, current_time_ns, export_compliance_audit,
    load_chunked_manifest, load_ignore_rules, parse_since_timestamp_ns, query_compliance_audit,
    quickxorhash_file, reconstruct_to_file, redact_secrets, render_combined_prometheus, run_doctor,
    run_watch_loop, store_chunked_file, sync_local_with_mock_remote, three_way_semantic_merge,
    validate_directory_tree, verify_audit_chain_with_expected_head, AccountsConfig,
    AuditExportFormat, AuditQueryFilter, BandwidthSchedule, ConflictResolutionStrategy,
    ContentAddressedStore, CredentialStore, DiskSyncClient, DiskSyncConfig, DriveTarget,
    FastCdcConfig, HttpGraphClient, HttpGraphConfig, IgnoreRules, LanPeerClient, LanPeerEndpoint,
    LanPeerServer, LanPeerServerConfig, LanWorkspaceKey, MassDeletePolicy, MetricsHttpServer,
    MigrationOptions, MultiAccountOrchestrator, PersonalVaultOverlay, ScheduledBandwidthThrottler,
    ScrubOptions, SemanticMergeFormat, SemanticMergeOptions, SemanticMergeOutcome,
    SharePointLibraryBinding, SharePointOrgBinder, SyncAction, SyncAllOptions, SyncConfig, SyncDb,
    SyncList, SyncRunOptions, SyncStorageMode, ThrottleConfig, VaultInitOptions, VaultKey,
    VaultKeyRing, WatchConfig, WatchShutdownToken, DEFAULT_CDC_AVG_SIZE, DEFAULT_CDC_MAX_SIZE,
    DEFAULT_CDC_MIN_SIZE, DEFAULT_CDC_NORMALIZATION_LEVEL, DEFAULT_CRYPT_CHUNK_SIZE,
    DEFAULT_CRYPT_KDF_ITERATIONS, DEFAULT_CRYPT_VAULT_ID, DEFAULT_DRIVE_ID, DEFAULT_GRAPH_BASE_URL,
    DEFAULT_LAN_SYNC_PORT, DEFAULT_LAN_WORKSPACE_ID, DEFAULT_MASS_DELETE_MIN_FILES,
    DEFAULT_MAX_CONCURRENT_TRANSFERS, DEFAULT_PERSONAL_VAULT_AUTO_LOCK_SECS,
    DEFAULT_THROTTLE_BURST_MS, STATE_DB_FILENAME, VAULT_SESSION_KEY_FILENAME,
};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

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

        /// Optional quiet-hours bandwidth schedule (e.g. `mon-fri@09:00-18:00=512K/2M;default=unlimited`)
        #[arg(long)]
        bandwidth_schedule: Option<String>,

        /// Maximum concurrent transfer worker threads
        #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_TRANSFERS)]
        max_concurrent: usize,

        /// Mass-delete safety circuit breaker threshold percentage (0-100); halts sync if planned deletes exceed this %
        #[arg(long)]
        max_delete_percent: Option<u8>,

        /// Minimum tracked baseline file count required before --max-delete-percent trips
        #[arg(long, default_value_t = DEFAULT_MASS_DELETE_MIN_FILES)]
        mass_delete_min_files: usize,

        /// Explicitly override a tripped mass-delete circuit breaker after reviewing the planned deletions
        #[arg(long)]
        allow_mass_delete: bool,

        /// Optional selective-sync `sync_list` file (defaults to `<local>/sync_list` if present)
        #[arg(long)]
        sync_list: Option<PathBuf>,

        /// Optional client-side zero-knowledge AES-256-GCM vault key (`hex:<64hex>`, `file:<path>`, or passphrase)
        #[arg(long)]
        vault_key: Option<String>,

        /// Optional subfolder prefix to encrypt when `--vault-key` is supplied (default: encrypt entire root)
        #[arg(long)]
        vault_folder: Option<String>,

        /// Optional shared Content-Addressed Block Deduplication Store directory
        #[arg(long)]
        cas_dir: Option<PathBuf>,

        /// Enable 3-way semantic auto-merging for non-overlapping JSON/CSV/Markdown edits
        #[arg(long)]
        semantic_merge: bool,

        /// Detect Office/LibreOffice lock files (`~$*.docx`, `.~lock.*#`, `*.tmp`) and defer paired documents
        #[arg(long)]
        defer_office_locks: bool,

        /// Optional authenticated user ID / email for SharePoint Check-Out ownership checks
        #[arg(long)]
        current_user: Option<String>,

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

        /// Optional client-side vault key for decrypting encrypted vault files during hydration
        #[arg(long)]
        vault_key: Option<String>,

        /// Optional vault subfolder prefix paired with `--vault-key`
        #[arg(long)]
        vault_folder: Option<String>,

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

        /// Optional quiet-hours bandwidth schedule (e.g. `mon-fri@09:00-18:00=512K/2M;default=unlimited`)
        #[arg(long)]
        bandwidth_schedule: Option<String>,

        /// Mass-delete safety circuit breaker threshold percentage (0-100)
        #[arg(long)]
        max_delete_percent: Option<u8>,

        /// Minimum tracked baseline file count required before --max-delete-percent trips
        #[arg(long, default_value_t = DEFAULT_MASS_DELETE_MIN_FILES)]
        mass_delete_min_files: usize,

        /// Maximum concurrent transfer worker threads
        #[arg(long, default_value_t = DEFAULT_MAX_CONCURRENT_TRANSFERS)]
        max_concurrent: usize,

        /// Optional selective-sync `sync_list` file (defaults to `<local>/sync_list` if present)
        #[arg(long)]
        sync_list: Option<PathBuf>,

        /// Optional client-side zero-knowledge AES-256-GCM vault key
        #[arg(long)]
        vault_key: Option<String>,

        /// Optional subfolder prefix to encrypt when `--vault-key` is supplied
        #[arg(long)]
        vault_folder: Option<String>,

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

    /// List active unresolved sync conflicts recorded in the SQLite WAL database
    Conflicts {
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

        /// Output active conflicts as JSON
        #[arg(long)]
        json: bool,
    },

    /// Explicitly resolve an active sync conflict (`keep-local`, `keep-remote`, or `keep-both`)
    Resolve {
        /// Drive-relative path of the conflicted file (original path or conflict copy path)
        path: String,

        /// Resolution strategy: `keep-local`, `keep-remote`, or `keep-both`
        #[arg(long)]
        strategy: String,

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

        /// Optional client-side vault key when resolving conflicts inside an encrypted vault
        #[arg(long)]
        vault_key: Option<String>,

        /// Optional vault subfolder prefix paired with `--vault-key`
        #[arg(long)]
        vault_folder: Option<String>,

        /// Output structured JSON resolution report
        #[arg(long)]
        json: bool,
    },

    /// Show per-drive sync status (or unified multi-account status with `--all --config accounts.toml`)
    Status {
        /// Local sync root directory (required unless `--all` is passed)
        #[arg(long)]
        local: Option<PathBuf>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Report unified status across all isolated accounts in `--config <accounts.toml>`
        #[arg(long)]
        all: bool,

        /// Path to multi-account TOML configuration file (`accounts.toml`, used with `--all`)
        #[arg(long)]
        config: Option<PathBuf>,

        /// Output structured JSON status report
        #[arg(long)]
        json: bool,
    },

    /// Concurrently sync multiple isolated Personal + Business/SharePoint accounts from `accounts.toml`
    SyncAll {
        /// Path to multi-account TOML configuration file (`accounts.toml`)
        #[arg(long)]
        config: PathBuf,

        /// Optional account name filter (repeatable: `--account personal --account work`)
        #[arg(long = "account")]
        accounts: Vec<String>,

        /// Optional override for maximum concurrent accounts synced in parallel
        #[arg(long)]
        max_concurrent_accounts: Option<usize>,

        /// Compute and display sync plans for every account without mutating disk or remote
        #[arg(long)]
        dry_run: bool,

        /// Explicitly override any tripped mass-delete circuit breakers across accounts
        #[arg(long)]
        allow_mass_delete: bool,

        /// Output structured JSON multi-account sync report
        #[arg(long)]
        json: bool,
    },

    /// Chunk and deduplicate a file into the local Content-Addressed Store using FastCDC rolling-hash CDC
    CdcStore {
        /// Source file on disk to chunk and deduplicate
        file: PathBuf,

        /// Logical path key recorded inside the CAS manifest index
        #[arg(long)]
        logical_path: Option<String>,

        /// Path to the CAS store root directory
        #[arg(long)]
        cas_dir: PathBuf,

        /// Optional shared SQLite WAL database path (defaults to `<cas_dir>/.cas-index.db`)
        #[arg(long)]
        db: Option<PathBuf>,

        /// Drive namespace identifier inside the CAS index
        #[arg(long, default_value = DEFAULT_DRIVE_ID)]
        drive_id: String,

        /// Minimum FastCDC chunk size in bytes
        #[arg(long, default_value_t = DEFAULT_CDC_MIN_SIZE)]
        min_size: usize,

        /// Target average FastCDC chunk size in bytes
        #[arg(long, default_value_t = DEFAULT_CDC_AVG_SIZE)]
        avg_size: usize,

        /// Maximum FastCDC chunk size in bytes
        #[arg(long, default_value_t = DEFAULT_CDC_MAX_SIZE)]
        max_size: usize,

        /// Output structured JSON deduplication report
        #[arg(long)]
        json: bool,
    },

    /// Losslessly reconstruct a FastCDC-deduplicated file from the CAS store with QuickXorHash + SHA-256 verification
    CdcReconstruct {
        /// Logical path key stored in the CAS manifest index
        logical_path: String,

        /// Output destination path on disk
        #[arg(long)]
        output: PathBuf,

        /// Path to the CAS store root directory
        #[arg(long)]
        cas_dir: PathBuf,

        /// Optional shared SQLite WAL database path (defaults to `<cas_dir>/.cas-index.db`)
        #[arg(long)]
        db: Option<PathBuf>,

        /// Drive namespace identifier inside the CAS index
        #[arg(long, default_value = DEFAULT_DRIVE_ID)]
        drive_id: String,

        /// Output structured JSON reconstruction summary
        #[arg(long)]
        json: bool,
    },

    /// Run SQLite integrity_check, orphan `.part`/temp cleanup, and broken symlink/policy diagnostics
    Doctor {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Inspect only without deleting orphan `.part`/temp files or stale pending rows
        #[arg(long)]
        dry_run: bool,

        /// Output structured JSON doctor report
        #[arg(long)]
        json: bool,
    },

    /// Output Prometheus 0.0.4 text metrics (or serve live HTTP `/metrics` & `/healthz` with `--listen`)
    Metrics {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional Content-Addressed Store directory for live CAS deduplication ratio reporting
        #[arg(long)]
        cas_dir: Option<PathBuf>,

        /// Optional TCP bind address to serve live HTTP `/metrics` & `/healthz` (e.g. `127.0.0.1:9108`)
        #[arg(long)]
        listen: Option<String>,
    },

    /// Inspect Content-Addressed Block Deduplication Store space-savings statistics
    CasStats {
        /// Path to the CAS store root directory
        #[arg(long)]
        cas_dir: PathBuf,

        /// Optional shared SQLite WAL database path (defaults to `<cas_dir>/.cas-index.db`)
        #[arg(long)]
        db: Option<PathBuf>,

        /// Output structured JSON statistics
        #[arg(long)]
        json: bool,
    },

    /// Run reference-counted garbage collection on a Content-Addressed Block Deduplication Store
    CasGc {
        /// Path to the CAS store root directory
        #[arg(long)]
        cas_dir: PathBuf,

        /// Optional shared SQLite WAL database path (defaults to `<cas_dir>/.cas-index.db`)
        #[arg(long)]
        db: Option<PathBuf>,

        /// Output structured JSON GC report
        #[arg(long)]
        json: bool,
    },

    /// Discover `/me/drive/sharedWithMe` items with read-only vs read-write permissions
    Shared {
        /// Microsoft Graph API base URL
        #[arg(long, default_value = DEFAULT_GRAPH_BASE_URL)]
        graph_url: String,

        /// Optional OAuth2 Bearer access token
        #[arg(long)]
        token: Option<String>,

        /// Optional path to a 0600 OAuth2 credential JSON file
        #[arg(long)]
        credentials: Option<PathBuf>,

        /// Output structured JSON list of shared items
        #[arg(long)]
        json: bool,
    },

    /// List active `HTTP 423 Locked` Office co-authoring deferred items tracked in SQLite WAL
    Locked {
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

        /// Output structured JSON list of deferred locked items
        #[arg(long)]
        json: bool,
    },

    /// Inspect and restore deleted items from the OneDrive Recycle Bin
    Trash {
        #[command(subcommand)]
        action: TrashCommand,
    },

    /// Inspect, download, and point-in-time restore OneDrive file version history
    Versions {
        #[command(subcommand)]
        action: VersionsCommand,
    },

    /// End-to-end QuickXorHash + SHA-256 integrity scrubber detecting bit-rot or truncated files
    Scrub {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Microsoft Graph API base URL (required for --verify-remote or --repair)
        #[arg(long, default_value = DEFAULT_GRAPH_BASE_URL)]
        graph_url: String,

        /// Verify every hydrated file against live remote Microsoft Graph metadata
        #[arg(long)]
        verify_remote: bool,

        /// Immediately re-download and repair any corrupted/truncated/missing hydrated files
        #[arg(long)]
        repair: bool,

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

        /// Optional client-side vault key for encrypted vault files
        #[arg(long)]
        vault_key: Option<String>,

        /// Optional vault subfolder prefix paired with `--vault-key`
        #[arg(long)]
        vault_folder: Option<String>,

        /// Optional shared Content-Addressed Block Deduplication Store directory
        #[arg(long)]
        cas_dir: Option<PathBuf>,

        /// Output structured JSON scrub report
        #[arg(long)]
        json: bool,
    },

    /// Transactionally migrate a local OneDrive sync root between full Mirror and FastCDC CAS-backed Files On-Demand
    MigrateMode {
        /// Target storage mode: `on-demand` or `mirror`
        #[arg(long)]
        to: String,

        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Optional Content-Addressed Store directory (defaults to `<local>/.onedrive-rs-cas`)
        #[arg(long)]
        cas_dir: Option<PathBuf>,

        /// File or folder path to keep always-available (`AlwaysKeep`) during `--to on-demand` (repeatable)
        #[arg(long = "pin")]
        pin_paths: Vec<String>,

        /// Optional maximum local hydrated cache budget in MiB for LRU eviction during `--to on-demand`
        #[arg(long)]
        max_cache_mb: Option<u64>,

        /// Optional exact maximum local hydrated cache budget in bytes (overrides `--max-cache-mb`)
        #[arg(long)]
        max_cache_bytes: Option<u64>,

        /// Microsoft Graph API base URL (used as fallback when hydrating uncached placeholders to mirror)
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

        /// Output structured JSON migration report
        #[arg(long)]
        json: bool,
    },

    /// Perform a 3-way semantic conflict auto-merge on JSON, RFC 4180 CSV, or Markdown/text files
    SemanticMerge {
        /// Path to the common-ancestor base file
        #[arg(long)]
        base: PathBuf,

        /// Path to the locally modified file
        #[arg(long)]
        local: PathBuf,

        /// Path to the remotely modified file
        #[arg(long)]
        remote: PathBuf,

        /// Optional output file path to write the merged bytes when cleanly auto-merged
        #[arg(long)]
        output: Option<PathBuf>,

        /// Optional logical relative path used to infer format (defaults to `--local` filename)
        #[arg(long)]
        path: Option<String>,

        /// Optional explicit format override (`json`, `csv`, `markdown`, `plain_text`)
        #[arg(long)]
        format: Option<String>,

        /// Optional CSV primary-key header column name (defaults to first column)
        #[arg(long)]
        csv_key: Option<String>,

        /// Output structured JSON merge report
        #[arg(long)]
        json: bool,
    },

    /// Bind a SharePoint document library (`siteId`/`driveId`) under an organization in SQLite WAL v7
    SharepointBind {
        /// Organization identifier (e.g. `contoso`)
        #[arg(long)]
        org: String,

        /// SharePoint site ID
        #[arg(long)]
        site_id: String,

        /// SharePoint document library drive ID
        #[arg(long)]
        drive_id: String,

        /// Local sync root directory for this library
        #[arg(long)]
        local: PathBuf,

        /// Human-readable display name for this library
        #[arg(long, default_value = "Documents")]
        name: String,

        /// Optional authenticated user ID / email for SharePoint Check-Out ownership checks
        #[arg(long)]
        user: Option<String>,

        /// Path to the persistent SQLite WAL sync database
        #[arg(long)]
        db: PathBuf,

        /// Output structured JSON binding record
        #[arg(long)]
        json: bool,
    },

    /// Inspect bound SharePoint libraries, active Check-Out locks, and Retention/Hold Labels
    SharepointGovernance {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Target drive ID (defaults to `me`)
        #[arg(long, default_value = DEFAULT_DRIVE_ID)]
        drive_id: String,

        /// Output structured JSON governance snapshot
        #[arg(long)]
        json: bool,
    },

    /// Initialize a zero-knowledge client-side encrypted folder overlay & Personal Vault
    VaultInit {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Designated OneDrive folder(s) to encrypt transparently (repeatable; defaults to `Personal Vault`)
        #[arg(long = "folder")]
        folders: Vec<String>,

        /// Vault passphrase (prefer `--passphrase-file` or `ONEDRIVE_VAULT_PASSPHRASE` in production)
        #[arg(long)]
        passphrase: Option<String>,

        /// Path to a `0600` file containing the vault passphrase
        #[arg(long)]
        passphrase_file: Option<PathBuf>,

        /// Personal Vault inactivity auto-lock timeout in seconds (default: 1200 = 20 min)
        #[arg(long, default_value_t = DEFAULT_PERSONAL_VAULT_AUTO_LOCK_SECS)]
        auto_lock_secs: u64,

        /// Encrypted stream chunk size in bytes (default: 65536)
        #[arg(long, default_value_t = DEFAULT_CRYPT_CHUNK_SIZE)]
        chunk_size: u32,

        /// Disable FastCDC keyed-convergent dedup mode and use randomized fixed chunks instead
        #[arg(long)]
        no_dedup: bool,

        /// PBKDF2-HMAC-SHA256 derivation iterations
        #[arg(long, default_value_t = DEFAULT_CRYPT_KDF_ITERATIONS)]
        kdf_iterations: u32,

        /// Initialize the Personal Vault in the locked state
        #[arg(long)]
        locked: bool,

        /// Logical vault identifier (default: `personal-vault`)
        #[arg(long, default_value = DEFAULT_CRYPT_VAULT_ID)]
        vault_id: String,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id
        #[arg(long)]
        site_id: Option<String>,

        /// Output structured JSON vault status
        #[arg(long)]
        json: bool,
    },

    /// Immediately lock the Personal Vault and wipe its ephemeral session key
    VaultLock {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Optional audit reason recorded on lock (default: `manual_lock`)
        #[arg(long, default_value = "manual_lock")]
        reason: String,

        /// Optional logical vault identifier
        #[arg(long)]
        vault_id: Option<String>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id
        #[arg(long)]
        site_id: Option<String>,

        /// Output structured JSON vault status
        #[arg(long)]
        json: bool,
    },

    /// Unlock the Personal Vault using its passphrase (strictly rejects wrong passphrases)
    VaultUnlock {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Vault passphrase (or use `--passphrase-file` / `ONEDRIVE_VAULT_PASSPHRASE`)
        #[arg(long)]
        passphrase: Option<String>,

        /// Path to a `0600` file containing the vault passphrase
        #[arg(long)]
        passphrase_file: Option<PathBuf>,

        /// Optional logical vault identifier
        #[arg(long)]
        vault_id: Option<String>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id
        #[arg(long)]
        site_id: Option<String>,

        /// Output structured JSON vault status
        #[arg(long)]
        json: bool,
    },

    /// Verify encrypted Personal Vault manifest, deterministic filenames, QuickXorHash & ODC1 AEAD tags
    VaultVerify {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Optional Content-Addressed Store directory holding encrypted ciphertext blobs
        #[arg(long)]
        cas_dir: Option<PathBuf>,

        /// Optional logical vault identifier
        #[arg(long)]
        vault_id: Option<String>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id
        #[arg(long)]
        site_id: Option<String>,

        /// Output structured JSON verification report
        #[arg(long)]
        json: bool,
    },

    /// Persistently pause synchronization across daemon restarts (indefinitely or for `--duration-secs`)
    Pause {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Optional human-readable pause reason (e.g. `metered_network`, `meeting`)
        #[arg(long)]
        reason: Option<String>,

        /// Optional timed pause duration in seconds before automatic resume
        #[arg(long)]
        duration_secs: Option<u64>,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id
        #[arg(long)]
        site_id: Option<String>,

        /// Output structured JSON pause status
        #[arg(long)]
        json: bool,
    },

    /// Persistently resume a paused synchronization drive
    Resume {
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

        /// Output structured JSON pause status
        #[arg(long)]
        json: bool,
    },

    /// Configure or inspect the persistent scheduled token-bucket bandwidth throttler
    Throttle {
        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Optional daytime/off-peak schedule (e.g. `mon-fri@09:00-18:00=256K/1M;default=unlimited`)
        #[arg(long)]
        schedule: Option<String>,

        /// Optional default upload rate limit in bytes/sec (0 = unlimited)
        #[arg(long)]
        max_upload_bps: Option<u64>,

        /// Optional default download rate limit in bytes/sec (0 = unlimited)
        #[arg(long)]
        max_download_bps: Option<u64>,

        /// Token-bucket burst capacity in milliseconds of steady-state rate
        #[arg(long, default_value_t = DEFAULT_THROTTLE_BURST_MS)]
        burst_ms: u64,

        /// Optional custom path for the persistent SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional target drive ID
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional SharePoint site ID paired with --drive-id
        #[arg(long)]
        site_id: Option<String>,

        /// Output structured JSON throttler snapshot
        #[arg(long)]
        json: bool,
    },

    /// Serve FastCDC CAS blocks over authenticated LAN TCP (ODLP1 HMAC-SHA256 challenge-response)
    LanServe {
        /// Local TCP listen address (`ip:port`, use `127.0.0.1:0` for ephemeral port)
        #[arg(long, default_value_t = format!("127.0.0.1:{DEFAULT_LAN_SYNC_PORT}"))]
        listen: String,

        /// Content-Addressed Store directory holding FastCDC chunks & manifests
        #[arg(long)]
        cas_dir: Option<PathBuf>,

        /// Optional local sync root directory (resolves default CAS & SQLite WAL DB)
        #[arg(long)]
        local: Option<PathBuf>,

        /// Optional explicit SQLite WAL sync database path
        #[arg(long)]
        db: Option<PathBuf>,

        /// Workspace identifier bound into mutual HMAC-SHA256 peer authentication
        #[arg(long, default_value = DEFAULT_LAN_WORKSPACE_ID)]
        workspace_id: String,

        /// Pre-shared workspace key (`hex:<64hex>`, `file:<path>`, or passphrase; or `ONEDRIVE_LAN_PSK`)
        #[arg(long)]
        psk: Option<String>,

        /// Path to a `0600` file containing the workspace PSK
        #[arg(long)]
        psk_file: Option<PathBuf>,

        /// Logical peer identifier announced during mutual auth handshake
        #[arg(long, default_value = "lan-peer-server")]
        peer_id: String,

        /// Optional connection cap (exit cleanly after serving N peer connections)
        #[arg(long)]
        max_requests: Option<usize>,

        /// Optional file path where the bound `ip:port` is atomically written once listening
        #[arg(long)]
        port_file: Option<PathBuf>,

        /// Output structured JSON server report
        #[arg(long)]
        json: bool,
    },

    /// Pull missing FastCDC delta blocks from an authenticated LAN peer (100% WAN offload)
    LanPull {
        /// Remote LAN peer TCP address (`ip:port`)
        #[arg(long)]
        peer: String,

        /// Drive-relative logical path of the FastCDC file manifest to pull
        #[arg(long)]
        logical_path: Option<String>,

        /// List available FastCDC manifests advertised by the authenticated LAN peer
        #[arg(long)]
        list: bool,

        /// Target drive ID (default: `me`)
        #[arg(long, default_value = DEFAULT_DRIVE_ID)]
        drive_id: String,

        /// Local Content-Addressed Store directory for delta reuse & verified chunk storage
        #[arg(long)]
        cas_dir: Option<PathBuf>,

        /// Optional local sync root directory (resolves default CAS & compliance audit SQLite DB)
        #[arg(long)]
        local: Option<PathBuf>,

        /// Optional SQLite WAL database path for CAS index and compliance `lan_peer_pull` logging
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional destination file path to reconstruct & QuickXorHash-verify the pulled file
        #[arg(long)]
        output: Option<PathBuf>,

        /// Optional expected full-file Microsoft OneDrive QuickXorHash to assert against
        #[arg(long)]
        expected_quickxorhash: Option<String>,

        /// Workspace identifier bound into mutual HMAC-SHA256 peer authentication
        #[arg(long, default_value = DEFAULT_LAN_WORKSPACE_ID)]
        workspace_id: String,

        /// Pre-shared workspace key (`hex:<64hex>`, `file:<path>`, or passphrase; or `ONEDRIVE_LAN_PSK`)
        #[arg(long)]
        psk: Option<String>,

        /// Path to a `0600` file containing the workspace PSK
        #[arg(long)]
        psk_file: Option<PathBuf>,

        /// Logical client peer identifier
        #[arg(long, default_value = "lan-peer-client")]
        peer_id: String,

        /// Optional actor recorded in the hash-chained compliance audit journal
        #[arg(long)]
        actor: Option<String>,

        /// Output structured JSON pull report
        #[arg(long)]
        json: bool,
    },

    /// Query and export the tamper-evident SHA-256 hash-chained compliance audit log
    AuditLog {
        /// Local sync root directory (defaults DB to `<local>/.onedrive-rs-state.db`)
        #[arg(long)]
        local: Option<PathBuf>,

        /// Explicit path to the SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Filter entries at or after this timestamp (RFC 3339, Unix epoch, or relative e.g. `24h`, `7d`)
        #[arg(long)]
        since: Option<String>,

        /// Filter entries at or before this timestamp (RFC 3339, Unix epoch, or relative)
        #[arg(long)]
        until: Option<String>,

        /// Filter by compliance action (repeatable or comma-separated: upload, download, delete, semantic_merge, conflict_copy, office_lock_deferred, sharepoint_checkout_blocked, retention_delete_blocked, vault_locked, lan_peer_pull)
        #[arg(long = "action")]
        actions: Vec<String>,

        /// Optional drive ID filter
        #[arg(long)]
        drive_id: Option<String>,

        /// Optional actor filter
        #[arg(long)]
        actor: Option<String>,

        /// Optional path prefix filter
        #[arg(long)]
        path_prefix: Option<String>,

        /// Optional maximum number of entries to return
        #[arg(long)]
        limit: Option<usize>,

        /// Export format: `json`, `jsonl`, or `csv` (CSV output is OWASP formula-injection safe)
        #[arg(long)]
        export: Option<String>,

        /// Optional output file path (defaults to stdout)
        #[arg(long)]
        output: Option<PathBuf>,

        /// Shorthand for `--export json`
        #[arg(long)]
        json: bool,
    },

    /// Cryptographically verify the SHA-256 hash-chained compliance audit log (detects edits, reorders, or deletions)
    VerifyChain {
        /// Local sync root directory (defaults DB to `<local>/.onedrive-rs-state.db`)
        #[arg(long)]
        local: Option<PathBuf>,

        /// Explicit path to the SQLite WAL sync database
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional externally pinned expected chain head SHA-256 hex digest
        #[arg(long)]
        expected_head_hash: Option<String>,

        /// Output structured JSON verification report
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum TrashCommand {
    /// List deleted items currently in the OneDrive Recycle Bin
    List {
        /// Microsoft Graph API base URL
        #[arg(long, default_value = DEFAULT_GRAPH_BASE_URL)]
        graph_url: String,

        /// Optional local sync root (used with --vault-key to decrypt vault paths)
        #[arg(long)]
        local: Option<PathBuf>,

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

        /// Optional client-side vault key
        #[arg(long)]
        vault_key: Option<String>,

        /// Optional vault subfolder prefix paired with `--vault-key`
        #[arg(long)]
        vault_folder: Option<String>,

        /// Output structured JSON list
        #[arg(long)]
        json: bool,
    },

    /// Restore a deleted item by ID from the OneDrive Recycle Bin (disambiguating path collisions cleanly)
    Restore {
        /// Microsoft Graph item ID to restore from Recycle Bin
        item_id: String,

        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Microsoft Graph API base URL
        #[arg(long, default_value = DEFAULT_GRAPH_BASE_URL)]
        graph_url: String,

        /// Optional override filename for the restored item
        #[arg(long)]
        name: Option<String>,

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

        /// Optional client-side vault key
        #[arg(long)]
        vault_key: Option<String>,

        /// Optional vault subfolder prefix paired with `--vault-key`
        #[arg(long)]
        vault_folder: Option<String>,

        /// Output structured JSON restore report
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum VersionsCommand {
    /// List version history of a file (newest first)
    List {
        /// Drive-relative path or Microsoft Graph item ID
        target: String,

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

        /// Optional client-side vault key
        #[arg(long)]
        vault_key: Option<String>,

        /// Optional vault subfolder prefix paired with `--vault-key`
        #[arg(long)]
        vault_folder: Option<String>,

        /// Output structured JSON version list
        #[arg(long)]
        json: bool,
    },

    /// Download a specific historical version to an output file without altering current version
    Download {
        /// Drive-relative path or Microsoft Graph item ID
        target: String,

        /// Version ID to download (e.g. `1.0`)
        version_id: String,

        /// Local destination file path for the downloaded revision
        #[arg(long)]
        output: PathBuf,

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

        /// Optional client-side vault key
        #[arg(long)]
        vault_key: Option<String>,

        /// Optional vault subfolder prefix paired with `--vault-key`
        #[arg(long)]
        vault_folder: Option<String>,

        /// Output structured JSON download report
        #[arg(long)]
        json: bool,
    },

    /// Point-in-time restore an older version (safely backing up dirty local modifications first)
    Restore {
        /// Drive-relative path or Microsoft Graph item ID
        target: String,

        /// Version ID to restore (e.g. `1.0`)
        version_id: String,

        /// Local sync root directory
        #[arg(long)]
        local: PathBuf,

        /// Microsoft Graph API base URL
        #[arg(long, default_value = DEFAULT_GRAPH_BASE_URL)]
        graph_url: String,

        /// Host label used for deterministic pre-restore backup filenames
        #[arg(long, default_value = "local")]
        host: String,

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

        /// Optional client-side vault key
        #[arg(long)]
        vault_key: Option<String>,

        /// Optional vault subfolder prefix paired with `--vault-key`
        #[arg(long)]
        vault_folder: Option<String>,

        /// Output structured JSON restore report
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

fn apply_vault(
    cfg: &mut DiskSyncConfig,
    vault_key: Option<String>,
    vault_folder: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(spec) = vault_key {
        let key = VaultKey::parse_spec(&spec)?;
        cfg.vault_keyring = Some(VaultKeyRing::new(key, vault_folder));
    }
    Ok(())
}

fn resolve_db_path(local: &std::path::Path, db: Option<PathBuf>) -> PathBuf {
    db.unwrap_or_else(|| local.join(STATE_DB_FILENAME))
}

fn resolve_vault_passphrase(
    passphrase: Option<String>,
    passphrase_file: Option<PathBuf>,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(p) = passphrase {
        if !p.is_empty() {
            return Ok(p);
        }
    }
    if let Some(path) = passphrase_file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(&path)?;
            let mode = meta.mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "refusing to read vault passphrase file '{}' with insecure permissions {:04o} (expected 0600)",
                    path.display(),
                    mode
                )
                .into());
            }
        }
        let raw = fs::read_to_string(&path)?;
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.is_empty() {
            return Err("vault passphrase file is empty".into());
        }
        return Ok(trimmed);
    }
    if let Ok(env_pass) = std::env::var("ONEDRIVE_VAULT_PASSPHRASE") {
        if !env_pass.is_empty() {
            return Ok(env_pass);
        }
    }
    Err("missing vault passphrase (provide --passphrase, --passphrase-file, or ONEDRIVE_VAULT_PASSPHRASE)".into())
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
            bandwidth_schedule,
            max_concurrent,
            max_delete_percent,
            mass_delete_min_files,
            allow_mass_delete,
            sync_list,
            vault_key,
            vault_folder,
            cas_dir,
            semantic_merge,
            defer_office_locks,
            current_user,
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
                    defer_office_locks,
                    current_user,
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
                if let Some(spec) = bandwidth_schedule {
                    cfg.graph_config.bandwidth_schedule = Some(BandwidthSchedule::parse(&spec)?);
                }
                cfg.graph_config.max_concurrent_transfers = max_concurrent;
                if let Some(pct) = max_delete_percent {
                    cfg.mass_delete_policy = MassDeletePolicy::enabled(pct, mass_delete_min_files);
                }
                cfg.files_on_demand = files_on_demand;
                cfg.sync_config.sync_list = explicit_sync_list;
                cfg.cas_dir = cas_dir;
                cfg.semantic_merge = semantic_merge;
                cfg.defer_office_locks = defer_office_locks;
                cfg.current_user_id = current_user;
                apply_credentials(&mut cfg, token, credentials)?;
                apply_vault(&mut cfg, vault_key, vault_folder)?;
                if let Some(db_path) = db {
                    cfg.db_path = db_path;
                }
                let mut client = DiskSyncClient::open(cfg)?;
                let report = client.sync_once_with_options(SyncRunOptions {
                    dry_run,
                    allow_mass_delete,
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
            vault_key,
            vault_folder,
            json,
        }) => {
            let mut cfg = DiskSyncConfig::new(&local, "local", graph_url);
            cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
            cfg.graph_config.max_download_bps = max_download_bps;
            apply_credentials(&mut cfg, token, credentials)?;
            apply_vault(&mut cfg, vault_key, vault_folder)?;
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
            bandwidth_schedule,
            max_delete_percent,
            mass_delete_min_files,
            max_concurrent,
            sync_list,
            vault_key,
            vault_folder,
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
            if let Some(spec) = bandwidth_schedule {
                cfg.graph_config.bandwidth_schedule = Some(BandwidthSchedule::parse(&spec)?);
            }
            if let Some(pct) = max_delete_percent {
                cfg.mass_delete_policy = MassDeletePolicy::enabled(pct, mass_delete_min_files);
            }
            cfg.graph_config.max_concurrent_transfers = max_concurrent;
            cfg.files_on_demand = files_on_demand;
            apply_credentials(&mut cfg, token, credentials)?;
            apply_vault(&mut cfg, vault_key, vault_folder)?;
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
        Some(Command::Conflicts {
            local,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            let target = build_drive_target(site_id, drive_id)?;
            let db_path = resolve_db_path(&local, db);
            let sync_db = SyncDb::open_for_drive(&db_path, &target.db_drive_id())?;
            let conflicts = sync_db.list_active_conflicts()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&conflicts)?);
            } else if conflicts.is_empty() {
                println!(
                    "OK: 0 active conflicts for drive '{}'.",
                    sync_db.active_drive_id()
                );
            } else {
                println!(
                    "ACTIVE CONFLICTS ({}) for drive '{}':",
                    conflicts.len(),
                    sync_db.active_drive_id()
                );
                for c in &conflicts {
                    println!(
                        "  [{}] {} <-> {} (local_qxh={}, remote_qxh={})",
                        c.kind,
                        c.original_path,
                        c.conflict_copy_path,
                        c.local_hash.as_deref().unwrap_or("-"),
                        c.remote_hash.as_deref().unwrap_or("-")
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Resolve {
            path,
            strategy,
            local,
            graph_url,
            token,
            credentials,
            db,
            drive_id,
            site_id,
            vault_key,
            vault_folder,
            json,
        }) => {
            let parsed_strategy = ConflictResolutionStrategy::parse(&strategy)?;
            let mut cfg = DiskSyncConfig::new(&local, "local", graph_url);
            cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
            apply_credentials(&mut cfg, token, credentials)?;
            apply_vault(&mut cfg, vault_key, vault_folder)?;
            if let Some(db_path) = db {
                cfg.db_path = db_path;
            }
            let mut client = DiskSyncClient::open(cfg)?;
            let report = client.resolve_conflict(&path, parsed_strategy)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "[RESOLVED] drive='{}' path='{}' strategy={} kept={:?} removed={:?} remote_updated={}",
                    report.drive_id,
                    report.original_path,
                    report.strategy.as_str(),
                    report.kept_paths,
                    report.removed_paths,
                    report.remote_updated
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Status {
            local,
            db,
            all,
            config,
            json,
        }) => {
            if all {
                let cfg_path = config.ok_or("--all requires --config <accounts.toml>")?;
                let accounts_cfg = AccountsConfig::from_file(&cfg_path)?;
                let report = collect_all_accounts_status(&accounts_cfg)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "onedrive-rs v{} | accounts={} (enabled={}, healthy={}, unhealthy={}) | files={} | conflicts={} | all_healthy={}",
                        report.version,
                        report.total_accounts,
                        report.enabled_accounts,
                        report.healthy_accounts,
                        report.unhealthy_accounts,
                        report.total_tracked_files,
                        report.total_active_conflicts,
                        report.all_healthy
                    );
                    for a in &report.accounts {
                        println!(
                            "  account='{}' type={} enabled={} healthy={} db_exists={} policy={} creds_0600={:?}",
                            a.name,
                            a.account_type.as_str(),
                            a.enabled,
                            a.healthy,
                            a.db_exists,
                            a.conflict_policy.as_str(),
                            a.credentials_0600_ok
                        );
                    }
                }
                if report.all_healthy {
                    return Ok(ExitCode::SUCCESS);
                } else {
                    return Ok(ExitCode::from(1));
                }
            }

            let local_dir = local.ok_or("--local <dir> is required unless --all is specified")?;
            let db_path = resolve_db_path(&local_dir, db);
            let sync_db = SyncDb::open(&db_path)?;
            let report = collect_status_report(&sync_db)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "onedrive-rs v{} | schema=v{} | journal={} | drives={} | active_conflicts={} | healthy={}",
                    report.version,
                    report.schema_version,
                    report.journal_mode,
                    report.total_drives,
                    report.total_active_conflicts,
                    report.healthy
                );
                for d in &report.drives {
                    println!(
                        "  drive='{}' files={} (hydrated={} [{} B], pinned={} [{} B], cloud_only={} [{} B]) pending_up={} pending_dl={} conflicts={} cycles={}",
                        d.drive_id,
                        d.tracked_files,
                        d.hydrated_files,
                        d.hydrated_bytes,
                        d.pinned_files,
                        d.pinned_bytes,
                        d.cloud_only_files,
                        d.cloud_only_bytes,
                        d.pending_uploads,
                        d.pending_downloads,
                        d.active_conflicts,
                        d.total_sync_cycles
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::SyncAll {
            config,
            accounts,
            max_concurrent_accounts,
            dry_run,
            allow_mass_delete,
            json,
        }) => {
            let orchestrator = MultiAccountOrchestrator::from_file(&config)?;
            let filter = if accounts.is_empty() {
                None
            } else {
                Some(accounts.into_iter().collect())
            };
            let report = orchestrator.sync_all(SyncAllOptions {
                dry_run,
                allow_mass_delete,
                account_filter: filter,
                max_concurrent_override: max_concurrent_accounts,
                strict_credential_permissions: true,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "[SYNC-ALL] accounts={} attempted={} succeeded={} failed={} skipped={} concurrency={} elapsed={}ms",
                    report.total_accounts,
                    report.attempted_accounts,
                    report.succeeded_accounts,
                    report.failed_accounts,
                    report.skipped_accounts,
                    report.max_concurrent_accounts,
                    report.total_elapsed_ms
                );
                for o in &report.outcomes {
                    if o.skipped_disabled {
                        println!("  [SKIP] {} (disabled)", o.name);
                    } else if o.ok {
                        let applied = o.report.as_ref().map_or(0, |r| r.applied_actions);
                        println!(
                            "  [OK] {} ({}) applied={} auto_resolved={} elapsed={}ms",
                            o.name,
                            o.account_type.as_str(),
                            applied,
                            o.auto_resolved_conflicts,
                            o.elapsed_ms
                        );
                    } else {
                        println!(
                            "  [FAIL] {} ({}): {}",
                            o.name,
                            o.account_type.as_str(),
                            o.error.as_deref().unwrap_or("unknown error")
                        );
                    }
                }
            }
            if report.all_succeeded {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Some(Command::CdcStore {
            file,
            logical_path,
            cas_dir,
            db,
            drive_id,
            min_size,
            avg_size,
            max_size,
            json,
        }) => {
            let store = match db {
                Some(db_path) => ContentAddressedStore::open(&cas_dir, &db_path)?,
                None => ContentAddressedStore::open_standalone(&cas_dir)?,
            };
            let cfg = FastCdcConfig::new(
                min_size,
                avg_size,
                max_size,
                DEFAULT_CDC_NORMALIZATION_LEVEL,
            )?;
            let lpath = logical_path.unwrap_or_else(|| {
                file.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| file.display().to_string())
            });
            let report = store_chunked_file(&store, &drive_id, &lpath, &file, &cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "[CDC-STORE] path='{}' size={} chunks={} dedup_chunks={} ({:.1}%) dedup_bytes={} ({:.1}%) qxh={}",
                    lpath,
                    report.manifest.total_size,
                    report.total_chunks,
                    report.deduplicated_chunks,
                    report.chunk_reuse_pct,
                    report.deduplicated_bytes,
                    report.byte_reuse_pct,
                    report.manifest.file_quickxorhash
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::CdcReconstruct {
            logical_path,
            output,
            cas_dir,
            db,
            drive_id,
            json,
        }) => {
            let store = match db {
                Some(db_path) => ContentAddressedStore::open(&cas_dir, &db_path)?,
                None => ContentAddressedStore::open_standalone(&cas_dir)?,
            };
            let manifest = load_chunked_manifest(&store, &drive_id, &logical_path)?
                .ok_or_else(|| format!("no FastCDC manifest found for '{logical_path}'"))?;
            let bytes_written = reconstruct_to_file(&store, &manifest, &output)?;
            if json {
                #[derive(Serialize)]
                struct ReconstructOut {
                    logical_path: String,
                    output: String,
                    bytes_written: u64,
                    chunks: usize,
                    quickxorhash: String,
                    sha256_hex: String,
                }
                let out = ReconstructOut {
                    logical_path,
                    output: output.display().to_string(),
                    bytes_written,
                    chunks: manifest.chunks.len(),
                    quickxorhash: manifest.file_quickxorhash,
                    sha256_hex: manifest.file_sha256_hex,
                };
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "[CDC-RECONSTRUCT] '{}' -> '{}' ({bytes_written} bytes, {} chunks, qxh={})",
                    logical_path,
                    output.display(),
                    manifest.chunks.len(),
                    manifest.file_quickxorhash
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Doctor {
            local,
            db,
            dry_run,
            json,
        }) => {
            let db_path = resolve_db_path(&local, db);
            let mut sync_db = SyncDb::open(&db_path)?;
            let report = run_doctor(&mut sync_db, &local, !dry_run)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let status = if report.ok { "HEALTHY" } else { "ISSUES" };
                println!(
                    "[DOCTOR:{status}] sqlite_integrity={} journal={} orphan_parts_found={} orphan_parts_removed={} stale_dl_removed={} broken_symlinks={} escaping_symlinks={} policy_violations={} case_collisions={} active_conflicts={}",
                    report.sqlite_integrity_ok,
                    report.journal_mode,
                    report.orphan_part_files_found.len(),
                    report.orphan_part_files_removed.len(),
                    report.stale_pending_downloads_removed,
                    report.broken_symlinks.len(),
                    report.escaping_symlinks.len(),
                    report.policy_violations,
                    report.case_collisions,
                    report.active_conflicts
                );
            }
            if report.ok {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Some(Command::Metrics {
            local,
            db,
            cas_dir,
            listen,
        }) => {
            let db_path = resolve_db_path(&local, db);
            if let Some(addr) = listen {
                let server = MetricsHttpServer::start_with_cas(&addr, db_path, cas_dir)?;
                println!(
                    "Serving Prometheus metrics at {} (healthz at {})",
                    server.metrics_url(),
                    server.healthz_url()
                );
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(60));
                }
            } else {
                let sync_db = SyncDb::open(&db_path)?;
                print!(
                    "{}",
                    render_combined_prometheus(&sync_db, cas_dir.as_deref())?
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::CasStats { cas_dir, db, json }) => {
            let store = match db {
                Some(db_path) => ContentAddressedStore::open(&cas_dir, &db_path)?,
                None => ContentAddressedStore::open_standalone(&cas_dir)?,
            };
            let stats = store.stats()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                println!(
                    "[CAS] refs={} unique_blobs={} live_blobs={} logical_bytes={} physical_bytes={} saved_bytes={} ({:.1}%)",
                    stats.logical_refs,
                    stats.unique_blobs,
                    stats.live_blobs,
                    stats.logical_bytes,
                    stats.physical_bytes,
                    stats.bytes_saved,
                    stats.dedup_savings_pct
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::CasGc { cas_dir, db, json }) => {
            let store = match db {
                Some(db_path) => ContentAddressedStore::open(&cas_dir, &db_path)?,
                None => ContentAddressedStore::open_standalone(&cas_dir)?,
            };
            let report = store.gc()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "[CAS-GC] blobs_removed={} orphans_removed={} reclaimed_bytes={} live_blobs={} live_bytes={}",
                    report.blobs_removed,
                    report.orphan_files_removed,
                    report.bytes_reclaimed,
                    report.live_blobs_remaining,
                    report.live_bytes_remaining
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Shared {
            graph_url,
            token,
            credentials,
            json,
        }) => {
            let mut graph_cfg = HttpGraphConfig::with_base_url(graph_url);
            if let Some(cred_path) = credentials {
                let loaded = CredentialStore::load_token(&cred_path, true)?;
                graph_cfg.access_token = Some(loaded.access_token);
                graph_cfg.refresh_token = loaded.refresh_token;
            }
            if let Some(tok) = token {
                graph_cfg.access_token = Some(tok);
            }
            let client = HttpGraphClient::new(graph_cfg)?;
            let items = client.list_shared_with_me()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("No sharedWithMe items found.");
            } else {
                for it in &items {
                    println!(
                        "  [{}] {} (drive={} item={} kind={} size={}B)",
                        if it.permission.is_read_only() {
                            "RO"
                        } else {
                            "RW"
                        },
                        it.name,
                        it.remote_drive_id,
                        it.remote_item_id,
                        if it.is_dir { "folder" } else { "file" },
                        it.size
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Locked {
            local,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            let target = build_drive_target(site_id, drive_id)?;
            let db_path = resolve_db_path(&local, db);
            let sync_db = SyncDb::open_for_drive(&db_path, &target.db_drive_id())?;
            let items = sync_db.list_locked_items()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!(
                    "No deferred 423 Locked items for drive '{}'.",
                    target.db_drive_id()
                );
            } else {
                for it in &items {
                    println!(
                        "  [LOCKED:{}] {} op={} retries={} retry_after={:?}s",
                        it.drive_id, it.path, it.operation, it.retry_count, it.retry_after_secs
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Trash { action }) => match action {
            TrashCommand::List {
                graph_url,
                local,
                token,
                credentials,
                db,
                drive_id,
                site_id,
                vault_key,
                vault_folder,
                json,
            } => {
                let items = if let Some(local_dir) = local {
                    let mut cfg = DiskSyncConfig::new(&local_dir, "local", graph_url);
                    cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
                    apply_credentials(&mut cfg, token, credentials)?;
                    apply_vault(&mut cfg, vault_key, vault_folder)?;
                    if let Some(db_path) = db {
                        cfg.db_path = db_path;
                    }
                    let client = DiskSyncClient::open(cfg)?;
                    client.list_trash()?
                } else {
                    let mut graph_cfg = HttpGraphConfig::with_base_url(graph_url);
                    graph_cfg.drive_target = build_drive_target(site_id, drive_id)?;
                    if let Some(cred_path) = credentials {
                        let loaded = CredentialStore::load_token(&cred_path, true)?;
                        graph_cfg.access_token = Some(loaded.access_token);
                        graph_cfg.refresh_token = loaded.refresh_token;
                    }
                    if let Some(tok) = token {
                        graph_cfg.access_token = Some(tok);
                    }
                    let client = HttpGraphClient::new(graph_cfg)?;
                    client.list_trash_items()?
                };
                if json {
                    println!("{}", serde_json::to_string_pretty(&items)?);
                } else if items.is_empty() {
                    println!("Recycle bin is empty.");
                } else {
                    for it in &items {
                        println!(
                            "  [{}] {} ({} bytes, deleted={})",
                            it.id,
                            it.original_path,
                            it.size,
                            it.deleted_date_time.as_deref().unwrap_or("-")
                        );
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            TrashCommand::Restore {
                item_id,
                local,
                graph_url,
                name,
                token,
                credentials,
                db,
                drive_id,
                site_id,
                vault_key,
                vault_folder,
                json,
            } => {
                let mut cfg = DiskSyncConfig::new(&local, "local", graph_url);
                cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
                apply_credentials(&mut cfg, token, credentials)?;
                apply_vault(&mut cfg, vault_key, vault_folder)?;
                if let Some(db_path) = db {
                    cfg.db_path = db_path;
                }
                let mut client = DiskSyncClient::open(cfg)?;
                let report = client.restore_trash_item(&item_id, name.as_deref())?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "[TRASH-RESTORED] id='{}' original='{}' restored='{}' disambiguated={} bytes={}",
                        report.item_id,
                        report.original_path,
                        report.restored_path,
                        report.disambiguated,
                        report.bytes_restored
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
        },
        Some(Command::Versions { action }) => match action {
            VersionsCommand::List {
                target,
                local,
                graph_url,
                token,
                credentials,
                db,
                drive_id,
                site_id,
                vault_key,
                vault_folder,
                json,
            } => {
                let mut cfg = DiskSyncConfig::new(&local, "local", graph_url);
                cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
                apply_credentials(&mut cfg, token, credentials)?;
                apply_vault(&mut cfg, vault_key, vault_folder)?;
                if let Some(db_path) = db {
                    cfg.db_path = db_path;
                }
                let client = DiskSyncClient::open(cfg)?;
                let versions = client.list_versions(&target)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&versions)?);
                } else {
                    for v in &versions {
                        println!(
                            "  [v{}] size={}B modified={}",
                            v.id,
                            v.size.unwrap_or(0),
                            v.last_modified_date_time.as_deref().unwrap_or("-")
                        );
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            VersionsCommand::Download {
                target,
                version_id,
                output,
                local,
                graph_url,
                token,
                credentials,
                db,
                drive_id,
                site_id,
                vault_key,
                vault_folder,
                json,
            } => {
                let mut cfg = DiskSyncConfig::new(&local, "local", graph_url);
                cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
                apply_credentials(&mut cfg, token, credentials)?;
                apply_vault(&mut cfg, vault_key, vault_folder)?;
                if let Some(db_path) = db {
                    cfg.db_path = db_path;
                }
                let client = DiskSyncClient::open(cfg)?;
                let report = client.download_version(&target, &version_id, &output)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "[VERSION-DOWNLOADED] path='{}' version='{}' output='{}' bytes={} qxh={}",
                        report.path,
                        report.version_id,
                        report.output_path,
                        report.bytes_written,
                        report.quickxorhash
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            VersionsCommand::Restore {
                target,
                version_id,
                local,
                graph_url,
                host,
                token,
                credentials,
                db,
                drive_id,
                site_id,
                vault_key,
                vault_folder,
                json,
            } => {
                let mut cfg = DiskSyncConfig::new(&local, host, graph_url);
                cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
                apply_credentials(&mut cfg, token, credentials)?;
                apply_vault(&mut cfg, vault_key, vault_folder)?;
                if let Some(db_path) = db {
                    cfg.db_path = db_path;
                }
                let mut client = DiskSyncClient::open(cfg)?;
                let report = client.restore_version(&target, &version_id)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "[VERSION-RESTORED] path='{}' version='{}' bytes={} backup={:?}",
                        report.path,
                        report.restored_version_id,
                        report.bytes_restored,
                        report.dirty_local_backup_path
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
        },
        Some(Command::Scrub {
            local,
            graph_url,
            verify_remote,
            repair,
            token,
            credentials,
            db,
            drive_id,
            site_id,
            vault_key,
            vault_folder,
            cas_dir,
            json,
        }) => {
            let mut cfg = DiskSyncConfig::new(&local, "local", graph_url);
            cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
            cfg.cas_dir = cas_dir;
            apply_credentials(&mut cfg, token, credentials)?;
            apply_vault(&mut cfg, vault_key, vault_folder)?;
            if let Some(db_path) = db {
                cfg.db_path = db_path;
            }
            let mut client = DiskSyncClient::open(cfg)?;
            let report = client.scrub(ScrubOptions {
                verify_remote,
                repair,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let status = if report.is_healthy() {
                    "CLEAN"
                } else {
                    "CORRUPTED"
                };
                println!(
                    "[SCRUB:{status}] drive='{}' scanned={} ok={} cloud_only_skipped={} remote_checked={} corrupted={} queued={} repaired={}",
                    report.drive_id,
                    report.files_scanned,
                    report.files_verified_ok,
                    report.cloud_only_skipped,
                    report.remote_checked,
                    report.corrupted_count,
                    report.queued_redownloads,
                    report.repaired_count
                );
            }
            if report.is_healthy() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Some(Command::MigrateMode {
            to,
            local,
            cas_dir,
            pin_paths,
            max_cache_mb,
            max_cache_bytes,
            graph_url,
            token,
            credentials,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            let target_mode = SyncStorageMode::parse(&to)?;
            let mut cfg = DiskSyncConfig::new(&local, "local", graph_url);
            cfg.graph_config.drive_target = build_drive_target(site_id, drive_id)?;
            cfg.cas_dir = cas_dir;
            apply_credentials(&mut cfg, token, credentials)?;
            if let Some(db_path) = db {
                cfg.db_path = db_path;
            }
            let mut client = DiskSyncClient::open(cfg)?;
            let mut opts = MigrationOptions::new(target_mode);
            opts.pin_paths = pin_paths;
            opts.max_cache_mb = max_cache_mb;
            opts.max_cache_bytes = max_cache_bytes;
            let report = client.migrate_mode(&opts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "[MIGRATE-MODE] {} -> {} resumed={} dehydrated={} hydrated={} (cas={}, remote={}) pinned={} dirty_skipped={} verified={} reclaimed={}B restored={}B",
                    report.from_mode.as_str(),
                    report.to_mode.as_str(),
                    report.resumed_from_crash,
                    report.files_dehydrated,
                    report.files_hydrated,
                    report.files_hydrated_from_cas,
                    report.files_hydrated_from_remote,
                    report.files_pinned,
                    report.files_skipped_dirty,
                    report.hashes_verified,
                    report.bytes_reclaimed_on_disk,
                    report.bytes_restored_to_disk
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::SemanticMerge {
            base,
            local,
            remote,
            output,
            path,
            format,
            csv_key,
            json,
        }) => {
            let base_bytes = fs::read(&base)?;
            let local_bytes = fs::read(&local)?;
            let remote_bytes = fs::read(&remote)?;
            let logical = path.unwrap_or_else(|| {
                local
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "file.txt".to_string())
            });
            let format_override = match format {
                Some(ref raw) => Some(
                    SemanticMergeFormat::parse(raw)
                        .ok_or_else(|| format!("unknown semantic merge format '{raw}'"))?,
                ),
                None => None,
            };
            let opts = SemanticMergeOptions {
                format_override,
                csv_primary_key: csv_key,
                ..SemanticMergeOptions::default()
            };
            let outcome =
                three_way_semantic_merge(&logical, &base_bytes, &local_bytes, &remote_bytes, &opts);
            if let SemanticMergeOutcome::Merged {
                ref merged_bytes, ..
            } = outcome
            {
                if let Some(ref out_path) = output {
                    if let Some(parent) = out_path.parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent)?;
                        }
                    }
                    fs::write(out_path, merged_bytes)?;
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                match &outcome {
                    SemanticMergeOutcome::Merged { format, stats, .. } => {
                        println!(
                            "[MERGED:{}] local_edits={} remote_edits={} converged={} bytes={} qxh={}",
                            format.as_str(),
                            stats.local_edits_applied,
                            stats.remote_edits_applied,
                            stats.identical_edits_converged,
                            stats.merged_bytes_len,
                            stats.merged_quickxorhash
                        );
                    }
                    SemanticMergeOutcome::Conflict {
                        format,
                        conflicts,
                        reason,
                    } => {
                        println!(
                            "[CONFLICT:{}] {} ({} conflict(s))",
                            format.as_str(),
                            reason,
                            conflicts.len()
                        );
                    }
                    SemanticMergeOutcome::NotSupported { reason } => {
                        println!("[NOT-SUPPORTED] {reason}");
                    }
                }
            }
            if outcome.is_merged() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Some(Command::SharepointBind {
            org,
            site_id,
            drive_id,
            local,
            name,
            user,
            db,
            json,
        }) => {
            let binder = SharePointOrgBinder::new(&db);
            let mut binding = SharePointLibraryBinding::new(org, site_id, drive_id, name, local);
            binding.current_user_id = user;
            binder.bind_library(&binding)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&binding)?);
            } else {
                println!(
                    "[SHAREPOINT-BOUND] org='{}' site='{}' drive='{}' root='{}'",
                    binding.org_id,
                    binding.site_id,
                    binding.drive_id,
                    binding.local_root.display()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::SharepointGovernance {
            local,
            db,
            drive_id,
            json,
        }) => {
            let db_path = resolve_db_path(&local, db);
            let binder = SharePointOrgBinder::new(&db_path);
            let snap = binder.governance_snapshot(&drive_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "[SHAREPOINT-GOVERNANCE] drive='{}' bound_libraries={} checked_out={} retention_locked={} record_locked={}",
                    snap.drive_id,
                    snap.bound_libraries.len(),
                    snap.checked_out_count,
                    snap.retention_locked_count,
                    snap.record_locked_count
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::VaultInit {
            local,
            folders,
            passphrase,
            passphrase_file,
            auto_lock_secs,
            chunk_size,
            no_dedup,
            kdf_iterations,
            locked,
            vault_id,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            fs::create_dir_all(&local)?;
            let pass = resolve_vault_passphrase(passphrase, passphrase_file)?;
            let target = build_drive_target(site_id, drive_id)?;
            let db_path = resolve_db_path(&local, db);
            let mut sync_db = SyncDb::open_for_drive(&db_path, &target.db_drive_id())?;
            let effective_folders = if folders.is_empty() {
                vec!["Personal Vault".to_string()]
            } else {
                folders
            };
            let opts = VaultInitOptions {
                vault_id,
                folders: effective_folders,
                auto_lock_secs,
                chunk_size,
                dedup_mode: !no_dedup,
                kdf_iterations,
                start_locked: locked,
                salt_override: None,
                session_key_path: Some(local.join(VAULT_SESSION_KEY_FILENAME)),
            };
            let now_ns = current_time_ns();
            let overlay = PersonalVaultOverlay::init(&mut sync_db, opts, &pass, now_ns)?;
            let snap = overlay.status_at(now_ns);
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "[VAULT-INIT] id='{}' key_id={} locked={} folders={:?} dedup={} auto_lock={}s",
                    snap.vault_id,
                    snap.key_id_hex,
                    snap.is_locked,
                    snap.folders,
                    snap.dedup_mode,
                    snap.auto_lock_secs
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::VaultLock {
            local,
            reason,
            vault_id,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            let target = build_drive_target(site_id, drive_id)?;
            let db_path = resolve_db_path(&local, db);
            let mut sync_db = SyncDb::open_for_drive(&db_path, &target.db_drive_id())?;
            let now_ns = current_time_ns();
            let mut overlay =
                match PersonalVaultOverlay::open(&mut sync_db, vault_id.as_deref(), now_ns) {
                    Ok(ov) => ov,
                    Err(_) => {
                        PersonalVaultOverlay::open(&mut sync_db, vault_id.as_deref(), now_ns)?
                    }
                };
            let snap = overlay.lock(&mut sync_db, &reason, now_ns)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "[VAULT-LOCKED] id='{}' key_id={} reason={}",
                    snap.vault_id,
                    snap.key_id_hex,
                    snap.lock_reason.as_deref().unwrap_or("locked")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::VaultUnlock {
            local,
            passphrase,
            passphrase_file,
            vault_id,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            let pass = resolve_vault_passphrase(passphrase, passphrase_file)?;
            let target = build_drive_target(site_id, drive_id)?;
            let db_path = resolve_db_path(&local, db);
            let mut sync_db = SyncDb::open_for_drive(&db_path, &target.db_drive_id())?;
            let now_ns = current_time_ns();
            let mut overlay =
                match PersonalVaultOverlay::open(&mut sync_db, vault_id.as_deref(), now_ns) {
                    Ok(ov) => ov,
                    Err(_) => {
                        PersonalVaultOverlay::open(&mut sync_db, vault_id.as_deref(), now_ns)?
                    }
                };
            let snap = overlay.unlock(&mut sync_db, &pass, now_ns)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "[VAULT-UNLOCKED] id='{}' key_id={} auto_lock={}s",
                    snap.vault_id, snap.key_id_hex, snap.auto_lock_secs
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::VaultVerify {
            local,
            cas_dir,
            vault_id,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            let target = build_drive_target(site_id, drive_id)?;
            let db_path = resolve_db_path(&local, db);
            let mut sync_db = SyncDb::open_for_drive(&db_path, &target.db_drive_id())?;
            let now_ns = current_time_ns();
            let mut overlay =
                PersonalVaultOverlay::open(&mut sync_db, vault_id.as_deref(), now_ns)?;
            let cas = match cas_dir {
                Some(dir) => Some(ContentAddressedStore::open(&dir, &db_path)?),
                None => {
                    let default_cas = local.join(".onedrive-rs-cas");
                    if default_cas.is_dir() {
                        Some(ContentAddressedStore::open(&default_cas, &db_path)?)
                    } else {
                        None
                    }
                }
            };
            let report = overlay.verify_vault(&mut sync_db, &local, cas.as_ref(), now_ns)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "[VAULT-VERIFY:{}] id='{}' key_id={} files={}/{} cas={}/{} failures={}",
                    if report.ok { "OK" } else { "FAILED" },
                    report.vault_id,
                    report.key_id_hex,
                    report.files_valid,
                    report.files_checked,
                    report.cas_blobs_valid,
                    report.cas_blobs_checked,
                    report.failures.len()
                );
            }
            if report.ok {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Some(Command::Pause {
            local,
            reason,
            duration_secs,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            fs::create_dir_all(&local)?;
            let target = build_drive_target(site_id, drive_id)?;
            let db_path = resolve_db_path(&local, db);
            let mut sync_db = SyncDb::open_for_drive(&db_path, &target.db_drive_id())?;
            let now_ns = current_time_ns();
            let mut throttler = ScheduledBandwidthThrottler::load_persistent(&sync_db, None)?;
            let status = throttler.pause(Some(&mut sync_db), reason, duration_secs, now_ns)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "[PAUSED] drive='{}' reason={} resume_at_ns={:?}",
                    target.db_drive_id(),
                    status.reason.as_deref().unwrap_or("paused"),
                    status.resume_at_ns
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Resume {
            local,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            fs::create_dir_all(&local)?;
            let target = build_drive_target(site_id, drive_id)?;
            let db_path = resolve_db_path(&local, db);
            let mut sync_db = SyncDb::open_for_drive(&db_path, &target.db_drive_id())?;
            let now_ns = current_time_ns();
            let mut throttler = ScheduledBandwidthThrottler::load_persistent(&sync_db, None)?;
            let status = throttler.resume(Some(&mut sync_db), now_ns)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "[RESUMED] drive='{}' paused={}",
                    target.db_drive_id(),
                    status.paused
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Throttle {
            local,
            schedule,
            max_upload_bps,
            max_download_bps,
            burst_ms,
            db,
            drive_id,
            site_id,
            json,
        }) => {
            fs::create_dir_all(&local)?;
            let target = build_drive_target(site_id, drive_id)?;
            let db_path = resolve_db_path(&local, db);
            let mut sync_db = SyncDb::open_for_drive(&db_path, &target.db_drive_id())?;
            let now_ns = current_time_ns();
            let unix_secs = u64::try_from(now_ns.max(0)).unwrap_or(0) / 1_000_000_000;
            let mut throttler = ScheduledBandwidthThrottler::load_persistent(&sync_db, None)?;
            if schedule.is_some() || max_upload_bps.is_some() || max_download_bps.is_some() {
                let mut cfg = if let Some(ref spec) = schedule {
                    ThrottleConfig::from_schedule_spec(spec)?
                } else {
                    ThrottleConfig::fixed(max_upload_bps, max_download_bps)
                };
                if let Some(up) = max_upload_bps {
                    cfg.default_upload_bps = (up > 0).then_some(up);
                }
                if let Some(down) = max_download_bps {
                    cfg.default_download_bps = (down > 0).then_some(down);
                }
                cfg = cfg.with_burst_ms(burst_ms)?;
                throttler.update_config(Some(&mut sync_db), cfg, now_ns)?;
            }
            let _ = throttler.evaluate_at(Some(&mut sync_db), now_ns, unix_secs)?;
            let snap = throttler.snapshot();
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "[THROTTLE] drive='{}' paused={} window='{}' up={:?}B/s down={:?}B/s burst={}ms",
                    snap.drive_id,
                    snap.paused,
                    snap.active_window,
                    snap.active_upload_bps,
                    snap.active_download_bps,
                    snap.burst_ratio_ms
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::LanServe {
            listen,
            cas_dir,
            local,
            db,
            workspace_id,
            psk,
            psk_file,
            peer_id,
            max_requests,
            port_file,
            json,
        }) => {
            let key = resolve_lan_psk(&workspace_id, psk, psk_file)?;
            let resolved_cas = match (cas_dir, local.as_ref()) {
                (Some(c), _) => c,
                (None, Some(loc)) => loc.join(".onedrive-rs-cas"),
                (None, None) => return Err("lan-serve requires --cas-dir or --local".into()),
            };
            let cas = match (db, local.as_ref()) {
                (Some(db_path), _) => {
                    Arc::new(ContentAddressedStore::open(&resolved_cas, db_path)?)
                }
                (None, Some(loc)) => Arc::new(ContentAddressedStore::open(
                    &resolved_cas,
                    loc.join(STATE_DB_FILENAME),
                )?),
                (None, None) => Arc::new(ContentAddressedStore::open_standalone(&resolved_cas)?),
            };
            let mut srv_cfg = LanPeerServerConfig::new(listen, workspace_id.clone(), key);
            srv_cfg.peer_id = peer_id;
            srv_cfg.max_connections = max_requests;

            let srv = LanPeerServer::start(srv_cfg, cas)?;
            let bound = srv.addr();
            if let Some(pf) = port_file {
                if let Some(parent) = pf.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                let tmp = pf.with_extension("tmp");
                fs::write(&tmp, format!("{bound}\n"))?;
                fs::rename(&tmp, &pf)?;
            }
            if !json {
                eprintln!(
                    "[LAN-SERVE] listening on {bound} workspace='{workspace_id}' (HMAC-SHA256 mutual auth active)"
                );
            }
            let stats = srv.wait();
            if json {
                #[derive(Serialize)]
                struct LanServeOut {
                    listen_addr: String,
                    workspace_id: String,
                    stats: onedrive_rs_core::LanPeerServerStats,
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&LanServeOut {
                        listen_addr: bound.to_string(),
                        workspace_id,
                        stats,
                    })?
                );
            } else {
                println!(
                    "[LAN-SERVE-DONE] addr={bound} accepted={} auth_ok={} auth_rejected={} chunks_served={} bytes_served={}",
                    stats.connections_accepted,
                    stats.auth_succeeded,
                    stats.auth_rejected,
                    stats.chunks_served,
                    stats.bytes_served
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::LanPull {
            peer,
            logical_path,
            list,
            drive_id,
            cas_dir,
            local,
            db,
            output,
            expected_quickxorhash,
            workspace_id,
            psk,
            psk_file,
            peer_id,
            actor,
            json,
        }) => {
            let key = resolve_lan_psk(&workspace_id, psk, psk_file)?;
            let mut endpoint = LanPeerEndpoint::new(peer, workspace_id, key);
            endpoint.peer_id = peer_id;

            let mut client = LanPeerClient::connect(endpoint)?;
            if list {
                let manifests = client.list_manifests()?;
                client.close();
                if json {
                    println!("{}", serde_json::to_string_pretty(&manifests)?);
                } else {
                    for m in &manifests {
                        println!(
                            "{}:{} ({} bytes, {} chunks, qxh={})",
                            m.drive_id,
                            m.logical_path,
                            m.total_size,
                            m.chunk_count,
                            m.file_quickxorhash
                        );
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }

            let Some(path_str) = logical_path else {
                client.close();
                return Err("lan-pull requires --logical-path <path> (or --list)".into());
            };
            let resolved_cas = match (cas_dir, local.as_ref()) {
                (Some(c), _) => c,
                (None, Some(loc)) => loc.join(".onedrive-rs-cas"),
                (None, None) => return Err("lan-pull requires --cas-dir or --local".into()),
            };
            let resolved_db_path = match (db, local.as_ref()) {
                (Some(d), _) => Some(d),
                (None, Some(loc)) => Some(loc.join(STATE_DB_FILENAME)),
                (None, None) => None,
            };
            let cas = match &resolved_db_path {
                Some(db_p) => ContentAddressedStore::open(&resolved_cas, db_p)?,
                None => ContentAddressedStore::open_standalone(&resolved_cas)?,
            };
            let mut audit_db = match &resolved_db_path {
                Some(db_p) => Some(SyncDb::open_for_drive(db_p, &drive_id)?),
                None => None,
            };

            let report = client.pull_file(
                &drive_id,
                &path_str,
                &cas,
                output.as_deref(),
                expected_quickxorhash.as_deref(),
                audit_db.as_mut(),
                actor.as_deref(),
            )?;
            client.close();

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "[LAN-PULL:{}] path='{}' size={} local_reused={} lan_pulled={} ({} B) wan_needed={}B offload={:.2}% qxh={}",
                    if report.complete { "OK" } else { "PARTIAL" },
                    report.logical_path,
                    report.total_size,
                    report.local_reused_chunks,
                    report.lan_pulled_chunks,
                    report.lan_pulled_bytes,
                    report.wan_bytes_needed,
                    report.wan_offload_pct,
                    report.file_quickxorhash
                );
            }
            if report.complete {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Some(Command::AuditLog {
            local,
            db,
            since,
            until,
            actions,
            drive_id,
            actor,
            path_prefix,
            limit,
            export,
            output,
            json,
        }) => {
            let db_path = resolve_optional_db_path(local, db)?;
            let sync_db = SyncDb::open(&db_path)?;
            let now_ns = current_time_ns();
            let since_ns = match since {
                Some(s) => Some(parse_since_timestamp_ns(&s, now_ns)?),
                None => None,
            };
            let until_ns = match until {
                Some(u) => Some(parse_since_timestamp_ns(&u, now_ns)?),
                None => None,
            };
            let mut parsed_actions = Vec::new();
            for raw_act in actions {
                for piece in raw_act.split(',') {
                    let trimmed = piece.trim();
                    if !trimmed.is_empty() {
                        parsed_actions.push(trimmed.to_string());
                    }
                }
            }
            let filter = AuditQueryFilter {
                since_ns,
                until_ns,
                actions: parsed_actions,
                drive_id,
                actor,
                path_prefix,
                limit,
            };
            let entries = query_compliance_audit(&sync_db, &filter)?;
            let format = match export {
                Some(fmt_s) => Some(AuditExportFormat::parse(&fmt_s)?),
                None if json => Some(AuditExportFormat::Json),
                None => None,
            };

            let rendered = if let Some(fmt) = format {
                export_compliance_audit(&entries, fmt)?
            } else {
                let mut lines = String::new();
                for e in &entries {
                    lines.push_str(&format!(
                        "#{} {} [{}] actor={} path={} hash={} entry_hash={}\n",
                        e.seq,
                        e.timestamp_rfc3339,
                        e.action,
                        e.actor,
                        e.path,
                        e.content_hash,
                        &e.entry_hash[..16.min(e.entry_hash.len())]
                    ));
                }
                lines
            };

            if let Some(out_path) = output {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(&out_path, rendered)?;
            } else {
                print!("{rendered}");
                if !rendered.ends_with('\n') && !rendered.is_empty() {
                    println!();
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::VerifyChain {
            local,
            db,
            expected_head_hash,
            json,
        }) => {
            let db_path = resolve_optional_db_path(local, db)?;
            let sync_db = SyncDb::open(&db_path)?;
            let report =
                verify_audit_chain_with_expected_head(&sync_db, expected_head_hash.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "[VERIFY-CHAIN:{}] entries={}/{} head_seq={} head_hash={} violations={}",
                    if report.valid { "VALID" } else { "TAMPERED" },
                    report.verified_entries,
                    report.total_entries,
                    report.head_seq,
                    report.head_hash,
                    report.violations.len()
                );
                for v in &report.violations {
                    eprintln!("  - seq={} kind={:?}: {}", v.seq, v.kind, v.detail);
                }
            }
            if report.valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        None => {
            println!(
                "onedrive-rs v{} — subcommands: `hash`, `validate-tree`, `sync`, `sync-all`, `lan-serve`, `lan-pull`, `audit-log`, `verify-chain`, `migrate-mode`, `semantic-merge`, `sharepoint-bind`, `sharepoint-governance`, `vault-init`, `vault-lock`, `vault-unlock`, `vault-verify`, `pause`, `resume`, `throttle`, `hydrate`, `dehydrate`, `pin`, `unpin`, `watch`, `conflicts`, `resolve`, `status`, `doctor`, `metrics`, `cas-stats`, `cas-gc`, `cdc-store`, `cdc-reconstruct`, `shared`, `locked`, `trash`, `versions`, `scrub` (use `--help` for details).",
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
        SyncAction::ResolveUnicodeCollision {
            source_path,
            preserved_copy_path,
            ..
        } => format!("preserve-unicode-collision {source_path} -> {preserved_copy_path}"),
        SyncAction::DeferOfficeLocked { path, lock_file } => {
            format!("defer-office-locked {path} (active lock '{lock_file}')")
        }
        SyncAction::CheckedOutByOther {
            path,
            checked_out_by,
            attempted_operation,
            ..
        } => format!(
            "checked-out-by-other {path} (blocked {attempted_operation}; checked out by '{checked_out_by}')"
        ),
        SyncAction::RetentionLocked {
            path,
            label_name,
            attempted_operation,
            reason,
            ..
        } => format!(
            "retention-locked {path} (blocked {attempted_operation}; label '{label_name}': {reason})"
        ),
        SyncAction::RejectInvalidPath { path, reason } => {
            format!("reject-invalid-path {path}: {reason}")
        }
    }
}

fn resolve_lan_psk(
    workspace_id: &str,
    psk: Option<String>,
    psk_file: Option<PathBuf>,
) -> Result<LanWorkspaceKey, Box<dyn std::error::Error>> {
    if let Some(pf) = psk_file {
        let spec = format!("file:{}", pf.display());
        return Ok(LanWorkspaceKey::parse_spec(workspace_id, &spec)?);
    }
    if let Some(raw) = psk {
        return Ok(LanWorkspaceKey::parse_spec(workspace_id, &raw)?);
    }
    if let Ok(env_val) = std::env::var("ONEDRIVE_LAN_PSK") {
        if !env_val.trim().is_empty() {
            return Ok(LanWorkspaceKey::parse_spec(workspace_id, &env_val)?);
        }
    }
    Err("missing workspace PSK: supply --psk, --psk-file, or ONEDRIVE_LAN_PSK".into())
}

fn resolve_optional_db_path(
    local: Option<PathBuf>,
    db: Option<PathBuf>,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(explicit) = db {
        return Ok(explicit);
    }
    if let Some(loc) = local {
        return Ok(loc.join(STATE_DB_FILENAME));
    }
    Err("specify --db <path> or --local <sync-root>".into())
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
