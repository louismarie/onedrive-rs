#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)
)]

pub mod auth;
pub mod db;
pub mod disk_sync;
pub mod error;
pub mod graph;
pub mod http_graph;
pub mod journal;
pub mod local_sync;
pub mod policy;
pub mod quickxorhash;
pub mod security;
pub mod simulator;
pub mod sync_engine;
pub mod transfer;
pub mod watch;

pub use auth::{
    redact_secrets, redact_with_known, CredentialStore, OAuth2RefreshConfig, OAuth2Token,
    TokenManager, TokenManagerStats, DEFAULT_OAUTH2_TOKEN_ENDPOINT, REDACTED_MARKER,
};
pub use db::{
    current_time_ns, AuditLogEntry, DriveRecord, PendingDownload, PendingUpload, PlaceholderState,
    SyncDb, TrackedItem, DB_SCHEMA_VERSION, DEFAULT_DRIVE_ID, STATE_DB_FILENAME,
};
pub use disk_sync::{
    DehydrationReport, DiskSyncClient, DiskSyncConfig, DiskSyncReport, MultiDriveManager,
    SyncRunOptions,
};
pub use error::CoreError;
pub use graph::{
    ByteRange, DeletedFacet, DeltaAccumulator, DeltaPage, DeltaPageStatus, DriveItem, FileFacet,
    FolderFacet, HashesFacet, ItemReference, UploadChunkResponse, UploadSession,
    UploadSessionPlanner, UploadSessionState, DEFAULT_UPLOAD_CHUNK_SIZE, UPLOAD_CHUNK_ALIGNMENT,
};
pub use http_graph::{
    compute_retry_delay, download_part_path, encode_graph_path_segments, percent_decode,
    percent_encode_segment, BandwidthStats, DeltaFetchSummary, DownloadResult, DriveMetadata,
    DriveTarget, HttpGraphClient, HttpGraphConfig, ResumableDownloadResult, RetryStats,
    DEFAULT_GRAPH_BASE_URL, SIMPLE_UPLOAD_MAX_BYTES,
};
pub use journal::{
    JournalStep, JournalStepStatus, RecoveryReport, SyncJournal, JOURNAL_SCHEMA_VERSION,
};
pub use local_sync::{
    load_ignore_rules, load_sync_list, scan_directory_tree, scan_directory_tree_with_report,
    sync_local_with_mock_remote, LocalSyncReport, STATE_JOURNAL_FILENAME,
};
pub use policy::{
    glob_match, normalize_rel_path, validate_directory_tree, validate_path, validate_paths,
    validate_segment, CaseCollision, IgnorePattern, IgnoreRules, PathViolation, PathViolationKind,
    SyncList, SyncListRule, ValidationReport, FORBIDDEN_CHARS, ONEDRIVE_MAX_PATH_UTF16,
    ONEDRIVE_MAX_SEGMENT_UTF16, RESERVED_EXACT_NAMES, RESERVED_WINDOWS_NAMES, SYNC_LIST_FILENAME,
};
pub use quickxorhash::{
    base64_encode, hex_encode, quickxorhash_base64, quickxorhash_bytes, quickxorhash_file,
    quickxorhash_hex, quickxorhash_reader, QuickXorHash, QUICKXOR_DIGEST_BYTES, QUICKXOR_SHIFT,
    QUICKXOR_WIDTH_BITS,
};
pub use security::{
    apply_executable_bit, classify_non_regular_entry, is_file_executable,
    preserve_permissions_before_rename, resolve_confined_path, validate_confined_rel_path,
    validate_parent_reference_cycles, validate_remote_drive_item, LocalSpecialKind,
    SkippedLocalEntry, MAX_PARENT_CHAIN_DEPTH,
};
pub use simulator::{MockClient, MockGraphServer, MockLocalEntry, SyncRunOutcome};
pub use sync_engine::{
    make_conflict_copy_path, plan_sync, plan_three_way_sync, ConflictSide, EntryKind, SyncAction,
    SyncConfig, SyncEntry, SyncPlan, SyncState, TreeSnapshot,
};
pub use transfer::{
    RateLimiter, RateLimiterStats, TokenBucket, TransferPool, DEFAULT_MAX_CONCURRENT_TRANSFERS,
    MAX_CONCURRENT_TRANSFERS_LIMIT,
};
pub use watch::{
    is_editor_temp_path, run_watch_loop, CoalescedEvent, CoalescedEventKind, EventCoalescer,
    RawFsEvent, RawFsEventKind, WatchConfig, WatchShutdownToken, WatchStats,
};
