#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)
)]

pub mod db;
pub mod disk_sync;
pub mod error;
pub mod graph;
pub mod http_graph;
pub mod journal;
pub mod local_sync;
pub mod policy;
pub mod quickxorhash;
pub mod simulator;
pub mod sync_engine;

pub use db::{
    current_time_ns, AuditLogEntry, PendingUpload, PlaceholderState, SyncDb, TrackedItem,
    DB_SCHEMA_VERSION, STATE_DB_FILENAME,
};
pub use disk_sync::{DiskSyncClient, DiskSyncConfig, DiskSyncReport, SyncRunOptions};
pub use error::CoreError;
pub use graph::{
    ByteRange, DeletedFacet, DeltaAccumulator, DeltaPage, DeltaPageStatus, DriveItem, FileFacet,
    FolderFacet, HashesFacet, ItemReference, UploadChunkResponse, UploadSession,
    UploadSessionPlanner, UploadSessionState, DEFAULT_UPLOAD_CHUNK_SIZE, UPLOAD_CHUNK_ALIGNMENT,
};
pub use http_graph::{
    compute_retry_delay, encode_graph_path_segments, percent_decode, percent_encode_segment,
    DeltaFetchSummary, DownloadResult, HttpGraphClient, HttpGraphConfig, RetryStats,
    DEFAULT_GRAPH_BASE_URL, SIMPLE_UPLOAD_MAX_BYTES,
};
pub use journal::{
    JournalStep, JournalStepStatus, RecoveryReport, SyncJournal, JOURNAL_SCHEMA_VERSION,
};
pub use local_sync::{
    load_ignore_rules, scan_directory_tree, sync_local_with_mock_remote, LocalSyncReport,
    STATE_JOURNAL_FILENAME,
};
pub use policy::{
    glob_match, normalize_rel_path, validate_directory_tree, validate_path, validate_paths,
    validate_segment, CaseCollision, IgnorePattern, IgnoreRules, PathViolation, PathViolationKind,
    ValidationReport, FORBIDDEN_CHARS, ONEDRIVE_MAX_PATH_UTF16, ONEDRIVE_MAX_SEGMENT_UTF16,
    RESERVED_EXACT_NAMES, RESERVED_WINDOWS_NAMES,
};
pub use quickxorhash::{
    base64_encode, hex_encode, quickxorhash_base64, quickxorhash_bytes, quickxorhash_file,
    quickxorhash_hex, quickxorhash_reader, QuickXorHash, QUICKXOR_DIGEST_BYTES, QUICKXOR_SHIFT,
    QUICKXOR_WIDTH_BITS,
};
pub use simulator::{MockClient, MockGraphServer, MockLocalEntry, SyncRunOutcome};
pub use sync_engine::{
    make_conflict_copy_path, plan_sync, plan_three_way_sync, ConflictSide, EntryKind, SyncAction,
    SyncConfig, SyncEntry, SyncPlan, SyncState, TreeSnapshot,
};
