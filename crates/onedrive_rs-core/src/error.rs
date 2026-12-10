use thiserror::Error;

/// Typed error enum for all `onedrive_rs-core` operations.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("invalid byte range: {0}")]
    InvalidRange(String),

    #[error("upload session error: {0}")]
    UploadSession(String),

    #[error("Graph delta protocol error: {0}")]
    DeltaProtocol(String),

    #[error("corrupt sync journal: {0}")]
    JournalCorrupt(String),

    #[error("SQLite database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("HTTP transport error: {0}")]
    HttpTransport(String),

    #[error("Microsoft Graph API error (HTTP {status}): {message}")]
    GraphApi { status: u16, message: String },

    #[error("optimistic concurrency conflict (HTTP 412 Precondition Failed) for '{path}'")]
    PreconditionFailed { path: String, message: String },

    #[error("rate limit retries exhausted (HTTP {status}) after {attempts} attempts")]
    RateLimited { status: u16, attempts: u32 },

    #[error("QuickXorHash integrity mismatch for '{path}': expected {expected}, actual {actual}")]
    HashMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("placeholder state transition error for '{path}': {reason}")]
    PlaceholderState { path: String, reason: String },

    #[error("Microsoft Graph delta token expired (HTTP {status} resyncRequired): {message}")]
    ResyncRequired { status: u16, message: String },

    #[error("security violation for '{path}': {reason}")]
    SecurityViolation { path: String, reason: String },

    #[error("filesystem watcher error: {0}")]
    Watch(String),

    #[error("OAuth2 authentication error: {reason}")]
    Auth { reason: String },

    #[error("unknown drive '{drive_id}' in sync database")]
    DriveNotFound { drive_id: String },

    #[error("download interrupted for '{path}' at byte offset {offset}: {reason}")]
    DownloadInterrupted {
        path: String,
        offset: u64,
        reason: String,
    },

    #[error("simulation error: {0}")]
    Simulation(String),

    #[error("vault cryptographic error: {0}")]
    VaultCrypto(String),

    #[error("no active conflict found for '{path}'")]
    ConflictNotFound { path: String },

    #[error("conflict resolution error for '{path}': {reason}")]
    ConflictResolution { path: String, reason: String },

    #[error("item locked by remote co-authoring (HTTP 423 Locked) for '{path}': {message}")]
    ItemLocked {
        path: String,
        retry_after_secs: Option<u64>,
        message: String,
    },

    #[error("read-only item '{path}' cannot be modified: {reason}")]
    ReadOnlyItem { path: String, reason: String },

    #[error("content-addressed store error: {0}")]
    Cas(String),

    #[error("virtual filesystem error (errno {errno}) for '{path}': {reason}")]
    Vfs {
        errno: i32,
        path: String,
        reason: String,
    },

    #[error("mass-delete circuit breaker tripped ({direction}): planned {planned_deletes}/{baseline_files} file deletions ({delete_percent_display}% exceeds max {max_delete_percent}%); re-run with --allow-mass-delete to override")]
    MassDeleteTripped {
        direction: String,
        planned_deletes: usize,
        planned_remote_deletes: usize,
        planned_local_deletes: usize,
        baseline_files: usize,
        max_delete_percent: u8,
        delete_percent_display: String,
        sample_paths: Vec<String>,
    },

    #[error("recycle bin restore error for item '{item_id}': {reason}")]
    TrashRestore { item_id: String, reason: String },

    #[error("version history error for '{path}' (version '{version_id}'): {reason}")]
    VersionHistory {
        path: String,
        version_id: String,
        reason: String,
    },

    #[error("integrity scrub error for '{path}': {reason}")]
    ScrubError { path: String, reason: String },

    #[error("invalid bandwidth schedule: {0}")]
    InvalidSchedule(String),

    #[error("FastCDC chunking error: {0}")]
    Cdc(String),

    #[error("multi-account configuration error: {0}")]
    AccountConfig(String),

    #[error("semantic 3-way merge error for '{path}': {reason}")]
    SemanticMerge { path: String, reason: String },

    #[error("storage mode migration error: {reason}")]
    MigrationError { reason: String },

    #[error(
        "storage mode migration interrupted after {completed_files}/{total_files} files: {reason}"
    )]
    MigrationInterrupted {
        completed_files: usize,
        total_files: usize,
        reason: String,
    },

    #[error("SharePoint item '{path}' is checked out by '{checked_out_by}'")]
    CheckedOutByOther {
        path: String,
        checked_out_by: String,
    },

    #[error(
        "SharePoint item '{path}' is protected by retention/hold label '{label_name}': {reason}"
    )]
    RetentionLocked {
        path: String,
        label_name: String,
        reason: String,
    },

    #[error("personal vault '{folder}' is locked ({reason}); unlock before syncing or decrypting")]
    VaultLocked { folder: String, reason: String },

    #[error("encrypted vault is not initialized: {reason}")]
    VaultNotInitialized { reason: String },

    #[error("sync is paused ({reason}); resume before transferring files")]
    SyncPaused {
        reason: String,
        resume_at_ns: Option<i64>,
    },

    #[error("invalid bandwidth throttler configuration: {0}")]
    ThrottleConfig(String),

    #[error("LAN peer authentication failed: {reason}")]
    LanPeerAuth { reason: String },

    #[error("LAN peer protocol error: {reason}")]
    LanPeerProtocol { reason: String },

    #[error("LAN peer delivered corrupt FastCDC chunk '{sha256_hex}': {reason}")]
    LanPeerCorruptChunk { sha256_hex: String, reason: String },

    #[error("LAN peer does not have requested manifest or chunk '{path}'")]
    LanPeerNotFound { path: String },

    #[error(
        "compliance audit hash chain verification failed ({violations} violation(s)): {reason}"
    )]
    AuditChainTampered { violations: usize, reason: String },

    #[error("invalid compliance audit log query or export parameter: {0}")]
    AuditQuery(String),
}
