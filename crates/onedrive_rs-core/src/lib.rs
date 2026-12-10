#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)
)]

pub mod accounts;
pub mod audit_log;
pub mod auth;
pub mod cas;
pub mod cdc;
pub mod conflict_merge;
pub mod crypt;
pub mod db;
pub mod disk_sync;
pub mod error;
pub mod graph;
pub mod http_graph;
pub mod journal;
pub mod lan_sync;
pub mod local_sync;
pub mod metrics;
pub mod migrate;
pub mod observability;
pub mod policy;
pub mod quickxorhash;
pub mod safety;
pub mod security;
pub mod sharepoint;
pub mod simulator;
pub mod sync_engine;
pub mod throttle;
pub mod transfer;
pub mod unicode_norm;
pub mod vault;
pub mod vfs;
pub mod watch;

pub use accounts::{
    collect_all_accounts_status, AccountConfig, AccountConflictPolicy, AccountStatusEntry,
    AccountSyncOutcome, AccountType, AccountsConfig, MultiAccountOrchestrator,
    MultiAccountStatusReport, SyncAllOptions, SyncAllReport, DEFAULT_MAX_CONCURRENT_ACCOUNTS,
    MAX_CONCURRENT_ACCOUNTS_LIMIT,
};
pub use audit_log::{
    compute_compliance_entry_hash, escape_csv_field, export_compliance_audit,
    format_timestamp_rfc3339, parse_rfc3339_ns, parse_since_timestamp_ns, query_compliance_audit,
    record_compliance_event, record_compliance_event_at, record_compliance_event_redacted,
    record_compliance_events_batch, sanitize_csv_formula_cell, verify_audit_chain,
    verify_audit_chain_with_expected_head, AuditExportFormat, AuditQueryFilter, ChainTamperKind,
    ChainVerificationReport, ChainViolation, ComplianceAction, ComplianceAuditEntry,
    ComplianceEventInput, ALL_COMPLIANCE_ACTIONS, AUDIT_GENESIS_PREV_HASH,
    COMPLIANCE_AUDIT_CSV_HEADER,
};

pub use auth::{
    redact_secrets, redact_with_known, CredentialStore, OAuth2RefreshConfig, OAuth2Token,
    TokenManager, TokenManagerStats, DEFAULT_OAUTH2_TOKEN_ENDPOINT, REDACTED_MARKER,
};
pub use cas::{
    CasBlobInfo, CasGcReport, CasKey, CasStats, CasVerifyReport, ContentAddressedStore,
    CAS_INDEX_DB_FILENAME,
};
pub use cdc::{
    chunk_boundaries, detach_chunked_file, diff_manifests, find_next_cut_point,
    load_chunked_manifest, reconstruct_bytes, reconstruct_to_file, store_chunked_bytes,
    store_chunked_file, CdcChunkRange, CdcDeltaPlan, CdcFileManifest, CdcManifestChunk,
    CdcStoreReport, FastCdcConfig, FastCdcStream, CDC_CHUNK_REF_PREFIX, CDC_MANIFEST_REF_PREFIX,
    CDC_MANIFEST_VERSION, DEFAULT_CDC_AVG_SIZE, DEFAULT_CDC_MAX_SIZE, DEFAULT_CDC_MIN_SIZE,
    DEFAULT_CDC_NORMALIZATION_LEVEL, MIN_ALLOWED_CDC_CHUNK_SIZE,
};
pub use conflict_merge::{
    classify_office_lock_file, detect_merge_format, find_active_office_locks,
    is_office_lock_or_temp_file, merge_csv_3way, merge_json_3way, merge_text_3way,
    office_lock_matches_target, parse_csv_rfc4180, serialize_csv_rfc4180, three_way_semantic_merge,
    CsvTable, OfficeLockKind, OfficeLockMatch, SemanticConflictDetail, SemanticMergeFormat,
    SemanticMergeOptions, SemanticMergeOutcome, SemanticMergeStats,
    DEFAULT_MAX_SEMANTIC_MERGE_BYTES,
};
pub use crypt::{
    build_crypt_fastcdc_config, constant_time_eq, is_odc1_ciphertext,
    is_url_safe_encrypted_segment, CryptChunkMode, CryptMasterKey, CryptStreamInfo,
    DecryptedCasBlob, EncryptedCasBlob, PersonalVaultOverlay, VaultInitOptions,
    VaultStatusSnapshot, VaultVerifyFailure, VaultVerifyReport, CRYPT_FILE_MAGIC,
    CRYPT_FORMAT_VERSION, CRYPT_HEADER_LEN, CRYPT_SEGMENT_PREFIX, CRYPT_TRAILER_LEN,
    DEFAULT_CRYPT_CHUNK_SIZE, DEFAULT_CRYPT_KDF_ITERATIONS, DEFAULT_CRYPT_VAULT_ID,
    DEFAULT_PERSONAL_VAULT_AUTO_LOCK_SECS, MAX_CRYPT_CHUNK_SIZE, VAULT_SESSION_KEY_FILENAME,
};
pub use db::{
    current_time_ns, AuditLogEntry, CasBlobRow, CasRefRow, ComplianceAuditRow, ConflictRecord,
    DriveRecord, LockedItemRecord, ModeMigrationItemRecord, ModeMigrationRecord, PendingDownload,
    PendingUpload, PlaceholderState, SharePointGovernanceRecord, SharePointLibraryRecord,
    SharedMountRecord, SyncDb, ThrottleStateRecord, TrackedItem, VaultItemMeta, VaultOverlayRecord,
    VfsInodeRow, VfsPendingOpRow, DB_SCHEMA_VERSION, DEFAULT_DRIVE_ID, STATE_DB_FILENAME,
};
pub use disk_sync::{
    ConflictResolutionReport, ConflictResolutionStrategy, DehydrationReport, DiskSyncClient,
    DiskSyncConfig, DiskSyncReport, LockedRetryReport, MultiDriveManager, SharedMountSyncReport,
    SyncRunOptions, VaultRotationReport,
};
pub use error::CoreError;
pub use graph::{
    ByteRange, DeletedFacet, DeltaAccumulator, DeltaPage, DeltaPageStatus, DriveItem,
    DriveItemVersion, FileFacet, FolderFacet, HashesFacet, IdentityFacet, IdentitySetFacet,
    ItemReference, PermissionFacet, PublicationFacet, RemoteItemFacet, RetentionLabelFacet,
    RetentionLabelSettings, SharedDriveItem, SharedFacet, SharedPermission, SharedWithMeItem,
    TrashItem, UploadChunkResponse, UploadSession, UploadSessionPlanner, UploadSessionState,
    DEFAULT_UPLOAD_CHUNK_SIZE, UPLOAD_CHUNK_ALIGNMENT,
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
pub use lan_sync::{
    read_raw_odlp_frame, write_raw_odlp_frame, LanHandshakeInfo, LanHaveResponse,
    LanManifestSummary, LanPeerClient, LanPeerEndpoint, LanPeerServer, LanPeerServerConfig,
    LanPeerServerStats, LanPullReport, LanWorkspaceKey, DEFAULT_LAN_IO_TIMEOUT_MS,
    DEFAULT_LAN_SYNC_PORT, DEFAULT_LAN_WORKSPACE_ID, LAN_AUTH_NONCE_LEN, LAN_SYNC_PROTOCOL_VERSION,
    MAX_LAN_FRAME_BYTES,
};
pub use local_sync::{
    load_ignore_rules, load_sync_list, scan_directory_tree, scan_directory_tree_with_report,
    sync_local_with_mock_remote, LocalSyncReport, STATE_JOURNAL_FILENAME,
};
pub use metrics::{
    collect_metrics_snapshot, compute_dedup_ratio, parse_prometheus_text,
    render_combined_prometheus, render_combined_prometheus_at, render_telemetry_prometheus,
    CasTelemetry, DriveTelemetry, MetricsRegistry, MetricsSnapshot, ParsedPrometheusDoc,
    PrometheusSample, METRIC_BYTES_DOWNLOADED, METRIC_BYTES_UPLOADED, METRIC_CONFLICTS_AUTO_MERGED,
    METRIC_SHAREPOINT_RETENTION_BLOCKED, METRIC_SYNC_ERRORS,
};
pub use migrate::{
    path_matches_pin_rule, run_mode_migration, MigrationOptions, MigrationReport, SyncStorageMode,
};
pub use observability::{
    collect_status_report, render_prometheus_metrics, run_doctor, DoctorReport, DriveStatusSummary,
    MetricsHttpServer, SyncStatusReport,
};
pub use policy::{
    canonical_combining_class, glob_match, normalize_rel_path, to_nfc, to_nfd,
    unicode_canonical_eq, unicode_case_insensitive_eq, validate_directory_tree, validate_path,
    validate_paths, validate_segment, CaseCollision, IgnorePattern, IgnoreRules, PathViolation,
    PathViolationKind, SyncList, SyncListRule, UnicodeNormalizationCollision, ValidationReport,
    FORBIDDEN_CHARS, ONEDRIVE_MAX_PATH_UTF16, ONEDRIVE_MAX_SEGMENT_UTF16, RESERVED_EXACT_NAMES,
    RESERVED_WINDOWS_NAMES, SYNC_LIST_FILENAME,
};
pub use quickxorhash::{
    base64_encode, hex_encode, quickxorhash_base64, quickxorhash_bytes, quickxorhash_file,
    quickxorhash_hex, quickxorhash_reader, QuickXorHash, QUICKXOR_DIGEST_BYTES, QUICKXOR_SHIFT,
    QUICKXOR_WIDTH_BITS,
};
pub use safety::{
    evaluate_mass_delete_guard, make_restored_copy_path, make_version_backup_path, sha256_file,
    ItemDigestRecord, MassDeleteAlert, MassDeleteDirection, MassDeletePolicy, ScrubFinding,
    ScrubIssueKind, ScrubOptions, ScrubRepairQueueRecord, ScrubReport, TrashRestoreReport,
    VersionDownloadReport, VersionRestoreReport, DEFAULT_MASS_DELETE_MIN_FILES,
};
pub use security::{
    apply_executable_bit, classify_non_regular_entry, is_file_executable,
    preserve_permissions_before_rename, resolve_confined_path, validate_confined_rel_path,
    validate_parent_reference_cycles, validate_remote_drive_item, LocalSpecialKind,
    SkippedLocalEntry, MAX_PARENT_CHAIN_DEPTH,
};
pub use sharepoint::{
    evaluate_checkout_guard, evaluate_retention_guard, governance_from_drive_item,
    CheckOutGuardDecision, GovernanceOperation, RetentionGuardDecision,
    SharePointGovernanceSnapshot, SharePointLibraryBinding, SharePointOrgBinder,
    SharePointOrgSyncReport,
};
pub use simulator::{MockClient, MockGraphServer, MockLocalEntry, SyncRunOutcome};
pub use sync_engine::{
    make_conflict_copy_path, make_unicode_collision_copy_path, plan_sync, plan_three_way_sync,
    ConflictSide, EntryKind, SyncAction, SyncConfig, SyncEntry, SyncPlan, SyncState, TreeSnapshot,
};
pub use throttle::{
    compute_burst_bytes, PauseStatus, ScheduledBandwidthThrottler, ThrottleConfig,
    ThrottleDecision, ThrottleOutcome, ThrottlerSnapshot, DEFAULT_THROTTLE_BURST_MS,
    MAX_THROTTLE_BURST_MS,
};
pub use transfer::{
    BandwidthSchedule, BandwidthWindow, EffectiveBandwidthLimit, RateLimiter, RateLimiterStats,
    TokenBucket, TransferPool, Weekday, DEFAULT_MAX_CONCURRENT_TRANSFERS,
    MAX_CONCURRENT_TRANSFERS_LIMIT, MINUTES_PER_DAY,
};
pub use unicode_norm::{canonical_unicode_key, is_nfc, to_nfc_cow, to_nfd_cow};
pub use vault::{
    aes256_gcm_decrypt, aes256_gcm_encrypt, base32_decode, base32_encode_lower, hkdf_sha256_32,
    hmac_sha256, pbkdf2_hmac_sha256_32, sha256, Sha256, VaultKey, VaultKeyRing, AES_GCM_NONCE_LEN,
    AES_GCM_TAG_LEN, DEFAULT_VAULT_CHUNK_SIZE, MAX_VAULT_CHUNK_SIZE, VAULT_FILE_MAGIC,
    VAULT_FORMAT_VERSION, VAULT_HEADER_LEN, VAULT_SEGMENT_PREFIX,
};
pub use vfs::{
    OpenFlags, PosixErrno, PosixError, VfsAttr, VfsConfig, VfsDirEntry, VfsFileHandle, VfsFileType,
    VfsFlushReport, VfsProjection, VfsRefreshReport, VfsStats, VFS_ROOT_INO,
};
pub use watch::{
    is_editor_temp_path, run_watch_loop, CoalescedEvent, CoalescedEventKind, EventCoalescer,
    RawFsEvent, RawFsEventKind, WatchConfig, WatchShutdownToken, WatchStats,
};
