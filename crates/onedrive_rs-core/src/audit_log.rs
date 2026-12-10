use crate::auth::redact_with_known;
use crate::db::{current_time_ns, ComplianceAuditRow, ComplianceChainBatchItem, SyncDb};
use crate::quickxorhash::hex_encode;
use crate::vault::Sha256;
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Genesis `prev_hash` anchoring sequence number 1 of the SHA-256 compliance audit chain.
pub const AUDIT_GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Domain separation prefix mixed into every compliance audit chain SHA-256 digest.
const AUDIT_HASH_DOMAIN: &[u8] = b"onedrive-rs-audit-chain-v1\0";

/// CSV header row for RFC 4180 compliance audit log exports.
pub const COMPLIANCE_AUDIT_CSV_HEADER: &str =
    "seq,timestamp_ns,timestamp_rfc3339,drive_id,actor,action,path,content_hash,prev_hash,entry_hash,detail";

/// Security & governance event kinds recorded in the append-only SHA-256 hash-chained audit journal.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceAction {
    Upload,
    Download,
    Delete,
    SemanticMerge,
    ConflictCopy,
    OfficeLockDeferred,
    SharepointCheckoutBlocked,
    RetentionDeleteBlocked,
    VaultLocked,
    LanPeerPull,
}

/// Complete canonical list of all 10 security & governance compliance event kinds.
pub const ALL_COMPLIANCE_ACTIONS: &[ComplianceAction] = &[
    ComplianceAction::Upload,
    ComplianceAction::Download,
    ComplianceAction::Delete,
    ComplianceAction::SemanticMerge,
    ComplianceAction::ConflictCopy,
    ComplianceAction::OfficeLockDeferred,
    ComplianceAction::SharepointCheckoutBlocked,
    ComplianceAction::RetentionDeleteBlocked,
    ComplianceAction::VaultLocked,
    ComplianceAction::LanPeerPull,
];

impl ComplianceAction {
    /// Canonical snake_case event identifier persisted in SQLite and included in `entry_hash`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
            Self::Delete => "delete",
            Self::SemanticMerge => "semantic_merge",
            Self::ConflictCopy => "conflict_copy",
            Self::OfficeLockDeferred => "office_lock_deferred",
            Self::SharepointCheckoutBlocked => "sharepoint_checkout_blocked",
            Self::RetentionDeleteBlocked => "retention_delete_blocked",
            Self::VaultLocked => "vault_locked",
            Self::LanPeerPull => "lan_peer_pull",
        }
    }

    /// Parses a CLI or query filter string into a canonical `ComplianceAction`.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "upload" => Ok(Self::Upload),
            "download" => Ok(Self::Download),
            "delete" => Ok(Self::Delete),
            "semantic_merge" => Ok(Self::SemanticMerge),
            "conflict_copy" => Ok(Self::ConflictCopy),
            "office_lock_deferred" => Ok(Self::OfficeLockDeferred),
            "sharepoint_checkout_blocked" => Ok(Self::SharepointCheckoutBlocked),
            "retention_delete_blocked" => Ok(Self::RetentionDeleteBlocked),
            "vault_locked" => Ok(Self::VaultLocked),
            "lan_peer_pull" => Ok(Self::LanPeerPull),
            _ => Err(CoreError::AuditQuery(format!(
                "unknown compliance audit action '{raw}'; expected one of: upload, download, delete, semantic_merge, conflict_copy, office_lock_deferred, sharepoint_checkout_blocked, retention_delete_blocked, vault_locked, lan_peer_pull"
            ))),
        }
    }
}

/// Supported compliance audit log export formats (`audit-log --export json|jsonl|csv`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditExportFormat {
    Json,
    Jsonl,
    Csv,
}

impl AuditExportFormat {
    /// Parses `json`, `jsonl`, or `csv` (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            "csv" => Ok(Self::Csv),
            other => Err(CoreError::AuditQuery(format!(
                "unsupported audit export format '{other}'; expected json, jsonl, or csv"
            ))),
        }
    }
}

/// A single cryptographically chained compliance audit log entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComplianceAuditEntry {
    pub seq: u64,
    pub drive_id: String,
    pub timestamp_ns: i64,
    pub timestamp_rfc3339: String,
    pub actor: String,
    pub action: String,
    pub path: String,
    pub content_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl From<ComplianceAuditRow> for ComplianceAuditEntry {
    fn from(row: ComplianceAuditRow) -> Self {
        let timestamp_rfc3339 = format_timestamp_rfc3339(row.timestamp_ns);
        Self {
            seq: row.seq,
            drive_id: row.drive_id,
            timestamp_ns: row.timestamp_ns,
            timestamp_rfc3339,
            actor: row.actor,
            action: row.action,
            path: row.path,
            content_hash: row.content_hash,
            detail: row.detail,
            prev_hash: row.prev_hash,
            entry_hash: row.entry_hash,
        }
    }
}

/// Input specification for batch compliance audit appends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceEventInput {
    pub drive_id: Option<String>,
    pub timestamp_ns: i64,
    pub actor: String,
    pub action: ComplianceAction,
    pub path: String,
    pub content_hash: String,
    pub detail: String,
}

/// Query filter for `audit-log --since ... --action ...`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditQueryFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Classification of cryptographic tampering detected by `verify-chain`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ChainTamperKind {
    /// First row does not start at `seq == 1` (leading genesis row(s) deleted).
    MissingGenesisRow,
    /// First row's `prev_hash` does not equal `AUDIT_GENESIS_PREV_HASH`.
    InvalidGenesisPrevHash,
    /// Non-contiguous sequence number (deleted or reordered row).
    SequenceGapOrReorder,
    /// `row.prev_hash != previous.entry_hash` (broken chain link from deletion/reordering/edit).
    BrokenPrevHashLink,
    /// Recomputed `SHA256(prev_hash || seq || timestamp || actor || action || path || content_hash)` mismatches `entry_hash`.
    EntryHashMismatch,
    /// Persisted head anchor indicates more rows than exist in the journal (tail deletion/truncation).
    TailTruncated,
    /// Head hash mismatches persisted anchor or caller-pinned `--expected-head-hash`.
    AnchorMismatch,
    /// Hash field is not a valid 64-character lowercase hex SHA-256 digest.
    MalformedHash,
}

/// Detailed tamper finding produced by `verify_audit_chain`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainViolation {
    pub seq: u64,
    pub kind: ChainTamperKind,
    pub expected: String,
    pub actual: String,
    pub detail: String,
}

/// Structured verification report returned by `verify_audit_chain` / `onedrive-rs verify-chain`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainVerificationReport {
    pub valid: bool,
    pub total_entries: usize,
    pub verified_entries: usize,
    pub head_seq: u64,
    pub head_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_head_hash: Option<String>,
    pub violations: Vec<ChainViolation>,
}

/// Computes the canonical tamper-evident SHA-256 chain hash:
/// `entry_hash = SHA256(prev_hash || seq || timestamp || actor || action || path || content_hash)`.
///
/// Uses domain separation and big-endian length-prefix framing on every variable-length string so
/// adjacent fields can never collide across boundaries.
#[must_use]
pub fn compute_compliance_entry_hash(
    prev_hash: &str,
    seq: u64,
    timestamp_ns: i64,
    actor: &str,
    action: &str,
    path: &str,
    content_hash: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(AUDIT_HASH_DOMAIN);
    update_len_prefixed(&mut h, prev_hash.as_bytes());
    h.update(&seq.to_be_bytes());
    h.update(&timestamp_ns.to_be_bytes());
    update_len_prefixed(&mut h, actor.as_bytes());
    update_len_prefixed(&mut h, action.as_bytes());
    update_len_prefixed(&mut h, path.as_bytes());
    update_len_prefixed(&mut h, content_hash.as_bytes());
    hex_encode(&h.finalize())
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_be_bytes());
    hasher.update(bytes);
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Appends a single security/governance compliance event using the current UTC wall-clock timestamp.
pub fn record_compliance_event(
    db: &mut SyncDb,
    actor: &str,
    action: ComplianceAction,
    path: &str,
    content_hash: &str,
    detail: &str,
) -> Result<ComplianceAuditEntry, CoreError> {
    record_compliance_event_at(
        db,
        None,
        current_time_ns(),
        actor,
        action,
        path,
        content_hash,
        detail,
    )
}

/// Appends a single compliance event at an explicit `timestamp_ns` and optional `drive_id`.
#[allow(clippy::too_many_arguments)]
pub fn record_compliance_event_at(
    db: &mut SyncDb,
    drive_id: Option<&str>,
    timestamp_ns: i64,
    actor: &str,
    action: ComplianceAction,
    path: &str,
    content_hash: &str,
    detail: &str,
) -> Result<ComplianceAuditEntry, CoreError> {
    let row = db.append_compliance_chain_row(
        drive_id,
        timestamp_ns,
        actor,
        action.as_str(),
        path,
        content_hash,
        detail,
        compute_compliance_entry_hash,
        AUDIT_GENESIS_PREV_HASH,
    )?;
    Ok(ComplianceAuditEntry::from(row))
}

/// Appends a single compliance event while additionally scrubbing any caller-known secret literals
/// (such as workspace PSKs or vault passphrases) before hashing and persisting to SQLite.
#[allow(clippy::too_many_arguments)]
pub fn record_compliance_event_redacted(
    db: &mut SyncDb,
    drive_id: Option<&str>,
    timestamp_ns: i64,
    actor: &str,
    action: ComplianceAction,
    path: &str,
    content_hash: &str,
    detail: &str,
    known_secrets: &[&str],
) -> Result<ComplianceAuditEntry, CoreError> {
    let secrets: Vec<String> = known_secrets.iter().map(|s| (*s).to_string()).collect();
    let a = redact_with_known(actor, &secrets);
    let p = redact_with_known(path, &secrets);
    let ch = redact_with_known(content_hash, &secrets);
    let d = redact_with_known(detail, &secrets);
    record_compliance_event_at(db, drive_id, timestamp_ns, &a, action, &p, &ch, &d)
}

/// Atomically appends a batch of hash-chained compliance events inside a single `BEGIN IMMEDIATE`
/// SQLite WAL transaction.
pub fn record_compliance_events_batch(
    db: &mut SyncDb,
    events: &[ComplianceEventInput],
) -> Result<Vec<ComplianceAuditEntry>, CoreError> {
    let items: Vec<ComplianceChainBatchItem<'_>> = events
        .iter()
        .map(|e| ComplianceChainBatchItem {
            drive_id: e.drive_id.as_deref(),
            timestamp_ns: e.timestamp_ns,
            actor: e.actor.as_str(),
            action: e.action.as_str(),
            path: e.path.as_str(),
            content_hash: e.content_hash.as_str(),
            detail: e.detail.as_str(),
        })
        .collect();
    let rows = db.append_compliance_chain_batch(
        &items,
        compute_compliance_entry_hash,
        AUDIT_GENESIS_PREV_HASH,
    )?;
    Ok(rows.into_iter().map(ComplianceAuditEntry::from).collect())
}

/// Queries the compliance audit log in deterministic `seq ASC` order, applying optional
/// `--since`, `--until`, `--action`, `--drive-id`, `--actor`, `--path-prefix`, and `--limit` filters.
pub fn query_compliance_audit(
    db: &SyncDb,
    filter: &AuditQueryFilter,
) -> Result<Vec<ComplianceAuditEntry>, CoreError> {
    let allowed_actions: BTreeSet<String> = filter
        .actions
        .iter()
        .map(|a| ComplianceAction::parse(a).map(|c| c.as_str().to_string()))
        .collect::<Result<BTreeSet<_>, _>>()?;

    let rows = db.list_all_compliance_chain_rows()?;
    let mut out = Vec::new();
    for row in rows {
        if let Some(since) = filter.since_ns {
            if row.timestamp_ns < since {
                continue;
            }
        }
        if let Some(until) = filter.until_ns {
            if row.timestamp_ns > until {
                continue;
            }
        }
        if !allowed_actions.is_empty() && !allowed_actions.contains(&row.action) {
            continue;
        }
        if let Some(ref drv) = filter.drive_id {
            if row.drive_id != *drv {
                continue;
            }
        }
        if let Some(ref actor) = filter.actor {
            if row.actor != *actor {
                continue;
            }
        }
        if let Some(ref prefix) = filter.path_prefix {
            if !row.path.starts_with(prefix) {
                continue;
            }
        }
        out.push(ComplianceAuditEntry::from(row));
        if let Some(lim) = filter.limit {
            if out.len() >= lim {
                break;
            }
        }
    }
    Ok(out)
}

/// Cryptographically verifies the entire append-only SHA-256 hash chain in `compliance_audit_chain`,
/// detecting ANY modified field, deleted row (genesis, interior, or tail), reordered/swapped rows,
/// malformed digest, or anchor mismatch.
pub fn verify_audit_chain(db: &SyncDb) -> Result<ChainVerificationReport, CoreError> {
    verify_audit_chain_with_expected_head(db, None)
}

/// Verifies the compliance audit chain and additionally asserts the chain head matches an optional
/// externally pinned root-of-trust digest (`--expected-head-hash`).
pub fn verify_audit_chain_with_expected_head(
    db: &SyncDb,
    expected_head_hash: Option<&str>,
) -> Result<ChainVerificationReport, CoreError> {
    let rows = db.list_all_compliance_chain_rows()?;
    let (anchor_seq, anchor_hash) = db.get_compliance_chain_anchor()?;
    let expected_head_norm = expected_head_hash.map(|s| s.trim().to_ascii_lowercase());

    let mut violations = Vec::new();
    let mut verified_entries = 0usize;
    let mut expected_seq = 1u64;
    let mut expected_prev_hash = AUDIT_GENESIS_PREV_HASH.to_string();
    let mut head_seq = 0u64;
    let mut head_hash = AUDIT_GENESIS_PREV_HASH.to_string();

    for (idx, row) in rows.iter().enumerate() {
        let mut row_valid = true;

        if !is_valid_sha256_hex(&row.prev_hash) {
            row_valid = false;
            violations.push(ChainViolation {
                seq: row.seq,
                kind: ChainTamperKind::MalformedHash,
                expected: "64-char lowercase hex SHA-256".to_string(),
                actual: row.prev_hash.clone(),
                detail: format!("row seq={} has malformed prev_hash", row.seq),
            });
        }
        if !is_valid_sha256_hex(&row.entry_hash) {
            row_valid = false;
            violations.push(ChainViolation {
                seq: row.seq,
                kind: ChainTamperKind::MalformedHash,
                expected: "64-char lowercase hex SHA-256".to_string(),
                actual: row.entry_hash.clone(),
                detail: format!("row seq={} has malformed entry_hash", row.seq),
            });
        }

        if idx == 0 {
            if row.seq != 1 {
                row_valid = false;
                violations.push(ChainViolation {
                    seq: row.seq,
                    kind: ChainTamperKind::MissingGenesisRow,
                    expected: "1".to_string(),
                    actual: row.seq.to_string(),
                    detail: format!(
                        "first compliance audit row has seq={}, expected genesis seq=1 (leading row(s) deleted)",
                        row.seq
                    ),
                });
            }
            if row.prev_hash != AUDIT_GENESIS_PREV_HASH {
                row_valid = false;
                violations.push(ChainViolation {
                    seq: row.seq,
                    kind: ChainTamperKind::InvalidGenesisPrevHash,
                    expected: AUDIT_GENESIS_PREV_HASH.to_string(),
                    actual: row.prev_hash.clone(),
                    detail: format!(
                        "first compliance audit row seq={} does not chain from genesis prev_hash",
                        row.seq
                    ),
                });
            }
        } else {
            if row.seq != expected_seq {
                row_valid = false;
                violations.push(ChainViolation {
                    seq: row.seq,
                    kind: ChainTamperKind::SequenceGapOrReorder,
                    expected: expected_seq.to_string(),
                    actual: row.seq.to_string(),
                    detail: format!(
                        "sequence discontinuity at row {}: expected seq={}, found seq={}",
                        idx, expected_seq, row.seq
                    ),
                });
            }
            if row.prev_hash != expected_prev_hash {
                row_valid = false;
                violations.push(ChainViolation {
                    seq: row.seq,
                    kind: ChainTamperKind::BrokenPrevHashLink,
                    expected: expected_prev_hash.clone(),
                    actual: row.prev_hash.clone(),
                    detail: format!(
                        "broken hash chain link at seq={}: prev_hash does not match previous entry_hash",
                        row.seq
                    ),
                });
            }
        }

        let recomputed = compute_compliance_entry_hash(
            &row.prev_hash,
            row.seq,
            row.timestamp_ns,
            &row.actor,
            &row.action,
            &row.path,
            &row.content_hash,
        );
        if recomputed != row.entry_hash {
            row_valid = false;
            violations.push(ChainViolation {
                seq: row.seq,
                kind: ChainTamperKind::EntryHashMismatch,
                expected: recomputed,
                actual: row.entry_hash.clone(),
                detail: format!(
                    "entry_hash mismatch at seq={} (row payload or digest was modified)",
                    row.seq
                ),
            });
        }

        if row_valid {
            verified_entries += 1;
        }
        head_seq = row.seq;
        head_hash = row.entry_hash.clone();
        expected_seq = row.seq.saturating_add(1);
        expected_prev_hash = row.entry_hash.clone();
    }

    // Verify persisted chain head anchor in `sync_meta` to catch tail truncation / complete wipes!
    if let Some(a_seq) = anchor_seq {
        if head_seq < a_seq || (a_seq > 0 && rows.is_empty()) {
            violations.push(ChainViolation {
                seq: a_seq,
                kind: ChainTamperKind::TailTruncated,
                expected: a_seq.to_string(),
                actual: head_seq.to_string(),
                detail: format!(
                    "compliance audit tail truncated: anchor expects head_seq={a_seq}, table ends at seq={head_seq}"
                ),
            });
        } else if head_seq != a_seq {
            violations.push(ChainViolation {
                seq: head_seq,
                kind: ChainTamperKind::AnchorMismatch,
                expected: a_seq.to_string(),
                actual: head_seq.to_string(),
                detail: format!("head_seq={head_seq} does not match persisted anchor_seq={a_seq}"),
            });
        }
    }
    if let Some(ref a_hash) = anchor_hash {
        if rows.is_empty() && anchor_seq.unwrap_or(0) > 0 {
            // Already flagged as TailTruncated above; also record anchor hash mismatch if distinct.
            violations.push(ChainViolation {
                seq: anchor_seq.unwrap_or(0),
                kind: ChainTamperKind::AnchorMismatch,
                expected: a_hash.clone(),
                actual: head_hash.clone(),
                detail: "compliance audit chain empty despite persisted head hash anchor"
                    .to_string(),
            });
        } else if !rows.is_empty() && head_hash != *a_hash {
            violations.push(ChainViolation {
                seq: head_seq,
                kind: ChainTamperKind::AnchorMismatch,
                expected: a_hash.clone(),
                actual: head_hash.clone(),
                detail: format!("head_hash at seq={head_seq} does not match persisted anchor_hash"),
            });
        }
    }

    // Verify optional caller-supplied external root-of-trust head hash.
    if let Some(ref pinned) = expected_head_norm {
        if !is_valid_sha256_hex(pinned) || head_hash != *pinned {
            violations.push(ChainViolation {
                seq: head_seq,
                kind: ChainTamperKind::AnchorMismatch,
                expected: pinned.clone(),
                actual: head_hash.clone(),
                detail: "chain head_hash does not match externally pinned --expected-head-hash"
                    .to_string(),
            });
        }
    }

    Ok(ChainVerificationReport {
        valid: violations.is_empty(),
        total_entries: rows.len(),
        verified_entries,
        head_seq,
        head_hash,
        anchor_seq,
        anchor_hash,
        expected_head_hash: expected_head_norm,
        violations,
    })
}

/// Neutralizes OWASP CSV formula injection (CWE-1236) by prepending a literal single-quote `'`
/// whenever a cell begins (directly or after leading whitespace/control characters) with a
/// spreadsheet formula trigger (`=`, `+`, `-`, `@`, `\t`, `\r`, or `|`), and strips NUL bytes.
#[must_use]
pub fn sanitize_csv_formula_cell(raw: &str) -> String {
    let cleaned = raw.replace('\0', "");
    let trimmed_start = cleaned.trim_start_matches([' ', '\t', '\r', '\n']);
    let dangerous_first = cleaned
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r' | '|'));
    let dangerous_after_ws = trimmed_start
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '|'));
    if dangerous_first || dangerous_after_ws {
        format!("'{cleaned}")
    } else {
        cleaned
    }
}

/// Formats a single cell as formula-safe RFC 4180 CSV (quoting and doubling internal `"` when needed).
#[must_use]
pub fn escape_csv_field(raw: &str) -> String {
    let safe = sanitize_csv_formula_cell(raw);
    let needs_quotes = safe.contains(',')
        || safe.contains('"')
        || safe.contains('\n')
        || safe.contains('\r')
        || safe.starts_with(' ')
        || safe.ends_with(' ');
    if needs_quotes {
        let escaped = safe.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        safe
    }
}

/// Exports compliance audit entries in deterministic `json`, `jsonl`, or formula-safe RFC 4180 `csv`.
pub fn export_compliance_audit(
    entries: &[ComplianceAuditEntry],
    format: AuditExportFormat,
) -> Result<String, CoreError> {
    match format {
        AuditExportFormat::Json => Ok(serde_json::to_string_pretty(entries)?),
        AuditExportFormat::Jsonl => {
            let mut out = String::new();
            for entry in entries {
                let line = serde_json::to_string(entry)?;
                out.push_str(&line);
                out.push('\n');
            }
            Ok(out)
        }
        AuditExportFormat::Csv => {
            let mut out =
                String::with_capacity(entries.len().saturating_mul(256).saturating_add(128));
            out.push_str(COMPLIANCE_AUDIT_CSV_HEADER);
            out.push('\n');
            for e in entries {
                let seq_s = e.seq.to_string();
                let ts_s = e.timestamp_ns.to_string();
                let cols = [
                    seq_s.as_str(),
                    ts_s.as_str(),
                    e.timestamp_rfc3339.as_str(),
                    e.drive_id.as_str(),
                    e.actor.as_str(),
                    e.action.as_str(),
                    e.path.as_str(),
                    e.content_hash.as_str(),
                    e.prev_hash.as_str(),
                    e.entry_hash.as_str(),
                    e.detail.as_str(),
                ];
                for (i, col) in cols.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    // Numeric seq/timestamp_ns are strictly integers; sanitize all string columns.
                    if i <= 1 {
                        out.push_str(col);
                    } else {
                        out.push_str(&escape_csv_field(col));
                    }
                }
                out.push('\n');
            }
            Ok(out)
        }
    }
}

// ===========================================================================
// Pure-Rust UTC RFC 3339 / ISO-8601 & `--since` Timestamp Formatting & Parsing
// (Howard Hinnant civil calendar algorithm — zero external dependencies, zero panics)
// ===========================================================================

const NANOS_PER_SEC: i64 = 1_000_000_000;
const SECS_PER_DAY: i64 = 86_400;

/// Formats a UTC Unix epoch nanosecond timestamp into deterministic RFC 3339 (`YYYY-MM-DDTHH:MM:SS(.nnnnnnnnn)Z`).
#[must_use]
pub fn format_timestamp_rfc3339(timestamp_ns: i64) -> String {
    let secs = timestamp_ns.div_euclid(NANOS_PER_SEC);
    let subsec_ns = timestamp_ns.rem_euclid(NANOS_PER_SEC);
    let days = secs.div_euclid(SECS_PER_DAY);
    let sod = secs.rem_euclid(SECS_PER_DAY);

    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;

    if subsec_ns == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{subsec_ns:09}Z")
    }
}

/// Converts days since `1970-01-01` to proleptic Gregorian `(year, month 1..=12, day 1..=31)`.
const fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch.saturating_add(719_468);
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Converts proleptic Gregorian `(year, month 1..=12, day 1..=31)` to days since `1970-01-01`.
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parses an RFC 3339 / ISO-8601 timestamp (`YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SSZ`,
/// `YYYY-MM-DDTHH:MM:SS.fffffffffZ`, or `YYYY-MM-DDTHH:MM:SS±HH:MM`) into UTC nanoseconds since epoch.
pub fn parse_rfc3339_ns(raw: &str) -> Result<i64, CoreError> {
    let s = raw.trim();
    if s.len() < 10 {
        return Err(CoreError::AuditQuery(format!(
            "invalid RFC 3339 timestamp '{raw}'"
        )));
    }
    let date_part = s
        .get(0..10)
        .ok_or_else(|| CoreError::AuditQuery(format!("invalid date in '{raw}'")))?;
    let mut d_parts = date_part.split('-');
    let year_s = d_parts
        .next()
        .ok_or_else(|| CoreError::AuditQuery(format!("missing year in '{raw}'")))?;
    let month_s = d_parts
        .next()
        .ok_or_else(|| CoreError::AuditQuery(format!("missing month in '{raw}'")))?;
    let day_s = d_parts
        .next()
        .ok_or_else(|| CoreError::AuditQuery(format!("missing day in '{raw}'")))?;
    if d_parts.next().is_some() || year_s.len() != 4 || month_s.len() != 2 || day_s.len() != 2 {
        return Err(CoreError::AuditQuery(format!(
            "invalid YYYY-MM-DD date '{date_part}'"
        )));
    }
    let year: i64 = year_s
        .parse()
        .map_err(|_| CoreError::AuditQuery(format!("invalid year '{year_s}'")))?;
    let month: u32 = month_s
        .parse()
        .map_err(|_| CoreError::AuditQuery(format!("invalid month '{month_s}'")))?;
    let day: u32 = day_s
        .parse()
        .map_err(|_| CoreError::AuditQuery(format!("invalid day '{day_s}'")))?;
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return Err(CoreError::AuditQuery(format!(
            "calendar date out of range: {year:04}-{month:02}-{day:02}"
        )));
    }

    let days = days_from_civil(year, month, day);
    if s.len() == 10 {
        return days
            .checked_mul(SECS_PER_DAY)
            .and_then(|sec| sec.checked_mul(NANOS_PER_SEC))
            .ok_or_else(|| CoreError::AuditQuery(format!("timestamp overflow for '{raw}'")));
    }

    let sep = s.as_bytes().get(10).copied().unwrap_or(0);
    if sep != b'T' && sep != b't' && sep != b' ' {
        return Err(CoreError::AuditQuery(format!(
            "expected 'T' separator in timestamp '{raw}'"
        )));
    }
    let time_and_tz = s
        .get(11..)
        .ok_or_else(|| CoreError::AuditQuery(format!("missing time component in '{raw}'")))?;
    if time_and_tz.len() < 8 {
        return Err(CoreError::AuditQuery(format!(
            "truncated time component in '{raw}'"
        )));
    }

    let hms = time_and_tz
        .get(0..8)
        .ok_or_else(|| CoreError::AuditQuery(format!("invalid HH:MM:SS in '{raw}'")))?;
    let mut t_parts = hms.split(':');
    let hh_s = t_parts
        .next()
        .ok_or_else(|| CoreError::AuditQuery(format!("missing hour in '{raw}'")))?;
    let mm_s = t_parts
        .next()
        .ok_or_else(|| CoreError::AuditQuery(format!("missing minute in '{raw}'")))?;
    let ss_s = t_parts
        .next()
        .ok_or_else(|| CoreError::AuditQuery(format!("missing second in '{raw}'")))?;
    if t_parts.next().is_some() || hh_s.len() != 2 || mm_s.len() != 2 || ss_s.len() != 2 {
        return Err(CoreError::AuditQuery(format!(
            "invalid HH:MM:SS '{hms}' in '{raw}'"
        )));
    }
    let hour: i64 = hh_s
        .parse()
        .map_err(|_| CoreError::AuditQuery(format!("invalid hour '{hh_s}'")))?;
    let minute: i64 = mm_s
        .parse()
        .map_err(|_| CoreError::AuditQuery(format!("invalid minute '{mm_s}'")))?;
    let second: i64 = ss_s
        .parse()
        .map_err(|_| CoreError::AuditQuery(format!("invalid second '{ss_s}'")))?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return Err(CoreError::AuditQuery(format!(
            "time out of range in '{raw}'"
        )));
    }

    let mut rest = time_and_tz.get(8..).unwrap_or("");
    let mut subsec_ns: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 {
            return Err(CoreError::AuditQuery(format!(
                "missing fractional digits in '{raw}'"
            )));
        }
        let frac_str = after_dot
            .get(..frac_len)
            .ok_or_else(|| CoreError::AuditQuery(format!("bad fractional part in '{raw}'")))?;
        let mut scaled = 0i64;
        for (i, b) in frac_str.bytes().enumerate() {
            if i >= 9 {
                break;
            }
            scaled = scaled * 10 + i64::from(b - b'0');
        }
        for _ in frac_len..9 {
            scaled *= 10;
        }
        subsec_ns = scaled;
        rest = after_dot.get(frac_len..).unwrap_or("");
    }

    let tz_offset_secs: i64 = if rest.is_empty() || rest.eq_ignore_ascii_case("Z") {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let sign = if rest.starts_with('+') { 1i64 } else { -1i64 };
        let tz_colon = rest.as_bytes().get(3).copied().unwrap_or(0);
        if tz_colon != b':' {
            return Err(CoreError::AuditQuery(format!(
                "invalid timezone offset '{rest}' in '{raw}'"
            )));
        }
        let tz_h: i64 = rest
            .get(1..3)
            .and_then(|x| x.parse().ok())
            .ok_or_else(|| CoreError::AuditQuery(format!("invalid tz hour in '{raw}'")))?;
        let tz_m: i64 = rest
            .get(4..6)
            .and_then(|x| x.parse().ok())
            .ok_or_else(|| CoreError::AuditQuery(format!("invalid tz minute in '{raw}'")))?;
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return Err(CoreError::AuditQuery(format!(
                "timezone offset out of range in '{raw}'"
            )));
        }
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        return Err(CoreError::AuditQuery(format!(
            "invalid timezone suffix '{rest}' in '{raw}'"
        )));
    };

    let utc_secs = days
        .checked_mul(SECS_PER_DAY)
        .and_then(|d| d.checked_add(hour * 3600 + minute * 60 + second))
        .and_then(|s_tot| s_tot.checked_sub(tz_offset_secs))
        .ok_or_else(|| CoreError::AuditQuery(format!("timestamp overflow for '{raw}'")))?;

    utc_secs
        .checked_mul(NANOS_PER_SEC)
        .and_then(|ns| ns.checked_add(subsec_ns))
        .ok_or_else(|| CoreError::AuditQuery(format!("nanosecond overflow for '{raw}'")))
}

/// Parses `--since` / `--until` timestamps supporting:
/// - RFC 3339 / ISO-8601 (`2026-12-10`, `2026-12-10T09:00:00Z`, `2026-12-10T09:00:00+02:00`)
/// - Explicit unit epochs (`1700000000000000000ns`, `1700000000000ms`)
/// - Relative durations (`60s`, `30m`, `24h`, `7d`, or leading `-24h`) relative to `now_ns`
/// - Bare integer Unix epoch (`< 1e12` = seconds, `1e12..1e15` = milliseconds, `>= 1e15` = nanoseconds)
pub fn parse_since_timestamp_ns(raw: &str, now_ns: i64) -> Result<i64, CoreError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(CoreError::AuditQuery(
            "--since timestamp must not be empty".to_string(),
        ));
    }

    // Explicit epoch nanosecond / millisecond suffix.
    if let Some(num_s) = s.strip_suffix("ns") {
        let v: i64 = num_s
            .trim()
            .parse()
            .map_err(|_| CoreError::AuditQuery(format!("invalid nanosecond timestamp '{raw}'")))?;
        return Ok(v);
    }
    if let Some(num_s) = s.strip_suffix("ms") {
        let v: i64 = num_s
            .trim()
            .parse()
            .map_err(|_| CoreError::AuditQuery(format!("invalid millisecond timestamp '{raw}'")))?;
        return v
            .checked_mul(1_000_000)
            .ok_or_else(|| CoreError::AuditQuery(format!("timestamp overflow for '{raw}'")));
    }

    // RFC 3339 / ISO-8601 date or datetime (contains '-' after index 0).
    if s.len() >= 10 && s.as_bytes().get(4) == Some(&b'-') && s.as_bytes().get(7) == Some(&b'-') {
        return parse_rfc3339_ns(s);
    }

    // Relative duration: `60s`, `30m`, `24h`, `7d` (optional leading `-`).
    let rel = s.strip_prefix('-').unwrap_or(s);
    if let Some(last) = rel.chars().last() {
        if matches!(last, 's' | 'S' | 'm' | 'M' | 'h' | 'H' | 'd' | 'D') && rel.len() >= 2 {
            let num_part = rel.get(..rel.len() - 1).unwrap_or("");
            if num_part.bytes().all(|b| b.is_ascii_digit()) {
                let qty: i64 = num_part.parse().map_err(|_| {
                    CoreError::AuditQuery(format!("invalid relative duration '{raw}'"))
                })?;
                let mult_secs: i64 = match last {
                    's' | 'S' => 1,
                    'm' | 'M' => 60,
                    'h' | 'H' => 3_600,
                    'd' | 'D' => 86_400,
                    _ => 1,
                };
                let delta_ns = qty
                    .checked_mul(mult_secs)
                    .and_then(|sec| sec.checked_mul(NANOS_PER_SEC))
                    .ok_or_else(|| {
                        CoreError::AuditQuery(format!("relative duration overflow '{raw}'"))
                    })?;
                return Ok(now_ns.saturating_sub(delta_ns));
            }
        }
    }

    // Bare integer Unix epoch.
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let val: i64 = s
            .parse()
            .map_err(|_| CoreError::AuditQuery(format!("invalid Unix timestamp '{raw}'")))?;
        if val >= 1_000_000_000_000_000 {
            return Ok(val);
        }
        if val >= 1_000_000_000_000 {
            return val
                .checked_mul(1_000_000)
                .ok_or_else(|| CoreError::AuditQuery(format!("timestamp overflow for '{raw}'")));
        }
        return val
            .checked_mul(NANOS_PER_SEC)
            .ok_or_else(|| CoreError::AuditQuery(format!("timestamp overflow for '{raw}'")));
    }

    Err(CoreError::AuditQuery(format!(
        "unrecognized --since timestamp '{raw}'; expected RFC 3339 (e.g. 2026-12-10T00:00:00Z), relative duration (e.g. 24h, 7d), or Unix epoch"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_roundtrip_and_leap_year_validation() {
        assert_eq!(format_timestamp_rfc3339(0), "1970-01-01T00:00:00Z");
        let leap = parse_rfc3339_ns("2024-02-29T12:34:56.789000000Z").expect("leap");
        assert_eq!(
            format_timestamp_rfc3339(leap),
            "2024-02-29T12:34:56.789000000Z"
        );
        assert!(parse_rfc3339_ns("2025-02-29T00:00:00Z").is_err());

        let tz = parse_rfc3339_ns("2026-12-10T12:00:00+02:00").expect("tz");
        let utc = parse_rfc3339_ns("2026-12-10T10:00:00Z").expect("utc");
        assert_eq!(tz, utc);
    }

    #[test]
    fn csv_formula_injection_neutralized() {
        assert_eq!(
            sanitize_csv_formula_cell("=CMD|' /C calc'!A0"),
            "'=CMD|' /C calc'!A0"
        );
        assert_eq!(sanitize_csv_formula_cell("+1+1"), "'+1+1");
        assert_eq!(sanitize_csv_formula_cell("-2+3"), "'-2+3");
        assert_eq!(sanitize_csv_formula_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(sanitize_csv_formula_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(
            sanitize_csv_formula_cell("   =HYPERLINK()"),
            "'   =HYPERLINK()"
        );
        assert_eq!(
            sanitize_csv_formula_cell("docs/report.pdf"),
            "docs/report.pdf"
        );
    }

    #[test]
    fn hash_chain_and_verify_basic() {
        let mut db = SyncDb::open_in_memory().expect("db");
        let e1 = record_compliance_event_at(
            &mut db,
            Some("me"),
            1_000_000_000,
            "alice@example.com",
            ComplianceAction::Upload,
            "docs/a.txt",
            "qxh-a",
            "simple upload",
        )
        .expect("e1");
        let e2 = record_compliance_event_at(
            &mut db,
            Some("me"),
            2_000_000_000,
            "alice@example.com",
            ComplianceAction::Download,
            "docs/b.txt",
            "qxh-b",
            "download",
        )
        .expect("e2");
        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_hash, AUDIT_GENESIS_PREV_HASH);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);

        let report = verify_audit_chain(&db).expect("verify");
        assert!(report.valid);
        assert_eq!(report.total_entries, 2);
        assert_eq!(report.head_hash, e2.entry_hash);
    }
}
