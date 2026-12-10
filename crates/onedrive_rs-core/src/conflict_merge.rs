//! 3-Way Semantic Conflict Auto-Merger (JSON, RFC 4180 CSV, Markdown/Text LCS)
//! and Microsoft Office / LibreOffice Temporary Lock-File Grace Deferral.
//!
//! Pure-Rust, deterministic, `#![forbid(unsafe_code)]`, zero panics / zero indexing.

use crate::policy::normalize_rel_path;
use crate::quickxorhash::{hex_encode, quickxorhash_base64};
use crate::vault::sha256;
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};
use std::collections::{BTreeMap, BTreeSet};

/// Default maximum input size (8 MiB) eligible for in-memory semantic 3-way merging.
pub const DEFAULT_MAX_SEMANTIC_MERGE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum dynamic-programming cell budget (`m * n`) for exact line-level LCS diffing.
const MAX_LCS_DP_CELLS: usize = 4_000_000;

/// Supported semantic 3-way merge formats.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SemanticMergeFormat {
    Json,
    Csv,
    Markdown,
    PlainText,
}

impl SemanticMergeFormat {
    /// Parses a format label from CLI or config.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Some(Self::Json),
            "csv" => Some(Self::Csv),
            "md" | "markdown" => Some(Self::Markdown),
            "txt" | "text" | "plain_text" | "plaintext" => Some(Self::PlainText),
            _ => None,
        }
    }

    /// Canonical display string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Markdown => "markdown",
            Self::PlainText => "plain_text",
        }
    }
}

/// Detects the semantic 3-way merge format from a drive-relative path's file extension.
#[must_use]
pub fn detect_merge_format(rel_path: &str) -> Option<SemanticMergeFormat> {
    let normalized = normalize_rel_path(rel_path);
    let file_name = normalized.rsplit('/').next()?;
    let (_stem, ext) = file_name.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "json" => Some(SemanticMergeFormat::Json),
        "csv" => Some(SemanticMergeFormat::Csv),
        "md" | "markdown" => Some(SemanticMergeFormat::Markdown),
        "txt" | "toml" | "yaml" | "yml" | "ini" | "cfg" | "env" => {
            Some(SemanticMergeFormat::PlainText)
        }
        _ => None,
    }
}

/// Configuration options for 3-way semantic merging.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SemanticMergeOptions {
    /// Optional explicit format override (otherwise inferred from path extension).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_override: Option<SemanticMergeFormat>,
    /// Optional CSV primary-key header column name (defaults to column 0 when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csv_primary_key: Option<String>,
    /// Emit pretty-printed canonical sorted-key JSON (`true` by default).
    #[serde(default = "default_true")]
    pub pretty_json: bool,
    /// Safety cap on input file size in bytes (default 8 MiB).
    #[serde(default = "default_max_merge_bytes")]
    pub max_file_bytes: usize,
}

fn default_true() -> bool {
    true
}

fn default_max_merge_bytes() -> usize {
    DEFAULT_MAX_SEMANTIC_MERGE_BYTES
}

impl Default for SemanticMergeOptions {
    fn default() -> Self {
        Self {
            format_override: None,
            csv_primary_key: None,
            pretty_json: true,
            max_file_bytes: DEFAULT_MAX_SEMANTIC_MERGE_BYTES,
        }
    }
}

/// Detailed description of a true overlapping conflict that cannot be auto-merged safely.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemanticConflictDetail {
    /// Deterministic structural location (JSON pointer, CSV `row[pk=val].col`, or `lines A..B`).
    pub location: String,
    pub base: String,
    pub local: String,
    pub remote: String,
    pub reason: String,
}

/// Summary statistics for a successful 3-way semantic merge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SemanticMergeStats {
    pub local_edits_applied: usize,
    pub remote_edits_applied: usize,
    pub identical_edits_converged: usize,
    pub merged_bytes_len: usize,
    pub merged_quickxorhash: String,
    pub merged_sha256_hex: String,
}

/// Outcome of a 3-way semantic conflict merge attempt.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SemanticMergeOutcome {
    /// Non-overlapping (or identically convergent) edits auto-merged deterministically.
    Merged {
        #[serde(skip_serializing)]
        merged_bytes: Vec<u8>,
        format: SemanticMergeFormat,
        stats: SemanticMergeStats,
    },
    /// True overlapping conflict detected; caller must preserve conflict copy instead of dropping edits.
    Conflict {
        format: SemanticMergeFormat,
        conflicts: Vec<SemanticConflictDetail>,
        reason: String,
    },
    /// Format unsupported, binary/non-UTF-8, malformed syntax, or over size limit.
    NotSupported { reason: String },
}

impl SemanticMergeOutcome {
    /// Returns `true` if the merge succeeded cleanly with zero overlapping conflicts.
    #[must_use]
    pub const fn is_merged(&self) -> bool {
        matches!(self, Self::Merged { .. })
    }

    /// Returns `true` if a true overlapping conflict was detected.
    #[must_use]
    pub const fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict { .. })
    }
}

/// Performs a deterministic 3-way semantic merge of `(base, local, remote)` for `rel_path`.
///
/// Supports JSON (recursive object key merge), CSV (RFC 4180 primary-key row + cell merge),
/// and Markdown / plain text (line-level LCS 3-way merge).
#[must_use]
pub fn three_way_semantic_merge(
    rel_path: &str,
    base: &[u8],
    local: &[u8],
    remote: &[u8],
    options: &SemanticMergeOptions,
) -> SemanticMergeOutcome {
    let Some(format) = options
        .format_override
        .or_else(|| detect_merge_format(rel_path))
    else {
        return SemanticMergeOutcome::NotSupported {
            reason: format!("unsupported file format for semantic merge: '{rel_path}'"),
        };
    };

    if base.len() > options.max_file_bytes
        || local.len() > options.max_file_bytes
        || remote.len() > options.max_file_bytes
    {
        return SemanticMergeOutcome::NotSupported {
            reason: format!(
                "input exceeds max_file_bytes ({} bytes)",
                options.max_file_bytes
            ),
        };
    }

    // Fast path: identical local and remote bytes always converge trivially.
    if local == remote {
        let identical = usize::from(local != base);
        let merged = local.to_vec();
        let stats = compute_stats(&merged, 0, 0, identical);
        return SemanticMergeOutcome::Merged {
            merged_bytes: merged,
            format,
            stats,
        };
    }

    match format {
        SemanticMergeFormat::Json => merge_json_3way(base, local, remote, options.pretty_json),
        SemanticMergeFormat::Csv => {
            merge_csv_3way(base, local, remote, options.csv_primary_key.as_deref())
        }
        SemanticMergeFormat::Markdown | SemanticMergeFormat::PlainText => {
            merge_text_3way(base, local, remote, format)
        }
    }
}

fn compute_stats(
    merged: &[u8],
    local_edits_applied: usize,
    remote_edits_applied: usize,
    identical_edits_converged: usize,
) -> SemanticMergeStats {
    SemanticMergeStats {
        local_edits_applied,
        remote_edits_applied,
        identical_edits_converged,
        merged_bytes_len: merged.len(),
        merged_quickxorhash: quickxorhash_base64(merged),
        merged_sha256_hex: hex_encode(&sha256(merged)),
    }
}

// ===========================================================================
// 1. JSON 3-Way Structural Merge
// ===========================================================================

/// Recursively canonicalizes JSON objects so keys are strictly sorted lexicographically.
fn canonicalize_json(value: &JsonValue) -> JsonValue {
    match value {
        JsonValue::Object(map) => {
            let mut sorted: BTreeMap<&String, &JsonValue> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, v);
            }
            let mut out = JsonMap::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), canonicalize_json(v));
            }
            JsonValue::Object(out)
        }
        JsonValue::Array(arr) => JsonValue::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

fn escape_json_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn join_json_pointer(parent: &str, key: &str) -> String {
    let escaped = escape_json_pointer_token(key);
    if parent == "/" {
        format!("/{escaped}")
    } else {
        format!("{parent}/{escaped}")
    }
}

#[derive(Default)]
struct MergeCounters {
    local_edits: usize,
    remote_edits: usize,
    identical_converged: usize,
}

fn merge_json_value(
    pointer: &str,
    base: &JsonValue,
    local: &JsonValue,
    remote: &JsonValue,
    conflicts: &mut Vec<SemanticConflictDetail>,
    counters: &mut MergeCounters,
) -> Option<JsonValue> {
    if local == remote {
        if local != base {
            counters.identical_converged = counters.identical_converged.saturating_add(1);
        }
        return Some(canonicalize_json(local));
    }
    if local == base {
        counters.remote_edits = counters.remote_edits.saturating_add(1);
        return Some(canonicalize_json(remote));
    }
    if remote == base {
        counters.local_edits = counters.local_edits.saturating_add(1);
        return Some(canonicalize_json(local));
    }

    if let (JsonValue::Object(b_map), JsonValue::Object(l_map), JsonValue::Object(r_map)) =
        (base, local, remote)
    {
        return merge_json_objects(pointer, b_map, l_map, r_map, conflicts, counters);
    }

    conflicts.push(SemanticConflictDetail {
        location: pointer.to_string(),
        base: json_compact_snippet(base),
        local: json_compact_snippet(local),
        remote: json_compact_snippet(remote),
        reason: "overlapping conflicting JSON value edits".to_string(),
    });
    None
}

fn merge_json_objects(
    pointer: &str,
    b_map: &JsonMap<String, JsonValue>,
    l_map: &JsonMap<String, JsonValue>,
    r_map: &JsonMap<String, JsonValue>,
    conflicts: &mut Vec<SemanticConflictDetail>,
    counters: &mut MergeCounters,
) -> Option<JsonValue> {
    let mut keys: BTreeSet<&String> = BTreeSet::new();
    keys.extend(b_map.keys());
    keys.extend(l_map.keys());
    keys.extend(r_map.keys());

    let mut merged = JsonMap::new();
    for key in keys {
        let child_ptr = join_json_pointer(pointer, key);
        match (b_map.get(key), l_map.get(key), r_map.get(key)) {
            (Some(b), Some(l), Some(r)) => {
                if let Some(val) = merge_json_value(&child_ptr, b, l, r, conflicts, counters) {
                    merged.insert(key.clone(), val);
                }
            }
            (None, Some(l), None) => {
                counters.local_edits = counters.local_edits.saturating_add(1);
                merged.insert(key.clone(), canonicalize_json(l));
            }
            (None, None, Some(r)) => {
                counters.remote_edits = counters.remote_edits.saturating_add(1);
                merged.insert(key.clone(), canonicalize_json(r));
            }
            (None, Some(l), Some(r)) => {
                if l == r {
                    counters.identical_converged = counters.identical_converged.saturating_add(1);
                    merged.insert(key.clone(), canonicalize_json(l));
                } else if let (JsonValue::Object(lo), JsonValue::Object(ro)) = (l, r) {
                    let empty = JsonMap::new();
                    if let Some(val) =
                        merge_json_objects(&child_ptr, &empty, lo, ro, conflicts, counters)
                    {
                        merged.insert(key.clone(), val);
                    }
                } else {
                    conflicts.push(SemanticConflictDetail {
                        location: child_ptr,
                        base: "<absent>".to_string(),
                        local: json_compact_snippet(l),
                        remote: json_compact_snippet(r),
                        reason: "both sides added same JSON key with conflicting values"
                            .to_string(),
                    });
                }
            }
            (Some(b), None, Some(r)) => {
                if r == b {
                    counters.local_edits = counters.local_edits.saturating_add(1);
                    // Local deleted an unmodified remote key -> delete cleanly.
                } else {
                    conflicts.push(SemanticConflictDetail {
                        location: child_ptr,
                        base: json_compact_snippet(b),
                        local: "<deleted>".to_string(),
                        remote: json_compact_snippet(r),
                        reason: "local deleted JSON key while remote modified it".to_string(),
                    });
                }
            }
            (Some(b), Some(l), None) => {
                if l == b {
                    counters.remote_edits = counters.remote_edits.saturating_add(1);
                    // Remote deleted an unmodified local key -> delete cleanly.
                } else {
                    conflicts.push(SemanticConflictDetail {
                        location: child_ptr,
                        base: json_compact_snippet(b),
                        local: json_compact_snippet(l),
                        remote: "<deleted>".to_string(),
                        reason: "remote deleted JSON key while local modified it".to_string(),
                    });
                }
            }
            (Some(_), None, None) => {
                counters.identical_converged = counters.identical_converged.saturating_add(1);
            }
            (None, None, None) => {}
        }
    }

    Some(JsonValue::Object(merged))
}

fn json_compact_snippet(v: &JsonValue) -> String {
    serde_json::to_string(&canonicalize_json(v)).unwrap_or_else(|_| "<json>".to_string())
}

/// 3-way structural JSON merge.
#[must_use]
pub fn merge_json_3way(
    base: &[u8],
    local: &[u8],
    remote: &[u8],
    pretty: bool,
) -> SemanticMergeOutcome {
    let base_val: JsonValue = match serde_json::from_slice(base) {
        Ok(v) => v,
        Err(e) => {
            return SemanticMergeOutcome::NotSupported {
                reason: format!("invalid base JSON: {e}"),
            };
        }
    };
    let local_val: JsonValue = match serde_json::from_slice(local) {
        Ok(v) => v,
        Err(e) => {
            return SemanticMergeOutcome::NotSupported {
                reason: format!("invalid local JSON: {e}"),
            };
        }
    };
    let remote_val: JsonValue = match serde_json::from_slice(remote) {
        Ok(v) => v,
        Err(e) => {
            return SemanticMergeOutcome::NotSupported {
                reason: format!("invalid remote JSON: {e}"),
            };
        }
    };

    let mut conflicts = Vec::new();
    let mut counters = MergeCounters::default();
    let merged_val = merge_json_value(
        "/",
        &base_val,
        &local_val,
        &remote_val,
        &mut conflicts,
        &mut counters,
    );

    if !conflicts.is_empty() {
        conflicts.sort();
        return SemanticMergeOutcome::Conflict {
            format: SemanticMergeFormat::Json,
            reason: format!(
                "{} overlapping JSON conflict(s) require manual resolution",
                conflicts.len()
            ),
            conflicts,
        };
    }

    let Some(final_val) = merged_val else {
        return SemanticMergeOutcome::Conflict {
            format: SemanticMergeFormat::Json,
            conflicts,
            reason: "JSON merge produced no root value".to_string(),
        };
    };

    let serialized = if pretty {
        serde_json::to_string_pretty(&final_val)
    } else {
        serde_json::to_string(&final_val)
    };
    let mut out = match serialized {
        Ok(s) => s,
        Err(e) => {
            return SemanticMergeOutcome::NotSupported {
                reason: format!("failed to serialize merged JSON: {e}"),
            };
        }
    };
    if base.ends_with(b"\n") || local.ends_with(b"\n") || remote.ends_with(b"\n") {
        out.push('\n');
    }
    let merged_bytes = out.into_bytes();
    let stats = compute_stats(
        &merged_bytes,
        counters.local_edits,
        counters.remote_edits,
        counters.identical_converged,
    );
    SemanticMergeOutcome::Merged {
        merged_bytes,
        format: SemanticMergeFormat::Json,
        stats,
    }
}

// ===========================================================================
// 2. RFC 4180 CSV 3-Way Primary-Key Row & Cell Merge
// ===========================================================================

/// Parsed RFC 4180 CSV table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvTable {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

/// Parses an RFC 4180 CSV string with full support for quoted fields, embedded commas,
/// embedded newlines (`\n` / `\r\n`), and doubled double-quotes (`""`).
pub fn parse_csv_rfc4180(input: &str) -> Result<CsvTable, String> {
    if input.is_empty() {
        return Err("empty CSV document".to_string());
    }

    let mut records: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                    // After closing quote, only comma, CR, LF, or EOF are valid in RFC 4180.
                    if let Some(&next) = chars.peek() {
                        if next != ',' && next != '\r' && next != '\n' {
                            return Err(format!(
                                "unexpected character '{next}' after closing quote in CSV"
                            ));
                        }
                    }
                }
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' if !field_started => {
                    in_quotes = true;
                    field_started = true;
                }
                '"' => {
                    return Err("unescaped quote inside unquoted CSV field".to_string());
                }
                ',' => {
                    current_row.push(std::mem::take(&mut field));
                    field_started = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        let _ = chars.next();
                    }
                    current_row.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut current_row));
                    field_started = false;
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut current_row));
                    field_started = false;
                }
                other => {
                    field.push(other);
                    field_started = true;
                }
            }
        }
    }

    if in_quotes {
        return Err("unterminated quoted field in CSV".to_string());
    }

    if field_started || !current_row.is_empty() {
        current_row.push(field);
        records.push(current_row);
    }

    let mut iter = records.into_iter();
    let Some(headers) = iter.next() else {
        return Err("CSV missing header row".to_string());
    };
    if headers.is_empty() {
        return Err("CSV header row has zero columns".to_string());
    }
    let col_count = headers.len();
    let mut rows = Vec::new();
    for (idx, row) in iter.enumerate() {
        // Ignore a single trailing blank line if present.
        if row.len() == 1 && row.first().is_some_and(String::is_empty) && col_count > 1 {
            continue;
        }
        if row.len() != col_count {
            return Err(format!(
                "ragged CSV row {}: expected {col_count} columns, found {}",
                idx.saturating_add(2),
                row.len()
            ));
        }
        rows.push(row);
    }

    Ok(CsvTable { headers, rows })
}

/// Serializes a `CsvTable` strictly according to RFC 4180 quoting rules.
#[must_use]
pub fn serialize_csv_rfc4180(
    table: &CsvTable,
    line_ending: &str,
    trailing_newline: bool,
) -> String {
    let mut out = String::new();
    write_csv_row(&mut out, &table.headers);
    for row in &table.rows {
        out.push_str(line_ending);
        write_csv_row(&mut out, row);
    }
    if trailing_newline {
        out.push_str(line_ending);
    }
    out
}

fn write_csv_row(out: &mut String, fields: &[String]) {
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let needs_quotes = field.contains(',')
            || field.contains('"')
            || field.contains('\n')
            || field.contains('\r');
        if needs_quotes {
            out.push('"');
            for ch in field.chars() {
                if ch == '"' {
                    out.push('"');
                }
                out.push(ch);
            }
            out.push('"');
        } else {
            out.push_str(field);
        }
    }
}

type CsvRowIndex = (Vec<String>, BTreeMap<String, Vec<String>>);

fn index_csv_rows(
    table: &CsvTable,
    pk_col: usize,
    side_label: &str,
) -> Result<CsvRowIndex, String> {
    let mut order = Vec::with_capacity(table.rows.len());
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in &table.rows {
        let Some(pk) = row.get(pk_col) else {
            return Err(format!(
                "{side_label} CSV row missing primary key column index {pk_col}"
            ));
        };
        if map.contains_key(pk) {
            return Err(format!(
                "duplicate primary key '{pk}' in {side_label} CSV; cannot auto-merge safely"
            ));
        }
        order.push(pk.clone());
        map.insert(pk.clone(), row.clone());
    }
    Ok((order, map))
}

fn format_csv_row_summary(row: &[String]) -> String {
    let mut s = String::new();
    write_csv_row(&mut s, row);
    s
}

/// 3-way primary-key CSV row & cell merge with RFC 4180 quoting.
#[must_use]
pub fn merge_csv_3way(
    base: &[u8],
    local: &[u8],
    remote: &[u8],
    primary_key_column: Option<&str>,
) -> SemanticMergeOutcome {
    let (Ok(base_str), Ok(local_str), Ok(remote_str)) = (
        std::str::from_utf8(base),
        std::str::from_utf8(local),
        std::str::from_utf8(remote),
    ) else {
        return SemanticMergeOutcome::NotSupported {
            reason: "non-UTF-8 CSV input".to_string(),
        };
    };

    let base_tbl = match parse_csv_rfc4180(base_str) {
        Ok(t) => t,
        Err(e) => {
            return SemanticMergeOutcome::NotSupported {
                reason: format!("invalid base CSV: {e}"),
            };
        }
    };
    let local_tbl = match parse_csv_rfc4180(local_str) {
        Ok(t) => t,
        Err(e) => {
            return SemanticMergeOutcome::NotSupported {
                reason: format!("invalid local CSV: {e}"),
            };
        }
    };
    let remote_tbl = match parse_csv_rfc4180(remote_str) {
        Ok(t) => t,
        Err(e) => {
            return SemanticMergeOutcome::NotSupported {
                reason: format!("invalid remote CSV: {e}"),
            };
        }
    };

    if base_tbl.headers != local_tbl.headers || base_tbl.headers != remote_tbl.headers {
        return SemanticMergeOutcome::Conflict {
            format: SemanticMergeFormat::Csv,
            conflicts: vec![SemanticConflictDetail {
                location: "header".to_string(),
                base: format_csv_row_summary(&base_tbl.headers),
                local: format_csv_row_summary(&local_tbl.headers),
                remote: format_csv_row_summary(&remote_tbl.headers),
                reason: "CSV header schema diverged between base, local, and remote".to_string(),
            }],
            reason: "CSV header schema mismatch".to_string(),
        };
    }

    let pk_col = match primary_key_column {
        Some(name) => match base_tbl.headers.iter().position(|h| h == name) {
            Some(idx) => idx,
            None => {
                return SemanticMergeOutcome::NotSupported {
                    reason: format!("CSV primary key column '{name}' not found in headers"),
                };
            }
        },
        None => 0,
    };
    let pk_name = base_tbl
        .headers
        .get(pk_col)
        .map(String::as_str)
        .unwrap_or("id");

    let (base_order, base_map) = match index_csv_rows(&base_tbl, pk_col, "base") {
        Ok(v) => v,
        Err(reason) => return SemanticMergeOutcome::NotSupported { reason },
    };
    let (_local_order, local_map) = match index_csv_rows(&local_tbl, pk_col, "local") {
        Ok(v) => v,
        Err(reason) => return SemanticMergeOutcome::NotSupported { reason },
    };
    let (_remote_order, remote_map) = match index_csv_rows(&remote_tbl, pk_col, "remote") {
        Ok(v) => v,
        Err(reason) => return SemanticMergeOutcome::NotSupported { reason },
    };

    // Deterministic row ordering: surviving base rows in original base order,
    // followed by newly inserted rows sorted lexicographically by primary key.
    let base_key_set: BTreeSet<&String> = base_map.keys().collect();
    let mut new_keys: BTreeSet<String> = BTreeSet::new();
    for k in local_map.keys() {
        if !base_key_set.contains(k) {
            new_keys.insert(k.clone());
        }
    }
    for k in remote_map.keys() {
        if !base_key_set.contains(k) {
            new_keys.insert(k.clone());
        }
    }

    let mut ordered_keys: Vec<String> = Vec::with_capacity(base_order.len() + new_keys.len());
    ordered_keys.extend(base_order);
    ordered_keys.extend(new_keys);

    let mut merged_rows: Vec<Vec<String>> = Vec::new();
    let mut conflicts: Vec<SemanticConflictDetail> = Vec::new();
    let mut counters = MergeCounters::default();

    for pk in ordered_keys {
        match (base_map.get(&pk), local_map.get(&pk), remote_map.get(&pk)) {
            (Some(b), Some(l), Some(r)) => {
                if l == r {
                    if l != b {
                        counters.identical_converged =
                            counters.identical_converged.saturating_add(1);
                    }
                    merged_rows.push(l.clone());
                } else if l == b {
                    counters.remote_edits = counters.remote_edits.saturating_add(1);
                    merged_rows.push(r.clone());
                } else if r == b {
                    counters.local_edits = counters.local_edits.saturating_add(1);
                    merged_rows.push(l.clone());
                } else {
                    // Cell-level 3-way merge across columns!
                    let mut merged_row = Vec::with_capacity(base_tbl.headers.len());
                    for (col_idx, col_name) in base_tbl.headers.iter().enumerate() {
                        let b_cell = b.get(col_idx).map(String::as_str).unwrap_or("");
                        let l_cell = l.get(col_idx).map(String::as_str).unwrap_or("");
                        let r_cell = r.get(col_idx).map(String::as_str).unwrap_or("");
                        if l_cell == r_cell {
                            if l_cell != b_cell {
                                counters.identical_converged =
                                    counters.identical_converged.saturating_add(1);
                            }
                            merged_row.push(l_cell.to_string());
                        } else if l_cell == b_cell {
                            counters.remote_edits = counters.remote_edits.saturating_add(1);
                            merged_row.push(r_cell.to_string());
                        } else if r_cell == b_cell {
                            counters.local_edits = counters.local_edits.saturating_add(1);
                            merged_row.push(l_cell.to_string());
                        } else {
                            conflicts.push(SemanticConflictDetail {
                                location: format!("row[{pk_name}={pk}].{col_name}"),
                                base: b_cell.to_string(),
                                local: l_cell.to_string(),
                                remote: r_cell.to_string(),
                                reason: "overlapping conflicting CSV cell edit".to_string(),
                            });
                            merged_row.push(l_cell.to_string());
                        }
                    }
                    merged_rows.push(merged_row);
                }
            }
            (None, Some(l), None) => {
                counters.local_edits = counters.local_edits.saturating_add(1);
                merged_rows.push(l.clone());
            }
            (None, None, Some(r)) => {
                counters.remote_edits = counters.remote_edits.saturating_add(1);
                merged_rows.push(r.clone());
            }
            (None, Some(l), Some(r)) => {
                if l == r {
                    counters.identical_converged = counters.identical_converged.saturating_add(1);
                    merged_rows.push(l.clone());
                } else {
                    conflicts.push(SemanticConflictDetail {
                        location: format!("row[{pk_name}={pk}]"),
                        base: "<absent>".to_string(),
                        local: format_csv_row_summary(l),
                        remote: format_csv_row_summary(r),
                        reason: "both sides inserted same CSV primary key with different values"
                            .to_string(),
                    });
                }
            }
            (Some(b), None, Some(r)) => {
                if r == b {
                    counters.local_edits = counters.local_edits.saturating_add(1);
                } else {
                    conflicts.push(SemanticConflictDetail {
                        location: format!("row[{pk_name}={pk}]"),
                        base: format_csv_row_summary(b),
                        local: "<deleted>".to_string(),
                        remote: format_csv_row_summary(r),
                        reason: "local deleted CSV row while remote modified it".to_string(),
                    });
                }
            }
            (Some(b), Some(l), None) => {
                if l == b {
                    counters.remote_edits = counters.remote_edits.saturating_add(1);
                } else {
                    conflicts.push(SemanticConflictDetail {
                        location: format!("row[{pk_name}={pk}]"),
                        base: format_csv_row_summary(b),
                        local: format_csv_row_summary(l),
                        remote: "<deleted>".to_string(),
                        reason: "remote deleted CSV row while local modified it".to_string(),
                    });
                }
            }
            (Some(_), None, None) => {
                counters.identical_converged = counters.identical_converged.saturating_add(1);
            }
            (None, None, None) => {}
        }
    }

    if !conflicts.is_empty() {
        conflicts.sort();
        return SemanticMergeOutcome::Conflict {
            format: SemanticMergeFormat::Csv,
            reason: format!(
                "{} overlapping CSV conflict(s) require manual resolution",
                conflicts.len()
            ),
            conflicts,
        };
    }

    let line_ending = if base_str.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let trailing_newline =
        base_str.ends_with('\n') || local_str.ends_with('\n') || remote_str.ends_with('\n');
    let merged_table = CsvTable {
        headers: base_tbl.headers,
        rows: merged_rows,
    };
    let out_str = serialize_csv_rfc4180(&merged_table, line_ending, trailing_newline);
    let merged_bytes = out_str.into_bytes();
    let stats = compute_stats(
        &merged_bytes,
        counters.local_edits,
        counters.remote_edits,
        counters.identical_converged,
    );
    SemanticMergeOutcome::Merged {
        merged_bytes,
        format: SemanticMergeFormat::Csv,
        stats,
    }
}

// ===========================================================================
// 3. Markdown / Plain Text Line-Level LCS 3-Way Merge
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct LineHunk {
    base_start: usize,
    base_end: usize,
    replacement: Vec<String>,
}

fn split_lines_preserving_style(s: &str) -> (Vec<String>, &'static str, bool) {
    let line_ending = if s.contains("\r\n") { "\r\n" } else { "\n" };
    let trailing_newline = s.ends_with('\n');
    if s.is_empty() {
        return (Vec::new(), line_ending, false);
    }
    let normalized = s.replace("\r\n", "\n");
    let stripped = normalized.strip_suffix('\n').unwrap_or(&normalized);
    if stripped.is_empty() && trailing_newline {
        return (vec![String::new()], line_ending, true);
    }
    let lines = stripped.split('\n').map(String::from).collect();
    (lines, line_ending, trailing_newline)
}

/// Computes exact line-level LCS edit hunks transforming `base` into `target`.
/// Returns `None` if the inner changed region exceeds `MAX_LCS_DP_CELLS`.
fn compute_lcs_hunks(base: &[String], target: &[String]) -> Option<Vec<LineHunk>> {
    // Trim common prefix and suffix first for O(N) speed on typical edits.
    let mut prefix = 0usize;
    while prefix < base.len() && prefix < target.len() {
        if base.get(prefix) == target.get(prefix) {
            prefix = prefix.saturating_add(1);
        } else {
            break;
        }
    }

    let mut suffix = 0usize;
    while prefix + suffix < base.len() && prefix + suffix < target.len() {
        let b_idx = base.len().saturating_sub(1).saturating_sub(suffix);
        let t_idx = target.len().saturating_sub(1).saturating_sub(suffix);
        if base.get(b_idx) == target.get(t_idx) {
            suffix = suffix.saturating_add(1);
        } else {
            break;
        }
    }

    let b_mid = base.get(prefix..base.len().saturating_sub(suffix))?;
    let t_mid = target.get(prefix..target.len().saturating_sub(suffix))?;

    let m = b_mid.len();
    let n = t_mid.len();
    if m == 0 && n == 0 {
        return Some(Vec::new());
    }
    if m == 0 || n == 0 {
        return Some(vec![LineHunk {
            base_start: prefix,
            base_end: prefix.saturating_add(m),
            replacement: t_mid.to_vec(),
        }]);
    }
    if m.checked_mul(n)
        .is_none_or(|cells| cells > MAX_LCS_DP_CELLS)
    {
        return None;
    }

    // Bottom-up LCS length table `dp[(i) * cols + (j)]` for suffixes `b_mid[i..]` and `t_mid[j..]`.
    let cols = n.saturating_add(1);
    let rows = m.saturating_add(1);
    let total_cells = rows.checked_mul(cols)?;
    let mut dp = vec![0u32; total_cells];

    for i in (0..m).rev() {
        for j in (0..n).rev() {
            let val = if b_mid.get(i) == t_mid.get(j) {
                let diag = dp
                    .get(
                        i.saturating_add(1)
                            .saturating_mul(cols)
                            .saturating_add(j + 1),
                    )
                    .copied()
                    .unwrap_or(0);
                diag.saturating_add(1)
            } else {
                let down = dp
                    .get(i.saturating_add(1).saturating_mul(cols).saturating_add(j))
                    .copied()
                    .unwrap_or(0);
                let right = dp
                    .get(i.saturating_mul(cols).saturating_add(j + 1))
                    .copied()
                    .unwrap_or(0);
                down.max(right)
            };
            if let Some(cell) = dp.get_mut(i.saturating_mul(cols).saturating_add(j)) {
                *cell = val;
            }
        }
    }

    // Backtrack deterministically to extract common anchors `(base_idx, target_idx)`.
    let mut anchors: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < m && j < n {
        if b_mid.get(i) == t_mid.get(j) {
            anchors.push((prefix.saturating_add(i), prefix.saturating_add(j)));
            i = i.saturating_add(1);
            j = j.saturating_add(1);
        } else {
            let down = dp
                .get(i.saturating_add(1).saturating_mul(cols).saturating_add(j))
                .copied()
                .unwrap_or(0);
            let right = dp
                .get(i.saturating_mul(cols).saturating_add(j + 1))
                .copied()
                .unwrap_or(0);
            if down >= right {
                i = i.saturating_add(1);
            } else {
                j = j.saturating_add(1);
            }
        }
    }
    // Sentinel anchor at end of mid window.
    anchors.push((prefix.saturating_add(m), prefix.saturating_add(n)));

    let mut hunks = Vec::new();
    let mut cur_b = prefix;
    let mut cur_t = prefix;
    for (anc_b, anc_t) in anchors {
        if cur_b < anc_b || cur_t < anc_t {
            let repl = target.get(cur_t..anc_t).unwrap_or(&[]).to_vec();
            hunks.push(LineHunk {
                base_start: cur_b,
                base_end: anc_b,
                replacement: repl,
            });
        }
        cur_b = anc_b.saturating_add(1);
        cur_t = anc_t.saturating_add(1);
    }

    Some(hunks)
}

fn hunks_overlap(a: &LineHunk, b: &LineHunk) -> bool {
    if a.base_start == a.base_end && b.base_start == b.base_end {
        // Two pure insertions overlap iff they insert at the exact same base offset.
        return a.base_start == b.base_start;
    }
    if a.base_start == a.base_end {
        // Pure insertion overlaps a range edit if it falls strictly inside or on either boundary
        // of the edited range? Wait: inserting strictly before a modified line (at base_start) or
        // strictly after (at base_end) can be ambiguous, so treat boundary contact with an edit
        // as overlapping unless identical!
        return a.base_start >= b.base_start && a.base_start <= b.base_end;
    }
    if b.base_start == b.base_end {
        return b.base_start >= a.base_start && b.base_start <= a.base_end;
    }
    a.base_start < b.base_end && b.base_start < a.base_end
}

fn apply_hunks_over_span(
    base: &[String],
    hunks: &[LineHunk],
    span_start: usize,
    span_end: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor = span_start;
    for h in hunks {
        if h.base_start > cursor {
            if let Some(slice) = base.get(cursor..h.base_start) {
                out.extend(slice.iter().cloned());
            }
        }
        out.extend(h.replacement.iter().cloned());
        cursor = h.base_end;
    }
    if cursor < span_end {
        if let Some(slice) = base.get(cursor..span_end) {
            out.extend(slice.iter().cloned());
        }
    }
    out
}

/// Line-level LCS 3-way merge for Markdown and plain-text documents.
#[must_use]
pub fn merge_text_3way(
    base: &[u8],
    local: &[u8],
    remote: &[u8],
    format: SemanticMergeFormat,
) -> SemanticMergeOutcome {
    let (Ok(base_str), Ok(local_str), Ok(remote_str)) = (
        std::str::from_utf8(base),
        std::str::from_utf8(local),
        std::str::from_utf8(remote),
    ) else {
        return SemanticMergeOutcome::NotSupported {
            reason: "non-UTF-8 binary content cannot be line-merged".to_string(),
        };
    };

    let (base_lines, line_ending, base_trailing_nl) = split_lines_preserving_style(base_str);
    let (local_lines, _, local_trailing_nl) = split_lines_preserving_style(local_str);
    let (remote_lines, _, remote_trailing_nl) = split_lines_preserving_style(remote_str);

    let Some(local_hunks) = compute_lcs_hunks(&base_lines, &local_lines) else {
        return SemanticMergeOutcome::NotSupported {
            reason: "diff window exceeds LCS cell limit".to_string(),
        };
    };
    let Some(remote_hunks) = compute_lcs_hunks(&base_lines, &remote_lines) else {
        return SemanticMergeOutcome::NotSupported {
            reason: "diff window exceeds LCS cell limit".to_string(),
        };
    };

    let mut merged_lines: Vec<String> = Vec::new();
    let mut conflicts: Vec<SemanticConflictDetail> = Vec::new();
    let mut counters = MergeCounters::default();

    let mut li = 0usize;
    let mut ri = 0usize;
    let mut base_cursor = 0usize;

    while li < local_hunks.len() || ri < remote_hunks.len() {
        match (local_hunks.get(li), remote_hunks.get(ri)) {
            (Some(lh), None) => {
                if lh.base_start > base_cursor {
                    if let Some(unchanged) = base_lines.get(base_cursor..lh.base_start) {
                        merged_lines.extend(unchanged.iter().cloned());
                    }
                }
                merged_lines.extend(lh.replacement.iter().cloned());
                base_cursor = lh.base_end;
                counters.local_edits = counters.local_edits.saturating_add(1);
                li = li.saturating_add(1);
            }
            (None, Some(rh)) => {
                if rh.base_start > base_cursor {
                    if let Some(unchanged) = base_lines.get(base_cursor..rh.base_start) {
                        merged_lines.extend(unchanged.iter().cloned());
                    }
                }
                merged_lines.extend(rh.replacement.iter().cloned());
                base_cursor = rh.base_end;
                counters.remote_edits = counters.remote_edits.saturating_add(1);
                ri = ri.saturating_add(1);
            }
            (Some(lh), Some(rh)) => {
                if !hunks_overlap(lh, rh) {
                    // Pick whichever hunk starts earlier in base (tie-break pure insertion before range).
                    let local_first = lh.base_start < rh.base_start
                        || (lh.base_start == rh.base_start && lh.base_end <= rh.base_end);
                    if local_first {
                        if lh.base_start > base_cursor {
                            if let Some(unchanged) = base_lines.get(base_cursor..lh.base_start) {
                                merged_lines.extend(unchanged.iter().cloned());
                            }
                        }
                        merged_lines.extend(lh.replacement.iter().cloned());
                        base_cursor = lh.base_end;
                        counters.local_edits = counters.local_edits.saturating_add(1);
                        li = li.saturating_add(1);
                    } else {
                        if rh.base_start > base_cursor {
                            if let Some(unchanged) = base_lines.get(base_cursor..rh.base_start) {
                                merged_lines.extend(unchanged.iter().cloned());
                            }
                        }
                        merged_lines.extend(rh.replacement.iter().cloned());
                        base_cursor = rh.base_end;
                        counters.remote_edits = counters.remote_edits.saturating_add(1);
                        ri = ri.saturating_add(1);
                    }
                } else {
                    // Gather maximal cluster of transitively overlapping hunks across both sides.
                    let cluster_li_start = li;
                    let cluster_ri_start = ri;
                    let span_start = lh.base_start.min(rh.base_start);
                    let mut span_end = lh.base_end.max(rh.base_end);
                    li = li.saturating_add(1);
                    ri = ri.saturating_add(1);

                    loop {
                        let mut extended = false;
                        if let Some(next_l) = local_hunks.get(li) {
                            let overlaps = next_l.base_start < span_end
                                || (next_l.base_start == span_end
                                    && next_l.base_start == next_l.base_end);
                            if overlaps {
                                span_end = span_end.max(next_l.base_end);
                                li = li.saturating_add(1);
                                extended = true;
                            }
                        }
                        if let Some(next_r) = remote_hunks.get(ri) {
                            let overlaps = next_r.base_start < span_end
                                || (next_r.base_start == span_end
                                    && next_r.base_start == next_r.base_end);
                            if overlaps {
                                span_end = span_end.max(next_r.base_end);
                                ri = ri.saturating_add(1);
                                extended = true;
                            }
                        }
                        if !extended {
                            break;
                        }
                    }

                    if span_start > base_cursor {
                        if let Some(unchanged) = base_lines.get(base_cursor..span_start) {
                            merged_lines.extend(unchanged.iter().cloned());
                        }
                    }

                    let l_slice = local_hunks.get(cluster_li_start..li).unwrap_or(&[]);
                    let r_slice = remote_hunks.get(cluster_ri_start..ri).unwrap_or(&[]);
                    let local_region =
                        apply_hunks_over_span(&base_lines, l_slice, span_start, span_end);
                    let remote_region =
                        apply_hunks_over_span(&base_lines, r_slice, span_start, span_end);

                    if local_region == remote_region {
                        merged_lines.extend(local_region);
                        counters.identical_converged =
                            counters.identical_converged.saturating_add(1);
                    } else {
                        let base_region = base_lines.get(span_start..span_end).unwrap_or(&[]);
                        let loc_start = span_start.saturating_add(1);
                        let loc_end = span_end.max(loc_start);
                        conflicts.push(SemanticConflictDetail {
                            location: format!("lines {loc_start}..{loc_end}"),
                            base: base_region.join("\n"),
                            local: local_region.join("\n"),
                            remote: remote_region.join("\n"),
                            reason: "overlapping conflicting line edits".to_string(),
                        });
                    }
                    base_cursor = span_end;
                }
            }
            (None, None) => break,
        }
    }

    if base_cursor < base_lines.len() {
        if let Some(tail) = base_lines.get(base_cursor..) {
            merged_lines.extend(tail.iter().cloned());
        }
    }

    if !conflicts.is_empty() {
        return SemanticMergeOutcome::Conflict {
            format,
            reason: format!(
                "{} overlapping text conflict(s) require manual resolution",
                conflicts.len()
            ),
            conflicts,
        };
    }

    let trailing_nl =
        if local_trailing_nl == remote_trailing_nl || local_trailing_nl != base_trailing_nl {
            local_trailing_nl
        } else {
            remote_trailing_nl
        };

    let mut out = merged_lines.join(line_ending);
    if trailing_nl && !merged_lines.is_empty() {
        out.push_str(line_ending);
    }
    let merged_bytes = out.into_bytes();
    let stats = compute_stats(
        &merged_bytes,
        counters.local_edits,
        counters.remote_edits,
        counters.identical_converged,
    );
    SemanticMergeOutcome::Merged {
        merged_bytes,
        format,
        stats,
    }
}

// ===========================================================================
// 4. Microsoft Office & LibreOffice Temporary Lock-File Grace Deferral
// ===========================================================================

/// Category of detected Office / editor temporary lock file.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum OfficeLockKind {
    WordLock,
    ExcelLock,
    PowerPointLock,
    LibreOfficeLock,
    OfficeTempFile,
}

/// Active lock file paired with its corresponding target document (if present).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct OfficeLockMatch {
    pub lock_path: String,
    pub kind: OfficeLockKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
}

fn split_dir_and_name(rel_path: &str) -> (&str, &str) {
    match rel_path.rsplit_once('/') {
        Some((dir, name)) => (dir, name),
        None => ("", rel_path),
    }
}

fn ends_with_ci(haystack: &str, suffix: &str) -> bool {
    let h_len = haystack.len();
    let s_len = suffix.len();
    h_len >= s_len
        && haystack
            .get(h_len.saturating_sub(s_len)..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// Classifies whether `rel_path` is a Microsoft Office or LibreOffice temporary lock/temp file.
///
/// Recognizes:
/// - Microsoft Word locks: `~$*.docx`, `~$*.doc`, `~$*.docm`, `~$*.dotx`, `~$*.dotm`, `~$*.rtf`
/// - Microsoft Excel locks: `~$*.xlsx`, `~$*.xls`, `~$*.xlsm`, `~$*.xlsb`, `~$*.xltx`, `~$*.xltm`
/// - Microsoft PowerPoint locks: `~$*.pptx`, `~$*.ppt`, `~$*.pptm`, `~$*.potx`, `~$*.ppsx`
/// - LibreOffice locks: `.~lock.<filename>#`
/// - Office temporary files: `*.tmp`, `~WRL*.tmp`, and any generic `~$*` lock file
#[must_use]
pub fn classify_office_lock_file(rel_path: &str) -> Option<OfficeLockKind> {
    let normalized = normalize_rel_path(rel_path);
    if normalized.is_empty() {
        return None;
    }
    let (_dir, name) = split_dir_and_name(&normalized);
    if name.starts_with(".~lock.") && name.ends_with('#') && name.len() > 8 {
        return Some(OfficeLockKind::LibreOfficeLock);
    }
    if name.starts_with("~$") && name.len() > 2 {
        if ends_with_ci(name, ".docx")
            || ends_with_ci(name, ".doc")
            || ends_with_ci(name, ".docm")
            || ends_with_ci(name, ".dotx")
            || ends_with_ci(name, ".dotm")
            || ends_with_ci(name, ".rtf")
        {
            return Some(OfficeLockKind::WordLock);
        }
        if ends_with_ci(name, ".xlsx")
            || ends_with_ci(name, ".xls")
            || ends_with_ci(name, ".xlsm")
            || ends_with_ci(name, ".xlsb")
            || ends_with_ci(name, ".xltx")
            || ends_with_ci(name, ".xltm")
        {
            return Some(OfficeLockKind::ExcelLock);
        }
        if ends_with_ci(name, ".pptx")
            || ends_with_ci(name, ".ppt")
            || ends_with_ci(name, ".pptm")
            || ends_with_ci(name, ".potx")
            || ends_with_ci(name, ".ppsx")
        {
            return Some(OfficeLockKind::PowerPointLock);
        }
        return Some(OfficeLockKind::OfficeTempFile);
    }
    if ends_with_ci(name, ".tmp") {
        return Some(OfficeLockKind::OfficeTempFile);
    }
    None
}

/// Returns `true` if `rel_path` is an Office lock file or temporary `.tmp` file that must never be uploaded.
#[must_use]
pub fn is_office_lock_or_temp_file(rel_path: &str) -> bool {
    classify_office_lock_file(rel_path).is_some()
}

/// Returns `true` if `lock_rel_path` is an active Office/LibreOffice lock file for `candidate_rel_path`.
///
/// Handles:
/// - Exact `~$<filename>` locks (Excel, PowerPoint, short-name Word: `~$Budget.xlsx` -> `Budget.xlsx`)
/// - Microsoft Word 1-char/2-char stem truncation locks (`~$arterlyReport.docx` -> `QuarterlyReport.docx`,
///   `~$eport7.docx` -> `Report7.docx`)
/// - LibreOffice lock files (`.~lock.Budget.xlsx#` -> `Budget.xlsx`)
/// - Same-directory scoping and ASCII case-insensitive matching.
#[must_use]
pub fn office_lock_matches_target(lock_rel_path: &str, candidate_rel_path: &str) -> bool {
    let lock_norm = normalize_rel_path(lock_rel_path);
    let cand_norm = normalize_rel_path(candidate_rel_path);
    if lock_norm.is_empty() || cand_norm.is_empty() || lock_norm == cand_norm {
        return false;
    }
    if is_office_lock_or_temp_file(&cand_norm) {
        return false;
    }
    let Some(kind) = classify_office_lock_file(&lock_norm) else {
        return false;
    };
    let (lock_dir, lock_name) = split_dir_and_name(&lock_norm);
    let (cand_dir, cand_name) = split_dir_and_name(&cand_norm);
    if !lock_dir.eq_ignore_ascii_case(cand_dir) {
        return false;
    }

    match kind {
        OfficeLockKind::LibreOfficeLock => {
            if let Some(inner) = lock_name
                .strip_prefix(".~lock.")
                .and_then(|s| s.strip_suffix('#'))
            {
                return inner.eq_ignore_ascii_case(cand_name);
            }
            false
        }
        OfficeLockKind::WordLock | OfficeLockKind::ExcelLock | OfficeLockKind::PowerPointLock => {
            let Some(rest) = lock_name.strip_prefix("~$") else {
                return false;
            };
            if rest.eq_ignore_ascii_case(cand_name) {
                return true;
            }
            // Microsoft Word stem truncation for 7-char (drops 1st char) and >=8-char (drops 2 chars) stems.
            if let (Some((lock_stem, lock_ext)), Some((cand_stem, cand_ext))) =
                (rest.rsplit_once('.'), cand_name.rsplit_once('.'))
            {
                if !lock_ext.eq_ignore_ascii_case(cand_ext) {
                    return false;
                }
                let cand_chars: Vec<char> = cand_stem.chars().collect();
                if cand_chars.len() == 7 {
                    let tail: String = cand_chars.iter().skip(1).collect();
                    if tail.eq_ignore_ascii_case(lock_stem) {
                        return true;
                    }
                } else if cand_chars.len() >= 8 {
                    let tail: String = cand_chars.iter().skip(2).collect();
                    if tail.eq_ignore_ascii_case(lock_stem) {
                        return true;
                    }
                }
            }
            false
        }
        OfficeLockKind::OfficeTempFile => {
            // Generic `~$<name>` (e.g. `~$notes.odt`) still pairs with exact `<name>`.
            if let Some(rest) = lock_name.strip_prefix("~$") {
                return rest.eq_ignore_ascii_case(cand_name);
            }
            false
        }
    }
}

/// Scans a set of local drive-relative paths and returns a deterministic map from each
/// actively locked target document path -> its active `OfficeLockMatch`.
#[must_use]
pub fn find_active_office_locks(
    local_paths: &BTreeSet<String>,
) -> BTreeMap<String, OfficeLockMatch> {
    let mut locks: Vec<(String, OfficeLockKind)> = Vec::new();
    let mut candidates: Vec<String> = Vec::new();

    for p in local_paths {
        let norm = normalize_rel_path(p);
        if norm.is_empty() {
            continue;
        }
        if let Some(kind) = classify_office_lock_file(&norm) {
            locks.push((norm, kind));
        } else {
            candidates.push(norm);
        }
    }

    let mut locked_targets: BTreeMap<String, OfficeLockMatch> = BTreeMap::new();
    for (lock_path, kind) in &locks {
        for cand in &candidates {
            if office_lock_matches_target(lock_path, cand) {
                locked_targets
                    .entry(cand.clone())
                    .or_insert_with(|| OfficeLockMatch {
                        lock_path: lock_path.clone(),
                        kind: *kind,
                        target_path: Some(cand.clone()),
                    });
            }
        }
    }

    locked_targets
}
