use crate::unicode_norm::{canonical_unicode_key_cow, is_nfc, to_nfc_cow};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub use crate::unicode_norm::{
    canonical_combining_class, to_nfc, to_nfd, unicode_canonical_eq, unicode_case_insensitive_eq,
};

/// Maximum decoded relative path length in UTF-16 code units enforced by Microsoft OneDrive/SharePoint.
pub const ONEDRIVE_MAX_PATH_UTF16: usize = 400;
/// Maximum single path segment length in UTF-16 code units.
pub const ONEDRIVE_MAX_SEGMENT_UTF16: usize = 255;

/// Characters forbidden in any OneDrive file or folder name.
pub const FORBIDDEN_CHARS: &[char] = &['"', '*', ':', '<', '>', '?', '/', '\\', '|'];

/// Reserved Windows / OneDrive device base names (case-insensitive, with or without extension).
pub const RESERVED_WINDOWS_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
    "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Reserved exact OneDrive filenames (case-insensitive).
pub const RESERVED_EXACT_NAMES: &[&str] = &[".lock", "desktop.ini"];

/// Specific OneDrive filename or path policy violation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PathViolationKind {
    EmptyPath,
    EmptySegment,
    RelativeTraversal {
        segment: String,
    },
    ForbiddenChar {
        segment: String,
        ch: String,
    },
    ControlChar {
        segment: String,
        code_point: u32,
    },
    LeadingWhitespace {
        segment: String,
    },
    TrailingWhitespace {
        segment: String,
    },
    TrailingDot {
        segment: String,
    },
    ReservedWindowsName {
        segment: String,
        reserved: String,
    },
    ReservedExactName {
        segment: String,
    },
    ReservedVtiSegment {
        segment: String,
    },
    SegmentTooLong {
        segment: String,
        utf16_len: usize,
        max_utf16: usize,
    },
    PathTooLong {
        utf16_len: usize,
        max_utf16: usize,
    },
}

/// A single validation issue attached to a path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct PathViolation {
    pub path: String,
    pub violation: PathViolationKind,
}

/// Case-insensitive sibling collision between two or more paths.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CaseCollision {
    /// Canonical lowercase path key where the collision occurs.
    pub folded_path: String,
    /// Distinct original paths colliding under OneDrive's case-insensitive namespace.
    pub colliding_paths: Vec<String>,
}

/// Cross-platform Unicode normalization collision (e.g., macOS NFD `cafe\u{0301}.txt` vs
/// Windows/Linux/OneDrive NFC `caf\u{00e9}.txt`) within a directory or ancestor path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnicodeNormalizationCollision {
    /// Canonical NFC + case-folded path key where the collision occurs.
    pub canonical_nfc_path: String,
    /// Distinct raw paths colliding under canonical Unicode equivalence.
    pub colliding_paths: Vec<String>,
}

/// Complete deterministic validation report for a set of paths or a directory tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ValidationReport {
    pub scanned_paths: usize,
    pub violations: Vec<PathViolation>,
    pub case_collisions: Vec<CaseCollision>,
    #[serde(default)]
    pub unicode_collisions: Vec<UnicodeNormalizationCollision>,
}

impl ValidationReport {
    /// Returns `true` when zero violations, zero case-insensitive collisions, and zero
    /// Unicode NFC/NFD normalization collisions were found.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
            && self.case_collisions.is_empty()
            && self.unicode_collisions.is_empty()
    }

    /// Total count of all issues (violations + case collisions + Unicode normalization collisions).
    #[must_use]
    pub fn total_issues(&self) -> usize {
        self.violations.len() + self.case_collisions.len() + self.unicode_collisions.len()
    }
}

fn normalize_rel_path_cow(path: &str) -> Cow<'_, str> {
    let trimmed = path.trim_start_matches("./").trim_start_matches('/');
    if !trimmed.contains('\\') {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(trimmed.replace('\\', "/"))
    }
}

fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    let s_bytes = s.as_bytes();
    let suf_bytes = suffix.as_bytes();
    if s_bytes.len() < suf_bytes.len() {
        return false;
    }
    s_bytes
        .get(s_bytes.len() - suf_bytes.len()..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suf_bytes))
}

fn contains_ignore_ascii_case(haystack: &str, needle: &[u8]) -> bool {
    let h = haystack.as_bytes();
    if needle.is_empty() {
        return true;
    }
    if h.len() < needle.len() {
        return false;
    }
    h.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Normalizes a relative path to use `/` separators without leading `./` or `/`.
#[must_use]
pub fn normalize_rel_path(path: &str) -> String {
    normalize_rel_path_cow(path).into_owned()
}

/// Validates a single path segment (file or folder name) against Microsoft OneDrive rules.
#[must_use]
pub fn validate_segment(segment: &str) -> Vec<PathViolationKind> {
    let mut issues = Vec::new();

    if segment.is_empty() {
        issues.push(PathViolationKind::EmptySegment);
        return issues;
    }

    if segment == "." || segment == ".." {
        issues.push(PathViolationKind::RelativeTraversal {
            segment: segment.to_string(),
        });
        return issues;
    }

    let seg_utf16 = if segment.is_ascii() {
        segment.len()
    } else {
        segment.encode_utf16().count()
    };
    if seg_utf16 > ONEDRIVE_MAX_SEGMENT_UTF16 {
        issues.push(PathViolationKind::SegmentTooLong {
            segment: segment.to_string(),
            utf16_len: seg_utf16,
            max_utf16: ONEDRIVE_MAX_SEGMENT_UTF16,
        });
    }

    if segment.starts_with(char::is_whitespace) {
        issues.push(PathViolationKind::LeadingWhitespace {
            segment: segment.to_string(),
        });
    }

    if segment.ends_with(char::is_whitespace) {
        issues.push(PathViolationKind::TrailingWhitespace {
            segment: segment.to_string(),
        });
    }

    if segment.ends_with('.') {
        issues.push(PathViolationKind::TrailingDot {
            segment: segment.to_string(),
        });
    }

    let mut seen_forbidden: Option<BTreeSet<char>> = None;
    let mut seen_ctrl: Option<BTreeSet<u32>> = None;
    for ch in segment.chars() {
        let cp = ch as u32;
        if cp < 0x20 {
            if seen_ctrl.get_or_insert_with(BTreeSet::new).insert(cp) {
                issues.push(PathViolationKind::ControlChar {
                    segment: segment.to_string(),
                    code_point: cp,
                });
            }
        } else if matches!(ch, '"' | '*' | ':' | '<' | '>' | '?' | '/' | '\\' | '|')
            && seen_forbidden.get_or_insert_with(BTreeSet::new).insert(ch)
        {
            issues.push(PathViolationKind::ForbiddenChar {
                segment: segment.to_string(),
                ch: ch.to_string(),
            });
        }
    }

    if RESERVED_EXACT_NAMES
        .iter()
        .any(|&r| r.eq_ignore_ascii_case(segment))
    {
        issues.push(PathViolationKind::ReservedExactName {
            segment: segment.to_string(),
        });
    }

    if contains_ignore_ascii_case(segment, b"_vti_") {
        issues.push(PathViolationKind::ReservedVtiSegment {
            segment: segment.to_string(),
        });
    }

    // Windows reserved device names are forbidden both bare ("CON") and with any extension ("CON.txt", "aux.tar.gz").
    let stem = segment.split('.').next().unwrap_or(segment);
    if stem.len() <= 4 {
        if let Some(&reserved) = RESERVED_WINDOWS_NAMES
            .iter()
            .find(|&&r| r.eq_ignore_ascii_case(stem))
        {
            issues.push(PathViolationKind::ReservedWindowsName {
                segment: segment.to_string(),
                reserved: reserved.to_string(),
            });
        }
    }

    issues
}

/// Validates a full OneDrive relative path (using `/` as directory separator).
///
/// Note: a backslash `\` inside a segment is flagged as a forbidden character rather than
/// silently treated as a separator, matching Linux/macOS files that contain literal `\`
/// in their names.
#[must_use]
pub fn validate_path(rel_path: &str) -> Vec<PathViolation> {
    let mut out = Vec::new();
    if rel_path.is_empty() {
        out.push(PathViolation {
            path: rel_path.to_string(),
            violation: PathViolationKind::EmptyPath,
        });
        return out;
    }

    let utf16_len = if rel_path.is_ascii() {
        rel_path.len()
    } else {
        rel_path.encode_utf16().count()
    };
    if utf16_len > ONEDRIVE_MAX_PATH_UTF16 {
        out.push(PathViolation {
            path: rel_path.to_string(),
            violation: PathViolationKind::PathTooLong {
                utf16_len,
                max_utf16: ONEDRIVE_MAX_PATH_UTF16,
            },
        });
    }

    for seg in rel_path.split('/') {
        for v in validate_segment(seg) {
            out.push(PathViolation {
                path: rel_path.to_string(),
                violation: v,
            });
        }
    }

    out
}

/// Validates a collection of relative paths for both per-path OneDrive rules and
/// case-insensitive sibling collisions (including colliding ancestor directories!).
#[must_use]
pub fn validate_paths<'a, I>(paths: I) -> ValidationReport
where
    I: IntoIterator<Item = &'a str>,
{
    let unique_paths: BTreeSet<&'a str> = paths.into_iter().collect();
    let mut violations = Vec::new();

    // Map folded prefix -> distinct actual prefixes at that depth.
    // This catches both file sibling collisions (`a/Readme.md` vs `a/README.md`)
    // AND directory collisions (`Docs/a.txt` vs `docs/b.txt` colliding on `Docs` vs `docs`).
    let mut prefix_groups: BTreeMap<Cow<'a, str>, Vec<&'a str>> = BTreeMap::new();

    for &path in &unique_paths {
        violations.extend(validate_path(path));

        for (idx, _) in path.match_indices('/') {
            if let Some(prefix) = path.get(..idx) {
                let folded = canonical_unicode_key_cow(prefix);
                match prefix_groups.entry(folded) {
                    Entry::Vacant(v) => {
                        v.insert(vec![prefix]);
                    }
                    Entry::Occupied(mut o) => {
                        let group = o.get_mut();
                        if !group.contains(&prefix) {
                            group.push(prefix);
                        }
                    }
                }
            }
        }
        let folded = canonical_unicode_key_cow(path);
        match prefix_groups.entry(folded) {
            Entry::Vacant(v) => {
                v.insert(vec![path]);
            }
            Entry::Occupied(mut o) => {
                let group = o.get_mut();
                if !group.contains(&path) {
                    group.push(path);
                }
            }
        }
    }

    violations.sort();
    violations.dedup();

    let mut case_collisions = Vec::new();
    let mut unicode_collisions = Vec::new();
    for (folded_path, mut group) in prefix_groups {
        if group.len() > 1 {
            group.sort_unstable();
            let paths_vec: Vec<String> = group.into_iter().map(str::to_string).collect();
            let has_non_nfc = paths_vec.iter().any(|p| !is_nfc(p));
            let unique_nfc_count = paths_vec
                .iter()
                .map(|p| to_nfc_cow(p).into_owned())
                .collect::<BTreeSet<_>>()
                .len();
            if has_non_nfc || unique_nfc_count < paths_vec.len() {
                unicode_collisions.push(UnicodeNormalizationCollision {
                    canonical_nfc_path: folded_path.into_owned(),
                    colliding_paths: paths_vec,
                });
            } else {
                case_collisions.push(CaseCollision {
                    folded_path: folded_path.into_owned(),
                    colliding_paths: paths_vec,
                });
            }
        }
    }

    ValidationReport {
        scanned_paths: unique_paths.len(),
        violations,
        case_collisions,
        unicode_collisions,
    }
}

/// Scans an actual directory tree on disk and validates every relative path against OneDrive rules.
pub fn validate_directory_tree(
    root: &Path,
    ignore_rules: &IgnoreRules,
) -> Result<ValidationReport, CoreError> {
    let mut rel_paths = Vec::new();
    collect_paths_recursive(root, root, ignore_rules, &mut rel_paths)?;
    let refs: Vec<&str> = rel_paths.iter().map(String::as_str).collect();
    Ok(validate_paths(refs))
}

fn collect_paths_recursive(
    root: &Path,
    current: &Path,
    ignore_rules: &IgnoreRules,
    out: &mut Vec<String>,
) -> Result<(), CoreError> {
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(current)? {
        let entry = entry_res?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        // Never follow symlinks or open FIFOs/sockets/devices during tree validation.
        if !ft.is_dir() && !ft.is_file() {
            continue;
        }
        let is_dir = ft.is_dir();
        let rel = path
            .strip_prefix(root)
            .map_err(|e| CoreError::InvalidPath {
                path: path.display().to_string(),
                reason: e.to_string(),
            })?;

        // Build slash-separated relative path preserving raw segment strings.
        let mut parts = Vec::new();
        for comp in rel.components() {
            parts.push(comp.as_os_str().to_string_lossy().into_owned());
        }
        let rel_str = parts.join("/");
        if rel_str.is_empty() || ignore_rules.is_ignored(&rel_str, is_dir) {
            continue;
        }
        out.push(rel_str);
        if is_dir {
            collect_paths_recursive(root, &path, ignore_rules, out)?;
        }
    }
    Ok(())
}

/// Parsed pattern from `.onedriveignore` or default OneDrive ignore rules.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgnorePattern {
    pub raw: String,
    pub negated: bool,
    pub dir_only: bool,
    pub anchored: bool,
    pub pattern: String,
}

fn default_true() -> bool {
    true
}

/// Ignore rule engine supporting Microsoft OneDrive defaults (`.DS_Store`, `~$*` Office lock files,
/// `desktop.ini`, partial download `.part`/`.crdownload` files, internal state DB/journal)
/// plus `.onedriveignore` glob patterns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgnoreRules {
    #[serde(default = "default_true")]
    pub ignore_ds_store: bool,
    #[serde(default = "default_true")]
    pub ignore_office_locks: bool,
    #[serde(default = "default_true")]
    pub ignore_desktop_ini: bool,
    #[serde(default = "default_true")]
    pub ignore_partial_downloads: bool,
    #[serde(default = "default_true")]
    pub ignore_internal_state: bool,
    #[serde(default)]
    pub patterns: Vec<IgnorePattern>,
}

impl Default for IgnoreRules {
    fn default() -> Self {
        Self {
            ignore_ds_store: true,
            ignore_office_locks: true,
            ignore_desktop_ini: true,
            ignore_partial_downloads: true,
            ignore_internal_state: true,
            patterns: Vec::new(),
        }
    }
}

impl IgnoreRules {
    /// Parses `.onedriveignore` file contents on top of the default OneDrive ignore rules.
    #[must_use]
    pub fn from_onedriveignore(content: &str) -> Self {
        let mut rules = Self::default();
        rules.add_onedriveignore(content);
        rules
    }

    /// Appends rules parsed from `.onedriveignore` lines (`#` comments, blank lines,
    /// `!` negation, trailing `/` directory-only, leading `/` root-anchored, `*`, `**`, and `?` globs).
    pub fn add_onedriveignore(&mut self, content: &str) {
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (negated, rest) = if let Some(stripped) = line.strip_prefix('!') {
                (true, stripped)
            } else {
                (false, line)
            };
            let (dir_only, rest) = if let Some(stripped) = rest.strip_suffix('/') {
                (true, stripped)
            } else {
                (false, rest)
            };
            let (anchored, pat) = if let Some(stripped) = rest.strip_prefix('/') {
                (true, stripped)
            } else {
                (rest.contains('/'), rest)
            };
            if !pat.is_empty() {
                self.patterns.push(IgnorePattern {
                    raw: line.to_string(),
                    negated,
                    dir_only,
                    anchored,
                    pattern: pat.to_string(),
                });
            }
        }
    }

    /// Returns `true` if `rel_path` (slash-separated) should be excluded from sync.
    #[must_use]
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let normalized = normalize_rel_path_cow(rel_path);
        if normalized.is_empty() {
            return false;
        }

        // Check built-in OneDrive system/temp exclusions on every segment.
        for seg in normalized.split('/') {
            if self.ignore_internal_state
                && (seg == ".onedrive-rs-state.json"
                    || seg == ".onedrive-rs-state.db"
                    || seg == ".onedrive-rs-state.db-wal"
                    || seg == ".onedrive-rs-state.db-shm"
                    || seg == ".onedrive-rs-state.db-journal"
                    || seg == ".onedrive-rs-cas"
                    || seg == ".onedrive-rs-vault.session"
                    || seg.starts_with(".onedrive-rs-tmp-")
                    || seg == ".onedriveignore"
                    || seg == "sync_list"
                    || seg == ".onedrive-rs-sync-list")
            {
                return true;
            }
            if self.ignore_ds_store && seg == ".DS_Store" {
                return true;
            }
            if self.ignore_office_locks
                && (seg.starts_with("~$") || (seg.starts_with(".~lock.") && seg.ends_with('#')))
            {
                return true;
            }
            if self.ignore_desktop_ini && seg.eq_ignore_ascii_case("desktop.ini") {
                return true;
            }
            if self.ignore_partial_downloads
                && (ends_with_ignore_ascii_case(seg, ".part")
                    || ends_with_ignore_ascii_case(seg, ".crdownload")
                    || ends_with_ignore_ascii_case(seg, ".partial"))
            {
                return true;
            }
        }

        // Evaluate custom `.onedriveignore` rules in order (last match wins, gitignore semantics).
        let mut ignored = false;
        for rule in &self.patterns {
            if pattern_matches(rule, &normalized, is_dir) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

/// Default filename for selective sync rules inside a sync root.
pub const SYNC_LIST_FILENAME: &str = "sync_list";

/// A single parsed selective-sync rule from `sync_list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncListRule {
    pub raw: String,
    /// `true` when prefixed with `!` (exclude matching paths).
    pub excluded: bool,
    pub dir_only: bool,
    pub anchored: bool,
    pub pattern: String,
}

/// Selective-sync inclusion/exclusion engine (`sync_list`).
///
/// Supports nested folder inclusion (`/Projects/Active/*`), directory subtrees (`/Documents`),
/// negation (`!*.pdf`, `!/Projects/Active/secret/*`), and `*` / `**` / `?` globs.
/// When empty, all non-ignored paths are included.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SyncList {
    #[serde(default)]
    pub rules: Vec<SyncListRule>,
}

impl SyncList {
    /// Parses a `sync_list` configuration string.
    #[must_use]
    pub fn parse(content: &str) -> Self {
        let mut list = Self::default();
        list.add_rules(content);
        list
    }

    /// Appends rules parsed from `sync_list` lines.
    pub fn add_rules(&mut self, content: &str) {
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (excluded, rest) = if let Some(stripped) = line.strip_prefix('!') {
                (true, stripped.trim())
            } else {
                (false, line)
            };
            let (dir_only, rest) = if let Some(stripped) = rest.strip_suffix('/') {
                (true, stripped)
            } else {
                (false, rest)
            };
            let (anchored, pat) = if let Some(stripped) = rest.strip_prefix('/') {
                (true, stripped)
            } else {
                (rest.contains('/'), rest)
            };
            if !pat.is_empty() {
                self.rules.push(SyncListRule {
                    raw: line.to_string(),
                    excluded,
                    dir_only,
                    anchored,
                    pattern: pat.replace('\\', "/"),
                });
            }
        }
    }

    /// Returns `true` when no selective-sync rules are configured (sync everything).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns `true` if at least one positive inclusion rule exists (whitelist mode).
    #[must_use]
    pub fn has_include_rules(&self) -> bool {
        self.rules.iter().any(|r| !r.excluded)
    }

    /// Deterministic canonical fingerprint of the active `sync_list` rules.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut buf = String::new();
        for rule in &self.rules {
            if rule.excluded {
                buf.push('!');
            }
            if rule.anchored {
                buf.push('/');
            }
            buf.push_str(&rule.pattern);
            if rule.dir_only {
                buf.push('/');
            }
            buf.push('\n');
        }
        crate::quickxorhash::quickxorhash_base64(buf.as_bytes())
    }

    /// Evaluates whether `rel_path` should be synced under this `sync_list`.
    ///
    /// - If `sync_list` is empty, returns `true`.
    /// - If positive inclusion rules exist, starts excluded (`false`) and applies rules in order
    ///   (last match wins); ancestor directories needed to reach an included rule remain included
    ///   unless explicitly negated.
    /// - If only `!` exclusion rules exist, starts included (`true`) and excludes matching paths.
    #[must_use]
    pub fn is_included(&self, rel_path: &str, is_dir: bool) -> bool {
        if self.rules.is_empty() {
            return true;
        }
        let normalized = normalize_rel_path(rel_path);
        if normalized.is_empty() {
            return true;
        }

        let whitelist_mode = self.has_include_rules();
        let mut included = !whitelist_mode;

        for rule in &self.rules {
            if sync_list_rule_matches(rule, &normalized, is_dir) {
                included = !rule.excluded;
            }
        }

        // For directories in whitelist mode, allow traversing ancestor directories needed to
        // reach a positive inclusion pattern (unless that directory itself was explicitly excluded).
        if !included && is_dir && whitelist_mode {
            let mut ancestor_needed = false;
            for rule in &self.rules {
                if !rule.excluded && is_dir_ancestor_of_rule(&normalized, rule) {
                    ancestor_needed = true;
                } else if rule.excluded && sync_list_rule_matches(rule, &normalized, true) {
                    ancestor_needed = false;
                }
            }
            if ancestor_needed {
                return true;
            }
        }

        included
    }
}

fn sync_list_rule_matches(rule: &SyncListRule, rel_path: &str, is_dir: bool) -> bool {
    let pat = &rule.pattern;
    if rule.dir_only {
        let mut prefix = String::new();
        let segments: Vec<&str> = rel_path.split('/').collect();
        for (idx, &seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            if is_last && !is_dir {
                continue;
            }
            if idx > 0 {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if rule.anchored {
                if glob_match_path(pat, &prefix) {
                    return true;
                }
            } else if glob_match(pat, seg) {
                return true;
            }
        }
        return false;
    }

    if rule.anchored {
        if glob_match_path(pat, rel_path) {
            return true;
        }
        // A folder-level rule like `/Projects/Active` includes its entire subtree `Projects/Active/...`
        // unless the pattern already ends with a wildcard.
        if !pat.contains('*') && !pat.contains('?') {
            if let Some(rest) = rel_path.strip_prefix(pat) {
                if rest.starts_with('/') {
                    return true;
                }
            }
        }
        false
    } else {
        // Unanchored rule matches any segment or full path (e.g. `!*.pdf` matches `Projects/Active/doc.pdf`).
        rel_path.split('/').any(|seg| glob_match(pat, seg)) || glob_match_path(pat, rel_path)
    }
}

fn is_dir_ancestor_of_rule(dir_path: &str, rule: &SyncListRule) -> bool {
    if !rule.anchored {
        // An unanchored positive rule like `*.md` can match inside any directory.
        return true;
    }
    let dir_segs: Vec<&str> = dir_path.split('/').collect();
    let pat_segs: Vec<&str> = rule.pattern.split('/').collect();
    if dir_segs.len() >= pat_segs.len() {
        return false;
    }
    for (d, p) in dir_segs.iter().zip(pat_segs.iter()) {
        if *p == "**" {
            return true;
        }
        if !glob_match(p, d) {
            return false;
        }
    }
    true
}

fn glob_match_path(pattern: &str, path: &str) -> bool {
    // Normalize `/**/` or `**` into glob matching over path string.
    let collapsed = pattern.replace("**", "*");
    if glob_match(&collapsed, path) {
        return true;
    }
    // Also handle `dir/**` matching `dir` itself when `is_dir` is evaluated.
    if let Some(prefix) = pattern.strip_suffix("/**") {
        if glob_match(&prefix.replace("**", "*"), path) {
            return true;
        }
    }
    false
}

fn pattern_matches(rule: &IgnorePattern, rel_path: &str, is_dir: bool) -> bool {
    if rule.dir_only {
        // Matches if this entry is a matching directory OR is inside a matching directory.
        let mut prefix = String::new();
        let segments: Vec<&str> = rel_path.split('/').collect();
        for (idx, &seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            if is_last && !is_dir {
                continue;
            }
            if idx > 0 {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if rule.anchored {
                if glob_match(&rule.pattern, &prefix) {
                    return true;
                }
            } else if glob_match(&rule.pattern, seg) {
                return true;
            }
        }
        return false;
    }

    if rule.anchored {
        glob_match(&rule.pattern, rel_path)
    } else {
        // Unanchored pattern matches any path segment or the full path.
        rel_path
            .split('/')
            .any(|seg| glob_match(&rule.pattern, seg))
            || glob_match(&rule.pattern, rel_path)
    }
}

/// Deterministic, non-backtracking wildcard matcher supporting `*` and `?`.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        let p_ch = p.get(pi).copied();
        let t_ch = t.get(ti).copied();
        if p_ch == Some('?') || (p_ch.is_some() && p_ch == t_ch) {
            pi += 1;
            ti += 1;
        } else if p_ch == Some('*') {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while p.get(pi) == Some(&'*') {
        pi += 1;
    }
    pi == p.len()
}
