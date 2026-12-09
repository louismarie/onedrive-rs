use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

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

/// Complete deterministic validation report for a set of paths or a directory tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ValidationReport {
    pub scanned_paths: usize,
    pub violations: Vec<PathViolation>,
    pub case_collisions: Vec<CaseCollision>,
}

impl ValidationReport {
    /// Returns `true` when zero violations and zero case-insensitive collisions were found.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty() && self.case_collisions.is_empty()
    }

    /// Total count of all issues (violations + case collisions).
    #[must_use]
    pub fn total_issues(&self) -> usize {
        self.violations.len() + self.case_collisions.len()
    }
}

/// Normalizes a relative path to use `/` separators without leading `./` or `/`.
#[must_use]
pub fn normalize_rel_path(path: &str) -> String {
    let trimmed = path.trim_start_matches("./").trim_start_matches('/');
    trimmed.replace('\\', "/")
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

    let seg_utf16 = segment.encode_utf16().count();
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

    let mut seen_forbidden = BTreeSet::new();
    let mut seen_ctrl = BTreeSet::new();
    for ch in segment.chars() {
        if (ch as u32) < 0x20 {
            if seen_ctrl.insert(ch as u32) {
                issues.push(PathViolationKind::ControlChar {
                    segment: segment.to_string(),
                    code_point: ch as u32,
                });
            }
        } else if FORBIDDEN_CHARS.contains(&ch) && seen_forbidden.insert(ch) {
            issues.push(PathViolationKind::ForbiddenChar {
                segment: segment.to_string(),
                ch: ch.to_string(),
            });
        }
    }

    let lower = segment.to_ascii_lowercase();
    if RESERVED_EXACT_NAMES.iter().any(|&r| r == lower) {
        issues.push(PathViolationKind::ReservedExactName {
            segment: segment.to_string(),
        });
    }

    if lower.contains("_vti_") {
        issues.push(PathViolationKind::ReservedVtiSegment {
            segment: segment.to_string(),
        });
    }

    // Windows reserved device names are forbidden both bare ("CON") and with any extension ("CON.txt", "aux.tar.gz").
    let stem = segment.split('.').next().unwrap_or(segment);
    let stem_upper = stem.to_ascii_uppercase();
    if let Some(&reserved) = RESERVED_WINDOWS_NAMES.iter().find(|&&r| r == stem_upper) {
        issues.push(PathViolationKind::ReservedWindowsName {
            segment: segment.to_string(),
            reserved: reserved.to_string(),
        });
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

    let utf16_len = rel_path.encode_utf16().count();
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
    let unique_paths: BTreeSet<&str> = paths.into_iter().collect();
    let mut violations = Vec::new();

    // Map folded prefix -> set of distinct actual prefixes at that depth.
    // This catches both file sibling collisions (`a/Readme.md` vs `a/README.md`)
    // AND directory collisions (`Docs/a.txt` vs `docs/b.txt` colliding on `Docs` vs `docs`).
    let mut prefix_groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for &path in &unique_paths {
        violations.extend(validate_path(path));

        let mut acc = String::new();
        for (idx, seg) in path.split('/').enumerate() {
            if idx > 0 {
                acc.push('/');
            }
            acc.push_str(seg);
            let folded = acc.to_lowercase();
            prefix_groups.entry(folded).or_default().insert(acc.clone());
        }
    }

    violations.sort();
    violations.dedup();

    let mut case_collisions = Vec::new();
    for (folded_path, group) in prefix_groups {
        if group.len() > 1 {
            case_collisions.push(CaseCollision {
                folded_path,
                colliding_paths: group.into_iter().collect(),
            });
        }
    }

    ValidationReport {
        scanned_paths: unique_paths.len(),
        violations,
        case_collisions,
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
        let is_dir = meta.is_dir();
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

/// Ignore rule engine supporting Microsoft OneDrive defaults (`.DS_Store`, `~$*` Office lock files,
/// internal state journal) plus `.onedriveignore` glob patterns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgnoreRules {
    pub ignore_ds_store: bool,
    pub ignore_office_locks: bool,
    pub ignore_internal_state: bool,
    pub patterns: Vec<IgnorePattern>,
}

impl Default for IgnoreRules {
    fn default() -> Self {
        Self {
            ignore_ds_store: true,
            ignore_office_locks: true,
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
    /// `!` negation, trailing `/` directory-only, leading `/` root-anchored, `*` and `?` globs).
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
        let normalized = normalize_rel_path(rel_path);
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
                    || seg.starts_with(".onedrive-rs-tmp-")
                    || seg == ".onedriveignore")
            {
                return true;
            }
            if self.ignore_ds_store && seg == ".DS_Store" {
                return true;
            }
            if self.ignore_office_locks && seg.starts_with("~$") {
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
