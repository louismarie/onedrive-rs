use crate::graph::DriveItem;
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum allowed depth of a `parentReference.id` chain in Microsoft Graph responses.
pub const MAX_PARENT_CHAIN_DEPTH: usize = 128;

/// Classification of non-regular filesystem entries safely skipped during local directory scans.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum LocalSpecialKind {
    SymlinkEscape,
    Symlink,
    Fifo,
    Socket,
    BlockDevice,
    CharDevice,
    OtherNonRegular,
}

/// Record of a local filesystem entry skipped for security or OS safety reasons.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SkippedLocalEntry {
    pub rel_path: String,
    pub kind: LocalSpecialKind,
    pub detail: String,
}

/// Validates that a relative path string is strictly confined within a sync root.
///
/// Rejects empty paths, NUL/control bytes, backslashes, leading slashes, Windows drive/UNC prefixes,
/// and any `.` or `..` traversal components.
pub fn validate_confined_rel_path(rel_path: &str) -> Result<String, CoreError> {
    if rel_path.is_empty() {
        return Err(CoreError::SecurityViolation {
            path: String::new(),
            reason: "empty relative path".into(),
        });
    }
    if rel_path.contains('\0') {
        return Err(CoreError::SecurityViolation {
            path: sanitize_for_error(rel_path),
            reason: "path contains NUL byte".into(),
        });
    }
    if rel_path.chars().any(|c| (c as u32) < 0x20) {
        return Err(CoreError::SecurityViolation {
            path: sanitize_for_error(rel_path),
            reason: "path contains ASCII control character".into(),
        });
    }
    if rel_path.starts_with('/') || rel_path.starts_with('\\') {
        return Err(CoreError::SecurityViolation {
            path: sanitize_for_error(rel_path),
            reason: "absolute path is forbidden inside sync root".into(),
        });
    }
    if rel_path.contains('\\') {
        return Err(CoreError::SecurityViolation {
            path: sanitize_for_error(rel_path),
            reason: "backslash separator is forbidden in confined path".into(),
        });
    }
    if has_windows_drive_prefix(rel_path) {
        return Err(CoreError::SecurityViolation {
            path: sanitize_for_error(rel_path),
            reason: "Windows drive prefix is forbidden inside sync root".into(),
        });
    }

    let mut clean_segments = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() {
            return Err(CoreError::SecurityViolation {
                path: sanitize_for_error(rel_path),
                reason: "empty path segment (leading, trailing, or double slash)".into(),
            });
        }
        if seg == "." || seg == ".." {
            return Err(CoreError::SecurityViolation {
                path: sanitize_for_error(rel_path),
                reason: format!("path traversal segment '{seg}' is forbidden"),
            });
        }
        if has_windows_drive_prefix(seg) {
            return Err(CoreError::SecurityViolation {
                path: sanitize_for_error(rel_path),
                reason: format!("segment '{seg}' contains Windows drive prefix"),
            });
        }
        clean_segments.push(seg);
    }

    Ok(clean_segments.join("/"))
}

/// Validates a remote Microsoft Graph `DriveItem` against path traversal, absolute paths,
/// NUL/control bytes, embedded separators in `name`, and self-referential `parentReference.id`.
///
/// Returns `Ok(None)` for root or tombstone items, or `Ok(Some(safe_rel_path))` for active items.
pub fn validate_remote_drive_item(item: &DriveItem) -> Result<Option<String>, CoreError> {
    if item.id.is_empty() || item.id.contains('\0') {
        return Err(CoreError::SecurityViolation {
            path: sanitize_for_error(&item.name),
            reason: "remote item has empty or NUL-containing id".into(),
        });
    }

    if let Some(parent_ref) = &item.parent_reference {
        if let Some(pid) = &parent_ref.id {
            if pid.contains('\0') {
                return Err(CoreError::SecurityViolation {
                    path: sanitize_for_error(&item.id),
                    reason: "parentReference.id contains NUL byte".into(),
                });
            }
            if pid == &item.id {
                return Err(CoreError::SecurityViolation {
                    path: sanitize_for_error(&item.id),
                    reason: format!(
                        "cyclic parentReference.id detected: item '{}' references itself",
                        item.id
                    ),
                });
            }
        }
    }

    if item.is_root() || item.is_deleted() {
        return Ok(None);
    }

    // Validate `name` as a single strictly safe path segment.
    if item.name.is_empty() {
        return Err(CoreError::SecurityViolation {
            path: item.id.clone(),
            reason: "remote item has empty name".into(),
        });
    }
    if item.name.contains('\0') || item.name.chars().any(|c| (c as u32) < 0x20) {
        return Err(CoreError::SecurityViolation {
            path: sanitize_for_error(&item.name),
            reason: "remote item name contains NUL or control character".into(),
        });
    }
    if item.name.contains('/') || item.name.contains('\\') {
        return Err(CoreError::SecurityViolation {
            path: sanitize_for_error(&item.name),
            reason: "remote item name contains path separator".into(),
        });
    }
    if item.name == "." || item.name == ".." {
        return Err(CoreError::SecurityViolation {
            path: item.name.clone(),
            reason: format!("remote item name '{}' is a traversal segment", item.name),
        });
    }
    if has_windows_drive_prefix(&item.name) {
        return Err(CoreError::SecurityViolation {
            path: sanitize_for_error(&item.name),
            reason: "remote item name contains Windows drive prefix".into(),
        });
    }

    // Validate `parentReference.path` if present.
    let parent_rel = match item
        .parent_reference
        .as_ref()
        .and_then(|p| p.path.as_deref())
    {
        None | Some("") => String::new(),
        Some(raw_parent) => validate_parent_reference_path(raw_parent)?,
    };

    let combined = if parent_rel.is_empty() {
        item.name.clone()
    } else {
        format!("{parent_rel}/{}", item.name)
    };

    let confined = validate_confined_rel_path(&combined)?;
    Ok(Some(confined))
}

fn validate_parent_reference_path(raw_parent: &str) -> Result<String, CoreError> {
    if raw_parent.contains('\0') || raw_parent.chars().any(|c| (c as u32) < 0x20) {
        return Err(CoreError::SecurityViolation {
            path: sanitize_for_error(raw_parent),
            reason: "parentReference.path contains NUL or control character".into(),
        });
    }
    if raw_parent.contains('\\') {
        return Err(CoreError::SecurityViolation {
            path: sanitize_for_error(raw_parent),
            reason: "parentReference.path contains backslash".into(),
        });
    }

    let after_root = if let Some((prefix, after)) = raw_parent.split_once("root:") {
        // Ensure prefix before `root:` is a legitimate Graph drive root prefix and contains no traversal.
        if prefix.contains("..") {
            return Err(CoreError::SecurityViolation {
                path: sanitize_for_error(raw_parent),
                reason: "parentReference.path prefix contains traversal".into(),
            });
        }
        let trimmed_prefix = prefix.trim_start_matches('/');
        if !trimmed_prefix.is_empty()
            && !trimmed_prefix.starts_with("drive/")
            && !trimmed_prefix.starts_with("drives/")
            && !trimmed_prefix.starts_with("sites/")
        {
            return Err(CoreError::SecurityViolation {
                path: sanitize_for_error(raw_parent),
                reason: "unexpected Graph parentReference.path root prefix".into(),
            });
        }
        after.trim_matches('/')
    } else {
        // Without `root:`, reject absolute paths (e.g. `/etc/passwd`) or Windows drive paths.
        if raw_parent.starts_with('/') || has_windows_drive_prefix(raw_parent) {
            return Err(CoreError::SecurityViolation {
                path: sanitize_for_error(raw_parent),
                reason: "absolute parentReference.path outside drive root".into(),
            });
        }
        raw_parent.trim_matches('/')
    };

    if after_root.is_empty() {
        return Ok(String::new());
    }

    validate_confined_rel_path(after_root)
}

/// Detects cyclic `parentReference.id` chains or excessive nesting depth across a map of Graph items.
pub fn validate_parent_reference_cycles(
    items_by_id: &BTreeMap<String, DriveItem>,
) -> Result<(), CoreError> {
    for (start_id, item) in items_by_id {
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        visited.insert(start_id.as_str());

        let mut current = item;
        let mut depth = 0usize;
        while let Some(parent_id) = current
            .parent_reference
            .as_ref()
            .and_then(|p| p.id.as_deref())
        {
            if parent_id == "root" && !items_by_id.contains_key("root") {
                break;
            }
            if !visited.insert(parent_id) {
                return Err(CoreError::SecurityViolation {
                    path: start_id.clone(),
                    reason: format!(
                        "cyclic parentReference.id chain detected involving '{parent_id}'"
                    ),
                });
            }
            depth += 1;
            if depth > MAX_PARENT_CHAIN_DEPTH {
                return Err(CoreError::SecurityViolation {
                    path: start_id.clone(),
                    reason: format!(
                        "parentReference.id chain exceeds maximum safe depth ({MAX_PARENT_CHAIN_DEPTH})"
                    ),
                });
            }
            match items_by_id.get(parent_id) {
                Some(parent_item) => current = parent_item,
                None => break,
            }
        }
    }
    Ok(())
}

/// Resolves a relative path strictly inside `root`, verifying that:
/// 1. `rel_path` has no traversal, NUL, backslash, or absolute/drive components;
/// 2. No existing intermediate or target component is a symlink;
/// 3. Existing resolved ancestors strictly remain inside canonicalized `root`.
pub fn resolve_confined_path(root: &Path, rel_path: &str) -> Result<PathBuf, CoreError> {
    let safe_rel = validate_confined_rel_path(rel_path)?;
    let canonical_root = fs::canonicalize(root).ok();

    let mut cur = root.to_path_buf();
    for seg in safe_rel.split('/') {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let seg_owned = seg.to_string();
                    return Err(CoreError::SecurityViolation {
                        path: safe_rel,
                        reason: format!(
                            "refusing to traverse or modify symlink component '{seg_owned}' inside sync root"
                        ),
                    });
                }
                if let (Some(croot), Ok(ccur)) = (&canonical_root, fs::canonicalize(&cur)) {
                    if !ccur.starts_with(croot) {
                        return Err(CoreError::SecurityViolation {
                            path: safe_rel,
                            reason: "resolved path escapes canonical sync root".into(),
                        });
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Path does not exist yet; remaining segments will be created under the already verified parent.
            }
            Err(err) => return Err(CoreError::Io(err)),
        }
    }

    if !cur.starts_with(root) {
        return Err(CoreError::SecurityViolation {
            path: safe_rel,
            reason: "constructed path does not start with sync root".into(),
        });
    }
    Ok(cur)
}

/// Classifies a non-regular filesystem entry (symlink, FIFO, socket, device) without opening it.
#[must_use]
pub fn classify_non_regular_entry(
    root: &Path,
    path: &Path,
    meta: &fs::Metadata,
) -> Option<(LocalSpecialKind, String)> {
    let ft = meta.file_type();
    if ft.is_file() || ft.is_dir() {
        return None;
    }
    if ft.is_symlink() {
        let target_desc = fs::read_link(path)
            .map(|t| t.display().to_string())
            .unwrap_or_else(|_| "<unreadable>".to_string());
        let escapes = match (fs::canonicalize(root), fs::canonicalize(path)) {
            (Ok(croot), Ok(ctarget)) => !ctarget.starts_with(&croot),
            // Broken or unresolvable symlink is treated conservatively as escape/unsafe.
            _ => true,
        };
        if escapes {
            return Some((
                LocalSpecialKind::SymlinkEscape,
                format!("skipped symlink escaping sync root (-> {target_desc})"),
            ));
        }
        return Some((
            LocalSpecialKind::Symlink,
            format!("skipped symlink inside sync root (-> {target_desc})"),
        ));
    }

    classify_platform_special(ft)
}

#[cfg(unix)]
fn classify_platform_special(ft: fs::FileType) -> Option<(LocalSpecialKind, String)> {
    use std::os::unix::fs::FileTypeExt;
    if ft.is_fifo() {
        return Some((
            LocalSpecialKind::Fifo,
            "skipped named pipe (FIFO) to prevent blocking".into(),
        ));
    }
    if ft.is_socket() {
        return Some((
            LocalSpecialKind::Socket,
            "skipped Unix domain socket".into(),
        ));
    }
    if ft.is_block_device() {
        return Some((
            LocalSpecialKind::BlockDevice,
            "skipped block device special file".into(),
        ));
    }
    if ft.is_char_device() {
        return Some((
            LocalSpecialKind::CharDevice,
            "skipped character device special file".into(),
        ));
    }
    Some((
        LocalSpecialKind::OtherNonRegular,
        "skipped non-regular filesystem entry".into(),
    ))
}

#[cfg(not(unix))]
fn classify_platform_special(_ft: fs::FileType) -> Option<(LocalSpecialKind, String)> {
    Some((
        LocalSpecialKind::OtherNonRegular,
        "skipped non-regular filesystem entry".into(),
    ))
}

/// Returns `true` if a file's metadata indicates executable permission bits on Unix.
#[must_use]
pub fn is_file_executable(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

/// Preserves Unix file mode (including executable bit) on `tmp_path` before atomically renaming over `dest_path`.
pub fn preserve_permissions_before_rename(
    dest_path: &Path,
    tmp_path: &Path,
    ensure_executable: bool,
) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let existing_mode = fs::symlink_metadata(dest_path)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.permissions().mode() & 0o777);

        let target_mode = match (existing_mode, ensure_executable) {
            (Some(mode), true) => Some(mode | 0o111),
            (Some(mode), false) => Some(mode),
            (None, true) => Some(0o755),
            (None, false) => None,
        };

        if let Some(mode) = target_mode {
            fs::set_permissions(tmp_path, fs::Permissions::from_mode(mode))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (dest_path, tmp_path, ensure_executable);
    }
    Ok(())
}

/// Applies the executable bit to an existing file on Unix (no-op on non-Unix platforms).
pub fn apply_executable_bit(path: &Path, executable: bool) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() {
            return Ok(());
        }
        let cur = meta.permissions().mode() & 0o777;
        let next = if executable {
            if (cur & 0o111) == 0 {
                cur | 0o111
            } else {
                cur
            }
        } else {
            cur & !0o111
        };
        if next != cur {
            fs::set_permissions(path, fs::Permissions::from_mode(next))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, executable);
    }
    Ok(())
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some(c), Some(':')) if c.is_ascii_alphabetic()
    )
}

fn sanitize_for_error(raw: &str) -> String {
    raw.chars()
        .map(|c| if (c as u32) < 0x20 { '?' } else { c })
        .take(128)
        .collect()
}
