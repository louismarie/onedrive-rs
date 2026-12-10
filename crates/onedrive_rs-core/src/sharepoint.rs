//! SharePoint Multi-Library Governance: per-org `(siteId, driveId)` bindings,
//! SharePoint Check-Out lock enforcement, and Purview Retention / Hold Label guards.
//!
//! Pure-Rust, deterministic, `#![forbid(unsafe_code)]`, zero panics / zero indexing.

use crate::auth::TokenManager;
use crate::db::{current_time_ns, SharePointGovernanceRecord, SharePointLibraryRecord, SyncDb};
use crate::disk_sync::{DiskSyncClient, DiskSyncConfig, DiskSyncReport};
use crate::graph::DriveItem;
use crate::http_graph::{DriveTarget, HttpGraphClient};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Mutation operation evaluated against SharePoint governance policies.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceOperation {
    DeleteRemote,
    PurgeRecycleBin,
    OverwriteContent,
    RenameOrMove,
}

impl GovernanceOperation {
    /// Canonical operation label for audit logs and `SyncAction` payloads.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeleteRemote => "delete_remote",
            Self::PurgeRecycleBin => "purge_recycle_bin",
            Self::OverwriteContent => "overwrite_content",
            Self::RenameOrMove => "rename_or_move",
        }
    }
}

/// Decision produced by the SharePoint Check-Out lock guard.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum CheckOutGuardDecision {
    Allowed,
    BlockedByOtherUser { checked_out_by: String },
}

impl CheckOutGuardDecision {
    /// Returns `true` when the operation is blocked because another user holds the Check-Out lock.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self, Self::BlockedByOtherUser { .. })
    }
}

/// Decision produced by the SharePoint Retention / Hold Label guard.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RetentionGuardDecision {
    Allowed,
    RetentionLocked {
        label_name: String,
        reason: String,
        is_record_locked: bool,
    },
}

impl RetentionGuardDecision {
    /// Returns `true` when the operation is forbidden by a retention or regulatory hold label.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        matches!(self, Self::RetentionLocked { .. })
    }
}

/// Evaluates whether a SharePoint Check-Out lock blocks a local mutation.
///
/// - Not checked out -> `Allowed`
/// - Checked out by the exact same user (`current_user`, ASCII case-insensitive) -> `Allowed`
/// - Checked out by any other user (or unknown user when `current_user` is `None`) -> `BlockedByOtherUser`
#[must_use]
pub fn evaluate_checkout_guard(
    checked_out_by: Option<&str>,
    current_user: Option<&str>,
) -> CheckOutGuardDecision {
    let Some(owner) = checked_out_by.map(str::trim).filter(|s| !s.is_empty()) else {
        return CheckOutGuardDecision::Allowed;
    };
    if let Some(me) = current_user.map(str::trim).filter(|s| !s.is_empty()) {
        if owner.eq_ignore_ascii_case(me) {
            return CheckOutGuardDecision::Allowed;
        }
    }
    CheckOutGuardDecision::BlockedByOtherUser {
        checked_out_by: owner.to_string(),
    }
}

/// Evaluates whether a SharePoint Retention / Hold Label or Record Lock blocks `op`.
///
/// - Any delete or purge on an item with `retention_delete_blocked` or `record_locked` -> `RetentionLocked`
/// - Any content overwrite on an immutable record (`record_locked`) -> `RetentionLocked`
/// - Normal non-record retention labels allow content updates (preserving versions) while blocking deletion/purge.
#[must_use]
pub fn evaluate_retention_guard(
    retention_label: Option<&str>,
    retention_delete_blocked: bool,
    record_locked: bool,
    op: GovernanceOperation,
) -> RetentionGuardDecision {
    let label_name = retention_label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Retention-Hold")
        .to_string();

    match op {
        GovernanceOperation::DeleteRemote | GovernanceOperation::PurgeRecycleBin => {
            if retention_delete_blocked || record_locked {
                return RetentionGuardDecision::RetentionLocked {
                    label_name,
                    reason: if record_locked {
                        "immutable SharePoint regulatory/record lock forbids deletion or purge"
                            .to_string()
                    } else {
                        "SharePoint retention/hold label forbids deletion or purge".to_string()
                    },
                    is_record_locked: record_locked,
                };
            }
        }
        GovernanceOperation::OverwriteContent => {
            if record_locked {
                return RetentionGuardDecision::RetentionLocked {
                    label_name,
                    reason: "immutable SharePoint record lock forbids overwriting content"
                        .to_string(),
                    is_record_locked: true,
                };
            }
        }
        GovernanceOperation::RenameOrMove => {}
    }

    RetentionGuardDecision::Allowed
}

/// Extracts persistent SharePoint governance metadata from a Graph `DriveItem` if either
/// a Check-Out lock or a Retention/Hold Label is active on the item.
#[must_use]
pub fn governance_from_drive_item(
    drive_id: &str,
    path: &str,
    item: &DriveItem,
) -> Option<SharePointGovernanceRecord> {
    let checkout_ident = item.checked_out_by_identity();
    let retention_name = item.retention_label_name().map(String::from);
    let del_blocked = item.is_retention_delete_blocked();
    let rec_locked = item.is_record_locked();

    if checkout_ident.is_none() && retention_name.is_none() && !del_blocked && !rec_locked {
        return None;
    }

    let (co_id, co_name) = match checkout_ident {
        Some((id, name)) => (id.map(String::from), name.map(String::from)),
        None => (None, None),
    };
    let hold_reason = item
        .retention_label
        .as_ref()
        .and_then(|r| r.retention_settings.as_ref())
        .and_then(|s| s.behavior_during_retention_period.clone());

    Some(SharePointGovernanceRecord {
        drive_id: drive_id.to_string(),
        item_id: item.id.clone(),
        path: path.to_string(),
        checked_out_by_id: co_id,
        checked_out_by_name: co_name,
        retention_label_name: retention_name,
        retention_delete_blocked: del_blocked,
        retention_content_update_blocked: rec_locked,
        is_record_locked: rec_locked,
        hold_reason,
        updated_at_ns: current_time_ns(),
    })
}

/// Declarative binding for a SharePoint Document Library belonging to an organization.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharePointLibraryBinding {
    pub org_id: String,
    pub site_id: String,
    pub drive_id: String,
    pub display_name: String,
    pub local_root: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user_id: Option<String>,
    #[serde(default = "default_true")]
    pub enforce_checkout_locks: bool,
    #[serde(default = "default_true")]
    pub enforce_retention_labels: bool,
}

fn default_true() -> bool {
    true
}

impl SharePointLibraryBinding {
    /// Creates a new SharePoint document library binding with both Check-Out and Retention guards enabled.
    #[must_use]
    pub fn new(
        org_id: impl Into<String>,
        site_id: impl Into<String>,
        drive_id: impl Into<String>,
        display_name: impl Into<String>,
        local_root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            org_id: org_id.into(),
            site_id: site_id.into(),
            drive_id: drive_id.into(),
            display_name: display_name.into(),
            local_root: local_root.into(),
            current_user_id: None,
            enforce_checkout_locks: true,
            enforce_retention_labels: true,
        }
    }

    /// Converts to the persistent SQLite row representation.
    #[must_use]
    pub fn to_record(&self) -> SharePointLibraryRecord {
        SharePointLibraryRecord {
            org_id: self.org_id.clone(),
            site_id: self.site_id.clone(),
            drive_id: self.drive_id.clone(),
            display_name: self.display_name.clone(),
            local_root: self.local_root.display().to_string(),
            current_user_id: self.current_user_id.clone(),
            enforce_checkout_locks: self.enforce_checkout_locks,
            enforce_retention_labels: self.enforce_retention_labels,
            bound_at_ns: current_time_ns(),
        }
    }

    /// Converts from a persisted SQLite row.
    #[must_use]
    pub fn from_record(rec: SharePointLibraryRecord) -> Self {
        Self {
            org_id: rec.org_id,
            site_id: rec.site_id,
            drive_id: rec.drive_id,
            display_name: rec.display_name,
            local_root: PathBuf::from(rec.local_root),
            current_user_id: rec.current_user_id,
            enforce_checkout_locks: rec.enforce_checkout_locks,
            enforce_retention_labels: rec.enforce_retention_labels,
        }
    }
}

/// Normalized lexical path comparison helper to reject overlapping/nested local roots.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let na = lexical_normalize(a);
    let nb = lexical_normalize(b);
    na == nb || na.starts_with(&nb) || nb.starts_with(&na)
}

/// Summary report for syncing all bound SharePoint document libraries in an organization.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharePointOrgSyncReport {
    pub org_id: String,
    pub libraries_synced: usize,
    pub total_applied_actions: usize,
    pub total_checked_out_blocked: usize,
    pub total_retention_locked: usize,
    pub total_semantic_merges: usize,
    pub per_library: BTreeMap<String, DiskSyncReport>,
}

/// Governance status snapshot for CLI inspection (`onedrive-rs sharepoint-governance --json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharePointGovernanceSnapshot {
    pub drive_id: String,
    pub bound_libraries: Vec<SharePointLibraryRecord>,
    pub governance_items: Vec<SharePointGovernanceRecord>,
    pub checked_out_count: usize,
    pub retention_locked_count: usize,
    pub record_locked_count: usize,
}

/// Manages multiple SharePoint `(siteId, driveId)` document libraries bound per organization
/// in the shared SQLite WAL v7 sync database.
pub struct SharePointOrgBinder {
    db_path: PathBuf,
}

impl SharePointOrgBinder {
    /// Opens a SharePoint multi-library binder backed by `db_path`.
    #[must_use]
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
        }
    }

    /// Validates and binds a SharePoint `(siteId, driveId)` library for `org_id`.
    ///
    /// Rejects empty identifiers and overlapping/nested `local_root` directories across
    /// distinct `(site_id, drive_id)` bindings to prevent cross-library sync corruption.
    pub fn bind_library(&self, binding: &SharePointLibraryBinding) -> Result<(), CoreError> {
        if binding.org_id.trim().is_empty()
            || binding.site_id.trim().is_empty()
            || binding.drive_id.trim().is_empty()
        {
            return Err(CoreError::InvalidPath {
                path: binding.local_root.display().to_string(),
                reason: "org_id, site_id, and drive_id must all be non-empty".to_string(),
            });
        }
        if binding.local_root.as_os_str().is_empty() {
            return Err(CoreError::InvalidPath {
                path: String::new(),
                reason: "local_root must be non-empty".to_string(),
            });
        }

        let mut db = SyncDb::open(&self.db_path)?;
        let existing = db.list_sharepoint_libraries(None)?;
        for other in &existing {
            let same_binding =
                other.site_id == binding.site_id && other.drive_id == binding.drive_id;
            if !same_binding && paths_overlap(Path::new(&other.local_root), &binding.local_root) {
                return Err(CoreError::InvalidPath {
                    path: binding.local_root.display().to_string(),
                    reason: format!(
                        "local_root overlaps with existing SharePoint binding ({}/{}) at '{}'",
                        other.site_id, other.drive_id, other.local_root
                    ),
                });
            }
        }

        let rec = binding.to_record();
        db.upsert_sharepoint_library(&rec)?;
        db.append_audit(
            "sharepoint_library_bound",
            Some(&rec.local_root),
            Some(&rec.drive_id),
            &format!(
                "bound org='{}' site='{}' drive='{}' display='{}'",
                rec.org_id, rec.site_id, rec.drive_id, rec.display_name
            ),
        )?;
        Ok(())
    }

    /// Discovers all document libraries on `site_id` via `GET /sites/{site_id}/drives`
    /// and binds each under `<base_root>/<sanitized_drive_id>`.
    pub fn discover_and_bind_site(
        &self,
        graph: &HttpGraphClient,
        org_id: &str,
        site_id: &str,
        base_root: &Path,
        current_user_id: Option<&str>,
    ) -> Result<Vec<SharePointLibraryBinding>, CoreError> {
        let mut drives = graph.list_site_drives(site_id)?;
        drives.sort_by(|a, b| a.id.cmp(&b.id));
        let mut bound = Vec::new();
        for drv in drives {
            let safe_dir = drv
                .id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>();
            let mut binding = SharePointLibraryBinding::new(
                org_id,
                site_id,
                &drv.id,
                if drv.name.trim().is_empty() {
                    drv.id.clone()
                } else {
                    drv.name.clone()
                },
                base_root.join(safe_dir),
            );
            binding.current_user_id = current_user_id.map(String::from);
            self.bind_library(&binding)?;
            bound.push(binding);
        }
        Ok(bound)
    }

    /// Lists all bound SharePoint libraries (optionally scoped to one `org_id`).
    pub fn list_bindings(
        &self,
        org_id: Option<&str>,
    ) -> Result<Vec<SharePointLibraryBinding>, CoreError> {
        let db = SyncDb::open(&self.db_path)?;
        Ok(db
            .list_sharepoint_libraries(org_id)?
            .into_iter()
            .map(SharePointLibraryBinding::from_record)
            .collect())
    }

    /// Collects the current governance snapshot (bound libraries + active check-outs & retention locks).
    pub fn governance_snapshot(
        &self,
        drive_id: &str,
    ) -> Result<SharePointGovernanceSnapshot, CoreError> {
        let db = SyncDb::open_for_drive(&self.db_path, drive_id)?;
        let bound_libraries = db.list_sharepoint_libraries(None)?;
        let governance_items = db.list_sharepoint_governance()?;
        let checked_out_count = governance_items
            .iter()
            .filter(|g| g.checked_out_by_id.is_some() || g.checked_out_by_name.is_some())
            .count();
        let retention_locked_count = governance_items
            .iter()
            .filter(|g| g.retention_delete_blocked)
            .count();
        let record_locked_count = governance_items
            .iter()
            .filter(|g| g.is_record_locked)
            .count();
        Ok(SharePointGovernanceSnapshot {
            drive_id: drive_id.to_string(),
            bound_libraries,
            governance_items,
            checked_out_count,
            retention_locked_count,
            record_locked_count,
        })
    }

    /// Syncs all bound SharePoint document libraries belonging to `org_id` deterministically
    /// in sorted `(site_id, drive_id)` order using shared SQLite WAL isolation and optional CAS.
    #[allow(clippy::too_many_arguments)]
    pub fn sync_org_libraries(
        &self,
        org_id: &str,
        graph_base_url: &str,
        host_name: &str,
        token_manager: Arc<TokenManager>,
        cas_dir: Option<&Path>,
        semantic_merge: bool,
        defer_office_locks: bool,
    ) -> Result<SharePointOrgSyncReport, CoreError> {
        let bindings = self.list_bindings(Some(org_id))?;
        let mut per_library: BTreeMap<String, DiskSyncReport> = BTreeMap::new();
        let mut total_applied_actions = 0usize;
        let mut total_checked_out_blocked = 0usize;
        let mut total_retention_locked = 0usize;
        let mut total_semantic_merges = 0usize;

        for binding in &bindings {
            std::fs::create_dir_all(&binding.local_root)?;
            let mut cfg = DiskSyncConfig::for_drive(
                binding.local_root.clone(),
                self.db_path.clone(),
                host_name,
                graph_base_url,
                DriveTarget::SharePointDrive {
                    site_id: binding.site_id.clone(),
                    drive_id: binding.drive_id.clone(),
                },
            );
            cfg.graph_config.initial_backoff_ms = 2;
            cfg.graph_config.max_backoff_ms = 15;
            cfg.graph_config.retry_after_cap_ms = Some(10);
            cfg.current_user_id = binding.current_user_id.clone();
            cfg.enforce_checkout_locks = binding.enforce_checkout_locks;
            cfg.enforce_retention_labels = binding.enforce_retention_labels;
            cfg.semantic_merge = semantic_merge;
            cfg.defer_office_locks = defer_office_locks;
            if let Some(cas) = cas_dir {
                cfg.cas_dir = Some(cas.to_path_buf());
            }

            let mut client =
                DiskSyncClient::open_with_shared(cfg, Arc::clone(&token_manager), None, None)?;
            let report = client.sync_once()?;
            total_applied_actions = total_applied_actions.saturating_add(report.applied_actions);
            total_checked_out_blocked =
                total_checked_out_blocked.saturating_add(report.checked_out_deferred_paths.len());
            total_retention_locked =
                total_retention_locked.saturating_add(report.retention_locked_paths.len());
            total_semantic_merges = total_semantic_merges.saturating_add(report.semantic_merges);

            let key = format!("{}/{}", binding.site_id, binding.drive_id);
            per_library.insert(key, report);
        }

        Ok(SharePointOrgSyncReport {
            org_id: org_id.to_string(),
            libraries_synced: bindings.len(),
            total_applied_actions,
            total_checked_out_blocked,
            total_retention_locked,
            total_semantic_merges,
            per_library,
        })
    }
}
