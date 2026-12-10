use crate::security::{validate_parent_reference_cycles, validate_remote_drive_item};
use crate::sync_engine::{EntryKind, SyncEntry, TreeSnapshot};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Microsoft Graph requires chunked upload fragment sizes to be multiples of 320 KiB (327,680 bytes),
/// except for the final fragment reaching the end of the file.
pub const UPLOAD_CHUNK_ALIGNMENT: u64 = 320 * 1024;

/// Default chunk size (3.2 MiB = 10 × 320 KiB).
pub const DEFAULT_UPLOAD_CHUNK_SIZE: u64 = 10 * UPLOAD_CHUNK_ALIGNMENT;

/// Microsoft Graph `/me/drive/root/delta` JSON page response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeltaPage {
    #[serde(
        rename = "@odata.context",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub odata_context: Option<String>,
    #[serde(
        rename = "@odata.nextLink",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub odata_next_link: Option<String>,
    #[serde(
        rename = "@odata.deltaLink",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub odata_delta_link: Option<String>,
    #[serde(default)]
    pub value: Vec<DriveItem>,
}

/// Microsoft Graph `driveItem` resource.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveItem {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "eTag", default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(rename = "cTag", default, skip_serializing_if = "Option::is_none")]
    pub ctag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileFacet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<FolderFacet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted: Option<DeletedFacet>,
    #[serde(
        rename = "parentReference",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_reference: Option<ItemReference>,
    #[serde(
        rename = "lastModifiedDateTime",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_modified_date_time: Option<String>,
    /// SharePoint `publication` facet (`level: "checkout"` + `checkedOutBy`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication: Option<PublicationFacet>,
    /// Optional SharePoint / Purview `retentionLabel` governance facet.
    #[serde(
        rename = "retentionLabel",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub retention_label: Option<RetentionLabelFacet>,
}

/// Microsoft Graph `publicationFacet` indicating SharePoint Check-Out state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PublicationFacet {
    /// `"published"`, `"draft"`, or `"checkout"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(rename = "versionId", default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<String>,
    #[serde(
        rename = "checkedOutBy",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub checked_out_by: Option<IdentitySetFacet>,
}

/// SharePoint / Microsoft Purview retention label policy settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RetentionLabelSettings {
    /// When `true`, item is an immutable record (neither deletion nor content overwrite allowed).
    #[serde(rename = "isRecordLocked", default)]
    pub is_record_locked: bool,
    /// Explicit deletion policy (`Some(false)` blocks deletion; `None` defaults to blocked under a label).
    #[serde(
        rename = "isDeleteAllowed",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub is_delete_allowed: Option<bool>,
    /// Explicit content-update policy (`Some(false)` blocks overwriting content).
    #[serde(
        rename = "isContentUpdateAllowed",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub is_content_update_allowed: Option<bool>,
    /// Retention behavior (`"doNotDelete"`, `"retainAsRecord"`, `"retainAsRegulatoryRecord"`, etc.).
    #[serde(
        rename = "behaviorDuringRetentionPeriod",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub behavior_during_retention_period: Option<String>,
}

/// Microsoft Graph `itemRetentionLabel` facet attached to SharePoint items under retention/hold.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RetentionLabelFacet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(
        rename = "labelAppliedDateTime",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub label_applied_date_time: Option<String>,
    #[serde(
        rename = "retentionSettings",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub retention_settings: Option<RetentionLabelSettings>,
}

impl RetentionLabelFacet {
    /// Returns `true` if deleting/purging this item is forbidden by retention/hold policy.
    #[must_use]
    pub fn blocks_delete(&self) -> bool {
        let Some(ref settings) = self.retention_settings else {
            // Fail-safe: any named retention label without explicit `isDeleteAllowed: true` blocks delete.
            return self.name.as_deref().is_some_and(|n| !n.trim().is_empty());
        };
        if settings.is_record_locked {
            return true;
        }
        if let Some(allowed) = settings.is_delete_allowed {
            return !allowed;
        }
        if let Some(ref behavior) = settings.behavior_during_retention_period {
            let b = behavior.to_ascii_lowercase();
            if b.contains("donotdelete") || b.contains("record") || b.contains("hold") {
                return true;
            }
        }
        self.name.as_deref().is_some_and(|n| !n.trim().is_empty())
    }

    /// Returns `true` if overwriting this item's content is forbidden (immutable record lock).
    #[must_use]
    pub fn blocks_content_update(&self) -> bool {
        let Some(ref settings) = self.retention_settings else {
            return false;
        };
        if settings.is_record_locked {
            return true;
        }
        if settings.is_content_update_allowed == Some(false) {
            return true;
        }
        if let Some(ref behavior) = settings.behavior_during_retention_period {
            let b = behavior.to_ascii_lowercase();
            if b.contains("record") {
                return true;
            }
        }
        false
    }
}

/// Microsoft Graph `file` facet containing MIME type and content hashes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FileFacet {
    #[serde(rename = "mimeType", default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hashes: Option<HashesFacet>,
}

/// Microsoft Graph `hashes` facet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct HashesFacet {
    #[serde(
        rename = "quickXorHash",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub quick_xor_hash: Option<String>,
    #[serde(rename = "sha1Hash", default, skip_serializing_if = "Option::is_none")]
    pub sha1_hash: Option<String>,
    #[serde(
        rename = "sha256Hash",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub sha256_hash: Option<String>,
}

/// Microsoft Graph `folder` facet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FolderFacet {
    #[serde(
        rename = "childCount",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub child_count: Option<u64>,
}

/// Microsoft Graph `deleted` facet (present on tombstones in delta feeds).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DeletedFacet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// Microsoft Graph `parentReference` facet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ItemReference {
    #[serde(rename = "driveId", default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Microsoft Graph identity descriptor (`user` / `application` display name and ID).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct IdentityFacet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(
        rename = "displayName",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub display_name: Option<String>,
}

/// Microsoft Graph identity set (`owner` / `sharedBy`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct IdentitySetFacet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<IdentityFacet>,
}

/// Microsoft Graph `shared` facet on items returned by `/me/drive/sharedWithMe`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SharedFacet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<IdentitySetFacet>,
    #[serde(rename = "sharedBy", default, skip_serializing_if = "Option::is_none")]
    pub shared_by: Option<IdentitySetFacet>,
}

/// Microsoft Graph `permission` facet indicating roles (`"read"`, `"write"`, `"owner"`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PermissionFacet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Microsoft Graph `remoteItem` facet attached to items in `/me/drive/sharedWithMe`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RemoteItemFacet {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "eTag", default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileFacet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<FolderFacet>,
    #[serde(
        rename = "parentReference",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub parent_reference: Option<ItemReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<SharedFacet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<PermissionFacet>>,
    #[serde(rename = "readOnly", default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
}

/// Effective access level of a `/me/drive/sharedWithMe` remote mount point.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SharedPermission {
    ReadOnly,
    ReadWrite,
}

impl SharedPermission {
    /// Returns `true` if mutations are forbidden on this shared mount point.
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::ReadOnly)
    }
}

/// Raw Graph item entry returned inside `GET /me/drive/sharedWithMe` (`{ "value": [...] }`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedDriveItem {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "eTag", default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileFacet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<FolderFacet>,
    #[serde(
        rename = "remoteItem",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub remote_item: Option<RemoteItemFacet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<SharedFacet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<PermissionFacet>>,
    #[serde(rename = "readOnly", default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
}

/// Normalized, security-validated representation of a `/me/drive/sharedWithMe` remote item.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedWithMeItem {
    pub remote_drive_id: String,
    pub remote_item_id: String,
    pub name: String,
    pub is_dir: bool,
    pub permission: SharedPermission,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quickxorhash: Option<String>,
    pub size: u64,
}

impl SharedDriveItem {
    /// Parses and validates a raw `/me/drive/sharedWithMe` item into a deterministic `SharedWithMeItem`.
    pub fn into_shared_item(self) -> Result<SharedWithMeItem, CoreError> {
        let remote = self.remote_item.as_ref();
        let remote_drive_id = remote
            .and_then(|r| r.parent_reference.as_ref())
            .and_then(|p| p.drive_id.clone())
            .filter(|d| !d.trim().is_empty())
            .ok_or_else(|| {
                CoreError::DeltaProtocol(format!(
                    "sharedWithMe item '{}' missing remoteItem.parentReference.driveId",
                    self.id
                ))
            })?;
        let remote_item_id = remote
            .map(|r| r.id.clone())
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| self.id.clone());
        let name = remote
            .and_then(|r| r.name.clone())
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| self.name.clone());
        if name.trim().is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name == "."
            || name == ".."
        {
            return Err(CoreError::SecurityViolation {
                path: name,
                reason: "unsafe sharedWithMe item name rejected".into(),
            });
        }
        let is_dir = remote
            .map(|r| r.folder.is_some() && r.file.is_none())
            .unwrap_or_else(|| self.folder.is_some() && self.file.is_none());
        let size = remote.and_then(|r| r.size).or(self.size).unwrap_or(0);
        let etag = remote.and_then(|r| r.etag.clone()).or(self.etag);
        let quickxorhash = remote
            .and_then(|r| r.file.as_ref())
            .or(self.file.as_ref())
            .and_then(|f| f.hashes.as_ref())
            .and_then(|h| h.quick_xor_hash.clone());
        let owner_display_name = remote
            .and_then(|r| r.shared.as_ref())
            .or(self.shared.as_ref())
            .and_then(|s| s.owner.as_ref().or(s.shared_by.as_ref()))
            .and_then(|id| id.user.as_ref())
            .and_then(|u| u.display_name.clone());

        let permission = resolve_shared_permission(
            remote.and_then(|r| r.read_only).or(self.read_only),
            remote
                .and_then(|r| r.permissions.as_deref())
                .or(self.permissions.as_deref()),
        );

        Ok(SharedWithMeItem {
            remote_drive_id,
            remote_item_id,
            name,
            is_dir,
            permission,
            owner_display_name,
            etag,
            quickxorhash,
            size,
        })
    }
}

fn resolve_shared_permission(
    explicit_read_only: Option<bool>,
    permissions: Option<&[PermissionFacet]>,
) -> SharedPermission {
    if let Some(ro) = explicit_read_only {
        return if ro {
            SharedPermission::ReadOnly
        } else {
            SharedPermission::ReadWrite
        };
    }
    if let Some(perms) = permissions {
        let can_write = perms.iter().any(|p| {
            p.roles.iter().any(|r| {
                r.eq_ignore_ascii_case("write")
                    || r.eq_ignore_ascii_case("owner")
                    || r.eq_ignore_ascii_case("sp.full control")
            })
        });
        if can_write {
            return SharedPermission::ReadWrite;
        }
        return SharedPermission::ReadOnly;
    }
    // Fail-safe default: read-only when permissions are omitted.
    SharedPermission::ReadOnly
}

impl DriveItem {
    /// Returns `true` if this item represents the drive root container itself.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.id == "root"
            || (self.parent_reference.is_none()
                && self.folder.is_some()
                && (self.name.eq_ignore_ascii_case("root") || self.name.is_empty()))
    }

    /// Returns `true` if this item is a deletion tombstone.
    #[must_use]
    pub fn is_deleted(&self) -> bool {
        self.deleted.is_some()
    }

    /// Returns the item's QuickXorHash if present.
    #[must_use]
    pub fn quick_xor_hash(&self) -> Option<&str> {
        self.file
            .as_ref()
            .and_then(|f| f.hashes.as_ref())
            .and_then(|h| h.quick_xor_hash.as_deref())
    }

    /// Returns the item's SHA-256 hex hash if present.
    #[must_use]
    pub fn sha256_hash(&self) -> Option<&str> {
        self.file
            .as_ref()
            .and_then(|f| f.hashes.as_ref())
            .and_then(|h| h.sha256_hash.as_deref())
    }

    /// Computes the validated, root-confined drive-relative path from `parentReference.path` and `name`.
    ///
    /// Rejects path traversal (`..`), absolute paths, NUL/control bytes, embedded separators in `name`,
    /// and self-referential `parentReference.id`.
    pub fn validated_relative_path(&self) -> Result<Option<String>, CoreError> {
        validate_remote_drive_item(self)
    }

    /// Computes the normalized drive-relative path (e.g. `docs/report.docx`) from `parentReference.path` and `name`.
    ///
    /// Returns `None` for root items, tombstones, or any item whose path fails strict confinement checks.
    #[must_use]
    pub fn relative_path(&self) -> Option<String> {
        if let Ok(Some(safe)) = validate_remote_drive_item(self) {
            return Some(safe);
        }
        // Keep returning None for root, deleted, empty, or unsafe paths.
        None
    }

    /// Returns the SharePoint check-out user identifier (preferring `id`, falling back to `displayName`)
    /// if the item is currently checked out (`publication.level == "checkout"` or `checkedOutBy` populated).
    #[must_use]
    pub fn checked_out_by_identity(&self) -> Option<(Option<&str>, Option<&str>)> {
        let pub_facet = self.publication.as_ref()?;
        let is_checkout_level = pub_facet
            .level
            .as_deref()
            .is_some_and(|lvl| lvl.eq_ignore_ascii_case("checkout"));
        if let Some(user) = pub_facet
            .checked_out_by
            .as_ref()
            .and_then(|s| s.user.as_ref())
        {
            let id = user.id.as_deref().filter(|s| !s.trim().is_empty());
            let name = user
                .display_name
                .as_deref()
                .filter(|s| !s.trim().is_empty());
            if id.is_some() || name.is_some() {
                return Some((id, name));
            }
        }
        if is_checkout_level {
            return Some((None, Some("unknown")));
        }
        None
    }

    /// Returns the canonical check-out owner string (ID or display name) when checked out.
    #[must_use]
    pub fn checked_out_by(&self) -> Option<&str> {
        let (id, name) = self.checked_out_by_identity()?;
        id.or(name)
    }

    /// Returns the retention label name if a retention/hold label is attached.
    #[must_use]
    pub fn retention_label_name(&self) -> Option<&str> {
        self.retention_label
            .as_ref()
            .and_then(|r| r.name.as_deref())
            .filter(|n| !n.trim().is_empty())
    }

    /// Returns `true` if a SharePoint retention/hold label blocks deleting this item.
    #[must_use]
    pub fn is_retention_delete_blocked(&self) -> bool {
        self.retention_label
            .as_ref()
            .is_some_and(RetentionLabelFacet::blocks_delete)
    }

    /// Returns `true` if a SharePoint regulatory/record lock blocks overwriting content.
    #[must_use]
    pub fn is_record_locked(&self) -> bool {
        self.retention_label
            .as_ref()
            .is_some_and(RetentionLabelFacet::blocks_content_update)
    }
}

/// Microsoft Graph `driveItemVersion` resource returned by `GET /items/{id}/versions`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveItemVersion {
    pub id: String,
    #[serde(
        rename = "lastModifiedDateTime",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_modified_date_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(
        rename = "lastModifiedBy",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_modified_by: Option<IdentitySetFacet>,
    #[serde(rename = "eTag", default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(
        rename = "quickXorHash",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub quick_xor_hash: Option<String>,
    #[serde(
        rename = "sha256Hash",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub sha256_hash: Option<String>,
}

/// Microsoft Graph recycle bin item returned by `GET {drive}/recycleBin/items`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrashItem {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "originalPath", default)]
    pub original_path: String,
    #[serde(default)]
    pub size: u64,
    #[serde(rename = "isDir", default)]
    pub is_dir: bool,
    #[serde(
        rename = "deletedDateTime",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub deleted_date_time: Option<String>,
    #[serde(rename = "eTag", default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(
        rename = "quickXorHash",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub quick_xor_hash: Option<String>,
    #[serde(
        rename = "sha256Hash",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub sha256_hash: Option<String>,
}

/// Outcome of applying a single `DeltaPage`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DeltaPageStatus {
    MorePages { next_link: String },
    Complete { delta_link: String },
}

/// Stateful accumulator for paginated `/me/drive/root/delta` feeds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DeltaAccumulator {
    pub items_by_id: BTreeMap<String, DriveItem>,
    pub delta_link: Option<String>,
    pub next_link: Option<String>,
    pub pages_consumed: usize,
}

impl DeltaAccumulator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes a single `/delta` page, validating every item for path-confinement and cycle safety
    /// before updating the materialized remote item map.
    pub fn apply_page(&mut self, page: DeltaPage) -> Result<DeltaPageStatus, CoreError> {
        if page.odata_next_link.is_some() && page.odata_delta_link.is_some() {
            return Err(CoreError::DeltaProtocol(
                "delta page cannot contain both @odata.nextLink and @odata.deltaLink".into(),
            ));
        }

        // Validate every item on the page BEFORE mutating accumulator state so a malicious
        // Graph response can never partially poison the local delta view.
        for item in &page.value {
            let _ = validate_remote_drive_item(item)?;
        }

        let mut staged = self.items_by_id.clone();
        for item in page.value {
            if item.is_root() {
                continue;
            }
            if item.is_deleted() {
                staged.remove(&item.id);
            } else {
                staged.insert(item.id.clone(), item);
            }
        }

        // Reject cyclic `parentReference.id` chains or excessive nesting depth.
        validate_parent_reference_cycles(&staged)?;
        self.items_by_id = staged;

        self.pages_consumed += 1;

        if let Some(next) = page.odata_next_link {
            self.next_link = Some(next.clone());
            Ok(DeltaPageStatus::MorePages { next_link: next })
        } else if let Some(delta) = page.odata_delta_link {
            self.next_link = None;
            self.delta_link = Some(delta.clone());
            Ok(DeltaPageStatus::Complete { delta_link: delta })
        } else {
            Err(CoreError::DeltaProtocol(
                "delta page missing both @odata.nextLink and @odata.deltaLink".into(),
            ))
        }
    }

    /// Applies an entire sequence of pages and returns the final `@odata.deltaLink`.
    pub fn apply_all_pages<I>(&mut self, pages: I) -> Result<String, CoreError>
    where
        I: IntoIterator<Item = DeltaPage>,
    {
        let mut final_token = None;
        for page in pages {
            match self.apply_page(page)? {
                DeltaPageStatus::MorePages { .. } => {}
                DeltaPageStatus::Complete { delta_link } => {
                    final_token = Some(delta_link);
                }
            }
        }
        final_token.ok_or_else(|| {
            CoreError::DeltaProtocol("delta stream ended before reaching @odata.deltaLink".into())
        })
    }

    /// Validates all accumulated items (confinement + cycle-free `parentReference.id`) and
    /// materializes them into a deterministic `TreeSnapshot`.
    pub fn to_tree_snapshot_checked(&self) -> Result<TreeSnapshot, CoreError> {
        validate_parent_reference_cycles(&self.items_by_id)?;
        let mut snap = TreeSnapshot::new();
        for item in self.items_by_id.values() {
            let Some(path) = validate_remote_drive_item(item)? else {
                continue;
            };
            let kind = if item.folder.is_some() && item.file.is_none() {
                EntryKind::Folder
            } else {
                EntryKind::File
            };
            let entry = SyncEntry {
                path: path.clone(),
                kind,
                hash: item.quick_xor_hash().map(String::from),
                size: item.size.unwrap_or(0),
                item_id: Some(item.id.clone()),
                inode: None,
                etag: item.etag.clone(),
                ctag: item.ctag.clone(),
                mtime_secs: None,
                is_executable: false,
                checked_out_by: item.checked_out_by().map(String::from),
                retention_label: item.retention_label_name().map(String::from),
                retention_locked: item.is_retention_delete_blocked(),
                record_locked: item.is_record_locked(),
            };
            snap.insert(path, entry);
        }
        Ok(snap)
    }

    /// Materializes the current active items into a deterministic `TreeSnapshot`.
    #[must_use]
    pub fn to_tree_snapshot(&self) -> TreeSnapshot {
        let mut snap = TreeSnapshot::new();
        for item in self.items_by_id.values() {
            if item.is_deleted() || item.is_root() {
                continue;
            }
            let Some(path) = item.relative_path() else {
                continue;
            };
            let kind = if item.folder.is_some() && item.file.is_none() {
                EntryKind::Folder
            } else {
                EntryKind::File
            };
            let entry = SyncEntry {
                path: path.clone(),
                kind,
                hash: item.quick_xor_hash().map(String::from),
                size: item.size.unwrap_or(0),
                item_id: Some(item.id.clone()),
                inode: None,
                etag: item.etag.clone(),
                ctag: item.ctag.clone(),
                mtime_secs: None,
                is_executable: false,
                checked_out_by: item.checked_out_by().map(String::from),
                retention_label: item.retention_label_name().map(String::from),
                retention_locked: item.is_retention_delete_blocked(),
                record_locked: item.is_record_locked(),
            };
            snap.insert(path, entry);
        }
        snap
    }
}

/// Microsoft Graph resumable upload session payload returned by `createUploadSession` or `GET uploadUrl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UploadSession {
    #[serde(rename = "uploadUrl")]
    pub upload_url: String,
    #[serde(rename = "expirationDateTime")]
    pub expiration_date_time: String,
    #[serde(rename = "nextExpectedRanges", default)]
    pub next_expected_ranges: Vec<String>,
}

/// Inclusive byte range `[start, end_inclusive]` for HTTP `Content-Range` upload fragments.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteRange {
    pub start: u64,
    pub end_inclusive: u64,
}

impl ByteRange {
    /// Creates a validated inclusive byte range.
    pub fn new(start: u64, end_inclusive: u64) -> Result<Self, CoreError> {
        if start > end_inclusive {
            return Err(CoreError::InvalidRange(format!(
                "start ({start}) > end_inclusive ({end_inclusive})"
            )));
        }
        Ok(Self {
            start,
            end_inclusive,
        })
    }

    /// Number of bytes covered by this inclusive range.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.end_inclusive - self.start + 1
    }

    /// Always returns `false` because valid inclusive ranges contain at least 1 byte.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Formats the HTTP `Content-Range` header expected by Microsoft Graph.
    #[must_use]
    pub fn content_range_header(&self, total_size: u64) -> String {
        format!("bytes {}-{}/{total_size}", self.start, self.end_inclusive)
    }

    /// Parses a Graph `nextExpectedRanges` entry (`"start-"` or `"start-end"`).
    pub fn parse_expected_range(spec: &str, total_size: u64) -> Result<Self, CoreError> {
        if total_size == 0 {
            return Err(CoreError::InvalidRange(
                "cannot parse byte range for 0-byte upload".into(),
            ));
        }
        let Some((start_str, end_str)) = spec.split_once('-') else {
            return Err(CoreError::InvalidRange(format!(
                "expected 'start-end' or 'start-' format, got '{spec}'"
            )));
        };
        let start: u64 = start_str
            .parse()
            .map_err(|_| CoreError::InvalidRange(format!("invalid start offset in '{spec}'")))?;
        let end_inclusive = if end_str.is_empty() {
            total_size - 1
        } else {
            end_str
                .parse()
                .map_err(|_| CoreError::InvalidRange(format!("invalid end offset in '{spec}'")))?
        };
        if end_inclusive >= total_size {
            return Err(CoreError::InvalidRange(format!(
                "range end {end_inclusive} exceeds total size {total_size}"
            )));
        }
        Self::new(start, end_inclusive)
    }
}

/// Planner for 320 KiB-aligned Microsoft Graph resumable chunked uploads.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UploadSessionPlanner {
    pub total_size: u64,
    pub chunk_size: u64,
}

impl UploadSessionPlanner {
    /// Creates a new planner. `chunk_size` must be a non-zero multiple of 320 KiB (`327_680` bytes).
    pub fn new(total_size: u64, chunk_size: u64) -> Result<Self, CoreError> {
        if chunk_size == 0 || !chunk_size.is_multiple_of(UPLOAD_CHUNK_ALIGNMENT) {
            return Err(CoreError::UploadSession(format!(
                "chunk_size ({chunk_size}) must be a non-zero multiple of 320 KiB ({UPLOAD_CHUNK_ALIGNMENT})"
            )));
        }
        Ok(Self {
            total_size,
            chunk_size,
        })
    }

    /// Plans all fragments for a fresh upload from byte 0.
    #[must_use]
    pub fn plan_all_chunks(&self) -> Vec<ByteRange> {
        if self.total_size == 0 {
            return Vec::new();
        }
        self.split_range(ByteRange {
            start: 0,
            end_inclusive: self.total_size - 1,
        })
    }

    /// Plans the exact remaining fragments to upload based on Graph's `nextExpectedRanges`
    /// after an interrupted/crashed upload session.
    pub fn plan_remaining_from_server(
        &self,
        next_expected_ranges: &[String],
    ) -> Result<Vec<ByteRange>, CoreError> {
        if self.total_size == 0 || next_expected_ranges.is_empty() {
            return Ok(Vec::new());
        }

        let mut parsed = Vec::with_capacity(next_expected_ranges.len());
        for spec in next_expected_ranges {
            parsed.push(ByteRange::parse_expected_range(spec, self.total_size)?);
        }
        parsed.sort();

        // Merge overlapping/adjacent ranges deterministically, then slice into aligned chunks.
        let mut merged: Vec<ByteRange> = Vec::new();
        for range in parsed {
            if let Some(last) = merged.last_mut() {
                if range.start <= last.end_inclusive.saturating_add(1) {
                    if range.end_inclusive > last.end_inclusive {
                        last.end_inclusive = range.end_inclusive;
                    }
                    continue;
                }
            }
            merged.push(range);
        }

        let mut chunks = Vec::new();
        for r in merged {
            chunks.extend(self.split_range(r));
        }
        Ok(chunks)
    }

    fn split_range(&self, range: ByteRange) -> Vec<ByteRange> {
        let mut chunks = Vec::new();
        let mut cursor = range.start;
        while cursor <= range.end_inclusive {
            let max_end = cursor.saturating_add(self.chunk_size - 1);
            let end = max_end.min(range.end_inclusive);
            chunks.push(ByteRange {
                start: cursor,
                end_inclusive: end,
            });
            if end == u64::MAX {
                break;
            }
            cursor = end + 1;
        }
        chunks
    }
}

/// Response returned by a Graph upload session PUT fragment call.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UploadChunkResponse {
    /// HTTP 202 Accepted: more fragments expected.
    Accepted { next_expected_ranges: Vec<String> },
    /// HTTP 200/201 Created: upload complete, returning finalized `DriveItem`.
    Completed { item: Box<DriveItem> },
}

/// Persistent resumable upload state machine stored in the crash-safe sync journal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UploadSessionState {
    pub target_path: String,
    pub upload_url: String,
    pub expiration_date_time: String,
    pub total_size: u64,
    pub chunk_size: u64,
    pub expected_quick_xor_hash: String,
    pub pending_chunks: Vec<ByteRange>,
    pub bytes_acknowledged: u64,
    pub completed_item_id: Option<String>,
}

impl UploadSessionState {
    /// Initializes a new upload session state machine from a `createUploadSession` response.
    pub fn start(
        target_path: String,
        session: &UploadSession,
        total_size: u64,
        chunk_size: u64,
        expected_quick_xor_hash: String,
    ) -> Result<Self, CoreError> {
        let planner = UploadSessionPlanner::new(total_size, chunk_size)?;
        let pending_chunks = if session.next_expected_ranges.is_empty() && total_size > 0 {
            planner.plan_all_chunks()
        } else {
            planner.plan_remaining_from_server(&session.next_expected_ranges)?
        };
        let remaining_bytes: u64 = pending_chunks.iter().map(ByteRange::len).sum();
        Ok(Self {
            target_path,
            upload_url: session.upload_url.clone(),
            expiration_date_time: session.expiration_date_time.clone(),
            total_size,
            chunk_size,
            expected_quick_xor_hash,
            pending_chunks,
            bytes_acknowledged: total_size.saturating_sub(remaining_bytes),
            completed_item_id: None,
        })
    }

    /// Returns the next fragment to send, or `None` if all fragments are acknowledged.
    #[must_use]
    pub fn next_chunk(&self) -> Option<ByteRange> {
        self.pending_chunks.first().copied()
    }

    /// Returns `true` when the upload session has completed and produced a remote `DriveItem`.
    #[must_use]
    pub fn is_completed(&self) -> bool {
        self.completed_item_id.is_some()
    }

    /// Reconciles local state with a `GET uploadUrl` status response after a crash/restart.
    pub fn resume_from_status(&mut self, status: &UploadSession) -> Result<(), CoreError> {
        let planner = UploadSessionPlanner::new(self.total_size, self.chunk_size)?;
        self.expiration_date_time = status.expiration_date_time.clone();
        self.pending_chunks = planner.plan_remaining_from_server(&status.next_expected_ranges)?;
        let remaining_bytes: u64 = self.pending_chunks.iter().map(ByteRange::len).sum();
        self.bytes_acknowledged = self.total_size.saturating_sub(remaining_bytes);
        Ok(())
    }

    /// Applies a fragment PUT response (`202 Accepted` or `200/201 Completed`), verifying hash integrity on completion.
    pub fn apply_response(&mut self, response: UploadChunkResponse) -> Result<(), CoreError> {
        match response {
            UploadChunkResponse::Accepted {
                next_expected_ranges,
            } => {
                let planner = UploadSessionPlanner::new(self.total_size, self.chunk_size)?;
                self.pending_chunks = planner.plan_remaining_from_server(&next_expected_ranges)?;
                let remaining_bytes: u64 = self.pending_chunks.iter().map(ByteRange::len).sum();
                self.bytes_acknowledged = self.total_size.saturating_sub(remaining_bytes);
                Ok(())
            }
            UploadChunkResponse::Completed { item } => {
                if let Some(remote_hash) = item.quick_xor_hash() {
                    if remote_hash != self.expected_quick_xor_hash {
                        return Err(CoreError::UploadSession(format!(
                            "QuickXorHash mismatch on completed upload for '{}': expected {}, remote {}",
                            self.target_path, self.expected_quick_xor_hash, remote_hash
                        )));
                    }
                }
                self.pending_chunks.clear();
                self.bytes_acknowledged = self.total_size;
                self.completed_item_id = Some(item.id);
                Ok(())
            }
        }
    }
}
