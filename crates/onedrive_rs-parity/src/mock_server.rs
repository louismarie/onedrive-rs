use onedrive_rs_core::{
    hex_encode, make_restored_copy_path, normalize_rel_path, percent_decode, quickxorhash_base64,
    sha256, DeletedFacet, DeltaPage, DriveItem, DriveItemVersion, FileFacet, FolderFacet,
    HashesFacet, IdentityFacet, IdentitySetFacet, ItemReference, PublicationFacet,
    RetentionLabelFacet, RetentionLabelSettings, TrashItem, UploadSession, UPLOAD_CHUNK_ALIGNMENT,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Debug, Clone)]
struct StoredVersion {
    id: String,
    content: Vec<u8>,
    quickxorhash: String,
    sha256_hash: String,
    etag: String,
    last_modified_date_time: String,
}

#[derive(Debug, Clone)]
struct StoredItem {
    drive_id: String,
    id: String,
    path: String,
    is_dir: bool,
    content: Vec<u8>,
    quickxorhash: Option<String>,
    sha256_hash: Option<String>,
    etag: String,
    ctag: String,
    deleted: bool,
    deleted_at: Option<String>,
    versions: Vec<StoredVersion>,
    last_changed_seq: u64,
    checked_out_by: Option<(String, String)>,
    retention_label: Option<RetentionLabelFacet>,
}

impl StoredItem {
    fn to_drive_item(&self) -> DriveItem {
        let root_prefix = if self.drive_id == "me" {
            "/drive/root:".to_string()
        } else {
            format!("/drives/{}/root:", self.drive_id)
        };
        let (parent_path, name) = match self.path.rsplit_once('/') {
            Some((p, n)) => (format!("{root_prefix}/{p}"), n.to_string()),
            None => (root_prefix, self.path.clone()),
        };

        if self.deleted {
            return DriveItem {
                id: self.id.clone(),
                name,
                etag: Some(self.etag.clone()),
                ctag: Some(self.ctag.clone()),
                size: None,
                file: None,
                folder: None,
                deleted: Some(DeletedFacet {
                    state: Some("deleted".to_string()),
                }),
                parent_reference: Some(ItemReference {
                    drive_id: Some(self.drive_id.clone()),
                    id: None,
                    path: Some(parent_path),
                }),
                last_modified_date_time: None,
                publication: None,
                retention_label: None,
            };
        }

        let publication = self
            .checked_out_by
            .as_ref()
            .map(|(uid, uname)| PublicationFacet {
                level: Some("checkout".to_string()),
                version_id: self.versions.last().map(|v| v.id.clone()),
                checked_out_by: Some(IdentitySetFacet {
                    user: Some(IdentityFacet {
                        id: Some(uid.clone()),
                        display_name: Some(uname.clone()),
                    }),
                }),
            });

        DriveItem {
            id: self.id.clone(),
            name,
            etag: Some(self.etag.clone()),
            ctag: Some(self.ctag.clone()),
            size: Some(self.content.len() as u64),
            file: if self.is_dir {
                None
            } else {
                Some(FileFacet {
                    mime_type: Some("application/octet-stream".to_string()),
                    hashes: Some(HashesFacet {
                        quick_xor_hash: self.quickxorhash.clone(),
                        sha1_hash: None,
                        sha256_hash: self.sha256_hash.clone(),
                    }),
                })
            },
            folder: if self.is_dir {
                Some(FolderFacet { child_count: None })
            } else {
                None
            },
            deleted: None,
            parent_reference: Some(ItemReference {
                drive_id: Some(self.drive_id.clone()),
                id: None,
                path: Some(parent_path),
            }),
            last_modified_date_time: Some("2026-01-01T00:00:00Z".to_string()),
            publication,
            retention_label: self.retention_label.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct LiveUploadSession {
    session_id: String,
    drive_id: String,
    target_path: String,
    expected_if_match: Option<String>,
    total_size: Option<u64>,
    buffer: Vec<u8>,
    received_offset: u64,
    chunks_received: usize,
    expiration_date_time: String,
}

#[derive(Debug, Clone)]
struct PendingDeltaCursor {
    remaining_items: Vec<DriveItem>,
    snapshot_seq: u64,
    route_prefix: String,
}

#[derive(Debug, Clone)]
struct OAuthMockConfig {
    active_access_token: String,
    active_refresh_token: String,
    next_access_token: String,
    next_refresh_token: String,
    refresh_seq: u64,
    refresh_delay_ms: u64,
}

#[derive(Debug, Clone)]
struct SharedWithMeEntry {
    owner_drive_id: String,
    rel_path: String,
    read_only: bool,
    owner_display_name: String,
}

#[derive(Debug)]
struct DriveStore {
    drive_id: String,
    site_id: Option<String>,
    display_name: String,
    next_id: u64,
    next_cursor_id: u64,
    change_seq: u64,
    delta_page_size: usize,
    items_by_id: BTreeMap<String, StoredItem>,
    path_index: BTreeMap<String, String>,
    delta_cursors: BTreeMap<String, PendingDeltaCursor>,
    min_valid_delta_seq: u64,
    forced_resync_status: Option<u16>,
    injected_delta_pages: VecDeque<DeltaPage>,
    delete_request_count: u64,
    put_request_paths: Vec<String>,
    locked_paths: BTreeMap<String, Option<u64>>,
}

impl DriveStore {
    fn new(drive_id: String, site_id: Option<String>, display_name: String) -> Self {
        Self {
            drive_id,
            site_id,
            display_name,
            next_id: 1,
            next_cursor_id: 1,
            change_seq: 0,
            delta_page_size: 100,
            items_by_id: BTreeMap::new(),
            path_index: BTreeMap::new(),
            delta_cursors: BTreeMap::new(),
            min_valid_delta_seq: 0,
            forced_resync_status: None,
            injected_delta_pages: VecDeque::new(),
            delete_request_count: 0,
            put_request_paths: Vec::new(),
            locked_paths: BTreeMap::new(),
        }
    }

    fn locked_retry_after(&self, rel_path: &str) -> Option<Option<u64>> {
        let folded = normalize_rel_path(rel_path).to_lowercase();
        self.locked_paths.get(&folded).copied()
    }

    fn locked_retry_after_by_id(&self, item_id: &str) -> Option<(String, Option<u64>)> {
        let item = self.items_by_id.get(item_id)?;
        let folded = item.path.to_lowercase();
        self.locked_paths
            .get(&folded)
            .copied()
            .map(|ra| (item.path.clone(), ra))
    }

    fn list_direct_children(&self, folder_id: &str) -> Result<Vec<DriveItem>, (u16, String)> {
        let folder = self
            .items_by_id
            .get(folder_id)
            .filter(|i| !i.deleted && i.is_dir)
            .ok_or_else(|| (404, format!("folder '{folder_id}' not found")))?;
        let prefix = format!("{}/", folder.path);
        let mut children: Vec<DriveItem> = self
            .items_by_id
            .values()
            .filter(|it| {
                !it.deleted
                    && it
                        .path
                        .strip_prefix(&prefix)
                        .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
            })
            .map(StoredItem::to_drive_item)
            .collect();
        children.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(children)
    }

    fn alloc_item_id(&mut self) -> String {
        let id = if self.drive_id == "me" {
            format!("item-{:06}", self.next_id)
        } else {
            format!("{}-item-{:06}", self.drive_id, self.next_id)
        };
        self.next_id += 1;
        id
    }

    fn next_change_seq(&mut self) -> u64 {
        self.change_seq += 1;
        self.change_seq
    }

    fn ensure_parent_dirs(&mut self, rel_path: &str) {
        let mut prefix = String::new();
        let parts: Vec<&str> = rel_path.split('/').collect();
        if parts.len() <= 1 {
            return;
        }
        for (idx, seg) in parts.iter().take(parts.len() - 1).enumerate() {
            if idx > 0 {
                prefix.push('/');
            }
            prefix.push_str(seg);
            let folded = prefix.to_lowercase();
            if !self.path_index.contains_key(&folded) {
                let id = self.alloc_item_id();
                let seq = self.next_change_seq();
                let item = StoredItem {
                    drive_id: self.drive_id.clone(),
                    id: id.clone(),
                    path: prefix.clone(),
                    is_dir: true,
                    content: Vec::new(),
                    quickxorhash: None,
                    sha256_hash: None,
                    etag: format!("\"etag-{id}-v{seq}\""),
                    ctag: format!("\"ctag-{id}-v{seq}\""),
                    deleted: false,
                    deleted_at: None,
                    versions: Vec::new(),
                    last_changed_seq: seq,
                    checked_out_by: None,
                    retention_label: None,
                };
                self.path_index.insert(folded, id.clone());
                self.items_by_id.insert(id, item);
            }
        }
    }

    fn check_if_match_for_path(
        &self,
        rel_path: &str,
        if_match: Option<&str>,
    ) -> Result<(), (u16, String)> {
        let Some(expected_etag) = if_match else {
            return Ok(());
        };
        if expected_etag == "*" {
            return Ok(());
        }
        let folded = rel_path.to_lowercase();
        match self
            .path_index
            .get(&folded)
            .and_then(|id| self.items_by_id.get(id))
        {
            Some(existing) if !existing.deleted && existing.etag == expected_etag => Ok(()),
            Some(existing) => Err((
                412,
                format!(
                    "eTag mismatch for '{}': client sent {}, server has {}",
                    rel_path, expected_etag, existing.etag
                ),
            )),
            None => Err((
                412,
                format!(
                    "eTag precondition failed for '{}': item does not exist on server",
                    rel_path
                ),
            )),
        }
    }

    fn put_file_internal(
        &mut self,
        rel_path: &str,
        bytes: Vec<u8>,
        if_match: Option<&str>,
    ) -> Result<(u16, DriveItem), (u16, String)> {
        let clean = normalize_rel_path(rel_path);
        if clean.is_empty() {
            return Err((400, "empty target path".to_string()));
        }
        self.check_if_match_for_path(&clean, if_match)?;
        self.ensure_parent_dirs(&clean);

        let folded = clean.to_lowercase();
        let hash = quickxorhash_base64(&bytes);
        let sha_hex = hex_encode(&sha256(&bytes));
        let seq = self.next_change_seq();

        if let Some(existing_id) = self.path_index.get(&folded).cloned() {
            if let Some(existing) = self.items_by_id.get_mut(&existing_id) {
                let ver_num = existing.versions.len() + 1;
                let etag = format!("\"etag-{existing_id}-v{seq}\"");
                let ts = format!("2026-01-01T00:{:02}:{:02}Z", (seq / 60) % 60, seq % 60);
                existing.path = clean;
                existing.is_dir = false;
                existing.content = bytes.clone();
                existing.quickxorhash = Some(hash.clone());
                existing.sha256_hash = Some(sha_hex.clone());
                existing.etag = etag.clone();
                existing.ctag = format!("\"ctag-{existing_id}-v{seq}\"");
                existing.deleted = false;
                existing.deleted_at = None;
                existing.versions.push(StoredVersion {
                    id: format!("{ver_num}.0"),
                    content: bytes,
                    quickxorhash: hash,
                    sha256_hash: sha_hex,
                    etag,
                    last_modified_date_time: ts,
                });
                existing.last_changed_seq = seq;
                return Ok((200, existing.to_drive_item()));
            }
        }

        let id = self.alloc_item_id();
        let etag = format!("\"etag-{id}-v{seq}\"");
        let ts = format!("2026-01-01T00:{:02}:{:02}Z", (seq / 60) % 60, seq % 60);
        let item = StoredItem {
            drive_id: self.drive_id.clone(),
            id: id.clone(),
            path: clean,
            is_dir: false,
            content: bytes.clone(),
            quickxorhash: Some(hash.clone()),
            sha256_hash: Some(sha_hex.clone()),
            etag: etag.clone(),
            ctag: format!("\"ctag-{id}-v{seq}\""),
            deleted: false,
            deleted_at: None,
            versions: vec![StoredVersion {
                id: "1.0".to_string(),
                content: bytes,
                quickxorhash: hash,
                sha256_hash: sha_hex,
                etag,
                last_modified_date_time: ts,
            }],
            last_changed_seq: seq,
            checked_out_by: None,
            retention_label: None,
        };
        let drive_item = item.to_drive_item();
        self.path_index.insert(folded, id.clone());
        self.items_by_id.insert(id, item);
        Ok((201, drive_item))
    }

    fn create_folder_internal(
        &mut self,
        rel_path: &str,
        conflict_behavior: &str,
    ) -> Result<(u16, DriveItem), (u16, String)> {
        let clean = normalize_rel_path(rel_path);
        if clean.is_empty() {
            return Err((400, "empty folder path".to_string()));
        }
        let folded = clean.to_lowercase();
        if let Some(existing_id) = self.path_index.get(&folded).cloned() {
            if let Some(existing) = self.items_by_id.get(&existing_id) {
                if !existing.deleted {
                    if conflict_behavior == "fail" {
                        return Err((409, format!("folder '{clean}' already exists")));
                    }
                    return Ok((200, existing.to_drive_item()));
                }
            }
        }
        self.ensure_parent_dirs(&clean);
        let id = self.alloc_item_id();
        let seq = self.next_change_seq();
        let item = StoredItem {
            drive_id: self.drive_id.clone(),
            id: id.clone(),
            path: clean,
            is_dir: true,
            content: Vec::new(),
            quickxorhash: None,
            sha256_hash: None,
            etag: format!("\"etag-{id}-v{seq}\""),
            ctag: format!("\"ctag-{id}-v{seq}\""),
            deleted: false,
            deleted_at: None,
            versions: Vec::new(),
            last_changed_seq: seq,
            checked_out_by: None,
            retention_label: None,
        };
        let drive_item = item.to_drive_item();
        self.path_index.insert(folded, id.clone());
        self.items_by_id.insert(id, item);
        Ok((201, drive_item))
    }

    fn handle_delta(
        &mut self,
        base_url: &str,
        route_prefix: &str,
        query: Option<&str>,
    ) -> Result<DeltaPage, (u16, String)> {
        if let Some(raw_page) = self.injected_delta_pages.pop_front() {
            return Ok(raw_page);
        }
        if let Some(status) = self.forced_resync_status.take() {
            return Err((
                status,
                "forced resyncRequired: delta token invalidated".to_string(),
            ));
        }

        let params = parse_query_params(query);

        if let Some(cursor_key) = params.get("cursor") {
            let Some(mut cursor) = self.delta_cursors.remove(cursor_key) else {
                return Err((
                    410,
                    format!("expired or unknown delta cursor '{cursor_key}'"),
                ));
            };
            return Ok(self.emit_delta_page(
                base_url,
                &cursor.route_prefix,
                cursor.remaining_items.split_off(0),
                cursor.snapshot_seq,
            ));
        }

        let snapshot_seq = self.change_seq;
        let mut items: Vec<DriveItem> = Vec::new();

        if let Some(tok_str) = params.get("token") {
            let since_seq: u64 = tok_str
                .parse()
                .map_err(|_| (400, format!("invalid delta token '{tok_str}'")))?;
            if since_seq < self.min_valid_delta_seq {
                return Err((
                    410,
                    format!(
                        "expired delta token '{since_seq}' (min valid seq {}); resync required",
                        self.min_valid_delta_seq
                    ),
                ));
            }
            let mut changed: Vec<&StoredItem> = self
                .items_by_id
                .values()
                .filter(|item| item.last_changed_seq > since_seq)
                .collect();
            changed.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.id.cmp(&b.id)));
            for it in changed {
                items.push(it.to_drive_item());
            }
        } else {
            items.push(DriveItem {
                id: "root".to_string(),
                name: "root".to_string(),
                etag: None,
                ctag: None,
                size: Some(0),
                file: None,
                folder: Some(FolderFacet { child_count: None }),
                deleted: None,
                parent_reference: None,
                last_modified_date_time: None,
                publication: None,
                retention_label: None,
            });
            let mut active: Vec<&StoredItem> = self
                .items_by_id
                .values()
                .filter(|item| !item.deleted)
                .collect();
            active.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.id.cmp(&b.id)));
            for it in active {
                items.push(it.to_drive_item());
            }
        }

        Ok(self.emit_delta_page(base_url, route_prefix, items, snapshot_seq))
    }

    fn emit_delta_page(
        &mut self,
        base_url: &str,
        route_prefix: &str,
        mut all_items: Vec<DriveItem>,
        snapshot_seq: u64,
    ) -> DeltaPage {
        let page_size = self.delta_page_size.max(1);
        if all_items.len() > page_size {
            let remaining = all_items.split_off(page_size);
            let cursor_id = format!("cur-{}", self.next_cursor_id);
            self.next_cursor_id += 1;
            self.delta_cursors.insert(
                cursor_id.clone(),
                PendingDeltaCursor {
                    remaining_items: remaining,
                    snapshot_seq,
                    route_prefix: route_prefix.to_string(),
                },
            );
            DeltaPage {
                odata_context: Some(format!("{base_url}/$metadata#Collection(driveItem)")),
                odata_next_link: Some(format!(
                    "{base_url}{route_prefix}/root/delta?cursor={cursor_id}"
                )),
                odata_delta_link: None,
                value: all_items,
            }
        } else {
            DeltaPage {
                odata_context: Some(format!("{base_url}/$metadata#Collection(driveItem)")),
                odata_next_link: None,
                odata_delta_link: Some(format!(
                    "{base_url}{route_prefix}/root/delta?token={snapshot_seq}"
                )),
                value: all_items,
            }
        }
    }

    fn patch_item(
        &mut self,
        item_id: &str,
        body: &serde_json::Value,
        if_match: Option<&str>,
    ) -> Result<DriveItem, (u16, String)> {
        let existing = self
            .items_by_id
            .get(item_id)
            .filter(|i| !i.deleted)
            .cloned()
            .ok_or_else(|| (404, format!("item '{item_id}' not found")))?;

        if let Some(expected_etag) = if_match {
            if expected_etag != "*" && existing.etag != expected_etag {
                return Err((
                    412,
                    format!(
                        "eTag mismatch on PATCH '{}': expected {}, server has {}",
                        item_id, expected_etag, existing.etag
                    ),
                ));
            }
        }

        let (old_parent, old_name) = match existing.path.rsplit_once('/') {
            Some((p, n)) => (p.to_string(), n.to_string()),
            None => (String::new(), existing.path.clone()),
        };

        let new_name = body
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(String::from)
            .unwrap_or(old_name);

        let new_parent = if let Some(parent_ref) = body.get("parentReference") {
            if let Some(pid) = parent_ref.get("id").and_then(serde_json::Value::as_str) {
                if pid == "root" {
                    String::new()
                } else {
                    self.items_by_id
                        .get(pid)
                        .filter(|i| !i.deleted && i.is_dir)
                        .map(|i| i.path.clone())
                        .ok_or_else(|| (404, format!("parent folder id '{pid}' not found")))?
                }
            } else if let Some(ppath) = parent_ref.get("path").and_then(serde_json::Value::as_str) {
                if let Some((_, after)) = ppath.split_once("root:") {
                    normalize_rel_path(after)
                } else {
                    normalize_rel_path(ppath)
                }
            } else {
                old_parent
            }
        } else {
            old_parent
        };

        let new_path = if new_parent.is_empty() {
            normalize_rel_path(&new_name)
        } else {
            normalize_rel_path(&format!("{new_parent}/{new_name}"))
        };

        let old_folded = existing.path.to_lowercase();
        let new_folded = new_path.to_lowercase();
        if let Some(colliding_id) = self.path_index.get(&new_folded) {
            if colliding_id != item_id {
                return Err((409, format!("target path '{new_path}' already exists")));
            }
        }

        if !new_parent.is_empty() {
            self.ensure_parent_dirs(&new_path);
        }

        let old_prefix = format!("{}/", existing.path);
        let descendant_ids: Vec<(String, String)> = if existing.is_dir {
            self.items_by_id
                .values()
                .filter(|it| !it.deleted && it.path.starts_with(&old_prefix))
                .map(|it| {
                    let suffix = it.path.strip_prefix(&old_prefix).unwrap_or("");
                    (it.id.clone(), format!("{new_path}/{suffix}"))
                })
                .collect()
        } else {
            Vec::new()
        };

        self.path_index.remove(&old_folded);
        self.path_index.insert(new_folded, item_id.to_string());

        let seq = self.next_change_seq();
        let updated_drive_item = {
            let Some(item) = self.items_by_id.get_mut(item_id) else {
                return Err((404, format!("item '{item_id}' disappeared")));
            };
            item.path = new_path;
            item.etag = format!("\"etag-{item_id}-v{seq}\"");
            item.last_changed_seq = seq;
            item.to_drive_item()
        };

        for (desc_id, desc_new_path) in descendant_ids {
            let desc_seq = self.next_change_seq();
            if let Some(desc) = self.items_by_id.get_mut(&desc_id) {
                self.path_index.remove(&desc.path.to_lowercase());
                self.path_index
                    .insert(desc_new_path.to_lowercase(), desc_id.clone());
                desc.path = desc_new_path;
                desc.etag = format!("\"etag-{desc_id}-v{desc_seq}\"");
                desc.last_changed_seq = desc_seq;
            }
        }

        Ok(updated_drive_item)
    }

    fn delete_item(&mut self, item_id: &str, if_match: Option<&str>) -> Result<(), (u16, String)> {
        let existing = self
            .items_by_id
            .get(item_id)
            .filter(|i| !i.deleted)
            .cloned()
            .ok_or_else(|| (404, format!("item '{item_id}' not found")))?;

        if let Some(expected_etag) = if_match {
            if expected_etag != "*" && existing.etag != expected_etag {
                return Err((
                    412,
                    format!(
                        "eTag mismatch on DELETE '{}': expected {}, server has {}",
                        item_id, expected_etag, existing.etag
                    ),
                ));
            }
        }

        let mut to_delete = BTreeSet::new();
        to_delete.insert(item_id.to_string());
        if existing.is_dir {
            let prefix = format!("{}/", existing.path);
            for it in self.items_by_id.values() {
                if !it.deleted && it.path.starts_with(&prefix) {
                    to_delete.insert(it.id.clone());
                }
            }
        }

        for id in to_delete {
            let seq = self.next_change_seq();
            if let Some(it) = self.items_by_id.get_mut(&id) {
                self.path_index.remove(&it.path.to_lowercase());
                it.deleted = true;
                it.deleted_at = Some(format!(
                    "2026-01-01T00:{:02}:{:02}Z",
                    (seq / 60) % 60,
                    seq % 60
                ));
                it.etag = format!("\"etag-{id}-v{seq}\"");
                it.last_changed_seq = seq;
            }
        }

        Ok(())
    }

    fn list_trash_items(&self) -> Vec<TrashItem> {
        let mut out: Vec<TrashItem> = self
            .items_by_id
            .values()
            .filter(|it| it.deleted)
            .map(|it| {
                let name = it
                    .path
                    .rsplit_once('/')
                    .map(|(_, n)| n)
                    .unwrap_or(it.path.as_str())
                    .to_string();
                TrashItem {
                    id: it.id.clone(),
                    name,
                    original_path: it.path.clone(),
                    size: it.content.len() as u64,
                    is_dir: it.is_dir,
                    deleted_date_time: it.deleted_at.clone(),
                    etag: Some(it.etag.clone()),
                    quick_xor_hash: it.quickxorhash.clone(),
                    sha256_hash: it.sha256_hash.clone(),
                }
            })
            .collect();
        out.sort_by(|a, b| {
            a.original_path
                .cmp(&b.original_path)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    fn restore_trash_item(
        &mut self,
        item_id: &str,
        override_name: Option<&str>,
        conflict_behavior: &str,
    ) -> Result<DriveItem, (u16, String)> {
        let existing = self
            .items_by_id
            .get(item_id)
            .filter(|i| i.deleted)
            .cloned()
            .ok_or_else(|| {
                (
                    404,
                    format!("deleted item '{item_id}' not found in recycle bin"),
                )
            })?;

        let desired_path = match override_name {
            Some(name) if !name.trim().is_empty() => {
                let clean_name = name.trim().trim_matches('/');
                match existing.path.rsplit_once('/') {
                    Some((parent, _)) => format!("{parent}/{clean_name}"),
                    None => clean_name.to_string(),
                }
            }
            _ => existing.path.clone(),
        };

        let mut target_path = normalize_rel_path(&desired_path);
        let folded = target_path.to_lowercase();
        if self.path_index.contains_key(&folded) {
            if conflict_behavior.eq_ignore_ascii_case("rename") {
                let active_paths: BTreeSet<String> = self
                    .items_by_id
                    .values()
                    .filter(|i| !i.deleted)
                    .map(|i| i.path.clone())
                    .collect();
                target_path = make_restored_copy_path(&target_path, &active_paths);
            } else {
                return Err((
                    409,
                    format!("target path '{target_path}' already exists; cannot restore without disambiguation"),
                ));
            }
        }

        // Re-create any deleted/missing parent folders cleanly!
        self.ensure_parent_dirs(&target_path);

        let seq = self.next_change_seq();
        let new_etag = format!("\"etag-{item_id}-v{seq}\"");
        let new_ctag = format!("\"ctag-{item_id}-v{seq}\"");
        self.path_index
            .insert(target_path.to_lowercase(), item_id.to_string());
        let restored = {
            let Some(item) = self.items_by_id.get_mut(item_id) else {
                return Err((404, format!("item '{item_id}' disappeared")));
            };
            item.path = target_path;
            item.deleted = false;
            item.deleted_at = None;
            item.etag = new_etag;
            item.ctag = new_ctag;
            item.last_changed_seq = seq;
            item.to_drive_item()
        };
        Ok(restored)
    }

    fn list_item_versions(&self, item_id: &str) -> Result<Vec<DriveItemVersion>, (u16, String)> {
        let item = self
            .items_by_id
            .get(item_id)
            .filter(|i| !i.deleted)
            .ok_or_else(|| (404, format!("item '{item_id}' not found")))?;
        // Newest-first ordering matching Microsoft Graph GET /items/{id}/versions.
        let versions = item
            .versions
            .iter()
            .rev()
            .map(|v| DriveItemVersion {
                id: v.id.clone(),
                last_modified_date_time: Some(v.last_modified_date_time.clone()),
                size: Some(v.content.len() as u64),
                last_modified_by: Some(IdentitySetFacet {
                    user: Some(IdentityFacet {
                        id: Some("user-1".to_string()),
                        display_name: Some("OneDrive User".to_string()),
                    }),
                }),
                etag: Some(v.etag.clone()),
                quick_xor_hash: Some(v.quickxorhash.clone()),
                sha256_hash: Some(v.sha256_hash.clone()),
            })
            .collect();
        Ok(versions)
    }

    fn get_version_content(
        &self,
        item_id: &str,
        version_id: &str,
    ) -> Result<Vec<u8>, (u16, String)> {
        let item = self
            .items_by_id
            .get(item_id)
            .filter(|i| !i.deleted)
            .ok_or_else(|| (404, format!("item '{item_id}' not found")))?;
        item.versions
            .iter()
            .find(|v| v.id == version_id)
            .map(|v| v.content.clone())
            .ok_or_else(|| {
                (
                    404,
                    format!("version '{version_id}' not found for item '{item_id}'"),
                )
            })
    }

    fn restore_item_version(
        &mut self,
        item_id: &str,
        version_id: &str,
    ) -> Result<(), (u16, String)> {
        let version_bytes = self.get_version_content(item_id, version_id)?;
        let hash = quickxorhash_base64(&version_bytes);
        let sha_hex = hex_encode(&sha256(&version_bytes));
        let seq = self.next_change_seq();
        let Some(item) = self.items_by_id.get_mut(item_id).filter(|i| !i.deleted) else {
            return Err((404, format!("item '{item_id}' not found")));
        };
        let new_ver_num = item.versions.len() + 1;
        let etag = format!("\"etag-{item_id}-v{seq}\"");
        let ts = format!("2026-01-01T00:{:02}:{:02}Z", (seq / 60) % 60, seq % 60);
        item.content = version_bytes.clone();
        item.quickxorhash = Some(hash.clone());
        item.sha256_hash = Some(sha_hex.clone());
        item.etag = etag.clone();
        item.ctag = format!("\"ctag-{item_id}-v{seq}\"");
        item.last_changed_seq = seq;
        item.versions.push(StoredVersion {
            id: format!("{new_ver_num}.0"),
            content: version_bytes,
            quickxorhash: hash,
            sha256_hash: sha_hex,
            etag,
            last_modified_date_time: ts,
        });
        Ok(())
    }
}

#[derive(Debug)]
struct MockServerState {
    base_url: String,
    next_session_id: u64,
    drives: BTreeMap<String, DriveStore>,
    shared_with_me: Vec<SharedWithMeEntry>,
    upload_sessions: BTreeMap<String, LiveUploadSession>,
    injected_errors: VecDeque<(u16, Option<String>)>,
    corrupt_next_download: bool,
    oauth: Option<OAuthMockConfig>,
    request_count: u64,
    content_get_count: u64,
    chunk_put_count: u64,
    range_request_count: u64,
    etag_412_download_count: u64,
    locked_423_count: u64,
    oauth_refresh_count: u64,
    unauthorized_401_count: u64,
    trash_restore_count: u64,
    version_restore_count: u64,
    retention_blocked_count: u64,
    checkout_blocked_count: u64,
}

impl MockServerState {
    fn new(base_url: String) -> Self {
        let mut drives = BTreeMap::new();
        drives.insert(
            "me".to_string(),
            DriveStore::new("me".to_string(), None, "OneDrive".to_string()),
        );
        Self {
            base_url,
            next_session_id: 1,
            drives,
            shared_with_me: Vec::new(),
            upload_sessions: BTreeMap::new(),
            injected_errors: VecDeque::new(),
            corrupt_next_download: false,
            oauth: None,
            request_count: 0,
            content_get_count: 0,
            chunk_put_count: 0,
            range_request_count: 0,
            etag_412_download_count: 0,
            locked_423_count: 0,
            oauth_refresh_count: 0,
            unauthorized_401_count: 0,
            trash_restore_count: 0,
            version_restore_count: 0,
            retention_blocked_count: 0,
            checkout_blocked_count: 0,
        }
    }

    fn drive_mut(&mut self, drive_id: &str) -> Result<&mut DriveStore, (u16, String)> {
        self.drives
            .get_mut(drive_id)
            .ok_or_else(|| (404, format!("drive '{drive_id}' not found")))
    }

    fn drive_ref(&self, drive_id: &str) -> Result<&DriveStore, (u16, String)> {
        self.drives
            .get(drive_id)
            .ok_or_else(|| (404, format!("drive '{drive_id}' not found")))
    }

    fn create_upload_session(
        &mut self,
        drive_id: &str,
        rel_path: &str,
        if_match: Option<&str>,
    ) -> Result<UploadSession, (u16, String)> {
        let clean = normalize_rel_path(rel_path);
        if clean.is_empty() {
            return Err((400, "empty target path for upload session".to_string()));
        }
        {
            let drv = self.drive_ref(drive_id)?;
            drv.check_if_match_for_path(&clean, if_match)?;
        }

        let session_id = format!("sess-{:06}", self.next_session_id);
        self.next_session_id += 1;
        let upload_url = format!("{}/uploadSessions/{session_id}", self.base_url);
        let expiration = "2099-01-01T00:00:00Z".to_string();

        self.upload_sessions.insert(
            session_id.clone(),
            LiveUploadSession {
                session_id,
                drive_id: drive_id.to_string(),
                target_path: clean,
                expected_if_match: if_match.map(String::from),
                total_size: None,
                buffer: Vec::new(),
                received_offset: 0,
                chunks_received: 0,
                expiration_date_time: expiration.clone(),
            },
        );

        Ok(UploadSession {
            upload_url,
            expiration_date_time: expiration,
            next_expected_ranges: vec!["0-".to_string()],
        })
    }

    fn handle_upload_chunk(
        &mut self,
        session_id: &str,
        content_range_header: Option<&str>,
        body: &[u8],
    ) -> Result<(u16, serde_json::Value), (u16, String)> {
        self.chunk_put_count += 1;
        let Some(range_hdr) = content_range_header else {
            return Err((400, "missing Content-Range header".to_string()));
        };
        let (start, end_inclusive, total) = parse_content_range(range_hdr)?;
        let expected_len = end_inclusive
            .checked_sub(start)
            .and_then(|d| d.checked_add(1))
            .ok_or_else(|| (400, "invalid Content-Range span".to_string()))?;
        if body.len() as u64 != expected_len {
            return Err((
                400,
                format!(
                    "body length {} != Content-Range length {expected_len}",
                    body.len()
                ),
            ));
        }
        let is_final = end_inclusive + 1 == total;
        if !is_final && !expected_len.is_multiple_of(UPLOAD_CHUNK_ALIGNMENT) {
            return Err((
                400,
                format!(
                    "non-final fragment length {expected_len} must be a multiple of 320 KiB ({UPLOAD_CHUNK_ALIGNMENT})"
                ),
            ));
        }

        let completed_data: Option<(String, String, Option<String>, Vec<u8>)>;
        {
            let Some(sess) = self.upload_sessions.get_mut(session_id) else {
                return Err((404, format!("upload session '{session_id}' not found")));
            };
            match sess.total_size {
                Some(prev_total) if prev_total != total => {
                    return Err((
                        400,
                        format!("total size mismatch: expected {prev_total}, got {total}"),
                    ));
                }
                None => {
                    sess.total_size = Some(total);
                    sess.buffer = vec![0u8; total as usize];
                }
                Some(_) => {}
            }
            if start > sess.received_offset {
                return Err((
                    416,
                    format!(
                        "chunk starts at {start}, expected contiguous offset {}",
                        sess.received_offset
                    ),
                ));
            }
            let start_usize = start as usize;
            let end_usize = (end_inclusive + 1) as usize;
            let Some(dst) = sess.buffer.get_mut(start_usize..end_usize) else {
                return Err((416, "Content-Range out of bounds".to_string()));
            };
            dst.copy_from_slice(body);
            if end_inclusive + 1 > sess.received_offset {
                sess.received_offset = end_inclusive + 1;
            }
            sess.chunks_received += 1;

            if sess.received_offset < total {
                let payload = UploadSession {
                    upload_url: format!("{}/uploadSessions/{}", self.base_url, sess.session_id),
                    expiration_date_time: sess.expiration_date_time.clone(),
                    next_expected_ranges: vec![format!("{}-", sess.received_offset)],
                };
                let val = serde_json::to_value(payload)
                    .map_err(|e| (500, format!("json encode error: {e}")))?;
                return Ok((202, val));
            }

            completed_data = Some((
                sess.drive_id.clone(),
                sess.target_path.clone(),
                sess.expected_if_match.clone(),
                std::mem::take(&mut sess.buffer),
            ));
        }

        self.upload_sessions.remove(session_id);
        if let Some((drive_id, target_path, if_match, bytes)) = completed_data {
            let drv = self.drive_mut(&drive_id)?;
            let (status, item) = drv.put_file_internal(&target_path, bytes, if_match.as_deref())?;
            let val =
                serde_json::to_value(item).map_err(|e| (500, format!("json encode error: {e}")))?;
            Ok((status, val))
        } else {
            Err((500, "missing upload session completion state".to_string()))
        }
    }

    fn get_upload_session_status(&self, session_id: &str) -> Result<UploadSession, (u16, String)> {
        let Some(sess) = self.upload_sessions.get(session_id) else {
            return Err((404, format!("upload session '{session_id}' not found")));
        };
        let ranges = match sess.total_size {
            Some(total) if sess.received_offset >= total => Vec::new(),
            _ => vec![format!("{}-", sess.received_offset)],
        };
        Ok(UploadSession {
            upload_url: format!("{}/uploadSessions/{}", self.base_url, sess.session_id),
            expiration_date_time: sess.expiration_date_time.clone(),
            next_expected_ranges: ranges,
        })
    }

    fn serve_file_content(
        &mut self,
        drive_id: &str,
        item_id: &str,
        if_match: Option<&str>,
        range_header: Option<&str>,
    ) -> HttpResponse {
        self.content_get_count += 1;
        let corrupt = self.corrupt_next_download;
        let (etag, mut data) = {
            let Ok(drv) = self.drive_ref(drive_id) else {
                return HttpResponse::error(404, format!("drive '{drive_id}' not found"));
            };
            let Some(item) = drv
                .items_by_id
                .get(item_id)
                .filter(|i| !i.deleted && !i.is_dir)
            else {
                return HttpResponse::error(404, format!("file item '{item_id}' not found"));
            };
            (item.etag.clone(), item.content.clone())
        };

        if let Some(expected_etag) = if_match {
            if expected_etag != "*" && expected_etag != etag {
                self.etag_412_download_count += 1;
                return HttpResponse::error(
                    412,
                    format!(
                        "download If-Match eTag mismatch for '{item_id}': client sent {expected_etag}, server has {etag}"
                    ),
                );
            }
        }

        if corrupt {
            self.corrupt_next_download = false;
            if let Some(first) = data.first_mut() {
                *first ^= 0xFF;
            } else {
                data.push(0xFF);
            }
        }

        if let Some(range_raw) = range_header {
            self.range_request_count += 1;
            let total_len = data.len() as u64;
            let Some((start, end_inclusive)) = parse_http_range(range_raw, total_len) else {
                let mut resp = HttpResponse::error(
                    416,
                    format!("Range '{range_raw}' not satisfiable for size {total_len}"),
                );
                resp.headers
                    .push(("Content-Range".into(), format!("bytes */{total_len}")));
                return resp;
            };
            let slice = data
                .get(start as usize..=(end_inclusive as usize))
                .unwrap_or(&[])
                .to_vec();
            let mut resp = HttpResponse::bytes(206, "application/octet-stream", slice);
            resp.headers.push(("ETag".into(), etag));
            resp.headers.push(("Accept-Ranges".into(), "bytes".into()));
            resp.headers.push((
                "Content-Range".into(),
                format!("bytes {start}-{end_inclusive}/{total_len}"),
            ));
            return resp;
        }

        let mut resp = HttpResponse::bytes(200, "application/octet-stream", data);
        resp.headers.push(("ETag".into(), etag));
        resp.headers.push(("Accept-Ranges".into(), "bytes".into()));
        resp
    }
}

/// Real stateful in-process HTTP/1.1 Microsoft Graph mock server listening on `127.0.0.1:<ephemeral>`.
///
/// Supports multi-drive (`/me/drive`, `/drives/{id}`, SharePoint `/sites/{site}/drives/{id}`),
/// `/delta` pagination & `410 Gone` / `resyncRequired`, eTags & `412 Precondition Failed`,
/// HTTP `Range` (`206 Partial Content`) + `If-Match` resumable downloads,
/// `429`/`503` `Retry-After` fault injection, 320 KiB chunked upload sessions,
/// and OAuth2 `401 Unauthorized` enforcement + `/oauth2/v2.0/token` refresh rotation.
pub struct LiveMockGraphServer {
    addr: SocketAddr,
    base_url: String,
    token_endpoint: String,
    state: Arc<Mutex<MockServerState>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LiveMockGraphServer {
    /// Starts a new stateful multi-threaded HTTP mock Microsoft Graph server on an ephemeral loopback port.
    pub fn start() -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}/v1.0");
        let token_endpoint = format!("http://{addr}/oauth2/v2.0/token");
        let state = Arc::new(Mutex::new(MockServerState::new(base_url.clone())));
        let shutdown = Arc::new(AtomicBool::new(false));

        let thread_state = Arc::clone(&state);
        let thread_shutdown = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            for stream_res in listener.incoming() {
                if thread_shutdown.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = stream_res {
                    let st = Arc::clone(&thread_state);
                    // Spawn a lightweight worker per connection so concurrent TransferPool &
                    // single-flight OAuth2 401 tests truly execute in parallel over live TCP.
                    let _ = thread::spawn(move || {
                        let _ = handle_client_connection(stream, &st);
                    });
                }
            }
        });

        Ok(Self {
            addr,
            base_url,
            token_endpoint,
            state,
            shutdown,
            handle: Some(handle),
        })
    }

    /// Returns the base URL (e.g. `http://127.0.0.1:41234/v1.0`) for `HttpGraphConfig`.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the mock OAuth2 token refresh endpoint (`http://127.0.0.1:.../oauth2/v2.0/token`).
    #[must_use]
    pub fn token_endpoint(&self) -> &str {
        &self.token_endpoint
    }

    /// Creates an additional isolated OneDrive or SharePoint document library drive on the server.
    pub fn create_drive(&self, drive_id: &str, site_id: Option<&str>, display_name: &str) {
        if let Ok(mut st) = self.state.lock() {
            st.drives.insert(
                drive_id.to_string(),
                DriveStore::new(
                    drive_id.to_string(),
                    site_id.map(String::from),
                    display_name.to_string(),
                ),
            );
        }
    }

    /// Enables OAuth2 Bearer enforcement and `/oauth2/v2.0/token` rotation.
    pub fn configure_oauth(
        &self,
        active_access_token: &str,
        active_refresh_token: &str,
        next_access_token: &str,
        next_refresh_token: &str,
        refresh_delay_ms: u64,
    ) {
        if let Ok(mut st) = self.state.lock() {
            st.oauth = Some(OAuthMockConfig {
                active_access_token: active_access_token.to_string(),
                active_refresh_token: active_refresh_token.to_string(),
                next_access_token: next_access_token.to_string(),
                next_refresh_token: next_refresh_token.to_string(),
                refresh_seq: 0,
                refresh_delay_ms,
            });
        }
    }

    /// Rotates the server's active required access token out-of-band (simulating token expiration).
    pub fn expire_current_access_token(&self, new_required_access_token: &str) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(ref mut oauth) = st.oauth {
                oauth.active_access_token = new_required_access_token.to_string();
            }
        }
    }

    /// Configures how many items per `/delta` page are emitted before paginating via `@odata.nextLink`.
    pub fn set_delta_page_size(&self, page_size: usize) {
        if let Ok(mut st) = self.state.lock() {
            for drv in st.drives.values_mut() {
                drv.delta_page_size = page_size.max(1);
            }
        }
    }

    /// Enqueues synthetic HTTP error responses returned on subsequent HTTP requests.
    pub fn inject_http_errors(&self, errors: Vec<(u16, Option<String>)>) {
        if let Ok(mut st) = self.state.lock() {
            for e in errors {
                st.injected_errors.push_back(e);
            }
        }
    }

    /// Arms a one-shot byte-flip corruption on the next file content download.
    pub fn corrupt_next_download(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.corrupt_next_download = true;
        }
    }

    /// Directly writes/updates a file in the default `"me"` drive.
    pub fn put_file_direct(&self, rel_path: &str, content: Vec<u8>) -> Option<DriveItem> {
        self.put_file_direct_in_drive("me", rel_path, content)
    }

    /// Directly writes/updates a file in `drive_id`.
    pub fn put_file_direct_in_drive(
        &self,
        drive_id: &str,
        rel_path: &str,
        content: Vec<u8>,
    ) -> Option<DriveItem> {
        self.state
            .lock()
            .ok()
            .and_then(|mut st| {
                st.drives
                    .get_mut(drive_id)
                    .and_then(|drv| drv.put_file_internal(rel_path, content, None).ok())
            })
            .map(|(_, item)| item)
    }

    /// Directly creates a folder in `drive_id`.
    pub fn create_folder_direct_in_drive(
        &self,
        drive_id: &str,
        rel_path: &str,
    ) -> Option<DriveItem> {
        self.state
            .lock()
            .ok()
            .and_then(|mut st| {
                st.drives
                    .get_mut(drive_id)
                    .and_then(|drv| drv.create_folder_internal(rel_path, "replace").ok())
            })
            .map(|(_, item)| item)
    }

    /// Registers an item from `owner_drive_id` to be returned by `GET /me/drive/sharedWithMe`.
    pub fn share_item_with_me(
        &self,
        owner_drive_id: &str,
        rel_path: &str,
        read_only: bool,
        owner_display_name: &str,
    ) {
        if let Ok(mut st) = self.state.lock() {
            let norm = normalize_rel_path(rel_path);
            st.shared_with_me.retain(|e| {
                !(e.owner_drive_id == owner_drive_id && e.rel_path.eq_ignore_ascii_case(&norm))
            });
            st.shared_with_me.push(SharedWithMeEntry {
                owner_drive_id: owner_drive_id.to_string(),
                rel_path: norm,
                read_only,
                owner_display_name: owner_display_name.to_string(),
            });
        }
    }

    /// Places an Office co-authoring `HTTP 423 Locked` lock on `rel_path` in the default `"me"` drive.
    pub fn lock_item(&self, rel_path: &str, retry_after_secs: Option<u64>) {
        self.lock_item_in_drive("me", rel_path, retry_after_secs);
    }

    /// Places an Office co-authoring `HTTP 423 Locked` lock on `rel_path` in `drive_id`.
    pub fn lock_item_in_drive(
        &self,
        drive_id: &str,
        rel_path: &str,
        retry_after_secs: Option<u64>,
    ) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(drv) = st.drives.get_mut(drive_id) {
                drv.locked_paths.insert(
                    normalize_rel_path(rel_path).to_lowercase(),
                    retry_after_secs,
                );
            }
        }
    }

    /// Releases an Office co-authoring `HTTP 423 Locked` lock on `rel_path` in `"me"`.
    pub fn unlock_item(&self, rel_path: &str) {
        self.unlock_item_in_drive("me", rel_path);
    }

    /// Releases an Office co-authoring `HTTP 423 Locked` lock on `rel_path` in `drive_id`.
    pub fn unlock_item_in_drive(&self, drive_id: &str, rel_path: &str) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(drv) = st.drives.get_mut(drive_id) {
                drv.locked_paths
                    .remove(&normalize_rel_path(rel_path).to_lowercase());
            }
        }
    }

    /// Total HTTP `423 Locked` responses issued by the server.
    #[must_use]
    pub fn locked_423_count(&self) -> u64 {
        self.state.lock().map(|st| st.locked_423_count).unwrap_or(0)
    }

    /// Total `GET .../content` file download requests served since startup.
    #[must_use]
    pub fn content_get_count(&self) -> u64 {
        self.state
            .lock()
            .map(|st| st.content_get_count)
            .unwrap_or(0)
    }

    /// Directly deletes an active file or folder in the default `"me"` drive.
    pub fn delete_file_direct(&self, rel_path: &str) -> bool {
        self.delete_file_direct_in_drive("me", rel_path)
    }

    /// Directly deletes an active file or folder in `drive_id`.
    pub fn delete_file_direct_in_drive(&self, drive_id: &str, rel_path: &str) -> bool {
        let folded = normalize_rel_path(rel_path).to_lowercase();
        let Ok(mut st) = self.state.lock() else {
            return false;
        };
        let Some(drv) = st.drives.get_mut(drive_id) else {
            return false;
        };
        let Some(id) = drv.path_index.get(&folded).cloned() else {
            return false;
        };
        drv.delete_item(&id, None).is_ok()
    }

    /// Expires all previously issued `/delta?token=...` tokens across drives.
    pub fn expire_all_delta_tokens(&self) {
        if let Ok(mut st) = self.state.lock() {
            for drv in st.drives.values_mut() {
                drv.min_valid_delta_seq = drv.change_seq.saturating_add(1);
                drv.delta_cursors.clear();
            }
        }
    }

    /// Forces the very next `GET /me/drive/root/delta` response to return `status` with `resyncRequired`.
    pub fn force_next_delta_resync_required(&self, status: u16) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(drv) = st.drives.get_mut("me") {
                drv.forced_resync_status = Some(status);
            }
        }
    }

    /// Enqueues a raw `DeltaPage` to be returned verbatim on the next `GET /me/drive/root/delta`.
    pub fn inject_raw_delta_page(&self, page: DeltaPage) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(drv) = st.drives.get_mut("me") {
                drv.injected_delta_pages.push_back(page);
            }
        }
    }

    /// Total HTTP `DELETE` requests received for the default `"me"` drive.
    #[must_use]
    pub fn delete_request_count(&self) -> u64 {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.drives.get("me").map(|d| d.delete_request_count))
            .unwrap_or(0)
    }

    /// Recorded drive-relative paths uploaded to the default `"me"` drive.
    #[must_use]
    pub fn put_request_paths(&self) -> Vec<String> {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.drives.get("me").map(|d| d.put_request_paths.clone()))
            .unwrap_or_default()
    }

    /// Returns a deterministic map of all active file paths -> raw bytes in `"me"`.
    #[must_use]
    pub fn active_files(&self) -> BTreeMap<String, Vec<u8>> {
        self.active_files_in_drive("me")
    }

    /// Returns a deterministic map of all active file paths -> raw bytes in `drive_id`.
    #[must_use]
    pub fn active_files_in_drive(&self, drive_id: &str) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        if let Ok(st) = self.state.lock() {
            if let Some(drv) = st.drives.get(drive_id) {
                for item in drv.items_by_id.values() {
                    if !item.deleted && !item.is_dir {
                        out.insert(item.path.clone(), item.content.clone());
                    }
                }
            }
        }
        out
    }

    /// Returns a deterministic list of all active directory paths in `"me"`.
    #[must_use]
    pub fn active_dirs(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Ok(st) = self.state.lock() {
            if let Some(drv) = st.drives.get("me") {
                for item in drv.items_by_id.values() {
                    if !item.deleted && item.is_dir {
                        out.insert(item.path.clone());
                    }
                }
            }
        }
        out
    }

    /// Looks up an active item by path in `"me"`.
    #[must_use]
    pub fn active_item_by_path(&self, path: &str) -> Option<DriveItem> {
        self.active_item_by_path_in_drive("me", path)
    }

    /// Looks up an active item by path in `drive_id`.
    #[must_use]
    pub fn active_item_by_path_in_drive(&self, drive_id: &str, path: &str) -> Option<DriveItem> {
        let clean = normalize_rel_path(path).to_lowercase();
        self.state.lock().ok().and_then(|st| {
            let drv = st.drives.get(drive_id)?;
            drv.path_index
                .get(&clean)
                .and_then(|id| drv.items_by_id.get(id))
                .filter(|it| !it.deleted)
                .map(StoredItem::to_drive_item)
        })
    }

    /// Total HTTP requests served since startup.
    #[must_use]
    pub fn request_count(&self) -> u64 {
        self.state.lock().map(|st| st.request_count).unwrap_or(0)
    }

    /// Total `PUT /uploadSessions/{id}` chunk requests received since startup.
    #[must_use]
    pub fn chunk_put_count(&self) -> u64 {
        self.state.lock().map(|st| st.chunk_put_count).unwrap_or(0)
    }

    /// Total HTTP `Range` download requests served.
    #[must_use]
    pub fn range_request_count(&self) -> u64 {
        self.state
            .lock()
            .map(|st| st.range_request_count)
            .unwrap_or(0)
    }

    /// Total HTTP `412 Precondition Failed` download eTag mismatch responses returned.
    #[must_use]
    pub fn etag_412_download_count(&self) -> u64 {
        self.state
            .lock()
            .map(|st| st.etag_412_download_count)
            .unwrap_or(0)
    }

    /// Total `POST /oauth2/v2.0/token` refresh exchanges executed.
    #[must_use]
    pub fn oauth_refresh_count(&self) -> u64 {
        self.state
            .lock()
            .map(|st| st.oauth_refresh_count)
            .unwrap_or(0)
    }

    /// Total `401 Unauthorized` responses issued by OAuth2 enforcement.
    #[must_use]
    pub fn unauthorized_401_count(&self) -> u64 {
        self.state
            .lock()
            .map(|st| st.unauthorized_401_count)
            .unwrap_or(0)
    }

    /// Total `POST /items/{id}/restore` recycle-bin restore requests served.
    #[must_use]
    pub fn trash_restore_count(&self) -> u64 {
        self.state
            .lock()
            .map(|st| st.trash_restore_count)
            .unwrap_or(0)
    }

    /// Total `POST /items/{id}/versions/{vid}/restoreVersion` requests served.
    #[must_use]
    pub fn version_restore_count(&self) -> u64 {
        self.state
            .lock()
            .map(|st| st.version_restore_count)
            .unwrap_or(0)
    }

    /// Checks out a file on SharePoint (`publication.level = "checkout"` + `checkedOutBy`).
    pub fn check_out_item_in_drive(
        &self,
        drive_id: &str,
        rel_path: &str,
        user_id: &str,
        display_name: &str,
    ) -> bool {
        if let Ok(mut st) = self.state.lock() {
            if let Ok(drv) = st.drive_mut(drive_id) {
                let folded = normalize_rel_path(rel_path).to_lowercase();
                if let Some(id) = drv.path_index.get(&folded).cloned() {
                    let seq = drv.next_change_seq();
                    if let Some(item) = drv.items_by_id.get_mut(&id) {
                        item.checked_out_by = Some((user_id.to_string(), display_name.to_string()));
                        item.last_changed_seq = seq;
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Checks in a previously checked-out file on SharePoint.
    pub fn check_in_item_in_drive(&self, drive_id: &str, rel_path: &str) -> bool {
        if let Ok(mut st) = self.state.lock() {
            if let Ok(drv) = st.drive_mut(drive_id) {
                let folded = normalize_rel_path(rel_path).to_lowercase();
                if let Some(id) = drv.path_index.get(&folded).cloned() {
                    let seq = drv.next_change_seq();
                    if let Some(item) = drv.items_by_id.get_mut(&id) {
                        item.checked_out_by = None;
                        item.last_changed_seq = seq;
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Applies a SharePoint / Purview retention or hold label to an item in `drive_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_retention_label_in_drive(
        &self,
        drive_id: &str,
        rel_path: &str,
        label_name: &str,
        is_record_locked: bool,
        is_delete_allowed: Option<bool>,
        is_content_update_allowed: Option<bool>,
        behavior: Option<&str>,
    ) -> bool {
        if let Ok(mut st) = self.state.lock() {
            if let Ok(drv) = st.drive_mut(drive_id) {
                let folded = normalize_rel_path(rel_path).to_lowercase();
                if let Some(id) = drv.path_index.get(&folded).cloned() {
                    let seq = drv.next_change_seq();
                    if let Some(item) = drv.items_by_id.get_mut(&id) {
                        item.retention_label = Some(RetentionLabelFacet {
                            name: Some(label_name.to_string()),
                            label_applied_date_time: Some("2026-01-01T00:00:00Z".to_string()),
                            retention_settings: Some(RetentionLabelSettings {
                                is_record_locked,
                                is_delete_allowed,
                                is_content_update_allowed,
                                behavior_during_retention_period: behavior.map(String::from),
                            }),
                        });
                        item.last_changed_seq = seq;
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Removes a SharePoint retention label from an item in `drive_id`.
    pub fn remove_retention_label_in_drive(&self, drive_id: &str, rel_path: &str) -> bool {
        if let Ok(mut st) = self.state.lock() {
            if let Ok(drv) = st.drive_mut(drive_id) {
                let folded = normalize_rel_path(rel_path).to_lowercase();
                if let Some(id) = drv.path_index.get(&folded).cloned() {
                    let seq = drv.next_change_seq();
                    if let Some(item) = drv.items_by_id.get_mut(&id) {
                        item.retention_label = None;
                        item.last_changed_seq = seq;
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Total `DELETE` HTTP requests received on a specific `drive_id`.
    #[must_use]
    pub fn delete_request_count_in_drive(&self, drive_id: &str) -> u64 {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.drives.get(drive_id).map(|d| d.delete_request_count))
            .unwrap_or(0)
    }

    /// All `PUT` upload paths received on a specific `drive_id`.
    #[must_use]
    pub fn put_request_paths_in_drive(&self, drive_id: &str) -> Vec<String> {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.drives.get(drive_id).map(|d| d.put_request_paths.clone()))
            .unwrap_or_default()
    }

    /// Total HTTP 403 `itemRetentionLocked` rejections served by the mock server.
    #[must_use]
    pub fn retention_blocked_count(&self) -> u64 {
        self.state
            .lock()
            .map(|st| st.retention_blocked_count)
            .unwrap_or(0)
    }

    /// Total HTTP 423 `itemCheckedOut` rejections served by the mock server.
    #[must_use]
    pub fn checkout_blocked_count(&self) -> u64 {
        self.state
            .lock()
            .map(|st| st.checkout_blocked_count)
            .unwrap_or(0)
    }
}

impl Drop for LiveMockGraphServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct HttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, value: &serde_json::Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_default();
        Self {
            status,
            reason: status_reason(status),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body,
        }
    }

    fn error(status: u16, message: impl Into<String>) -> Self {
        let msg = message.into();
        Self::json(
            status,
            &json!({
                "error": {
                    "code": status_code_name(status),
                    "message": msg
                }
            }),
        )
    }

    fn bytes(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason: status_reason(status),
            headers: vec![("Content-Type".into(), content_type.into())],
            body,
        }
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            reason: status_reason(status),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

fn handle_client_connection(
    stream: TcpStream,
    state: &Arc<Mutex<MockServerState>>,
) -> Result<(), std::io::Error> {
    let mut write_stream = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    if let Some(req) = read_http_request(&mut reader)? {
        let resp = dispatch_request(&req, state);
        write_http_response(&mut write_stream, &resp)?;
    }
    Ok(())
}

fn read_http_request(
    reader: &mut BufReader<TcpStream>,
) -> Result<Option<HttpRequest>, std::io::Error> {
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let Some(method) = parts.next() else {
        return Ok(None);
    };
    let Some(target) = parts.next() else {
        return Ok(None);
    };

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        let read_n = reader.read_line(&mut line)?;
        if read_n == 0 {
            break;
        }
        let clean = line.trim_end_matches(['\r', '\n']);
        if clean.is_empty() {
            break;
        }
        if let Some((k, v)) = clean.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    let mut body = Vec::new();
    if is_chunked {
        loop {
            let mut size_line = String::new();
            reader.read_line(&mut size_line)?;
            let hex_str = size_line.trim().split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex_str, 16).unwrap_or(0);
            if chunk_len == 0 {
                let mut trailer = String::new();
                let _ = reader.read_line(&mut trailer);
                break;
            }
            let mut chunk = vec![0u8; chunk_len];
            reader.read_exact(&mut chunk)?;
            body.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
    } else if let Some(cl_str) = headers.get("content-length") {
        if let Ok(cl) = cl_str.parse::<usize>() {
            body.resize(cl, 0);
            reader.read_exact(&mut body)?;
        }
    }

    Ok(Some(HttpRequest {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body,
    }))
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> Result<(), std::io::Error> {
    write!(
        stream,
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.reason,
        resp.body.len()
    )?;
    for (k, v) in &resp.headers {
        write!(stream, "{k}: {v}\r\n")?;
    }
    write!(stream, "\r\n")?;
    stream.write_all(&resp.body)?;
    stream.flush()
}

fn dispatch_oauth_token_request(
    req: &HttpRequest,
    state: &Arc<Mutex<MockServerState>>,
) -> HttpResponse {
    if req.method != "POST" {
        return HttpResponse::error(405, "expected POST for OAuth2 token endpoint");
    }

    let delay_ms = state
        .lock()
        .ok()
        .and_then(|st| st.oauth.as_ref().map(|o| o.refresh_delay_ms))
        .unwrap_or(0);
    if delay_ms > 0 {
        thread::sleep(Duration::from_millis(delay_ms));
    }

    let body_str = String::from_utf8_lossy(&req.body);
    let form = parse_form_urlencoded(&body_str);
    let grant_type = form.get("grant_type").map(String::as_str).unwrap_or("");
    let refresh_token = form.get("refresh_token").map(String::as_str).unwrap_or("");

    let Ok(mut st) = state.lock() else {
        return HttpResponse::error(500, "mock server mutex poisoned");
    };
    let (issued_access, issued_refresh) = {
        let Some(ref mut oauth) = st.oauth else {
            return HttpResponse::error(400, "OAuth2 mock is not configured");
        };
        if grant_type != "refresh_token" {
            return HttpResponse::error(400, format!("unsupported grant_type '{grant_type}'"));
        }
        if refresh_token != oauth.active_refresh_token {
            return HttpResponse::error(
                401,
                format!("invalid_grant: rejected refresh_token={refresh_token}"),
            );
        }

        oauth.refresh_seq += 1;
        let issued_access = if oauth.refresh_seq == 1 {
            oauth.next_access_token.clone()
        } else {
            format!("{}-rot-{}", oauth.next_access_token, oauth.refresh_seq)
        };
        let issued_refresh = if oauth.refresh_seq == 1 {
            oauth.next_refresh_token.clone()
        } else {
            format!("{}-rot-{}", oauth.next_refresh_token, oauth.refresh_seq)
        };
        oauth.active_access_token = issued_access.clone();
        oauth.active_refresh_token = issued_refresh.clone();
        (issued_access, issued_refresh)
    };
    st.oauth_refresh_count += 1;

    HttpResponse::json(
        200,
        &json!({
            "token_type": "Bearer",
            "scope": "Files.ReadWrite.All Sites.ReadWrite.All offline_access",
            "expires_in": 3600,
            "access_token": issued_access,
            "refresh_token": issued_refresh
        }),
    )
}

fn dispatch_request(req: &HttpRequest, state: &Arc<Mutex<MockServerState>>) -> HttpResponse {
    let (raw_path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target.as_str(), None),
    };

    // OAuth2 token endpoint lives outside `/v1.0` and does not require a valid Bearer token.
    if raw_path == "/oauth2/v2.0/token" {
        return dispatch_oauth_token_request(req, state);
    }

    let Ok(mut st) = state.lock() else {
        return HttpResponse::error(500, "mock server mutex poisoned");
    };
    st.request_count += 1;

    let path = raw_path.strip_prefix("/v1.0").unwrap_or(raw_path);
    let is_upload_session = path.starts_with("/uploadSessions/");

    // Enforce OAuth2 Bearer token if configured (upload session URLs are pre-authenticated in Graph).
    if !is_upload_session {
        if let Some(ref oauth) = st.oauth {
            let expected_auth = format!("Bearer {}", oauth.active_access_token);
            let provided = req.headers.get("authorization").map(String::as_str);
            if provided != Some(expected_auth.as_str()) {
                st.unauthorized_401_count += 1;
                let leaked_hint = provided.unwrap_or("missing");
                return HttpResponse::error(
                    401,
                    format!(
                        "InvalidAuthenticationToken: Access token expired or rejected ({leaked_hint})"
                    ),
                );
            }
        }
    }

    // Fault injection: 429 / 503 with optional Retry-After
    if let Some((status, retry_after)) = st.injected_errors.pop_front() {
        let mut resp = HttpResponse::error(status, format!("injected HTTP {status}"));
        if let Some(ra) = retry_after {
            resp.headers.push(("Retry-After".into(), ra));
        }
        return resp;
    }

    let if_match = req.headers.get("if-match").map(String::as_str);
    let range_hdr = req.headers.get("range").map(String::as_str);

    // 1. Upload session endpoints: /uploadSessions/{id}
    if let Some(session_id) = path.strip_prefix("/uploadSessions/") {
        return match req.method.as_str() {
            "PUT" => {
                let cr = req.headers.get("content-range").map(String::as_str);
                match st.handle_upload_chunk(session_id, cr, &req.body) {
                    Ok((status, val)) => HttpResponse::json(status, &val),
                    Err((code, msg)) => HttpResponse::error(code, msg),
                }
            }
            "GET" => match st.get_upload_session_status(session_id) {
                Ok(sess) => match serde_json::to_value(sess) {
                    Ok(v) => HttpResponse::json(200, &v),
                    Err(e) => HttpResponse::error(500, e.to_string()),
                },
                Err((code, msg)) => HttpResponse::error(code, msg),
            },
            "DELETE" => {
                st.upload_sessions.remove(session_id);
                HttpResponse::empty(204)
            }
            _ => HttpResponse::error(405, "method not allowed on uploadSessions"),
        };
    }

    // 2. SharePoint site drives discovery: GET /sites/{site_id}/drives
    if req.method == "GET" {
        if let Some(after_sites) = path.strip_prefix("/sites/") {
            if let Some(enc_site_id) = after_sites.strip_suffix("/drives") {
                if !enc_site_id.contains('/') {
                    let Ok(site_id) = percent_decode(enc_site_id) else {
                        return HttpResponse::error(400, "invalid site_id encoding");
                    };
                    let drives_json: Vec<serde_json::Value> = st
                        .drives
                        .values()
                        .filter(|d| d.site_id.as_deref() == Some(site_id.as_str()))
                        .map(|d| {
                            json!({
                                "id": d.drive_id,
                                "name": d.display_name,
                                "driveType": "documentLibrary",
                                "webUrl": format!("{}/sites/{}/drives/{}", st.base_url, site_id, d.drive_id)
                            })
                        })
                        .collect();
                    return HttpResponse::json(200, &json!({ "value": drives_json }));
                }
            }
        }
    }

    // 2b. Microsoft Graph sharedWithMe discovery: GET /me/drive/sharedWithMe
    if req.method == "GET" && path == "/me/drive/sharedWithMe" {
        let mut items_json: Vec<serde_json::Value> = Vec::new();
        for entry in &st.shared_with_me {
            let Some(owner_drv) = st.drives.get(&entry.owner_drive_id) else {
                continue;
            };
            let folded = entry.rel_path.to_lowercase();
            let Some(id) = owner_drv.path_index.get(&folded) else {
                continue;
            };
            let Some(stored) = owner_drv.items_by_id.get(id).filter(|i| !i.deleted) else {
                continue;
            };
            let di = stored.to_drive_item();
            let role = if entry.read_only { "read" } else { "write" };
            let remote_item_val = json!({
                "id": di.id,
                "name": di.name,
                "eTag": di.etag,
                "size": di.size,
                "file": di.file,
                "folder": di.folder,
                "parentReference": di.parent_reference,
                "shared": {
                    "scope": "users",
                    "owner": {
                        "user": {
                            "displayName": entry.owner_display_name
                        }
                    }
                },
                "permissions": [
                    { "id": "perm-1", "roles": [role] }
                ],
                "readOnly": entry.read_only
            });
            items_json.push(json!({
                "id": format!("shared-{}-{}", entry.owner_drive_id, stored.id),
                "name": di.name,
                "eTag": di.etag,
                "size": di.size,
                "file": di.file,
                "folder": di.folder,
                "remoteItem": remote_item_val,
                "readOnly": entry.read_only
            }));
        }
        return HttpResponse::json(200, &json!({ "value": items_json }));
    }

    // 3. Resolve drive-scoped routes:
    //    - /me/drive{rest}
    //    - /drives/{drive_id}{rest}
    //    - /sites/{site_id}/drives/{drive_id}{rest}
    let Some((drive_id, expected_site_id, route_prefix, sub_path)) = parse_drive_route(path) else {
        return HttpResponse::error(
            404,
            format!("unhandled mock Graph route: {} {}", req.method, req.target),
        );
    };

    if let Some(ref req_site) = expected_site_id {
        match st.drives.get(&drive_id) {
            Some(drv) if drv.site_id.as_deref() == Some(req_site.as_str()) => {}
            _ => {
                return HttpResponse::error(
                    404,
                    format!("SharePoint drive '{drive_id}' not found on site '{req_site}'"),
                );
            }
        }
    } else if !st.drives.contains_key(&drive_id) {
        return HttpResponse::error(404, format!("drive '{drive_id}' not found"));
    }

    let base_url = st.base_url.clone();

    // 3a. Delta feed: GET {prefix}/root/delta
    if req.method == "GET" && sub_path == "/root/delta" {
        let res = match st.drive_mut(&drive_id) {
            Ok(drv) => drv.handle_delta(&base_url, &route_prefix, query),
            Err(e) => Err(e),
        };
        return match res {
            Ok(page) => match serde_json::to_value(page) {
                Ok(v) => HttpResponse::json(200, &v),
                Err(e) => HttpResponse::error(500, e.to_string()),
            },
            Err((code, msg)) => {
                if msg.contains("resyncRequired") || code == 410 {
                    HttpResponse::json(
                        code,
                        &json!({
                            "error": {
                                "code": "resyncRequired",
                                "message": msg
                            }
                        }),
                    )
                } else {
                    HttpResponse::error(code, msg)
                }
            }
        };
    }

    // 3a-bis. Recycle Bin listing: GET {prefix}/recycleBin/items
    if req.method == "GET" && sub_path == "/recycleBin/items" {
        let items = match st.drive_ref(&drive_id) {
            Ok(drv) => drv.list_trash_items(),
            Err((code, msg)) => return HttpResponse::error(code, msg),
        };
        return HttpResponse::json(200, &json!({ "value": items }));
    }

    // 3b. Create root child folder: POST {prefix}/root/children
    if req.method == "POST" && sub_path == "/root/children" {
        let Ok(body_json) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
            return HttpResponse::error(400, "invalid JSON body");
        };
        let Some(name) = body_json.get("name").and_then(serde_json::Value::as_str) else {
            return HttpResponse::error(400, "missing folder name");
        };
        let conflict = body_json
            .get("@microsoft.graph.conflictBehavior")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("fail");
        let res = match st.drive_mut(&drive_id) {
            Ok(drv) => drv.create_folder_internal(name, conflict),
            Err(e) => Err(e),
        };
        return match res {
            Ok((status, item)) => match serde_json::to_value(item) {
                Ok(v) => HttpResponse::json(status, &v),
                Err(e) => HttpResponse::error(500, e.to_string()),
            },
            Err((code, msg)) => HttpResponse::error(code, msg),
        };
    }

    // 3c. Path-addressed operations: {prefix}/root:/{encoded_path}...
    if let Some(after_root) = sub_path.strip_prefix("/root:/") {
        if let Some(enc_rel) = after_root.strip_suffix(":/content") {
            let Ok(rel_path) = percent_decode(enc_rel) else {
                return HttpResponse::error(400, "invalid percent-encoding in path");
            };
            return match req.method.as_str() {
                "PUT" => {
                    let caller_user = req.headers.get("x-onedrive-user").map(String::as_str);
                    if let Some(resp) =
                        check_governance_by_path(&mut st, &drive_id, &rel_path, caller_user, false)
                    {
                        return resp;
                    }
                    if let Some(ra) = st
                        .drives
                        .get(&drive_id)
                        .and_then(|d| d.locked_retry_after(&rel_path))
                    {
                        st.locked_423_count += 1;
                        return locked_response(&rel_path, ra);
                    }
                    let res = match st.drive_mut(&drive_id) {
                        Ok(drv) => {
                            drv.put_request_paths.push(normalize_rel_path(&rel_path));
                            drv.put_file_internal(&rel_path, req.body.clone(), if_match)
                        }
                        Err(e) => Err(e),
                    };
                    match res {
                        Ok((status, item)) => match serde_json::to_value(item) {
                            Ok(v) => HttpResponse::json(status, &v),
                            Err(e) => HttpResponse::error(500, e.to_string()),
                        },
                        Err((code, msg)) => HttpResponse::error(code, msg),
                    }
                }
                "GET" => {
                    let folded = normalize_rel_path(&rel_path).to_lowercase();
                    let maybe_id = st
                        .drives
                        .get(&drive_id)
                        .and_then(|d| d.path_index.get(&folded).cloned());
                    let Some(id) = maybe_id else {
                        return HttpResponse::error(404, "item not found");
                    };
                    st.serve_file_content(&drive_id, &id, if_match, range_hdr)
                }
                _ => HttpResponse::error(405, "method not allowed on :/content"),
            };
        }

        if let Some(enc_rel) = after_root.strip_suffix(":/createUploadSession") {
            if req.method != "POST" {
                return HttpResponse::error(405, "expected POST for createUploadSession");
            }
            let Ok(rel_path) = percent_decode(enc_rel) else {
                return HttpResponse::error(400, "invalid percent-encoding in path");
            };
            let caller_user = req.headers.get("x-onedrive-user").map(String::as_str);
            if let Some(resp) =
                check_governance_by_path(&mut st, &drive_id, &rel_path, caller_user, false)
            {
                return resp;
            }
            if let Some(ra) = st
                .drives
                .get(&drive_id)
                .and_then(|d| d.locked_retry_after(&rel_path))
            {
                st.locked_423_count += 1;
                return locked_response(&rel_path, ra);
            }
            if let Ok(drv) = st.drive_mut(&drive_id) {
                drv.put_request_paths.push(normalize_rel_path(&rel_path));
            }
            return match st.create_upload_session(&drive_id, &rel_path, if_match) {
                Ok(sess) => match serde_json::to_value(sess) {
                    Ok(v) => HttpResponse::json(200, &v),
                    Err(e) => HttpResponse::error(500, e.to_string()),
                },
                Err((code, msg)) => HttpResponse::error(code, msg),
            };
        }

        if let Some(enc_parent) = after_root.strip_suffix(":/children") {
            if req.method != "POST" {
                return HttpResponse::error(405, "expected POST for :/children");
            }
            let Ok(parent_rel) = percent_decode(enc_parent) else {
                return HttpResponse::error(400, "invalid percent-encoding in parent path");
            };
            let Ok(body_json) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                return HttpResponse::error(400, "invalid JSON body");
            };
            let Some(name) = body_json.get("name").and_then(serde_json::Value::as_str) else {
                return HttpResponse::error(400, "missing folder name");
            };
            let conflict = body_json
                .get("@microsoft.graph.conflictBehavior")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("fail");
            let full = format!("{}/{}", parent_rel.trim_matches('/'), name);
            let res = match st.drive_mut(&drive_id) {
                Ok(drv) => drv.create_folder_internal(&full, conflict),
                Err(e) => Err(e),
            };
            return match res {
                Ok((status, item)) => match serde_json::to_value(item) {
                    Ok(v) => HttpResponse::json(status, &v),
                    Err(e) => HttpResponse::error(500, e.to_string()),
                },
                Err((code, msg)) => HttpResponse::error(code, msg),
            };
        }

        if req.method == "GET" {
            let Ok(rel_path) = percent_decode(after_root.trim_end_matches(':')) else {
                return HttpResponse::error(400, "invalid percent-encoding");
            };
            let folded = normalize_rel_path(&rel_path).to_lowercase();
            let Ok(drv) = st.drive_ref(&drive_id) else {
                return HttpResponse::error(404, "drive not found");
            };
            let Some(id) = drv.path_index.get(&folded) else {
                return HttpResponse::error(404, format!("path '{rel_path}' not found"));
            };
            let Some(item) = drv.items_by_id.get(id).filter(|i| !i.deleted) else {
                return HttpResponse::error(404, format!("path '{rel_path}' deleted"));
            };
            return match serde_json::to_value(item.to_drive_item()) {
                Ok(v) => HttpResponse::json(200, &v),
                Err(e) => HttpResponse::error(500, e.to_string()),
            };
        }
    }

    // 3d. Item-id addressed operations: {prefix}/items/{id}...
    if let Some(after_items) = sub_path.strip_prefix("/items/") {
        // POST {prefix}/items/{id}/checkout
        if let Some(enc_id) = after_items.strip_suffix("/checkout") {
            if req.method != "POST" {
                return HttpResponse::error(405, "expected POST for /items/{id}/checkout");
            }
            let Ok(item_id) = percent_decode(enc_id) else {
                return HttpResponse::error(400, "invalid item_id encoding");
            };
            let caller = req
                .headers
                .get("x-onedrive-user")
                .cloned()
                .unwrap_or_else(|| "unknown-user".to_string());
            return match st.drive_mut(&drive_id) {
                Ok(drv) => {
                    let seq = drv.next_change_seq();
                    if let Some(item) = drv.items_by_id.get_mut(&item_id).filter(|i| !i.deleted) {
                        if let Some((ref owner_id, _)) = item.checked_out_by {
                            if !owner_id.eq_ignore_ascii_case(&caller) {
                                let owner = owner_id.clone();
                                st.checkout_blocked_count += 1;
                                return checkout_blocked_response(&item_id, &owner);
                            }
                        }
                        item.checked_out_by = Some((caller.clone(), caller));
                        item.last_changed_seq = seq;
                        HttpResponse::empty(204)
                    } else {
                        HttpResponse::error(404, format!("item '{item_id}' not found"))
                    }
                }
                Err((code, msg)) => HttpResponse::error(code, msg),
            };
        }

        // POST {prefix}/items/{id}/checkin
        if let Some(enc_id) = after_items.strip_suffix("/checkin") {
            if req.method != "POST" {
                return HttpResponse::error(405, "expected POST for /items/{id}/checkin");
            }
            let Ok(item_id) = percent_decode(enc_id) else {
                return HttpResponse::error(400, "invalid item_id encoding");
            };
            let caller = req.headers.get("x-onedrive-user").map(String::as_str);
            return match st.drive_mut(&drive_id) {
                Ok(drv) => {
                    let seq = drv.next_change_seq();
                    if let Some(item) = drv.items_by_id.get_mut(&item_id).filter(|i| !i.deleted) {
                        if let Some((ref owner_id, _)) = item.checked_out_by {
                            if caller.is_some_and(|c| !owner_id.eq_ignore_ascii_case(c)) {
                                let owner = owner_id.clone();
                                st.checkout_blocked_count += 1;
                                return checkout_blocked_response(&item_id, &owner);
                            }
                        }
                        item.checked_out_by = None;
                        item.last_changed_seq = seq;
                        HttpResponse::empty(204)
                    } else {
                        HttpResponse::error(404, format!("item '{item_id}' not found"))
                    }
                }
                Err((code, msg)) => HttpResponse::error(code, msg),
            };
        }

        // GET {prefix}/items/{id}/retentionLabel
        if let Some(enc_id) = after_items.strip_suffix("/retentionLabel") {
            if req.method != "GET" {
                return HttpResponse::error(405, "expected GET for /items/{id}/retentionLabel");
            }
            let Ok(item_id) = percent_decode(enc_id) else {
                return HttpResponse::error(400, "invalid item_id encoding");
            };
            return match st
                .drive_ref(&drive_id)
                .ok()
                .and_then(|d| d.items_by_id.get(&item_id))
                .filter(|i| !i.deleted)
            {
                Some(item) => match &item.retention_label {
                    Some(lbl) => match serde_json::to_value(lbl) {
                        Ok(v) => HttpResponse::json(200, &v),
                        Err(e) => HttpResponse::error(500, e.to_string()),
                    },
                    None => HttpResponse::error(404, "no retention label on item"),
                },
                None => HttpResponse::error(404, format!("item '{item_id}' not found")),
            };
        }

        // POST {prefix}/items/{id}/restore (Recycle Bin recovery)
        if let Some(enc_id) = after_items.strip_suffix("/restore") {
            if req.method != "POST" {
                return HttpResponse::error(405, "expected POST for /items/{id}/restore");
            }
            let Ok(item_id) = percent_decode(enc_id) else {
                return HttpResponse::error(400, "invalid item_id encoding");
            };
            let body_json: serde_json::Value = if req.body.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => return HttpResponse::error(400, "invalid JSON body for restore"),
                }
            };
            let override_name = body_json.get("name").and_then(serde_json::Value::as_str);
            let conflict_behavior = body_json
                .get("@microsoft.graph.conflictBehavior")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("fail");
            let res = match st.drive_mut(&drive_id) {
                Ok(drv) => drv.restore_trash_item(&item_id, override_name, conflict_behavior),
                Err(e) => Err(e),
            };
            return match res {
                Ok(item) => {
                    st.trash_restore_count += 1;
                    match serde_json::to_value(item) {
                        Ok(v) => HttpResponse::json(200, &v),
                        Err(e) => HttpResponse::error(500, e.to_string()),
                    }
                }
                Err((code, msg)) => HttpResponse::error(code, msg),
            };
        }

        // Version History endpoints:
        // - GET  {prefix}/items/{id}/versions
        // - GET  {prefix}/items/{id}/versions/{vid}/content
        // - POST {prefix}/items/{id}/versions/{vid}/restoreVersion
        if let Some(enc_id) = after_items.strip_suffix("/versions") {
            if req.method != "GET" {
                return HttpResponse::error(405, "expected GET for /items/{id}/versions");
            }
            let Ok(item_id) = percent_decode(enc_id) else {
                return HttpResponse::error(400, "invalid item_id encoding");
            };
            let res = match st.drive_ref(&drive_id) {
                Ok(drv) => drv.list_item_versions(&item_id),
                Err(e) => Err(e),
            };
            return match res {
                Ok(versions) => HttpResponse::json(200, &json!({ "value": versions })),
                Err((code, msg)) => HttpResponse::error(code, msg),
            };
        }

        if let Some((enc_id, rest_versions)) = after_items.split_once("/versions/") {
            let Ok(item_id) = percent_decode(enc_id) else {
                return HttpResponse::error(400, "invalid item_id encoding");
            };
            if let Some(enc_vid) = rest_versions.strip_suffix("/content") {
                if req.method != "GET" {
                    return HttpResponse::error(
                        405,
                        "expected GET for /items/{id}/versions/{vid}/content",
                    );
                }
                let Ok(version_id) = percent_decode(enc_vid) else {
                    return HttpResponse::error(400, "invalid version_id encoding");
                };
                let res = match st.drive_ref(&drive_id) {
                    Ok(drv) => drv.get_version_content(&item_id, &version_id),
                    Err(e) => Err(e),
                };
                return match res {
                    Ok(bytes) => {
                        st.content_get_count += 1;
                        HttpResponse::bytes(200, "application/octet-stream", bytes)
                    }
                    Err((code, msg)) => HttpResponse::error(code, msg),
                };
            }
            if let Some(enc_vid) = rest_versions.strip_suffix("/restoreVersion") {
                if req.method != "POST" {
                    return HttpResponse::error(
                        405,
                        "expected POST for /items/{id}/versions/{vid}/restoreVersion",
                    );
                }
                let Ok(version_id) = percent_decode(enc_vid) else {
                    return HttpResponse::error(400, "invalid version_id encoding");
                };
                if let Some((path, ra)) = st
                    .drives
                    .get(&drive_id)
                    .and_then(|d| d.locked_retry_after_by_id(&item_id))
                {
                    st.locked_423_count += 1;
                    return locked_response(&path, ra);
                }
                let res = match st.drive_mut(&drive_id) {
                    Ok(drv) => drv.restore_item_version(&item_id, &version_id),
                    Err(e) => Err(e),
                };
                return match res {
                    Ok(()) => {
                        st.version_restore_count += 1;
                        HttpResponse::empty(204)
                    }
                    Err((code, msg)) => HttpResponse::error(code, msg),
                };
            }
        }

        if let Some(enc_id) = after_items.strip_suffix("/children") {
            if req.method != "GET" {
                return HttpResponse::error(405, "expected GET for /items/{id}/children");
            }
            let Ok(item_id) = percent_decode(enc_id) else {
                return HttpResponse::error(400, "invalid item_id encoding");
            };
            let res = match st.drive_ref(&drive_id) {
                Ok(drv) => drv.list_direct_children(&item_id),
                Err(e) => Err(e),
            };
            return match res {
                Ok(children) => HttpResponse::json(200, &json!({ "value": children })),
                Err((code, msg)) => HttpResponse::error(code, msg),
            };
        }

        // PUT {prefix}/items/{parent_id}:/{child_rel_path}:/content
        if let Some((enc_parent_id, rest_child)) = after_items.split_once(":/") {
            if let Some(enc_child) = rest_child.strip_suffix(":/content") {
                if req.method != "PUT" {
                    return HttpResponse::error(405, "expected PUT for child content");
                }
                let Ok(parent_id) = percent_decode(enc_parent_id) else {
                    return HttpResponse::error(400, "invalid parent_id encoding");
                };
                let Ok(child_rel) = percent_decode(enc_child) else {
                    return HttpResponse::error(400, "invalid child path encoding");
                };
                let parent_path = match st
                    .drive_ref(&drive_id)
                    .ok()
                    .and_then(|d| d.items_by_id.get(&parent_id))
                    .filter(|i| !i.deleted && i.is_dir)
                {
                    Some(p) => p.path.clone(),
                    None => {
                        return HttpResponse::error(
                            404,
                            format!("parent folder '{parent_id}' not found"),
                        );
                    }
                };
                let full_rel = format!(
                    "{}/{}",
                    parent_path.trim_matches('/'),
                    child_rel.trim_matches('/')
                );
                if let Some(ra) = st
                    .drives
                    .get(&drive_id)
                    .and_then(|d| d.locked_retry_after(&full_rel))
                {
                    st.locked_423_count += 1;
                    return locked_response(&full_rel, ra);
                }
                let res = match st.drive_mut(&drive_id) {
                    Ok(drv) => {
                        drv.put_request_paths.push(normalize_rel_path(&full_rel));
                        drv.put_file_internal(&full_rel, req.body.clone(), if_match)
                    }
                    Err(e) => Err(e),
                };
                return match res {
                    Ok((status, item)) => match serde_json::to_value(item) {
                        Ok(v) => HttpResponse::json(status, &v),
                        Err(e) => HttpResponse::error(500, e.to_string()),
                    },
                    Err((code, msg)) => HttpResponse::error(code, msg),
                };
            }
        }

        if let Some(enc_id) = after_items.strip_suffix("/content") {
            let Ok(item_id) = percent_decode(enc_id) else {
                return HttpResponse::error(400, "invalid item_id encoding");
            };
            return match req.method.as_str() {
                "GET" => st.serve_file_content(&drive_id, &item_id, if_match, range_hdr),
                "PUT" => {
                    if let Some((path, ra)) = st
                        .drives
                        .get(&drive_id)
                        .and_then(|d| d.locked_retry_after_by_id(&item_id))
                    {
                        st.locked_423_count += 1;
                        return locked_response(&path, ra);
                    }
                    let target_path = match st
                        .drive_ref(&drive_id)
                        .ok()
                        .and_then(|d| d.items_by_id.get(&item_id))
                        .filter(|i| !i.deleted)
                    {
                        Some(it) => it.path.clone(),
                        None => {
                            return HttpResponse::error(404, format!("item '{item_id}' not found"));
                        }
                    };
                    let res = match st.drive_mut(&drive_id) {
                        Ok(drv) => {
                            drv.put_request_paths.push(target_path.clone());
                            drv.put_file_internal(&target_path, req.body.clone(), if_match)
                        }
                        Err(e) => Err(e),
                    };
                    match res {
                        Ok((status, item)) => match serde_json::to_value(item) {
                            Ok(v) => HttpResponse::json(status, &v),
                            Err(e) => HttpResponse::error(500, e.to_string()),
                        },
                        Err((code, msg)) => HttpResponse::error(code, msg),
                    }
                }
                _ => HttpResponse::error(405, "method not allowed on /items/{id}/content"),
            };
        }

        let Ok(item_id) = percent_decode(after_items.trim_matches('/')) else {
            return HttpResponse::error(400, "invalid item_id encoding");
        };

        return match req.method.as_str() {
            "GET" => match st
                .drive_ref(&drive_id)
                .ok()
                .and_then(|d| d.items_by_id.get(&item_id))
                .filter(|i| !i.deleted)
            {
                Some(item) => match serde_json::to_value(item.to_drive_item()) {
                    Ok(v) => HttpResponse::json(200, &v),
                    Err(e) => HttpResponse::error(500, e.to_string()),
                },
                None => HttpResponse::error(404, format!("item '{item_id}' not found")),
            },
            "PATCH" => {
                let caller_user = req.headers.get("x-onedrive-user").map(String::as_str);
                if let Some(resp) =
                    check_governance_by_id(&mut st, &drive_id, &item_id, caller_user, false, false)
                {
                    return resp;
                }
                if let Some((path, ra)) = st
                    .drives
                    .get(&drive_id)
                    .and_then(|d| d.locked_retry_after_by_id(&item_id))
                {
                    st.locked_423_count += 1;
                    return locked_response(&path, ra);
                }
                let Ok(body_json) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                    return HttpResponse::error(400, "invalid JSON body for PATCH");
                };
                let res = match st.drive_mut(&drive_id) {
                    Ok(drv) => drv.patch_item(&item_id, &body_json, if_match),
                    Err(e) => Err(e),
                };
                match res {
                    Ok(item) => match serde_json::to_value(item) {
                        Ok(v) => HttpResponse::json(200, &v),
                        Err(e) => HttpResponse::error(500, e.to_string()),
                    },
                    Err((code, msg)) => HttpResponse::error(code, msg),
                }
            }
            "DELETE" => {
                let caller_user = req.headers.get("x-onedrive-user").map(String::as_str);
                if let Some(resp) =
                    check_governance_by_id(&mut st, &drive_id, &item_id, caller_user, true, false)
                {
                    return resp;
                }
                if let Some((path, ra)) = st
                    .drives
                    .get(&drive_id)
                    .and_then(|d| d.locked_retry_after_by_id(&item_id))
                {
                    st.locked_423_count += 1;
                    return locked_response(&path, ra);
                }
                let res = match st.drive_mut(&drive_id) {
                    Ok(drv) => {
                        drv.delete_request_count += 1;
                        drv.delete_item(&item_id, if_match)
                    }
                    Err(e) => Err(e),
                };
                match res {
                    Ok(()) => HttpResponse::empty(204),
                    Err((code, msg)) => HttpResponse::error(code, msg),
                }
            }
            _ => HttpResponse::error(405, "method not allowed on /items/{id}"),
        };
    }

    HttpResponse::error(
        404,
        format!("unhandled mock Graph route: {} {}", req.method, req.target),
    )
}

fn checkout_blocked_response(target: &str, owner: &str) -> HttpResponse {
    HttpResponse::json(
        423,
        &json!({
            "error": {
                "code": "itemCheckedOut",
                "message": format!("Item '{target}' is checked out by '{owner}'"),
                "innerError": {
                    "code": "itemCheckedOut",
                    "checkedOutBy": owner
                }
            }
        }),
    )
}

fn retention_locked_response(target: &str, label_name: &str, reason: &str) -> HttpResponse {
    HttpResponse::json(
        403,
        &json!({
            "error": {
                "code": "itemRetentionLocked",
                "message": format!("Compliance retention label '{label_name}' on '{target}': {reason}"),
                "innerError": {
                    "code": "itemRetentionLocked",
                    "retentionLabel": label_name
                }
            }
        }),
    )
}

fn check_governance_by_path(
    st: &mut MockServerState,
    drive_id: &str,
    rel_path: &str,
    caller_user: Option<&str>,
    is_delete: bool,
) -> Option<HttpResponse> {
    let folded = normalize_rel_path(rel_path).to_lowercase();
    let item_id = st
        .drives
        .get(drive_id)
        .and_then(|d| d.path_index.get(&folded).cloned())?;
    check_governance_by_id(st, drive_id, &item_id, caller_user, is_delete, !is_delete)
}

fn check_governance_by_id(
    st: &mut MockServerState,
    drive_id: &str,
    item_id: &str,
    caller_user: Option<&str>,
    is_delete: bool,
    is_content_write: bool,
) -> Option<HttpResponse> {
    let item = st
        .drives
        .get(drive_id)
        .and_then(|d| d.items_by_id.get(item_id))
        .filter(|i| !i.deleted)?;
    let path = item.path.clone();

    if let Some(ref lbl) = item.retention_label {
        let label_name = lbl.name.as_deref().unwrap_or("Retention-Hold").to_string();
        if is_delete && lbl.blocks_delete() {
            st.retention_blocked_count += 1;
            return Some(retention_locked_response(
                &path,
                &label_name,
                "retention/hold label forbids deletion or purge",
            ));
        }
        if is_content_write && lbl.blocks_content_update() {
            st.retention_blocked_count += 1;
            return Some(retention_locked_response(
                &path,
                &label_name,
                "immutable record lock forbids overwriting content",
            ));
        }
    }

    if let Some((ref owner_id, ref owner_name)) = item.checked_out_by {
        let allowed = caller_user.is_some_and(|u| {
            owner_id.eq_ignore_ascii_case(u) || owner_name.eq_ignore_ascii_case(u)
        });
        if !allowed {
            let owner = owner_id.clone();
            st.checkout_blocked_count += 1;
            return Some(checkout_blocked_response(&path, &owner));
        }
    }

    None
}

/// Parses `/me/drive/...`, `/drives/{id}/...`, or `/sites/{site}/drives/{id}/...` into
/// `(drive_id, optional_site_id, route_prefix, sub_path)`.
fn parse_drive_route(path: &str) -> Option<(String, Option<String>, String, String)> {
    if let Some(rest) = path.strip_prefix("/me/drive") {
        if rest.starts_with('/') {
            return Some((
                "me".to_string(),
                None,
                "/me/drive".to_string(),
                rest.to_string(),
            ));
        }
    }
    if let Some(after) = path.strip_prefix("/drives/") {
        if let Some((enc_id, rest)) = after.split_once('/') {
            let drive_id = percent_decode(enc_id).ok()?;
            return Some((
                drive_id,
                None,
                format!("/drives/{enc_id}"),
                format!("/{rest}"),
            ));
        }
    }
    if let Some(after_sites) = path.strip_prefix("/sites/") {
        if let Some((enc_site, after_site)) = after_sites.split_once("/drives/") {
            if let Some((enc_drive, rest)) = after_site.split_once('/') {
                let site_id = percent_decode(enc_site).ok()?;
                let drive_id = percent_decode(enc_drive).ok()?;
                return Some((
                    drive_id,
                    Some(site_id),
                    format!("/sites/{enc_site}/drives/{enc_drive}"),
                    format!("/{rest}"),
                ));
            }
        }
    }
    None
}

fn parse_http_range(header: &str, total_len: u64) -> Option<(u64, u64)> {
    if total_len == 0 {
        return None;
    }
    let spec = header.trim().strip_prefix("bytes=")?;
    let first_range = spec.split(',').next()?.trim();
    let (start_s, end_s) = first_range.split_once('-')?;
    if start_s.is_empty() {
        // Suffix range: bytes=-N
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        end_s.parse::<u64>().ok()?.min(total_len - 1)
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

fn parse_query_params(query: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(q) = query else {
        return map;
    };
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if let (Ok(dk), Ok(dv)) = (percent_decode(k), percent_decode(v)) {
                map.insert(dk, dv);
            }
        }
    }
    map
}

fn parse_form_urlencoded(body: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let k_plus = k.replace('+', " ");
            let v_plus = v.replace('+', " ");
            if let (Ok(dk), Ok(dv)) = (percent_decode(&k_plus), percent_decode(&v_plus)) {
                map.insert(dk, dv);
            }
        }
    }
    map
}

fn parse_content_range(header: &str) -> Result<(u64, u64, u64), (u16, String)> {
    let stripped = header
        .trim()
        .strip_prefix("bytes ")
        .ok_or_else(|| (400, format!("malformed Content-Range '{header}'")))?;
    let (range_part, total_part) = stripped
        .split_once('/')
        .ok_or_else(|| (400, format!("missing /total in Content-Range '{header}'")))?;
    let (start_s, end_s) = range_part.split_once('-').ok_or_else(|| {
        (
            400,
            format!("missing start-end in Content-Range '{header}'"),
        )
    })?;
    let start: u64 = start_s
        .parse()
        .map_err(|_| (400, format!("invalid range start '{start_s}'")))?;
    let end: u64 = end_s
        .parse()
        .map_err(|_| (400, format!("invalid range end '{end_s}'")))?;
    let total: u64 = total_part
        .parse()
        .map_err(|_| (400, format!("invalid range total '{total_part}'")))?;
    if start > end || end >= total {
        return Err((
            416,
            format!("invalid Content-Range bounds {start}-{end}/{total}"),
        ));
    }
    Ok((start, end, total))
}

fn locked_response(path: &str, retry_after_secs: Option<u64>) -> HttpResponse {
    let mut resp = HttpResponse::error(
        423,
        format!("Item '{path}' is locked by Office co-authoring"),
    );
    if let Some(secs) = retry_after_secs {
        resp.headers.push(("Retry-After".into(), secs.to_string()));
    }
    resp
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        412 => "Precondition Failed",
        416 => "Range Not Satisfiable",
        423 => "Locked",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn status_code_name(status: u16) -> &'static str {
    match status {
        400 => "invalidRequest",
        401 => "InvalidAuthenticationToken",
        403 => "accessDenied",
        404 => "itemNotFound",
        409 => "nameAlreadyExists",
        410 => "resyncRequired",
        412 => "preconditionFailed",
        416 => "invalidRange",
        423 => "resourceLocked",
        429 => "activityLimitReached",
        503 => "serviceNotAvailable",
        _ => "generalException",
    }
}
