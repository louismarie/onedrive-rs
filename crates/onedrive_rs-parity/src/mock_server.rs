use onedrive_rs_core::{
    normalize_rel_path, percent_decode, quickxorhash_base64, DeletedFacet, DeltaPage, DriveItem,
    FileFacet, FolderFacet, HashesFacet, ItemReference, UploadSession, UPLOAD_CHUNK_ALIGNMENT,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

#[derive(Debug, Clone)]
struct StoredItem {
    id: String,
    path: String,
    is_dir: bool,
    content: Vec<u8>,
    quickxorhash: Option<String>,
    etag: String,
    ctag: String,
    deleted: bool,
    last_changed_seq: u64,
}

impl StoredItem {
    fn to_drive_item(&self) -> DriveItem {
        let (parent_path, name) = match self.path.rsplit_once('/') {
            Some((p, n)) => (format!("/drive/root:/{p}"), n.to_string()),
            None => ("/drive/root:".to_string(), self.path.clone()),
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
                    drive_id: Some("mock-drive".to_string()),
                    id: None,
                    path: Some(parent_path),
                }),
                last_modified_date_time: None,
            };
        }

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
                        sha256_hash: None,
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
                drive_id: Some("mock-drive".to_string()),
                id: None,
                path: Some(parent_path),
            }),
            last_modified_date_time: Some("2026-01-01T00:00:00Z".to_string()),
        }
    }
}

#[derive(Debug, Clone)]
struct LiveUploadSession {
    session_id: String,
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
}

#[derive(Debug)]
struct MockServerState {
    base_url: String,
    next_id: u64,
    next_session_id: u64,
    next_cursor_id: u64,
    change_seq: u64,
    delta_page_size: usize,
    items_by_id: BTreeMap<String, StoredItem>,
    path_index: BTreeMap<String, String>,
    upload_sessions: BTreeMap<String, LiveUploadSession>,
    delta_cursors: BTreeMap<String, PendingDeltaCursor>,
    min_valid_delta_seq: u64,
    forced_resync_status: Option<u16>,
    injected_delta_pages: VecDeque<DeltaPage>,
    injected_errors: VecDeque<(u16, Option<String>)>,
    corrupt_next_download: bool,
    request_count: u64,
    chunk_put_count: u64,
    delete_request_count: u64,
    put_request_paths: Vec<String>,
}

impl MockServerState {
    fn new(base_url: String) -> Self {
        Self {
            base_url,
            next_id: 1,
            next_session_id: 1,
            next_cursor_id: 1,
            change_seq: 0,
            delta_page_size: 100,
            items_by_id: BTreeMap::new(),
            path_index: BTreeMap::new(),
            upload_sessions: BTreeMap::new(),
            delta_cursors: BTreeMap::new(),
            min_valid_delta_seq: 0,
            forced_resync_status: None,
            injected_delta_pages: VecDeque::new(),
            injected_errors: VecDeque::new(),
            corrupt_next_download: false,
            request_count: 0,
            chunk_put_count: 0,
            delete_request_count: 0,
            put_request_paths: Vec::new(),
        }
    }

    fn alloc_item_id(&mut self) -> String {
        let id = format!("item-{:06}", self.next_id);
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
                    id: id.clone(),
                    path: prefix.clone(),
                    is_dir: true,
                    content: Vec::new(),
                    quickxorhash: None,
                    etag: format!("\"etag-{id}-v{seq}\""),
                    ctag: format!("\"ctag-{id}-v{seq}\""),
                    deleted: false,
                    last_changed_seq: seq,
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
        let seq = self.next_change_seq();

        if let Some(existing_id) = self.path_index.get(&folded).cloned() {
            if let Some(existing) = self.items_by_id.get_mut(&existing_id) {
                existing.path = clean;
                existing.is_dir = false;
                existing.content = bytes;
                existing.quickxorhash = Some(hash);
                existing.etag = format!("\"etag-{existing_id}-v{seq}\"");
                existing.ctag = format!("\"ctag-{existing_id}-v{seq}\"");
                existing.deleted = false;
                existing.last_changed_seq = seq;
                return Ok((200, existing.to_drive_item()));
            }
        }

        let id = self.alloc_item_id();
        let item = StoredItem {
            id: id.clone(),
            path: clean,
            is_dir: false,
            content: bytes,
            quickxorhash: Some(hash),
            etag: format!("\"etag-{id}-v{seq}\""),
            ctag: format!("\"ctag-{id}-v{seq}\""),
            deleted: false,
            last_changed_seq: seq,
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
            id: id.clone(),
            path: clean,
            is_dir: true,
            content: Vec::new(),
            quickxorhash: None,
            etag: format!("\"etag-{id}-v{seq}\""),
            ctag: format!("\"ctag-{id}-v{seq}\""),
            deleted: false,
            last_changed_seq: seq,
        };
        let drive_item = item.to_drive_item();
        self.path_index.insert(folded, id.clone());
        self.items_by_id.insert(id, item);
        Ok((201, drive_item))
    }

    fn handle_delta(&mut self, query: Option<&str>) -> Result<DeltaPage, (u16, String)> {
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
            return Ok(
                self.emit_delta_page(cursor.remaining_items.split_off(0), cursor.snapshot_seq)
            );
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
            // Collect all items modified strictly after `since_seq` (including tombstones).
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
            // Initial full enumeration: emit root + all active items sorted by path.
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

        Ok(self.emit_delta_page(items, snapshot_seq))
    }

    fn emit_delta_page(&mut self, mut all_items: Vec<DriveItem>, snapshot_seq: u64) -> DeltaPage {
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
                },
            );
            DeltaPage {
                odata_context: Some(format!("{}/$metadata#Collection(driveItem)", self.base_url)),
                odata_next_link: Some(format!(
                    "{}/me/drive/root/delta?cursor={cursor_id}",
                    self.base_url
                )),
                odata_delta_link: None,
                value: all_items,
            }
        } else {
            DeltaPage {
                odata_context: Some(format!("{}/$metadata#Collection(driveItem)", self.base_url)),
                odata_next_link: None,
                odata_delta_link: Some(format!(
                    "{}/me/drive/root/delta?token={snapshot_seq}",
                    self.base_url
                )),
                value: all_items,
            }
        }
    }

    fn create_upload_session(
        &mut self,
        rel_path: &str,
        if_match: Option<&str>,
    ) -> Result<UploadSession, (u16, String)> {
        let clean = normalize_rel_path(rel_path);
        if clean.is_empty() {
            return Err((400, "empty target path for upload session".to_string()));
        }
        self.check_if_match_for_path(&clean, if_match)?;

        let session_id = format!("sess-{:06}", self.next_session_id);
        self.next_session_id += 1;
        let upload_url = format!("{}/uploadSessions/{session_id}", self.base_url);
        let expiration = "2099-01-01T00:00:00Z".to_string();

        self.upload_sessions.insert(
            session_id.clone(),
            LiveUploadSession {
                session_id,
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

        let completed_data: Option<(String, Option<String>, Vec<u8>)>;
        let resp_val: (u16, serde_json::Value);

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
                sess.target_path.clone(),
                sess.expected_if_match.clone(),
                std::mem::take(&mut sess.buffer),
            ));
        }

        self.upload_sessions.remove(session_id);
        if let Some((target_path, if_match, bytes)) = completed_data {
            let (status, item) =
                self.put_file_internal(&target_path, bytes, if_match.as_deref())?;
            let val =
                serde_json::to_value(item).map_err(|e| (500, format!("json encode error: {e}")))?;
            resp_val = (status, val);
            Ok(resp_val)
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

        // Collect descendants if renaming/moving a folder.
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
                it.etag = format!("\"etag-{id}-v{seq}\"");
                it.last_changed_seq = seq;
            }
        }

        Ok(())
    }
}

/// Real stateful in-process HTTP/1.1 Microsoft Graph mock server listening on `127.0.0.1:<ephemeral>`.
///
/// Supports `/me/drive/root/delta` pagination & delta tokens, eTags & `412 Precondition Failed`,
/// `429 Too Many Requests` / `503 Service Unavailable` injection with `Retry-After`,
/// simple uploads, resumable 320 KiB chunked upload sessions, streaming downloads, `PATCH` rename/move,
/// and `DELETE` tombstones.
pub struct LiveMockGraphServer {
    addr: SocketAddr,
    base_url: String,
    state: Arc<Mutex<MockServerState>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LiveMockGraphServer {
    /// Starts a new stateful HTTP mock Microsoft Graph server on an ephemeral loopback port.
    pub fn start() -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}/v1.0");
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
                    let _ = handle_client_connection(stream, &st);
                }
            }
        });

        Ok(Self {
            addr,
            base_url,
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

    /// Configures how many items per `/me/drive/root/delta` page are emitted before paginating via `@odata.nextLink`.
    pub fn set_delta_page_size(&self, page_size: usize) {
        if let Ok(mut st) = self.state.lock() {
            st.delta_page_size = page_size.max(1);
        }
    }

    /// Enqueues synthetic HTTP error responses (e.g. `(429, Some("1".into()))`, `(503, None)`)
    /// returned on subsequent HTTP requests before normal handling resumes.
    pub fn inject_http_errors(&self, errors: Vec<(u16, Option<String>)>) {
        if let Ok(mut st) = self.state.lock() {
            for e in errors {
                st.injected_errors.push_back(e);
            }
        }
    }

    /// Arms a one-shot byte-flip corruption on the next `GET /me/drive/items/{id}/content` response
    /// to test client QuickXorHash verification & atomic temp-file rejection.
    pub fn corrupt_next_download(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.corrupt_next_download = true;
        }
    }

    /// Directly writes/updates a file in server state (useful for test setup or simulating out-of-band remote edits).
    pub fn put_file_direct(&self, rel_path: &str, content: Vec<u8>) -> Option<DriveItem> {
        self.state
            .lock()
            .ok()
            .and_then(|mut st| st.put_file_internal(rel_path, content, None).ok())
            .map(|(_, item)| item)
    }

    /// Directly deletes an active file or folder in server state (simulating out-of-band remote deletion).
    pub fn delete_file_direct(&self, rel_path: &str) -> bool {
        let folded = normalize_rel_path(rel_path).to_lowercase();
        let Ok(mut st) = self.state.lock() else {
            return false;
        };
        let Some(id) = st.path_index.get(&folded).cloned() else {
            return false;
        };
        st.delete_item(&id, None).is_ok()
    }

    /// Expires all previously issued `/delta?token=...` tokens so incremental syncs receive HTTP `410 Gone` (`resyncRequired`).
    pub fn expire_all_delta_tokens(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.min_valid_delta_seq = st.change_seq.saturating_add(1);
            st.delta_cursors.clear();
        }
    }

    /// Forces the very next `GET /me/drive/root/delta` response to return `status` with Graph `error.code == "resyncRequired"`.
    pub fn force_next_delta_resync_required(&self, status: u16) {
        if let Ok(mut st) = self.state.lock() {
            st.forced_resync_status = Some(status);
        }
    }

    /// Enqueues a raw `DeltaPage` to be returned verbatim on the next `GET /me/drive/root/delta` call
    /// (for adversarial security testing of malicious Graph payloads).
    pub fn inject_raw_delta_page(&self, page: DeltaPage) {
        if let Ok(mut st) = self.state.lock() {
            st.injected_delta_pages.push_back(page);
        }
    }

    /// Total HTTP `DELETE /me/drive/items/{id}` requests received by the server.
    #[must_use]
    pub fn delete_request_count(&self) -> u64 {
        self.state
            .lock()
            .map(|st| st.delete_request_count)
            .unwrap_or(0)
    }

    /// Recorded drive-relative paths uploaded via simple `PUT :/content` or chunked `createUploadSession`.
    #[must_use]
    pub fn put_request_paths(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|st| st.put_request_paths.clone())
            .unwrap_or_default()
    }

    /// Returns a deterministic map of all active (non-deleted) remote file paths -> raw bytes.
    #[must_use]
    pub fn active_files(&self) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        if let Ok(st) = self.state.lock() {
            for item in st.items_by_id.values() {
                if !item.deleted && !item.is_dir {
                    out.insert(item.path.clone(), item.content.clone());
                }
            }
        }
        out
    }

    /// Returns a deterministic list of all active directory paths on the server.
    #[must_use]
    pub fn active_dirs(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        if let Ok(st) = self.state.lock() {
            for item in st.items_by_id.values() {
                if !item.deleted && item.is_dir {
                    out.insert(item.path.clone());
                }
            }
        }
        out
    }

    /// Looks up an active item by drive-relative path.
    #[must_use]
    pub fn active_item_by_path(&self, path: &str) -> Option<DriveItem> {
        let clean = normalize_rel_path(path).to_lowercase();
        self.state.lock().ok().and_then(|st| {
            st.path_index
                .get(&clean)
                .and_then(|id| st.items_by_id.get(id))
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
}

impl Drop for LiveMockGraphServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        // Unblock `listener.incoming()` cleanly by opening a dummy connection.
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
                // Consume trailing CRLF after 0-length terminator.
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

fn dispatch_request(req: &HttpRequest, state: &Arc<Mutex<MockServerState>>) -> HttpResponse {
    let Ok(mut st) = state.lock() else {
        return HttpResponse::error(500, "mock server mutex poisoned");
    };
    st.request_count += 1;

    // Fault injection: 429 / 503 with optional Retry-After
    if let Some((status, retry_after)) = st.injected_errors.pop_front() {
        let mut resp = HttpResponse::error(status, format!("injected HTTP {status}"));
        if let Some(ra) = retry_after {
            resp.headers.push(("Retry-After".into(), ra));
        }
        return resp;
    }

    let (raw_path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.target.as_str(), None),
    };
    let path = raw_path.strip_prefix("/v1.0").unwrap_or(raw_path);
    let if_match = req.headers.get("if-match").map(String::as_str);

    // 1. Delta feed: GET /me/drive/root/delta
    if req.method == "GET" && path == "/me/drive/root/delta" {
        return match st.handle_delta(query) {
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

    // 2. Upload session endpoints: /uploadSessions/{id}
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

    // 3. Create root child folder: POST /me/drive/root/children
    if req.method == "POST" && path == "/me/drive/root/children" {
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
        return match st.create_folder_internal(name, conflict) {
            Ok((status, item)) => match serde_json::to_value(item) {
                Ok(v) => HttpResponse::json(status, &v),
                Err(e) => HttpResponse::error(500, e.to_string()),
            },
            Err((code, msg)) => HttpResponse::error(code, msg),
        };
    }

    // 4. Path-addressed operations: /me/drive/root:/{encoded_path}...
    if let Some(after_root) = path.strip_prefix("/me/drive/root:/") {
        if let Some(enc_rel) = after_root.strip_suffix(":/content") {
            let Ok(rel_path) = percent_decode(enc_rel) else {
                return HttpResponse::error(400, "invalid percent-encoding in path");
            };
            return match req.method.as_str() {
                "PUT" => {
                    st.put_request_paths.push(normalize_rel_path(&rel_path));
                    match st.put_file_internal(&rel_path, req.body.clone(), if_match) {
                        Ok((status, item)) => match serde_json::to_value(item) {
                            Ok(v) => HttpResponse::json(status, &v),
                            Err(e) => HttpResponse::error(500, e.to_string()),
                        },
                        Err((code, msg)) => HttpResponse::error(code, msg),
                    }
                }
                "GET" => {
                    let folded = normalize_rel_path(&rel_path).to_lowercase();
                    let Some(id) = st.path_index.get(&folded).cloned() else {
                        return HttpResponse::error(404, "item not found");
                    };
                    let Some(item) = st.items_by_id.get(&id).filter(|i| !i.deleted && !i.is_dir)
                    else {
                        return HttpResponse::error(404, "file not found");
                    };
                    let mut data = item.content.clone();
                    if st.corrupt_next_download {
                        st.corrupt_next_download = false;
                        if let Some(first) = data.first_mut() {
                            *first ^= 0xFF;
                        } else {
                            data.push(0xFF);
                        }
                    }
                    HttpResponse::bytes(200, "application/octet-stream", data)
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
            st.put_request_paths.push(normalize_rel_path(&rel_path));
            return match st.create_upload_session(&rel_path, if_match) {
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
            return match st.create_folder_internal(&full, conflict) {
                Ok((status, item)) => match serde_json::to_value(item) {
                    Ok(v) => HttpResponse::json(status, &v),
                    Err(e) => HttpResponse::error(500, e.to_string()),
                },
                Err((code, msg)) => HttpResponse::error(code, msg),
            };
        }

        // GET /me/drive/root:/{path}
        if req.method == "GET" {
            let Ok(rel_path) = percent_decode(after_root.trim_end_matches(':')) else {
                return HttpResponse::error(400, "invalid percent-encoding");
            };
            let folded = normalize_rel_path(&rel_path).to_lowercase();
            let Some(id) = st.path_index.get(&folded) else {
                return HttpResponse::error(404, format!("path '{rel_path}' not found"));
            };
            let Some(item) = st.items_by_id.get(id).filter(|i| !i.deleted) else {
                return HttpResponse::error(404, format!("path '{rel_path}' deleted"));
            };
            return match serde_json::to_value(item.to_drive_item()) {
                Ok(v) => HttpResponse::json(200, &v),
                Err(e) => HttpResponse::error(500, e.to_string()),
            };
        }
    }

    // 5. Item-id addressed operations: /me/drive/items/{id}...
    if let Some(after_items) = path.strip_prefix("/me/drive/items/") {
        if let Some(enc_id) = after_items.strip_suffix("/content") {
            if req.method != "GET" {
                return HttpResponse::error(405, "expected GET for /content");
            }
            let Ok(item_id) = percent_decode(enc_id) else {
                return HttpResponse::error(400, "invalid item_id encoding");
            };
            let Some(item) = st
                .items_by_id
                .get(&item_id)
                .filter(|i| !i.deleted && !i.is_dir)
            else {
                return HttpResponse::error(404, format!("file item '{item_id}' not found"));
            };
            let mut data = item.content.clone();
            if st.corrupt_next_download {
                st.corrupt_next_download = false;
                if let Some(first) = data.first_mut() {
                    *first ^= 0xFF;
                } else {
                    data.push(0xFF);
                }
            }
            return HttpResponse::bytes(200, "application/octet-stream", data);
        }

        let Ok(item_id) = percent_decode(after_items.trim_matches('/')) else {
            return HttpResponse::error(400, "invalid item_id encoding");
        };

        return match req.method.as_str() {
            "GET" => match st.items_by_id.get(&item_id).filter(|i| !i.deleted) {
                Some(item) => match serde_json::to_value(item.to_drive_item()) {
                    Ok(v) => HttpResponse::json(200, &v),
                    Err(e) => HttpResponse::error(500, e.to_string()),
                },
                None => HttpResponse::error(404, format!("item '{item_id}' not found")),
            },
            "PATCH" => {
                let Ok(body_json) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                    return HttpResponse::error(400, "invalid JSON body for PATCH");
                };
                match st.patch_item(&item_id, &body_json, if_match) {
                    Ok(item) => match serde_json::to_value(item) {
                        Ok(v) => HttpResponse::json(200, &v),
                        Err(e) => HttpResponse::error(500, e.to_string()),
                    },
                    Err((code, msg)) => HttpResponse::error(code, msg),
                }
            }
            "DELETE" => {
                st.delete_request_count += 1;
                match st.delete_item(&item_id, if_match) {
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

fn parse_content_range(header: &str) -> Result<(u64, u64, u64), (u16, String)> {
    // Expected format: "bytes <start>-<end>/<total>"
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

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        412 => "Precondition Failed",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn status_code_name(status: u16) -> &'static str {
    match status {
        400 => "invalidRequest",
        404 => "itemNotFound",
        409 => "nameAlreadyExists",
        410 => "resyncRequired",
        412 => "preconditionFailed",
        416 => "invalidRange",
        429 => "activityLimitReached",
        503 => "serviceNotAvailable",
        _ => "generalException",
    }
}
