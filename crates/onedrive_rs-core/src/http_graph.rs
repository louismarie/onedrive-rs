use crate::graph::{
    ByteRange, DeltaAccumulator, DeltaPage, DeltaPageStatus, DriveItem, UploadChunkResponse,
    UploadSession, DEFAULT_UPLOAD_CHUNK_SIZE, UPLOAD_CHUNK_ALIGNMENT,
};
use crate::quickxorhash::QuickXorHash;
use crate::security::preserve_permissions_before_rename;
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

/// Default Microsoft Graph v1.0 base URL.
pub const DEFAULT_GRAPH_BASE_URL: &str = "https://graph.microsoft.com/v1.0";

/// Microsoft Graph maximum payload size for simple single-PUT uploads (4 MiB).
pub const SIMPLE_UPLOAD_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Configuration for `HttpGraphClient`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpGraphConfig {
    /// Base URL for Microsoft Graph (e.g. `https://graph.microsoft.com/v1.0` or local mock server).
    pub graph_base_url: String,
    /// Optional OAuth2 Bearer access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Maximum retry attempts on HTTP `429 Too Many Requests` or `503 Service Unavailable`.
    pub max_retries: u32,
    /// Initial exponential backoff in milliseconds when `Retry-After` is absent.
    pub initial_backoff_ms: u64,
    /// Upper cap on exponential backoff in milliseconds.
    pub max_backoff_ms: u64,
    /// Optional cap on `Retry-After` sleep duration (useful in deterministic tests; `None` honors full header).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_cap_ms: Option<u64>,
    /// Per-request HTTP timeout in seconds.
    pub timeout_secs: u64,
    /// Threshold above which uploads switch from simple PUT to resumable upload sessions.
    pub simple_upload_max_bytes: u64,
    /// Chunk size for resumable upload sessions (must be a multiple of 320 KiB).
    pub upload_chunk_size: u64,
}

impl Default for HttpGraphConfig {
    fn default() -> Self {
        Self {
            graph_base_url: DEFAULT_GRAPH_BASE_URL.to_string(),
            access_token: None,
            max_retries: 5,
            initial_backoff_ms: 200,
            max_backoff_ms: 30_000,
            retry_after_cap_ms: None,
            timeout_secs: 60,
            simple_upload_max_bytes: SIMPLE_UPLOAD_MAX_BYTES,
            upload_chunk_size: DEFAULT_UPLOAD_CHUNK_SIZE,
        }
    }
}

impl HttpGraphConfig {
    /// Creates a config targeting a custom `graph_base_url` (e.g. local mock server or Graph proxy).
    #[must_use]
    pub fn with_base_url(graph_base_url: impl Into<String>) -> Self {
        Self {
            graph_base_url: graph_base_url.into(),
            ..Self::default()
        }
    }
}

/// Summary of a paginated `/me/drive/root/delta` sync traversal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeltaFetchSummary {
    pub pages_fetched: usize,
    pub items_seen: usize,
    pub tombstones_seen: usize,
    pub delta_link: String,
}

/// Summary returned by a verified atomic streaming download.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DownloadResult {
    pub bytes_written: u64,
    pub quickxorhash: String,
}

/// Retry observability counters tracked by `HttpGraphClient`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RetryStats {
    pub total_retries: u64,
    pub status_429_count: u64,
    pub status_503_count: u64,
}

/// Pure-Rust synchronous Microsoft Graph HTTP client built on `ureq` (zero `unsafe`).
#[derive(Debug)]
pub struct HttpGraphClient {
    config: HttpGraphConfig,
    agent: ureq::Agent,
    retries_total: AtomicU64,
    retries_429: AtomicU64,
    retries_503: AtomicU64,
}

impl HttpGraphClient {
    /// Constructs a new `HttpGraphClient` with validated chunk alignment.
    pub fn new(mut config: HttpGraphConfig) -> Result<Self, CoreError> {
        if config.upload_chunk_size == 0
            || !config
                .upload_chunk_size
                .is_multiple_of(UPLOAD_CHUNK_ALIGNMENT)
        {
            return Err(CoreError::UploadSession(format!(
                "upload_chunk_size ({}) must be a non-zero multiple of 320 KiB ({UPLOAD_CHUNK_ALIGNMENT})",
                config.upload_chunk_size
            )));
        }
        config.graph_base_url = config.graph_base_url.trim_end_matches('/').to_string();
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(config.timeout_secs.max(1)))
            .build();
        Ok(Self {
            config,
            agent,
            retries_total: AtomicU64::new(0),
            retries_429: AtomicU64::new(0),
            retries_503: AtomicU64::new(0),
        })
    }

    /// Returns the client's immutable configuration.
    #[must_use]
    pub fn config(&self) -> &HttpGraphConfig {
        &self.config
    }

    /// Returns cumulative retry counters observed by this client instance.
    #[must_use]
    pub fn retry_stats(&self) -> RetryStats {
        RetryStats {
            total_retries: self.retries_total.load(Ordering::Relaxed),
            status_429_count: self.retries_429.load(Ordering::Relaxed),
            status_503_count: self.retries_503.load(Ordering::Relaxed),
        }
    }

    /// Fetches a single Microsoft Graph `/me/drive/root/delta` page (initial, `nextLink`, or `deltaLink`).
    pub fn fetch_delta_page(&self, cursor_url: Option<&str>) -> Result<DeltaPage, CoreError> {
        let url = match cursor_url {
            Some(link) if link.starts_with("http://") || link.starts_with("https://") => {
                link.to_string()
            }
            Some(rel) => format!(
                "{}/{}",
                self.config.graph_base_url,
                rel.trim_start_matches('/')
            ),
            None => format!("{}/me/drive/root/delta", self.config.graph_base_url),
        };

        let resp = self.execute_with_retry("delta", || {
            let req = self.auth_request("GET", &url);
            req.call().map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        let page: DeltaPage = serde_json::from_str(&body)?;
        Ok(page)
    }

    /// Walks all pages of `/me/drive/root/delta` starting from `cursor_url`, updating `accumulator`
    /// and returning the final `@odata.deltaLink`.
    pub fn fetch_delta_into(
        &self,
        accumulator: &mut DeltaAccumulator,
        cursor_url: Option<&str>,
    ) -> Result<DeltaFetchSummary, CoreError> {
        let mut next_url: Option<String> = cursor_url.map(String::from);
        let mut pages_fetched = 0usize;
        let mut items_seen = 0usize;
        let mut tombstones_seen = 0usize;

        loop {
            let page = self.fetch_delta_page(next_url.as_deref())?;
            pages_fetched += 1;
            for item in &page.value {
                if !item.is_root() {
                    if item.is_deleted() {
                        tombstones_seen += 1;
                    } else {
                        items_seen += 1;
                    }
                }
            }
            match accumulator.apply_page(page)? {
                DeltaPageStatus::MorePages { next_link } => {
                    next_url = Some(next_link);
                }
                DeltaPageStatus::Complete { delta_link } => {
                    return Ok(DeltaFetchSummary {
                        pages_fetched,
                        items_seen,
                        tombstones_seen,
                        delta_link,
                    });
                }
            }
        }
    }

    /// Fetches a complete delta feed into a fresh `DeltaAccumulator`.
    pub fn fetch_all_delta(
        &self,
        cursor_url: Option<&str>,
    ) -> Result<(DeltaAccumulator, DeltaFetchSummary), CoreError> {
        let mut acc = DeltaAccumulator::new();
        let summary = self.fetch_delta_into(&mut acc, cursor_url)?;
        Ok((acc, summary))
    }

    /// Looks up a remote `DriveItem` by drive-relative path.
    pub fn get_item_by_path(&self, rel_path: &str) -> Result<DriveItem, CoreError> {
        let encoded = encode_graph_path_segments(rel_path);
        let url = format!("{}/me/drive/root:/{encoded}", self.config.graph_base_url);
        let resp = self.execute_with_retry(rel_path, || {
            self.auth_request("GET", &url).call().map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Creates a remote folder at `rel_path` (creating any missing parent folders first).
    pub fn create_folder(&self, rel_path: &str) -> Result<DriveItem, CoreError> {
        let clean = rel_path.trim_matches('/');
        if clean.is_empty() {
            return Err(CoreError::InvalidPath {
                path: rel_path.to_string(),
                reason: "cannot create folder with empty relative path".into(),
            });
        }
        let (parent, name) = match clean.rsplit_once('/') {
            Some((p, n)) => (Some(p), n),
            None => (None, clean),
        };
        let url = match parent {
            Some(p) => format!(
                "{}/me/drive/root:/{}:/children",
                self.config.graph_base_url,
                encode_graph_path_segments(p)
            ),
            None => format!("{}/me/drive/root/children", self.config.graph_base_url),
        };
        let payload = serde_json::json!({
            "name": name,
            "folder": {},
            "@microsoft.graph.conflictBehavior": "fail"
        });
        let payload_bytes = serde_json::to_vec(&payload)?;

        match self.execute_with_retry(clean, || {
            self.auth_request("POST", &url)
                .set("Content-Type", "application/json")
                .send_bytes(&payload_bytes)
                .map_err(Box::new)
        }) {
            Ok(resp) => {
                let body = resp.into_string()?;
                Ok(serde_json::from_str(&body)?)
            }
            Err(CoreError::GraphApi { status: 409, .. }) => {
                // Idempotent folder creation: fetch existing folder on 409 Conflict.
                self.get_item_by_path(clean)
            }
            Err(e) => Err(e),
        }
    }

    /// Simple upload (`PUT /me/drive/root:/{path}:/content`) for files <= `simple_upload_max_bytes`,
    /// supporting optimistic concurrency via `If-Match` eTag.
    pub fn simple_upload_bytes(
        &self,
        rel_path: &str,
        bytes: &[u8],
        if_match_etag: Option<&str>,
    ) -> Result<DriveItem, CoreError> {
        if bytes.len() as u64 > self.config.simple_upload_max_bytes {
            return Err(CoreError::UploadSession(format!(
                "file '{rel_path}' ({} bytes) exceeds simple upload threshold ({} bytes); use create_upload_session",
                bytes.len(),
                self.config.simple_upload_max_bytes
            )));
        }
        let encoded = encode_graph_path_segments(rel_path);
        let url = format!(
            "{}/me/drive/root:/{encoded}:/content",
            self.config.graph_base_url
        );

        let resp = self.execute_with_retry(rel_path, || {
            let mut req = self
                .auth_request("PUT", &url)
                .set("Content-Type", "application/octet-stream");
            if let Some(etag) = if_match_etag {
                req = req.set("If-Match", etag);
            }
            req.send_bytes(bytes).map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Creates a Microsoft Graph resumable upload session (`POST /me/drive/root:/{path}:/createUploadSession`).
    pub fn create_upload_session(
        &self,
        rel_path: &str,
        if_match_etag: Option<&str>,
    ) -> Result<UploadSession, CoreError> {
        let encoded = encode_graph_path_segments(rel_path);
        let url = format!(
            "{}/me/drive/root:/{encoded}:/createUploadSession",
            self.config.graph_base_url
        );
        let payload = serde_json::json!({
            "item": {
                "@microsoft.graph.conflictBehavior": "replace"
            }
        });
        let payload_bytes = serde_json::to_vec(&payload)?;

        let resp = self.execute_with_retry(rel_path, || {
            let mut req = self
                .auth_request("POST", &url)
                .set("Content-Type", "application/json");
            if let Some(etag) = if_match_etag {
                req = req.set("If-Match", etag);
            }
            req.send_bytes(&payload_bytes).map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Uploads a single 320 KiB-aligned fragment (`PUT uploadUrl` with `Content-Range`).
    pub fn upload_chunk(
        &self,
        upload_url: &str,
        range: ByteRange,
        total_size: u64,
        chunk_bytes: &[u8],
    ) -> Result<UploadChunkResponse, CoreError> {
        if chunk_bytes.len() as u64 != range.len() {
            return Err(CoreError::InvalidRange(format!(
                "chunk byte length ({}) does not match range {:?} ({} bytes)",
                chunk_bytes.len(),
                range,
                range.len()
            )));
        }
        let is_final = range.end_inclusive.saturating_add(1) == total_size;
        if !is_final && !range.len().is_multiple_of(UPLOAD_CHUNK_ALIGNMENT) {
            return Err(CoreError::UploadSession(format!(
                "non-final chunk length {} is not a multiple of 320 KiB ({UPLOAD_CHUNK_ALIGNMENT})",
                range.len()
            )));
        }

        let content_range = range.content_range_header(total_size);
        let resp = self.execute_with_retry(upload_url, || {
            // Upload session URLs are pre-authenticated in Microsoft Graph (no Authorization header).
            self.agent
                .request("PUT", upload_url)
                .set("Content-Type", "application/octet-stream")
                .set("Content-Range", &content_range)
                .send_bytes(chunk_bytes)
                .map_err(Box::new)
        })?;

        let status = resp.status();
        let body = resp.into_string()?;
        if status == 202 {
            let session: UploadSession = serde_json::from_str(&body)?;
            Ok(UploadChunkResponse::Accepted {
                next_expected_ranges: session.next_expected_ranges,
            })
        } else if status == 200 || status == 201 {
            let item: DriveItem = serde_json::from_str(&body)?;
            Ok(UploadChunkResponse::Completed {
                item: Box::new(item),
            })
        } else {
            Err(CoreError::GraphApi {
                status,
                message: body,
            })
        }
    }

    /// Queries an active upload session (`GET uploadUrl`) to obtain `nextExpectedRanges` for crash resume.
    pub fn get_upload_session_status(&self, upload_url: &str) -> Result<UploadSession, CoreError> {
        let resp = self.execute_with_retry(upload_url, || {
            self.agent
                .request("GET", upload_url)
                .call()
                .map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Cancels an active upload session (`DELETE uploadUrl`).
    pub fn cancel_upload_session(&self, upload_url: &str) -> Result<(), CoreError> {
        let _ = self.execute_with_retry(upload_url, || {
            self.agent
                .request("DELETE", upload_url)
                .call()
                .map_err(Box::new)
        })?;
        Ok(())
    }

    /// Streams `GET /me/drive/items/{id}/content` directly to a sibling temp file,
    /// verifies `QuickXorHash` on the fly, fsyncs, and atomically renames to `dest_path`.
    pub fn download_item_to_file(
        &self,
        item_id: &str,
        dest_path: &Path,
        expected_quickxorhash: Option<&str>,
    ) -> Result<DownloadResult, CoreError> {
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let encoded_id = percent_encode_segment(item_id);
        let url = format!(
            "{}/me/drive/items/{encoded_id}/content",
            self.config.graph_base_url
        );
        let path_label = dest_path.display().to_string();

        let resp = self.execute_with_retry(&path_label, || {
            self.auth_request("GET", &url).call().map_err(Box::new)
        })?;
        let mut reader = resp.into_reader();

        let file_name = dest_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "download".to_string());
        let tmp_path = dest_path.with_file_name(format!(".onedrive-rs-tmp-{file_name}"));

        let write_result: Result<DownloadResult, CoreError> = (|| {
            let mut file = File::create(&tmp_path)?;
            let mut hasher = QuickXorHash::new();
            let mut buf = vec![0u8; 64 * 1024];
            let mut total_written = 0u64;

            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let slice = buf.get(..n).ok_or_else(|| {
                    CoreError::Io(std::io::Error::other("read length exceeded buffer"))
                })?;
                hasher.update(slice);
                file.write_all(slice)?;
                total_written = total_written.saturating_add(n as u64);
            }
            file.sync_all()?;

            let actual_hash = hasher.finalize_base64();
            if let Some(expected) = expected_quickxorhash {
                if !expected.is_empty() && expected != actual_hash {
                    return Err(CoreError::HashMismatch {
                        path: path_label.clone(),
                        expected: expected.to_string(),
                        actual: actual_hash,
                    });
                }
            }

            Ok(DownloadResult {
                bytes_written: total_written,
                quickxorhash: actual_hash,
            })
        })();

        match write_result {
            Ok(result) => {
                preserve_permissions_before_rename(dest_path, &tmp_path, false)?;
                fs::rename(&tmp_path, dest_path)?;
                Ok(result)
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                Err(err)
            }
        }
    }

    /// Streams `GET /me/drive/items/{id}/content` into memory with optional QuickXorHash check.
    pub fn download_item_bytes(
        &self,
        item_id: &str,
        expected_quickxorhash: Option<&str>,
    ) -> Result<Vec<u8>, CoreError> {
        let encoded_id = percent_encode_segment(item_id);
        let url = format!(
            "{}/me/drive/items/{encoded_id}/content",
            self.config.graph_base_url
        );
        let resp = self.execute_with_retry(item_id, || {
            self.auth_request("GET", &url).call().map_err(Box::new)
        })?;
        let mut reader = resp.into_reader();
        let mut out = Vec::new();
        let mut hasher = QuickXorHash::new();
        let mut buf = vec![0u8; 64 * 1024];

        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let slice = buf
                .get(..n)
                .ok_or_else(|| CoreError::Io(std::io::Error::other("read length exceeded")))?;
            hasher.update(slice);
            out.extend_from_slice(slice);
        }

        if let Some(expected) = expected_quickxorhash {
            let actual = hasher.finalize_base64();
            if !expected.is_empty() && expected != actual {
                return Err(CoreError::HashMismatch {
                    path: item_id.to_string(),
                    expected: expected.to_string(),
                    actual,
                });
            }
        }

        Ok(out)
    }

    /// Renames and/or moves a remote item (`PATCH /me/drive/items/{id}`).
    pub fn rename_or_move_item(
        &self,
        item_id: &str,
        new_name: Option<&str>,
        new_parent_id: Option<&str>,
        new_parent_rel_path: Option<&str>,
        if_match_etag: Option<&str>,
    ) -> Result<DriveItem, CoreError> {
        let encoded_id = percent_encode_segment(item_id);
        let url = format!("{}/me/drive/items/{encoded_id}", self.config.graph_base_url);

        let mut body_map = serde_json::Map::new();
        if let Some(name) = new_name {
            body_map.insert("name".into(), serde_json::Value::String(name.to_string()));
        }
        if new_parent_id.is_some() || new_parent_rel_path.is_some() {
            let mut parent_map = serde_json::Map::new();
            if let Some(pid) = new_parent_id {
                parent_map.insert("id".into(), serde_json::Value::String(pid.to_string()));
            }
            if let Some(ppath) = new_parent_rel_path {
                let clean = ppath.trim_matches('/');
                let full = if clean.is_empty() {
                    "/drive/root:".to_string()
                } else {
                    format!("/drive/root:/{clean}")
                };
                parent_map.insert("path".into(), serde_json::Value::String(full));
            }
            body_map.insert(
                "parentReference".into(),
                serde_json::Value::Object(parent_map),
            );
        }
        let payload_bytes = serde_json::to_vec(&serde_json::Value::Object(body_map))?;

        let resp = self.execute_with_retry(item_id, || {
            let mut req = self
                .auth_request("PATCH", &url)
                .set("Content-Type", "application/json");
            if let Some(etag) = if_match_etag {
                req = req.set("If-Match", etag);
            }
            req.send_bytes(&payload_bytes).map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Deletes a remote item (`DELETE /me/drive/items/{id}`).
    pub fn delete_item(&self, item_id: &str, if_match_etag: Option<&str>) -> Result<(), CoreError> {
        let encoded_id = percent_encode_segment(item_id);
        let url = format!("{}/me/drive/items/{encoded_id}", self.config.graph_base_url);

        match self.execute_with_retry(item_id, || {
            let mut req = self.auth_request("DELETE", &url);
            if let Some(etag) = if_match_etag {
                req = req.set("If-Match", etag);
            }
            req.call().map_err(Box::new)
        }) {
            Ok(_) => Ok(()),
            Err(CoreError::GraphApi { status: 404, .. }) => Ok(()), // Already deleted remotely
            Err(e) => Err(e),
        }
    }

    fn auth_request(&self, method: &str, url: &str) -> ureq::Request {
        let mut req = self.agent.request(method, url);
        if let Some(tok) = &self.config.access_token {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
        req
    }

    fn execute_with_retry<F>(
        &self,
        resource_label: &str,
        mut make_call: F,
    ) -> Result<ureq::Response, CoreError>
    where
        F: FnMut() -> Result<ureq::Response, Box<ureq::Error>>,
    {
        let mut attempt: u32 = 0;
        loop {
            match make_call() {
                Ok(resp) => return Ok(resp),
                Err(boxed_err) => match *boxed_err {
                    ureq::Error::Status(status, resp) => {
                        if status == 429 || status == 503 {
                            if status == 429 {
                                self.retries_429.fetch_add(1, Ordering::Relaxed);
                            } else {
                                self.retries_503.fetch_add(1, Ordering::Relaxed);
                            }
                            if attempt >= self.config.max_retries {
                                return Err(CoreError::RateLimited {
                                    status,
                                    attempts: attempt + 1,
                                });
                            }
                            let retry_after = resp.header("Retry-After");
                            let delay = compute_retry_delay(
                                retry_after,
                                attempt,
                                self.config.initial_backoff_ms,
                                self.config.max_backoff_ms,
                                self.config.retry_after_cap_ms,
                            );
                            self.retries_total.fetch_add(1, Ordering::Relaxed);
                            if !delay.is_zero() {
                                thread::sleep(delay);
                            }
                            attempt = attempt.saturating_add(1);
                            continue;
                        }

                        let message = resp.into_string().unwrap_or_default();
                        if status == 410 || is_graph_resync_required(&message) {
                            return Err(CoreError::ResyncRequired { status, message });
                        }
                        if status == 412 {
                            return Err(CoreError::PreconditionFailed {
                                path: resource_label.to_string(),
                                message,
                            });
                        }
                        return Err(CoreError::GraphApi { status, message });
                    }
                    ureq::Error::Transport(transport) => {
                        return Err(CoreError::HttpTransport(transport.to_string()));
                    }
                },
            }
        }
    }
}

/// Computes the deterministic retry delay for HTTP `429` / `503` responses, honoring `Retry-After`
/// (integer seconds) when present and falling back to capped exponential backoff otherwise.
#[must_use]
pub fn compute_retry_delay(
    retry_after_header: Option<&str>,
    attempt: u32,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
    retry_after_cap_ms: Option<u64>,
) -> Duration {
    let base_ms = if let Some(raw) = retry_after_header {
        if let Ok(secs) = raw.trim().parse::<u64>() {
            secs.saturating_mul(1_000)
        } else {
            exponential_backoff_ms(attempt, initial_backoff_ms, max_backoff_ms)
        }
    } else {
        exponential_backoff_ms(attempt, initial_backoff_ms, max_backoff_ms)
    };

    let final_ms = match retry_after_cap_ms {
        Some(cap) => base_ms.min(cap),
        None => base_ms,
    };
    Duration::from_millis(final_ms)
}

fn exponential_backoff_ms(attempt: u32, initial_ms: u64, max_ms: u64) -> u64 {
    let shift = attempt.min(20);
    let factor = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
    initial_ms.saturating_mul(factor).min(max_ms)
}

/// Percent-encodes each path segment for Microsoft Graph path addressing (`/me/drive/root:/{path}:/...`),
/// preserving `/` separators and RFC 3986 unreserved characters.
#[must_use]
pub fn encode_graph_path_segments(rel_path: &str) -> String {
    rel_path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

/// Percent-encodes a single URL path segment according to RFC 3986 unreserved characters.
#[must_use]
pub fn percent_encode_segment(segment: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(segment.len());
    for &b in segment.as_bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from((b >> 4) & 0x0F);
            let lo = usize::from(b & 0x0F);
            if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
                out.push(char::from(h));
                out.push(char::from(l));
            }
        }
    }
    out
}

/// Decodes a percent-encoded UTF-8 URL path segment or path.
pub fn percent_decode(input: &str) -> Result<String, CoreError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if b == b'%' {
            let hi = bytes.get(i + 1).copied().and_then(hex_nibble);
            let lo = bytes.get(i + 2).copied().and_then(hex_nibble);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push((h << 4) | l);
                    i += 3;
                }
                _ => {
                    return Err(CoreError::InvalidPath {
                        path: input.to_string(),
                        reason: "malformed percent-encoding".into(),
                    });
                }
            }
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| CoreError::InvalidPath {
        path: input.to_string(),
        reason: format!("invalid UTF-8 after percent-decoding: {e}"),
    })
}

fn is_graph_resync_required(body: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return false;
    };
    val.get("error")
        .and_then(|e| e.get("code"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|code| code.eq_ignore_ascii_case("resyncRequired"))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
