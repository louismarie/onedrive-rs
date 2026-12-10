use crate::auth::{
    redact_secrets, OAuth2RefreshConfig, OAuth2Token, TokenManager, TokenManagerStats,
    REDACTED_MARKER,
};
use crate::db::DEFAULT_DRIVE_ID;
use crate::graph::{
    ByteRange, DeltaAccumulator, DeltaPage, DeltaPageStatus, DriveItem, DriveItemVersion,
    RetentionLabelFacet, SharedDriveItem, SharedWithMeItem, TrashItem, UploadChunkResponse,
    UploadSession, DEFAULT_UPLOAD_CHUNK_SIZE, UPLOAD_CHUNK_ALIGNMENT,
};
use crate::quickxorhash::{quickxorhash_file, QuickXorHash};
use crate::security::preserve_permissions_before_rename;
use crate::transfer::{
    BandwidthSchedule, EffectiveBandwidthLimit, RateLimiter, RateLimiterStats, Weekday,
    DEFAULT_MAX_CONCURRENT_TRANSFERS,
};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Default Microsoft Graph v1.0 base URL.
pub const DEFAULT_GRAPH_BASE_URL: &str = "https://graph.microsoft.com/v1.0";

/// Microsoft Graph maximum payload size for simple single-PUT uploads (4 MiB).
pub const SIMPLE_UPLOAD_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Target OneDrive or SharePoint document library addressed by `HttpGraphClient`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DriveTarget {
    /// Personal OneDrive (`/me/drive/...`).
    #[default]
    Me,
    /// Explicit drive ID (`/drives/{drive_id}/...`) — works for both personal and SharePoint drives.
    Drive { drive_id: String },
    /// SharePoint site document library (`/sites/{site_id}/drives/{drive_id}/...`).
    SharePointDrive { site_id: String, drive_id: String },
}

impl DriveTarget {
    /// Returns the Graph URL path prefix for this drive (without leading `graph_base_url`).
    #[must_use]
    pub fn graph_prefix(&self) -> String {
        match self {
            Self::Me => "/me/drive".to_string(),
            Self::Drive { drive_id } => format!("/drives/{}", percent_encode_segment(drive_id)),
            Self::SharePointDrive { site_id, drive_id } => format!(
                "/sites/{}/drives/{}",
                percent_encode_segment(site_id),
                percent_encode_segment(drive_id)
            ),
        }
    }

    /// Returns the canonical SQLite `drive_id` namespace key isolating this drive's local state.
    #[must_use]
    pub fn db_drive_id(&self) -> String {
        match self {
            Self::Me => DEFAULT_DRIVE_ID.to_string(),
            Self::Drive { drive_id } => drive_id.clone(),
            Self::SharePointDrive { site_id, drive_id } => {
                format!("site:{site_id}:drive:{drive_id}")
            }
        }
    }

    /// Returns the SharePoint `site_id` if this target is a SharePoint site document library.
    #[must_use]
    pub fn site_id(&self) -> Option<&str> {
        match self {
            Self::SharePointDrive { site_id, .. } => Some(site_id.as_str()),
            Self::Me | Self::Drive { .. } => None,
        }
    }
}

/// Metadata for a Microsoft Graph `drive` returned by `GET /sites/{site-id}/drives`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveMetadata {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "driveType", default, skip_serializing_if = "Option::is_none")]
    pub drive_type: Option<String>,
    #[serde(rename = "webUrl", default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
}

#[derive(Deserialize)]
struct DriveListResponse {
    #[serde(default)]
    value: Vec<DriveMetadata>,
}

#[derive(Deserialize)]
struct SharedWithMeResponse {
    #[serde(default)]
    value: Vec<SharedDriveItem>,
}

#[derive(Deserialize)]
struct ChildrenListResponse {
    #[serde(default)]
    value: Vec<DriveItem>,
}

#[derive(Deserialize)]
struct TrashListResponse {
    #[serde(default)]
    value: Vec<TrashItem>,
}

#[derive(Deserialize)]
struct VersionsListResponse {
    #[serde(default)]
    value: Vec<DriveItemVersion>,
}

fn default_max_concurrent_transfers() -> usize {
    DEFAULT_MAX_CONCURRENT_TRANSFERS
}

/// Configuration for `HttpGraphClient` (custom `Debug` strictly redacts tokens & secrets).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpGraphConfig {
    /// Base URL for Microsoft Graph (e.g. `https://graph.microsoft.com/v1.0` or local mock server).
    pub graph_base_url: String,
    /// Target drive (personal `/me/drive`, `/drives/{id}`, or SharePoint `/sites/{site}/drives/{id}`).
    #[serde(default)]
    pub drive_target: DriveTarget,
    /// Optional OAuth2 Bearer access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Optional OAuth2 refresh token paired with `oauth2_refresh`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Optional OAuth2 single-flight refresh configuration triggered automatically on HTTP 401.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth2_refresh: Option<OAuth2RefreshConfig>,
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
    /// Optional upload bandwidth cap in bytes/sec (token-bucket rate limiter).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_upload_bps: Option<u64>,
    /// Optional download bandwidth cap in bytes/sec (token-bucket rate limiter).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_download_bps: Option<u64>,
    /// Optional deterministic time-of-day / day-of-week bandwidth quiet-hours schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_schedule: Option<BandwidthSchedule>,
    /// Bounded concurrent transfer worker pool size for multi-file sync.
    #[serde(default = "default_max_concurrent_transfers")]
    pub max_concurrent_transfers: usize,
    /// Optional authenticated user ID / email sent on SharePoint governance requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user_id: Option<String>,
}

impl fmt::Debug for HttpGraphConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpGraphConfig")
            .field("graph_base_url", &self.graph_base_url)
            .field("drive_target", &self.drive_target)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| REDACTED_MARKER),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| REDACTED_MARKER),
            )
            .field("oauth2_refresh", &self.oauth2_refresh)
            .field("max_retries", &self.max_retries)
            .field("initial_backoff_ms", &self.initial_backoff_ms)
            .field("max_backoff_ms", &self.max_backoff_ms)
            .field("retry_after_cap_ms", &self.retry_after_cap_ms)
            .field("timeout_secs", &self.timeout_secs)
            .field("simple_upload_max_bytes", &self.simple_upload_max_bytes)
            .field("upload_chunk_size", &self.upload_chunk_size)
            .field("max_upload_bps", &self.max_upload_bps)
            .field("max_download_bps", &self.max_download_bps)
            .field("bandwidth_schedule", &self.bandwidth_schedule)
            .field("max_concurrent_transfers", &self.max_concurrent_transfers)
            .field("current_user_id", &self.current_user_id)
            .finish()
    }
}

impl Default for HttpGraphConfig {
    fn default() -> Self {
        Self {
            graph_base_url: DEFAULT_GRAPH_BASE_URL.to_string(),
            drive_target: DriveTarget::Me,
            access_token: None,
            refresh_token: None,
            oauth2_refresh: None,
            max_retries: 5,
            initial_backoff_ms: 200,
            max_backoff_ms: 30_000,
            retry_after_cap_ms: None,
            timeout_secs: 60,
            simple_upload_max_bytes: SIMPLE_UPLOAD_MAX_BYTES,
            upload_chunk_size: DEFAULT_UPLOAD_CHUNK_SIZE,
            max_upload_bps: None,
            max_download_bps: None,
            bandwidth_schedule: None,
            max_concurrent_transfers: DEFAULT_MAX_CONCURRENT_TRANSFERS,
            current_user_id: None,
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

/// Summary of a paginated `/delta` sync traversal.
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

/// Extended summary returned by a resumable HTTP `Range` download with `If-Match` eTag validation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumableDownloadResult {
    pub bytes_written: u64,
    pub quickxorhash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    pub resumed_from_offset: u64,
    pub restarted_due_to_etag_change: bool,
}

/// Retry observability counters tracked by `HttpGraphClient`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RetryStats {
    pub total_retries: u64,
    pub status_429_count: u64,
    pub status_503_count: u64,
    pub status_401_refreshes: u64,
}

/// Combined upload & download token-bucket rate limiter statistics.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BandwidthStats {
    pub upload: RateLimiterStats,
    pub download: RateLimiterStats,
}

/// Computes the deterministic sibling `.part` path for a resumable download target.
#[must_use]
pub fn download_part_path(dest_path: &Path) -> PathBuf {
    let file_name = dest_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "download".to_string());
    dest_path.with_file_name(format!(".onedrive-rs-dl-{file_name}.part"))
}

/// Pure-Rust synchronous Microsoft Graph HTTP client built on `ureq` (zero `unsafe`).
///
/// Thread-safe (`Send + Sync`) with single-flight OAuth2 `401` token refresh, deterministic
/// token-bucket bandwidth shaping, multi-drive / SharePoint addressing, and HTTP `Range` resume.
pub struct HttpGraphClient {
    config: HttpGraphConfig,
    agent: ureq::Agent,
    token_manager: Arc<TokenManager>,
    upload_limiter: Option<Arc<RateLimiter>>,
    download_limiter: Option<Arc<RateLimiter>>,
    retries_total: AtomicU64,
    retries_429: AtomicU64,
    retries_503: AtomicU64,
    retries_401: AtomicU64,
}

impl fmt::Debug for HttpGraphClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpGraphClient")
            .field("config", &self.config)
            .field("token_manager", &self.token_manager)
            .field("retry_stats", &self.retry_stats())
            .finish()
    }
}

impl HttpGraphClient {
    /// Constructs a new `HttpGraphClient` with validated chunk alignment.
    pub fn new(config: HttpGraphConfig) -> Result<Self, CoreError> {
        let initial_token = config
            .access_token
            .as_ref()
            .map(|at| OAuth2Token::new(at.clone(), config.refresh_token.clone()));
        let token_manager = Arc::new(TokenManager::new(
            initial_token,
            config.oauth2_refresh.clone(),
        ));
        let (init_up, init_down) = if let Some(ref sched) = config.bandwidth_schedule {
            sched.validate()?;
            let eff = sched.resolve_now_utc();
            (
                Some(eff.upload_bps.unwrap_or(0)),
                Some(eff.download_bps.unwrap_or(0)),
            )
        } else {
            (
                config.max_upload_bps.filter(|&bps| bps > 0),
                config.max_download_bps.filter(|&bps| bps > 0),
            )
        };
        let upload_limiter = init_up.map(|bps| Arc::new(RateLimiter::new(bps, None)));
        let download_limiter = init_down.map(|bps| Arc::new(RateLimiter::new(bps, None)));
        Self::with_shared_state(config, token_manager, upload_limiter, download_limiter)
    }

    /// Constructs an `HttpGraphClient` sharing a `TokenManager` and optional bandwidth limiters
    /// (ideal for `MultiDriveManager` sharing credentials & bandwidth caps across drives).
    pub fn with_shared_state(
        mut config: HttpGraphConfig,
        token_manager: Arc<TokenManager>,
        upload_limiter: Option<Arc<RateLimiter>>,
        download_limiter: Option<Arc<RateLimiter>>,
    ) -> Result<Self, CoreError> {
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
            token_manager,
            upload_limiter,
            download_limiter,
            retries_total: AtomicU64::new(0),
            retries_429: AtomicU64::new(0),
            retries_503: AtomicU64::new(0),
            retries_401: AtomicU64::new(0),
        })
    }

    /// Returns the client's immutable configuration.
    #[must_use]
    pub fn config(&self) -> &HttpGraphConfig {
        &self.config
    }

    /// Returns the shared OAuth2 `TokenManager`.
    #[must_use]
    pub fn token_manager(&self) -> &Arc<TokenManager> {
        &self.token_manager
    }

    /// Returns the OAuth2 lifecycle statistics (zero secrets).
    #[must_use]
    pub fn token_stats(&self) -> TokenManagerStats {
        self.token_manager.stats()
    }

    /// Returns cumulative retry counters observed by this client instance.
    #[must_use]
    pub fn retry_stats(&self) -> RetryStats {
        RetryStats {
            total_retries: self.retries_total.load(Ordering::Relaxed),
            status_429_count: self.retries_429.load(Ordering::Relaxed),
            status_503_count: self.retries_503.load(Ordering::Relaxed),
            status_401_refreshes: self.retries_401.load(Ordering::Relaxed),
        }
    }

    /// Returns cumulative upload and download bandwidth rate-limiter metrics.
    #[must_use]
    pub fn bandwidth_stats(&self) -> BandwidthStats {
        BandwidthStats {
            upload: self
                .upload_limiter
                .as_ref()
                .map(|l| l.stats())
                .unwrap_or_default(),
            download: self
                .download_limiter
                .as_ref()
                .map(|l| l.stats())
                .unwrap_or_default(),
        }
    }

    /// Evaluates the configured `bandwidth_schedule` at `(day, minute_of_day)` and dynamically
    /// updates the live upload/download `RateLimiter` token buckets.
    ///
    /// Returns `None` if no `bandwidth_schedule` is configured on this client.
    #[must_use]
    pub fn apply_bandwidth_schedule_at(
        &self,
        day: Weekday,
        minute_of_day: u16,
    ) -> Option<EffectiveBandwidthLimit> {
        let sched = self.config.bandwidth_schedule.as_ref()?;
        let eff = sched.resolve_at(day, minute_of_day);
        if let Some(ref up) = self.upload_limiter {
            up.set_rate_bytes_per_sec(eff.upload_bps.unwrap_or(0));
        }
        if let Some(ref down) = self.download_limiter {
            down.set_rate_bytes_per_sec(eff.download_bps.unwrap_or(0));
        }
        Some(eff)
    }

    /// Evaluates the configured `bandwidth_schedule` at the current UTC wall-clock time and updates
    /// live rate limiters accordingly.
    #[must_use]
    pub fn apply_bandwidth_schedule_now(&self) -> Option<EffectiveBandwidthLimit> {
        let sched = self.config.bandwidth_schedule.as_ref()?;
        let eff = sched.resolve_now_utc();
        if let Some(ref up) = self.upload_limiter {
            up.set_rate_bytes_per_sec(eff.upload_bps.unwrap_or(0));
        }
        if let Some(ref down) = self.download_limiter {
            down.set_rate_bytes_per_sec(eff.download_bps.unwrap_or(0));
        }
        Some(eff)
    }

    /// Dynamically applies upload/download rate caps (`None` or `Some(0)` = unlimited),
    /// creating or updating the underlying `RateLimiter` buckets cleanly.
    pub fn set_live_bandwidth_limits(
        &mut self,
        upload_bps: Option<u64>,
        download_bps: Option<u64>,
    ) {
        let up = upload_bps.unwrap_or(0);
        let down = download_bps.unwrap_or(0);
        if let Some(ref limiter) = self.upload_limiter {
            limiter.set_rate_bytes_per_sec(up);
        } else if up > 0 {
            self.upload_limiter = Some(Arc::new(RateLimiter::new(up, None)));
        }
        if let Some(ref limiter) = self.download_limiter {
            limiter.set_rate_bytes_per_sec(down);
        } else if down > 0 {
            self.download_limiter = Some(Arc::new(RateLimiter::new(down, None)));
        }
    }

    fn drive_base_url(&self) -> String {
        format!(
            "{}{}",
            self.config.graph_base_url,
            self.config.drive_target.graph_prefix()
        )
    }

    fn pace_upload(&self, bytes: u64) {
        if let Some(ref limiter) = self.upload_limiter {
            let _ = limiter.acquire(bytes);
        }
    }

    fn pace_download(&self, bytes: u64) {
        if let Some(ref limiter) = self.download_limiter {
            let _ = limiter.acquire(bytes);
        }
    }

    /// Clones this client targeting a different `DriveTarget` (e.g. a remote owner's drive from
    /// `/me/drive/sharedWithMe`) while sharing the same `TokenManager` and bandwidth limiters.
    pub fn for_drive_target(&self, drive_target: DriveTarget) -> Result<Self, CoreError> {
        let mut cfg = self.config.clone();
        cfg.drive_target = drive_target;
        Self::with_shared_state(
            cfg,
            Arc::clone(&self.token_manager),
            self.upload_limiter.clone(),
            self.download_limiter.clone(),
        )
    }

    /// Discovers items shared with the current user (`GET /me/drive/sharedWithMe`), returning
    /// deterministic sorted `SharedWithMeItem` entries with validated names and permissions.
    pub fn list_shared_with_me(&self) -> Result<Vec<SharedWithMeItem>, CoreError> {
        let url = format!("{}/me/drive/sharedWithMe", self.config.graph_base_url);
        let resp = self.execute_with_retry("me/drive/sharedWithMe", |token| {
            self.auth_request("GET", &url, token)
                .call()
                .map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        let parsed: SharedWithMeResponse = serde_json::from_str(&body)?;
        let mut items = Vec::with_capacity(parsed.value.len());
        for raw in parsed.value {
            items.push(raw.into_shared_item()?);
        }
        items.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.remote_drive_id.cmp(&b.remote_drive_id))
                .then_with(|| a.remote_item_id.cmp(&b.remote_item_id))
        });
        Ok(items)
    }

    /// Lists direct children of a folder item by ID (`GET {drive}/items/{id}/children`).
    pub fn list_children_by_id(&self, item_id: &str) -> Result<Vec<DriveItem>, CoreError> {
        let encoded = percent_encode_segment(item_id);
        let url = format!("{}/items/{encoded}/children", self.drive_base_url());
        let resp = self.execute_with_retry(item_id, |token| {
            self.auth_request("GET", &url, token)
                .call()
                .map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        let parsed: ChildrenListResponse = serde_json::from_str(&body)?;
        let mut children = parsed.value;
        children.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(children)
    }

    /// Uploads content directly to an item addressed by ID (`PUT {drive}/items/{id}/content`),
    /// useful for writing back to read-write `sharedWithMe` files on a remote owner's drive.
    pub fn upload_item_by_id_bytes(
        &self,
        item_id: &str,
        bytes: &[u8],
        if_match_etag: Option<&str>,
    ) -> Result<DriveItem, CoreError> {
        let encoded = percent_encode_segment(item_id);
        let url = format!("{}/items/{encoded}/content", self.drive_base_url());
        self.pace_upload(bytes.len() as u64);
        let resp = self.execute_with_retry(item_id, |token| {
            let mut req = self
                .auth_request("PUT", &url, token)
                .set("Content-Type", "application/octet-stream");
            if let Some(etag) = if_match_etag {
                req = req.set("If-Match", etag);
            }
            req.send_bytes(bytes).map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Uploads a child file under `parent_item_id` (`PUT {drive}/items/{parent_id}:/{name}:/content`).
    pub fn upload_child_by_parent_id(
        &self,
        parent_item_id: &str,
        child_rel_path: &str,
        bytes: &[u8],
        if_match_etag: Option<&str>,
    ) -> Result<DriveItem, CoreError> {
        let enc_parent = percent_encode_segment(parent_item_id);
        let enc_child = encode_graph_path_segments(child_rel_path);
        let url = format!(
            "{}/items/{enc_parent}:/{enc_child}:/content",
            self.drive_base_url()
        );
        self.pace_upload(bytes.len() as u64);
        let resp = self.execute_with_retry(child_rel_path, |token| {
            let mut req = self
                .auth_request("PUT", &url, token)
                .set("Content-Type", "application/octet-stream");
            if let Some(etag) = if_match_etag {
                req = req.set("If-Match", etag);
            }
            req.send_bytes(bytes).map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Lists SharePoint document library drives for `site_id` (`GET /sites/{site-id}/drives`).
    pub fn list_site_drives(&self, site_id: &str) -> Result<Vec<DriveMetadata>, CoreError> {
        let encoded = percent_encode_segment(site_id);
        let url = format!("{}/sites/{encoded}/drives", self.config.graph_base_url);
        let resp = self.execute_with_retry(&format!("sites/{site_id}/drives"), |token| {
            self.auth_request("GET", &url, token)
                .call()
                .map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        let parsed: DriveListResponse = serde_json::from_str(&body)?;
        let mut drives = parsed.value;
        drives.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(drives)
    }

    /// Fetches a single Microsoft Graph `{drive}/root/delta` page (initial, `nextLink`, or `deltaLink`).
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
            None => format!("{}/root/delta", self.drive_base_url()),
        };

        let resp = self.execute_with_retry("delta", |token| {
            self.auth_request("GET", &url, token)
                .call()
                .map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        let page: DeltaPage = serde_json::from_str(&body)?;
        Ok(page)
    }

    /// Walks all pages of `{drive}/root/delta` starting from `cursor_url`, updating `accumulator`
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
        let url = format!("{}/root:/{encoded}", self.drive_base_url());
        let resp = self.execute_with_retry(rel_path, |token| {
            self.auth_request("GET", &url, token)
                .call()
                .map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Looks up a remote `DriveItem` by `item_id` (`GET {drive}/items/{id}`).
    pub fn get_item_by_id(&self, item_id: &str) -> Result<DriveItem, CoreError> {
        let encoded = percent_encode_segment(item_id);
        let url = format!("{}/items/{encoded}", self.drive_base_url());
        let resp = self.execute_with_retry(item_id, |token| {
            self.auth_request("GET", &url, token)
                .call()
                .map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Creates a remote folder at `rel_path`.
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
                "{}/root:/{}:/children",
                self.drive_base_url(),
                encode_graph_path_segments(p)
            ),
            None => format!("{}/root/children", self.drive_base_url()),
        };
        let payload = serde_json::json!({
            "name": name,
            "folder": {},
            "@microsoft.graph.conflictBehavior": "fail"
        });
        let payload_bytes = serde_json::to_vec(&payload)?;

        match self.execute_with_retry(clean, |token| {
            self.auth_request("POST", &url, token)
                .set("Content-Type", "application/json")
                .send_bytes(&payload_bytes)
                .map_err(Box::new)
        }) {
            Ok(resp) => {
                let body = resp.into_string()?;
                Ok(serde_json::from_str(&body)?)
            }
            Err(CoreError::GraphApi { status: 409, .. }) => self.get_item_by_path(clean),
            Err(e) => Err(e),
        }
    }

    /// Simple upload (`PUT {drive}/root:/{path}:/content`) for files <= `simple_upload_max_bytes`,
    /// supporting optimistic concurrency via `If-Match` eTag and upload bandwidth shaping.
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
        let url = format!("{}/root:/{encoded}:/content", self.drive_base_url());

        self.pace_upload(bytes.len() as u64);

        let resp = self.execute_with_retry(rel_path, |token| {
            let mut req = self
                .auth_request("PUT", &url, token)
                .set("Content-Type", "application/octet-stream");
            if let Some(etag) = if_match_etag {
                req = req.set("If-Match", etag);
            }
            req.send_bytes(bytes).map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Creates a Microsoft Graph resumable upload session (`POST {drive}/root:/{path}:/createUploadSession`).
    pub fn create_upload_session(
        &self,
        rel_path: &str,
        if_match_etag: Option<&str>,
    ) -> Result<UploadSession, CoreError> {
        let encoded = encode_graph_path_segments(rel_path);
        let url = format!(
            "{}/root:/{encoded}:/createUploadSession",
            self.drive_base_url()
        );
        let payload = serde_json::json!({
            "item": {
                "@microsoft.graph.conflictBehavior": "replace"
            }
        });
        let payload_bytes = serde_json::to_vec(&payload)?;

        let resp = self.execute_with_retry(rel_path, |token| {
            let mut req = self
                .auth_request("POST", &url, token)
                .set("Content-Type", "application/json");
            if let Some(etag) = if_match_etag {
                req = req.set("If-Match", etag);
            }
            req.send_bytes(&payload_bytes).map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Uploads a single 320 KiB-aligned fragment (`PUT uploadUrl` with `Content-Range`),
    /// pacing bytes through the upload token-bucket rate limiter when configured.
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

        self.pace_upload(chunk_bytes.len() as u64);

        let content_range = range.content_range_header(total_size);
        let resp = self.execute_with_retry(upload_url, |_token| {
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
                message: self.redact(&body),
            })
        }
    }

    /// Queries an active upload session (`GET uploadUrl`) to obtain `nextExpectedRanges` for crash resume.
    pub fn get_upload_session_status(&self, upload_url: &str) -> Result<UploadSession, CoreError> {
        let resp = self.execute_with_retry(upload_url, |_token| {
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
        let _ = self.execute_with_retry(upload_url, |_token| {
            self.agent
                .request("DELETE", upload_url)
                .call()
                .map_err(Box::new)
        })?;
        Ok(())
    }

    /// Streams `GET {drive}/items/{id}/content` directly to a sibling temp file,
    /// verifies `QuickXorHash` on the fly, fsyncs, and atomically renames to `dest_path`.
    pub fn download_item_to_file(
        &self,
        item_id: &str,
        dest_path: &Path,
        expected_quickxorhash: Option<&str>,
    ) -> Result<DownloadResult, CoreError> {
        let res =
            self.download_item_resumable(item_id, dest_path, expected_quickxorhash, None, None)?;
        Ok(DownloadResult {
            bytes_written: res.bytes_written,
            quickxorhash: res.quickxorhash,
        })
    }

    /// Resumable streaming download (`GET {drive}/items/{id}/content`) into a sibling `.part` file
    /// using HTTP `Range: bytes=<offset>-` and `If-Match: <etag>`!
    ///
    /// Guarantees:
    /// - If a `.part` file already exists, resumes cleanly from `offset` with `If-Match: <etag>`.
    /// - If the remote eTag changed mid-download (`412 Precondition Failed` or `416`), discards
    ///   the stale `.part` file, fetches fresh item metadata, and restarts cleanly from byte 0
    ///   (never concatenating bytes from two different versions!).
    /// - Always verifies full-file `QuickXorHash` over the assembled `.part` before atomic rename.
    /// - When `crash_after_bytes` is `Some(n)`, stops after writing `n` bytes in this attempt,
    ///   fsyncs `.part` on disk, and returns `CoreError::DownloadInterrupted` for deterministic resume testing.
    pub fn download_item_resumable(
        &self,
        item_id: &str,
        dest_path: &Path,
        expected_quickxorhash: Option<&str>,
        expected_etag: Option<&str>,
        crash_after_bytes: Option<u64>,
    ) -> Result<ResumableDownloadResult, CoreError> {
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let encoded_id = percent_encode_segment(item_id);
        let url = format!("{}/items/{encoded_id}/content", self.drive_base_url());
        let path_label = dest_path.display().to_string();
        let part_path = download_part_path(dest_path);

        let mut existing_offset = fs::symlink_metadata(&part_path)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len())
            .unwrap_or(0);

        let mut active_expected_qxh: Option<String> = expected_quickxorhash
            .filter(|h| !h.is_empty())
            .map(String::from);
        let mut active_etag: Option<String> = expected_etag.map(String::from);
        let mut resumed_from_offset = 0u64;
        let mut restarted_due_to_etag_change = false;

        let resp = if existing_offset > 0 {
            let range_hdr = format!("bytes={existing_offset}-");
            let attempt = self.execute_with_retry(&path_label, |token| {
                let mut req = self
                    .auth_request("GET", &url, token)
                    .set("Range", &range_hdr);
                if let Some(ref etag) = active_etag {
                    req = req.set("If-Match", etag);
                }
                req.call().map_err(Box::new)
            });

            match attempt {
                Ok(r) => {
                    let resp_etag = r.header("ETag").map(String::from);
                    let status = r.status();
                    if status == 206 {
                        if let (Some(exp), Some(got)) = (&active_etag, &resp_etag) {
                            if exp != got {
                                // Defensive: server returned 206 with mismatched ETag — restart cleanly!
                                let _ = fs::remove_file(&part_path);
                                existing_offset = 0;
                                restarted_due_to_etag_change = true;
                                self.refresh_expected_meta_after_etag_change(
                                    item_id,
                                    &mut active_etag,
                                    &mut active_expected_qxh,
                                );
                                self.execute_with_retry(&path_label, |token| {
                                    self.auth_request("GET", &url, token)
                                        .call()
                                        .map_err(Box::new)
                                })?
                            } else {
                                resumed_from_offset = existing_offset;
                                r
                            }
                        } else {
                            if resp_etag.is_some() {
                                active_etag = resp_etag;
                            }
                            resumed_from_offset = existing_offset;
                            r
                        }
                    } else {
                        // Server returned 200 OK (ignored Range) — overwrite from byte 0 cleanly.
                        if let Some(got) = resp_etag {
                            if active_etag.as_deref().is_some_and(|e| e != got) {
                                restarted_due_to_etag_change = true;
                                self.refresh_expected_meta_after_etag_change(
                                    item_id,
                                    &mut active_etag,
                                    &mut active_expected_qxh,
                                );
                            } else {
                                active_etag = Some(got);
                            }
                        }
                        existing_offset = 0;
                        r
                    }
                }
                Err(CoreError::PreconditionFailed { .. })
                | Err(CoreError::GraphApi { status: 416, .. }) => {
                    // Remote eTag mutated or file shrank mid-download: discard stale `.part` and
                    // restart cleanly from byte 0 against fresh remote metadata!
                    let _ = fs::remove_file(&part_path);
                    existing_offset = 0;
                    restarted_due_to_etag_change = true;
                    self.refresh_expected_meta_after_etag_change(
                        item_id,
                        &mut active_etag,
                        &mut active_expected_qxh,
                    );
                    self.execute_with_retry(&path_label, |token| {
                        self.auth_request("GET", &url, token)
                            .call()
                            .map_err(Box::new)
                    })?
                }
                Err(e) => return Err(e),
            }
        } else {
            self.execute_with_retry(&path_label, |token| {
                self.auth_request("GET", &url, token)
                    .call()
                    .map_err(Box::new)
            })?
        };

        let response_etag = resp.header("ETag").map(String::from).or(active_etag);
        let mut reader = resp.into_reader();

        let write_result: Result<(u64, String), CoreError> = (|| {
            let mut file = if existing_offset > 0 {
                OpenOptions::new().append(true).open(&part_path)?
            } else {
                File::create(&part_path)?
            };

            let read_chunk_size = self
                .config
                .max_download_bps
                .map(|bps| usize::try_from((bps / 4).clamp(1024, 64 * 1024)).unwrap_or(16 * 1024))
                .unwrap_or(64 * 1024);
            let mut buf = vec![0u8; read_chunk_size];
            let mut written_this_call = 0u64;

            loop {
                let cap = match crash_after_bytes {
                    Some(limit) => {
                        let rem = limit.saturating_sub(written_this_call);
                        if rem == 0 {
                            file.sync_all()?;
                            return Err(CoreError::DownloadInterrupted {
                                path: path_label.clone(),
                                offset: existing_offset.saturating_add(written_this_call),
                                reason: "simulated mid-download interruption".into(),
                            });
                        }
                        usize::try_from(rem).unwrap_or(buf.len()).min(buf.len())
                    }
                    None => buf.len(),
                };

                let target_buf = buf
                    .get_mut(..cap)
                    .ok_or_else(|| CoreError::Io(std::io::Error::other("buffer cap exceeded")))?;
                let n = reader.read(target_buf)?;
                if n == 0 {
                    break;
                }
                self.pace_download(n as u64);
                let slice = target_buf.get(..n).ok_or_else(|| {
                    CoreError::Io(std::io::Error::other("read length exceeded buffer"))
                })?;
                file.write_all(slice)?;
                written_this_call = written_this_call.saturating_add(n as u64);
            }
            file.sync_all()?;

            let total_size = existing_offset.saturating_add(written_this_call);
            let actual_hash = quickxorhash_file(&part_path)?;
            if let Some(ref expected) = active_expected_qxh {
                if !expected.is_empty() && expected != &actual_hash {
                    return Err(CoreError::HashMismatch {
                        path: path_label.clone(),
                        expected: expected.clone(),
                        actual: actual_hash,
                    });
                }
            }
            Ok((total_size, actual_hash))
        })();

        match write_result {
            Ok((total_size, actual_hash)) => {
                preserve_permissions_before_rename(dest_path, &part_path, false)?;
                fs::rename(&part_path, dest_path)?;
                Ok(ResumableDownloadResult {
                    bytes_written: total_size,
                    quickxorhash: actual_hash,
                    etag: response_etag,
                    resumed_from_offset,
                    restarted_due_to_etag_change,
                })
            }
            Err(err @ CoreError::DownloadInterrupted { .. }) => {
                // Keep `.part` intact on disk so the next attempt resumes via HTTP Range!
                Err(err)
            }
            Err(err) => {
                // Hash mismatch or fatal I/O error: discard corrupted `.part` cleanly!
                let _ = fs::remove_file(&part_path);
                Err(err)
            }
        }
    }

    fn refresh_expected_meta_after_etag_change(
        &self,
        item_id: &str,
        active_etag: &mut Option<String>,
        active_expected_qxh: &mut Option<String>,
    ) {
        if let Ok(fresh) = self.get_item_by_id(item_id) {
            *active_etag = fresh.etag.clone();
            *active_expected_qxh = fresh.quick_xor_hash().map(String::from);
        } else {
            *active_etag = None;
            *active_expected_qxh = None;
        }
    }

    /// Streams `GET {drive}/items/{id}/content` into memory with optional QuickXorHash check.
    pub fn download_item_bytes(
        &self,
        item_id: &str,
        expected_quickxorhash: Option<&str>,
    ) -> Result<Vec<u8>, CoreError> {
        let encoded_id = percent_encode_segment(item_id);
        let url = format!("{}/items/{encoded_id}/content", self.drive_base_url());
        let resp = self.execute_with_retry(item_id, |token| {
            self.auth_request("GET", &url, token)
                .call()
                .map_err(Box::new)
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
            self.pace_download(n as u64);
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

    /// Lists deleted items currently in the OneDrive Recycle Bin (`GET {drive}/recycleBin/items`).
    pub fn list_trash_items(&self) -> Result<Vec<TrashItem>, CoreError> {
        let url = format!("{}/recycleBin/items", self.drive_base_url());
        let resp = self.execute_with_retry("recycleBin/items", |token| {
            self.auth_request("GET", &url, token)
                .call()
                .map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        let parsed: TrashListResponse = serde_json::from_str(&body)?;
        let mut items = parsed.value;
        items.sort_by(|a, b| {
            a.original_path
                .cmp(&b.original_path)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(items)
    }

    /// Restores a deleted item from the OneDrive Recycle Bin (`POST {drive}/items/{id}/restore`).
    ///
    /// Accepts optional override `new_name` and `@microsoft.graph.conflictBehavior` (`"rename"` or `"fail"`).
    pub fn restore_trash_item(
        &self,
        item_id: &str,
        new_name: Option<&str>,
        conflict_behavior: Option<&str>,
    ) -> Result<DriveItem, CoreError> {
        let encoded = percent_encode_segment(item_id);
        let url = format!("{}/items/{encoded}/restore", self.drive_base_url());
        let mut payload = serde_json::Map::new();
        if let Some(name) = new_name {
            payload.insert("name".into(), serde_json::Value::String(name.to_string()));
        }
        if let Some(behavior) = conflict_behavior {
            payload.insert(
                "@microsoft.graph.conflictBehavior".into(),
                serde_json::Value::String(behavior.to_string()),
            );
        }
        let body_bytes = serde_json::to_vec(&serde_json::Value::Object(payload))?;
        let resp = self.execute_with_retry(item_id, |token| {
            self.auth_request("POST", &url, token)
                .set("Content-Type", "application/json")
                .send_bytes(&body_bytes)
                .map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Lists historical versions of a file (`GET {drive}/items/{id}/versions`), newest first.
    pub fn list_item_versions(&self, item_id: &str) -> Result<Vec<DriveItemVersion>, CoreError> {
        let encoded = percent_encode_segment(item_id);
        let url = format!("{}/items/{encoded}/versions", self.drive_base_url());
        let resp = self.execute_with_retry(item_id, |token| {
            self.auth_request("GET", &url, token)
                .call()
                .map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        let parsed: VersionsListResponse = serde_json::from_str(&body)?;
        Ok(parsed.value)
    }

    /// Downloads the raw bytes of a specific historical file version
    /// (`GET {drive}/items/{id}/versions/{vid}/content`).
    pub fn download_item_version_bytes(
        &self,
        item_id: &str,
        version_id: &str,
    ) -> Result<Vec<u8>, CoreError> {
        let enc_item = percent_encode_segment(item_id);
        let enc_ver = percent_encode_segment(version_id);
        let url = format!(
            "{}/items/{enc_item}/versions/{enc_ver}/content",
            self.drive_base_url()
        );
        let label = format!("{item_id}@{version_id}");
        let resp = self.execute_with_retry(&label, |token| {
            self.auth_request("GET", &url, token)
                .call()
                .map_err(Box::new)
        })?;
        let mut reader = resp.into_reader();
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.pace_download(n as u64);
            let slice = buf
                .get(..n)
                .ok_or_else(|| CoreError::Io(std::io::Error::other("read length exceeded")))?;
            out.extend_from_slice(slice);
        }
        Ok(out)
    }

    /// Streams a specific historical file version atomically to `dest_path`
    /// (`GET {drive}/items/{id}/versions/{vid}/content`).
    pub fn download_item_version_to_file(
        &self,
        item_id: &str,
        version_id: &str,
        dest_path: &Path,
    ) -> Result<DownloadResult, CoreError> {
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let bytes = self.download_item_version_bytes(item_id, version_id)?;
        let part_path = download_part_path(dest_path);
        let mut f = File::create(&part_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        let qxh = quickxorhash_file(&part_path)?;
        preserve_permissions_before_rename(dest_path, &part_path, false)?;
        fs::rename(&part_path, dest_path)?;
        Ok(DownloadResult {
            bytes_written: bytes.len() as u64,
            quickxorhash: qxh,
        })
    }

    /// Restores a previous file version as the new current version on OneDrive
    /// (`POST {drive}/items/{id}/versions/{vid}/restoreVersion`).
    pub fn restore_item_version(&self, item_id: &str, version_id: &str) -> Result<(), CoreError> {
        let enc_item = percent_encode_segment(item_id);
        let enc_ver = percent_encode_segment(version_id);
        let url = format!(
            "{}/items/{enc_item}/versions/{enc_ver}/restoreVersion",
            self.drive_base_url()
        );
        let label = format!("{item_id}@{version_id}");
        let _ = self.execute_with_retry(&label, |token| {
            self.auth_request("POST", &url, token)
                .set("Content-Length", "0")
                .call()
                .map_err(Box::new)
        })?;
        Ok(())
    }

    /// Renames and/or moves a remote item (`PATCH {drive}/items/{id}`).
    pub fn rename_or_move_item(
        &self,
        item_id: &str,
        new_name: Option<&str>,
        new_parent_id: Option<&str>,
        new_parent_rel_path: Option<&str>,
        if_match_etag: Option<&str>,
    ) -> Result<DriveItem, CoreError> {
        let encoded_id = percent_encode_segment(item_id);
        let url = format!("{}/items/{encoded_id}", self.drive_base_url());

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

        let resp = self.execute_with_retry(item_id, |token| {
            let mut req = self
                .auth_request("PATCH", &url, token)
                .set("Content-Type", "application/json");
            if let Some(etag) = if_match_etag {
                req = req.set("If-Match", etag);
            }
            req.send_bytes(&payload_bytes).map_err(Box::new)
        })?;
        let body = resp.into_string()?;
        Ok(serde_json::from_str(&body)?)
    }

    /// Deletes a remote item (`DELETE {drive}/items/{id}`).
    pub fn delete_item(&self, item_id: &str, if_match_etag: Option<&str>) -> Result<(), CoreError> {
        let encoded_id = percent_encode_segment(item_id);
        let url = format!("{}/items/{encoded_id}", self.drive_base_url());

        match self.execute_with_retry(item_id, |token| {
            let mut req = self.auth_request("DELETE", &url, token);
            if let Some(etag) = if_match_etag {
                req = req.set("If-Match", etag);
            }
            req.call().map_err(Box::new)
        }) {
            Ok(_) => Ok(()),
            Err(CoreError::GraphApi { status: 404, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Checks out a SharePoint item (`POST {drive}/items/{id}/checkout`) for exclusive editing.
    pub fn checkout_item(&self, item_id: &str) -> Result<(), CoreError> {
        let encoded_id = percent_encode_segment(item_id);
        let url = format!("{}/items/{encoded_id}/checkout", self.drive_base_url());
        let _ = self.execute_with_retry(item_id, |token| {
            self.auth_request("POST", &url, token)
                .set("Content-Type", "application/json")
                .send_string("{}")
                .map_err(Box::new)
        })?;
        Ok(())
    }

    /// Checks in a previously checked-out SharePoint item (`POST {drive}/items/{id}/checkin`).
    pub fn checkin_item(&self, item_id: &str, comment: Option<&str>) -> Result<(), CoreError> {
        let encoded_id = percent_encode_segment(item_id);
        let url = format!("{}/items/{encoded_id}/checkin", self.drive_base_url());
        let body = serde_json::json!({
            "comment": comment.unwrap_or(""),
        })
        .to_string();
        let _ = self.execute_with_retry(item_id, |token| {
            self.auth_request("POST", &url, token)
                .set("Content-Type", "application/json")
                .send_string(&body)
                .map_err(Box::new)
        })?;
        Ok(())
    }

    /// Fetches the active SharePoint / Purview retention label (`GET {drive}/items/{id}/retentionLabel`).
    pub fn get_retention_label(
        &self,
        item_id: &str,
    ) -> Result<Option<RetentionLabelFacet>, CoreError> {
        let encoded_id = percent_encode_segment(item_id);
        let url = format!(
            "{}/items/{encoded_id}/retentionLabel",
            self.drive_base_url()
        );
        match self.execute_with_retry(item_id, |token| {
            self.auth_request("GET", &url, token)
                .call()
                .map_err(Box::new)
        }) {
            Ok(resp) => {
                let text = resp.into_string().map_err(CoreError::Io)?;
                if text.trim().is_empty() {
                    return Ok(None);
                }
                let parsed: RetentionLabelFacet = serde_json::from_str(&text)?;
                Ok(Some(parsed))
            }
            Err(CoreError::GraphApi { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn auth_request(&self, method: &str, url: &str, access_token: Option<&str>) -> ureq::Request {
        let mut req = self.agent.request(method, url);
        if let Some(tok) = access_token {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
        if let Some(ref user) = self.config.current_user_id {
            req = req.set("X-OneDrive-User", user);
        }
        req
    }

    fn redact(&self, text: &str) -> String {
        self.token_manager.redact(text)
    }

    fn execute_with_retry<F>(
        &self,
        resource_label: &str,
        mut make_call: F,
    ) -> Result<ureq::Response, CoreError>
    where
        F: FnMut(Option<&str>) -> Result<ureq::Response, Box<ureq::Error>>,
    {
        let mut attempt: u32 = 0;
        let mut auth_refreshed_once = false;

        loop {
            let token_snap = self.token_manager.current_access_token();
            let token_str = token_snap.as_ref().map(|(t, _)| t.as_str());
            let token_gen = token_snap.as_ref().map(|(_, g)| *g).unwrap_or(0);

            match make_call(token_str) {
                Ok(resp) => return Ok(resp),
                Err(boxed_err) => match *boxed_err {
                    ureq::Error::Status(status, resp) => {
                        if status == 401 {
                            if !auth_refreshed_once && self.token_manager.can_refresh() {
                                auth_refreshed_once = true;
                                let _ = self
                                    .token_manager
                                    .refresh_if_stale(token_gen, &self.agent)?;
                                self.retries_401.fetch_add(1, Ordering::Relaxed);
                                self.retries_total.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let raw_msg = resp.into_string().unwrap_or_default();
                            return Err(CoreError::Auth {
                                reason: format!(
                                    "HTTP 401 Unauthorized on '{}': {}",
                                    redact_secrets(resource_label),
                                    self.redact(&raw_msg)
                                ),
                            });
                        }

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

                        let retry_after_hdr = resp
                            .header("Retry-After")
                            .and_then(|v| v.trim().parse::<u64>().ok());
                        let raw_message = resp.into_string().unwrap_or_default();
                        let message = self.redact(&raw_message);
                        if status == 410 || is_graph_resync_required(&raw_message) {
                            return Err(CoreError::ResyncRequired { status, message });
                        }
                        if status == 412 {
                            return Err(CoreError::PreconditionFailed {
                                path: redact_secrets(resource_label),
                                message,
                            });
                        }
                        if status == 403 && is_graph_retention_locked(&raw_message) {
                            let (label_name, reason) =
                                extract_retention_error_details(&raw_message);
                            return Err(CoreError::RetentionLocked {
                                path: redact_secrets(resource_label),
                                label_name,
                                reason: self.redact(&reason),
                            });
                        }
                        if status == 423 {
                            if let Some(owner) = extract_checkout_owner(&raw_message) {
                                return Err(CoreError::CheckedOutByOther {
                                    path: redact_secrets(resource_label),
                                    checked_out_by: self.redact(&owner),
                                });
                            }
                            return Err(CoreError::ItemLocked {
                                path: redact_secrets(resource_label),
                                retry_after_secs: retry_after_hdr,
                                message,
                            });
                        }
                        return Err(CoreError::GraphApi { status, message });
                    }
                    ureq::Error::Transport(transport) => {
                        return Err(CoreError::HttpTransport(
                            self.redact(&transport.to_string()),
                        ));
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

/// Percent-encodes each path segment for Microsoft Graph path addressing (`/root:/{path}:/...`),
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

fn is_graph_retention_locked(body: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return body.to_ascii_lowercase().contains("retention");
    };
    let code = val
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let inner = val
        .get("error")
        .and_then(|e| e.get("innerError"))
        .and_then(|ie| ie.get("code"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    code.eq_ignore_ascii_case("itemRetentionLocked")
        || inner.eq_ignore_ascii_case("itemRetentionLocked")
        || inner.eq_ignore_ascii_case("retentionLabelLocked")
}

fn extract_retention_error_details(body: &str) -> (String, String) {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
        let label = val
            .get("error")
            .and_then(|e| e.get("innerError"))
            .and_then(|ie| ie.get("retentionLabel"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Retention-Hold")
            .to_string();
        let msg = val
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("item protected by SharePoint retention/hold label")
            .to_string();
        return (label, msg);
    }
    (
        "Retention-Hold".to_string(),
        "item protected by SharePoint retention/hold label".to_string(),
    )
}

fn extract_checkout_owner(body: &str) -> Option<String> {
    let val = serde_json::from_str::<serde_json::Value>(body).ok()?;
    let code = val
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let inner = val
        .get("error")
        .and_then(|e| e.get("innerError"))
        .and_then(|ie| ie.get("code"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if !code.eq_ignore_ascii_case("itemCheckedOut") && !inner.eq_ignore_ascii_case("itemCheckedOut")
    {
        return None;
    }
    let owner = val
        .get("error")
        .and_then(|e| e.get("innerError"))
        .and_then(|ie| ie.get("checkedOutBy"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("another user");
    Some(owner.to_string())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
