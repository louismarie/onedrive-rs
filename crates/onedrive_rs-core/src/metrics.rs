use crate::cas::ContentAddressedStore;
use crate::db::{current_time_ns, SyncDb, DEFAULT_DRIVE_ID};
use crate::observability::{collect_status_report, render_prometheus_metrics};
use crate::throttle::ThrottleConfig;
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// SQLite `sync_metrics_counters` key for cumulative uploaded bytes.
pub const METRIC_BYTES_UPLOADED: &str = "bytes_uploaded";

/// SQLite `sync_metrics_counters` key for cumulative downloaded bytes.
pub const METRIC_BYTES_DOWNLOADED: &str = "bytes_downloaded";

/// SQLite `sync_metrics_counters` key for cumulative 3-way semantic auto-merged conflicts.
pub const METRIC_CONFLICTS_AUTO_MERGED: &str = "conflicts_auto_merged";

/// SQLite `sync_metrics_counters` key for cumulative SharePoint retention/record-lock blocks.
pub const METRIC_SHAREPOINT_RETENTION_BLOCKED: &str = "sharepoint_retention_blocked";

/// SQLite `sync_metrics_counters` key for cumulative sync errors.
pub const METRIC_SYNC_ERRORS: &str = "sync_errors";

/// Per-drive telemetry counters & gauges exported by Prometheus `/metrics`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveTelemetry {
    pub drive_id: String,
    pub bytes_uploaded_total: u64,
    pub bytes_downloaded_total: u64,
    pub conflicts_auto_merged_total: u64,
    pub sharepoint_retention_blocked_total: u64,
    pub sync_errors_total: u64,
    pub throttle_paused: bool,
    pub throttle_upload_limit_bps: u64,
    pub throttle_download_limit_bps: u64,
    pub vault_configured: bool,
    pub vault_locked: bool,
}

/// Content-Addressed Store deduplication telemetry exported by Prometheus `/metrics`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CasTelemetry {
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub bytes_saved: u64,
    /// Normalized deduplication savings ratio in `[0.0, 1.0]` (`bytes_saved / logical_bytes`).
    pub dedup_ratio: f64,
    pub live_blobs: usize,
    pub logical_refs: usize,
}

impl Default for CasTelemetry {
    fn default() -> Self {
        Self {
            logical_bytes: 0,
            physical_bytes: 0,
            bytes_saved: 0,
            dedup_ratio: 0.0,
            live_blobs: 0,
            logical_refs: 0,
        }
    }
}

/// Complete deterministic telemetry snapshot exported to Prometheus 0.0.4 text format.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MetricsSnapshot {
    pub drives: Vec<DriveTelemetry>,
    pub cas: CasTelemetry,
    pub total_bytes_uploaded: u64,
    pub total_bytes_downloaded: u64,
    pub total_conflicts_auto_merged: u64,
    pub total_sharepoint_retention_blocked: u64,
    pub total_sync_errors: u64,
}

/// Lock-free, thread-safe (`Send + Sync`) in-memory telemetry registry for live daemon hot paths.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    bytes_uploaded: AtomicU64,
    bytes_downloaded: AtomicU64,
    conflicts_auto_merged: AtomicU64,
    sharepoint_retention_blocked: AtomicU64,
    sync_errors: AtomicU64,
    cas_logical_bytes: AtomicU64,
    cas_physical_bytes: AtomicU64,
    throttle_paused: AtomicBool,
    throttle_upload_bps: AtomicU64,
    throttle_download_bps: AtomicU64,
    vault_configured: AtomicBool,
    vault_locked: AtomicBool,
}

impl MetricsRegistry {
    /// Creates a zero-initialized `MetricsRegistry`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes_uploaded: AtomicU64::new(0),
            bytes_downloaded: AtomicU64::new(0),
            conflicts_auto_merged: AtomicU64::new(0),
            sharepoint_retention_blocked: AtomicU64::new(0),
            sync_errors: AtomicU64::new(0),
            cas_logical_bytes: AtomicU64::new(0),
            cas_physical_bytes: AtomicU64::new(0),
            throttle_paused: AtomicBool::new(false),
            throttle_upload_bps: AtomicU64::new(0),
            throttle_download_bps: AtomicU64::new(0),
            vault_configured: AtomicBool::new(false),
            vault_locked: AtomicBool::new(false),
        }
    }

    pub fn add_bytes_uploaded(&self, bytes: u64) {
        self.bytes_uploaded.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_bytes_downloaded(&self, bytes: u64) {
        self.bytes_downloaded.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn inc_conflicts_auto_merged(&self, count: u64) {
        self.conflicts_auto_merged
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn inc_sharepoint_retention_blocked(&self, count: u64) {
        self.sharepoint_retention_blocked
            .fetch_add(count, Ordering::Relaxed);
    }

    pub fn inc_sync_errors(&self, count: u64) {
        self.sync_errors.fetch_add(count, Ordering::Relaxed);
    }

    pub fn set_cas_bytes(&self, logical_bytes: u64, physical_bytes: u64) {
        self.cas_logical_bytes
            .store(logical_bytes, Ordering::Relaxed);
        self.cas_physical_bytes
            .store(physical_bytes, Ordering::Relaxed);
    }

    pub fn set_throttle_state(&self, paused: bool, upload_bps: u64, download_bps: u64) {
        self.throttle_paused.store(paused, Ordering::Relaxed);
        self.throttle_upload_bps
            .store(upload_bps, Ordering::Relaxed);
        self.throttle_download_bps
            .store(download_bps, Ordering::Relaxed);
    }

    pub fn set_vault_state(&self, configured: bool, locked: bool) {
        self.vault_configured.store(configured, Ordering::Relaxed);
        self.vault_locked.store(locked, Ordering::Relaxed);
    }

    /// Captures a deterministic `MetricsSnapshot` for `drive_id`.
    #[must_use]
    pub fn snapshot(&self, drive_id: &str) -> MetricsSnapshot {
        let up = self.bytes_uploaded.load(Ordering::Relaxed);
        let down = self.bytes_downloaded.load(Ordering::Relaxed);
        let merged = self.conflicts_auto_merged.load(Ordering::Relaxed);
        let ret = self.sharepoint_retention_blocked.load(Ordering::Relaxed);
        let errs = self.sync_errors.load(Ordering::Relaxed);
        let logical = self.cas_logical_bytes.load(Ordering::Relaxed);
        let physical = self.cas_physical_bytes.load(Ordering::Relaxed);
        let saved = logical.saturating_sub(physical);
        let ratio = compute_dedup_ratio(logical, physical);

        let drv = DriveTelemetry {
            drive_id: if drive_id.trim().is_empty() {
                DEFAULT_DRIVE_ID.to_string()
            } else {
                drive_id.to_string()
            },
            bytes_uploaded_total: up,
            bytes_downloaded_total: down,
            conflicts_auto_merged_total: merged,
            sharepoint_retention_blocked_total: ret,
            sync_errors_total: errs,
            throttle_paused: self.throttle_paused.load(Ordering::Relaxed),
            throttle_upload_limit_bps: self.throttle_upload_bps.load(Ordering::Relaxed),
            throttle_download_limit_bps: self.throttle_download_bps.load(Ordering::Relaxed),
            vault_configured: self.vault_configured.load(Ordering::Relaxed),
            vault_locked: self.vault_locked.load(Ordering::Relaxed),
        };

        MetricsSnapshot {
            drives: vec![drv],
            cas: CasTelemetry {
                logical_bytes: logical,
                physical_bytes: physical,
                bytes_saved: saved,
                dedup_ratio: ratio,
                live_blobs: 0,
                logical_refs: 0,
            },
            total_bytes_uploaded: up,
            total_bytes_downloaded: down,
            total_conflicts_auto_merged: merged,
            total_sharepoint_retention_blocked: ret,
            total_sync_errors: errs,
        }
    }

    /// Renders this registry's metrics directly in Prometheus 0.0.4 text exposition format.
    #[must_use]
    pub fn render_prometheus(&self, drive_id: &str) -> String {
        render_telemetry_prometheus(&self.snapshot(drive_id))
    }
}

/// Computes normalized CAS deduplication savings ratio in `[0.0, 1.0]` (never `NaN` or `Inf`).
#[must_use]
pub fn compute_dedup_ratio(logical_bytes: u64, physical_bytes: u64) -> f64 {
    if logical_bytes == 0 {
        return 0.0;
    }
    let saved = logical_bytes.saturating_sub(physical_bytes);
    let raw = (saved as f64) / (logical_bytes as f64);
    if raw.is_finite() {
        raw.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Collects a deterministic `MetricsSnapshot` from SQLite WAL v8 `db` and optional `cas_dir`.
pub fn collect_metrics_snapshot(
    db: &SyncDb,
    cas_dir: Option<&Path>,
    now_ns: i64,
    unix_secs: u64,
) -> Result<MetricsSnapshot, CoreError> {
    let mut drive_ids: BTreeSet<String> = BTreeSet::new();
    for d in db.list_drives()? {
        drive_ids.insert(d.drive_id);
    }
    for (did, _) in db.list_all_metric_counters()?.keys() {
        drive_ids.insert(did.clone());
    }
    for ts in db.list_throttle_states()? {
        drive_ids.insert(ts.drive_id);
    }
    for vo in db.list_all_vault_overlays()? {
        drive_ids.insert(vo.drive_id);
    }
    if drive_ids.is_empty() {
        drive_ids.insert(DEFAULT_DRIVE_ID.to_string());
    }

    let mut drives = Vec::with_capacity(drive_ids.len());
    let mut total_bytes_uploaded = 0u64;
    let mut total_bytes_downloaded = 0u64;
    let mut total_conflicts_auto_merged = 0u64;
    let mut total_sharepoint_retention_blocked = 0u64;
    let mut total_sync_errors = 0u64;

    for drive_id in drive_ids {
        let counters = db.list_metric_counters_for_drive(&drive_id)?;

        let bytes_uploaded_total = counters.get(METRIC_BYTES_UPLOADED).copied().unwrap_or(0);
        let bytes_downloaded_total = counters.get(METRIC_BYTES_DOWNLOADED).copied().unwrap_or(0);

        let audit_merged = db.count_audit_events_for_drive(&drive_id, "semantic_merge_resolved")?;
        let counter_merged = counters
            .get(METRIC_CONFLICTS_AUTO_MERGED)
            .copied()
            .unwrap_or(0);
        let conflicts_auto_merged_total = counter_merged.max(audit_merged);

        let audit_retention =
            db.count_audit_events_for_drive(&drive_id, "sharepoint_retention_locked")?;
        let counter_retention = counters
            .get(METRIC_SHAREPOINT_RETENTION_BLOCKED)
            .copied()
            .unwrap_or(0);
        let sharepoint_retention_blocked_total = counter_retention.max(audit_retention);

        let sync_errors_total = counters.get(METRIC_SYNC_ERRORS).copied().unwrap_or(0);

        // Resolve throttle pause & effective window limits.
        let (throttle_paused, throttle_upload_limit_bps, throttle_download_limit_bps) =
            if let Some(ts) = db.get_throttle_state_for_drive(&drive_id)? {
                let paused = if ts.paused {
                    ts.resume_at_ns.is_none_or(|r| now_ns < r)
                } else {
                    false
                };
                let cfg = ts
                    .schedule_spec
                    .as_deref()
                    .and_then(|s| ThrottleConfig::from_schedule_spec(s).ok())
                    .unwrap_or_else(|| {
                        ThrottleConfig::fixed(ts.default_upload_bps, ts.default_download_bps)
                    });
                let eff = cfg.resolve_unix_utc_secs(unix_secs);
                (
                    paused,
                    eff.upload_bps.unwrap_or(0),
                    eff.download_bps.unwrap_or(0),
                )
            } else {
                (false, 0, 0)
            };

        // Resolve Personal Vault lock state (evaluating inactivity timeout deterministically).
        let overlays = db.list_vault_overlays_for_drive(&drive_id)?;
        let vault_configured = !overlays.is_empty();
        let vault_locked = overlays.iter().any(|ov| {
            if ov.is_locked {
                return true;
            }
            if ov.auto_lock_secs == 0 {
                return false;
            }
            let last = ov.last_activity_ns.or(ov.unlocked_at_ns).unwrap_or(now_ns);
            let elapsed_ns = if now_ns >= last {
                now_ns.saturating_sub(last)
            } else {
                0
            };
            let timeout_ns =
                i64::try_from(u128::from(ov.auto_lock_secs).saturating_mul(1_000_000_000))
                    .unwrap_or(i64::MAX);
            elapsed_ns >= timeout_ns
        });

        total_bytes_uploaded = total_bytes_uploaded.saturating_add(bytes_uploaded_total);
        total_bytes_downloaded = total_bytes_downloaded.saturating_add(bytes_downloaded_total);
        total_conflicts_auto_merged =
            total_conflicts_auto_merged.saturating_add(conflicts_auto_merged_total);
        total_sharepoint_retention_blocked =
            total_sharepoint_retention_blocked.saturating_add(sharepoint_retention_blocked_total);
        total_sync_errors = total_sync_errors.saturating_add(sync_errors_total);

        drives.push(DriveTelemetry {
            drive_id,
            bytes_uploaded_total,
            bytes_downloaded_total,
            conflicts_auto_merged_total,
            sharepoint_retention_blocked_total,
            sync_errors_total,
            throttle_paused,
            throttle_upload_limit_bps,
            throttle_download_limit_bps,
            vault_configured,
            vault_locked,
        });
    }

    let cas = collect_cas_telemetry(db, cas_dir)?;

    Ok(MetricsSnapshot {
        drives,
        cas,
        total_bytes_uploaded,
        total_bytes_downloaded,
        total_conflicts_auto_merged,
        total_sharepoint_retention_blocked,
        total_sync_errors,
    })
}

fn collect_cas_telemetry(db: &SyncDb, cas_dir: Option<&Path>) -> Result<CasTelemetry, CoreError> {
    if let Some(dir) = cas_dir {
        if dir.join(crate::cas::CAS_INDEX_DB_FILENAME).is_file() {
            if let Ok(cas) = ContentAddressedStore::open_standalone(dir) {
                if let Ok(st) = cas.stats() {
                    if st.logical_bytes > 0 || st.unique_blobs > 0 {
                        return Ok(CasTelemetry {
                            logical_bytes: st.logical_bytes,
                            physical_bytes: st.physical_bytes,
                            bytes_saved: st.bytes_saved,
                            dedup_ratio: compute_dedup_ratio(st.logical_bytes, st.physical_bytes),
                            live_blobs: st.live_blobs,
                            logical_refs: st.logical_refs,
                        });
                    }
                }
            }
        }
    }

    // Fall back to the shared SQLite DB's `cas_blobs` / `cas_refs` tables.
    let blobs = db.list_cas_blobs()?;
    let refs = db.list_cas_refs()?;
    let mut size_by_key = BTreeMap::new();
    let mut physical_bytes = 0u64;
    let mut live_blobs = 0usize;
    for b in &blobs {
        size_by_key.insert((b.quickxorhash.clone(), b.sha256_hex.clone()), b.size);
        if b.ref_count > 0 {
            live_blobs += 1;
            physical_bytes = physical_bytes.saturating_add(b.size);
        }
    }
    let mut logical_bytes = 0u64;
    for r in &refs {
        if let Some(&sz) = size_by_key.get(&(r.quickxorhash.clone(), r.sha256_hex.clone())) {
            logical_bytes = logical_bytes.saturating_add(sz);
        }
    }
    let bytes_saved = logical_bytes.saturating_sub(physical_bytes);
    Ok(CasTelemetry {
        logical_bytes,
        physical_bytes,
        bytes_saved,
        dedup_ratio: compute_dedup_ratio(logical_bytes, physical_bytes),
        live_blobs,
        logical_refs: refs.len(),
    })
}

/// Renders Pass 10 sync, conflict-merge, SharePoint retention, CAS dedup, throttle, vault, and
/// error telemetry in deterministic Prometheus 0.0.4 text exposition format.
#[must_use]
pub fn render_telemetry_prometheus(snapshot: &MetricsSnapshot) -> String {
    let mut out = String::with_capacity(2048);

    out.push_str(
        "# HELP onedrive_sync_bytes_uploaded_total Total bytes uploaded to OneDrive per drive.\n",
    );
    out.push_str("# TYPE onedrive_sync_bytes_uploaded_total counter\n");
    for d in &snapshot.drives {
        out.push_str(&format!(
            "onedrive_sync_bytes_uploaded_total{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.bytes_uploaded_total
        ));
    }

    out.push_str(
        "# HELP onedrive_sync_bytes_downloaded_total Total bytes downloaded from OneDrive per drive.\n",
    );
    out.push_str("# TYPE onedrive_sync_bytes_downloaded_total counter\n");
    for d in &snapshot.drives {
        out.push_str(&format!(
            "onedrive_sync_bytes_downloaded_total{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.bytes_downloaded_total
        ));
    }

    out.push_str(
        "# HELP onedrive_sync_conflicts_auto_merged_total Total conflicts automatically merged via 3-way semantic merge per drive.\n",
    );
    out.push_str("# TYPE onedrive_sync_conflicts_auto_merged_total counter\n");
    for d in &snapshot.drives {
        out.push_str(&format!(
            "onedrive_sync_conflicts_auto_merged_total{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.conflicts_auto_merged_total
        ));
    }

    out.push_str(
        "# HELP onedrive_sharepoint_retention_blocked_total Total sync operations blocked by SharePoint retention labels or record locks per drive.\n",
    );
    out.push_str("# TYPE onedrive_sharepoint_retention_blocked_total counter\n");
    for d in &snapshot.drives {
        out.push_str(&format!(
            "onedrive_sharepoint_retention_blocked_total{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.sharepoint_retention_blocked_total
        ));
    }

    out.push_str(
        "# HELP onedrive_cas_dedup_ratio Content-Addressed Store deduplication savings ratio (0.0 to 1.0).\n",
    );
    out.push_str("# TYPE onedrive_cas_dedup_ratio gauge\n");
    out.push_str(&format!(
        "onedrive_cas_dedup_ratio {:.6}\n",
        snapshot.cas.dedup_ratio
    ));

    out.push_str(
        "# HELP onedrive_cas_logical_bytes Total logical bytes referenced in the Content-Addressed Store.\n",
    );
    out.push_str("# TYPE onedrive_cas_logical_bytes gauge\n");
    out.push_str(&format!(
        "onedrive_cas_logical_bytes {}\n",
        snapshot.cas.logical_bytes
    ));

    out.push_str(
        "# HELP onedrive_cas_physical_bytes Total unique physical bytes stored in the Content-Addressed Store.\n",
    );
    out.push_str("# TYPE onedrive_cas_physical_bytes gauge\n");
    out.push_str(&format!(
        "onedrive_cas_physical_bytes {}\n",
        snapshot.cas.physical_bytes
    ));

    out.push_str(
        "# HELP onedrive_cas_bytes_saved Total local storage bytes saved by CAS deduplication.\n",
    );
    out.push_str("# TYPE onedrive_cas_bytes_saved gauge\n");
    out.push_str(&format!(
        "onedrive_cas_bytes_saved {}\n",
        snapshot.cas.bytes_saved
    ));

    out.push_str("# HELP onedrive_sync_errors_total Total sync errors encountered per drive.\n");
    out.push_str("# TYPE onedrive_sync_errors_total counter\n");
    for d in &snapshot.drives {
        out.push_str(&format!(
            "onedrive_sync_errors_total{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.sync_errors_total
        ));
    }

    out.push_str(
        "# HELP onedrive_throttle_paused Whether synchronization is currently paused (1 = paused, 0 = active).\n",
    );
    out.push_str("# TYPE onedrive_throttle_paused gauge\n");
    for d in &snapshot.drives {
        out.push_str(&format!(
            "onedrive_throttle_paused{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            if d.throttle_paused { 1 } else { 0 }
        ));
    }

    out.push_str(
        "# HELP onedrive_throttle_upload_limit_bytes_per_second Effective scheduled upload limit in bytes/sec (0 = unlimited).\n",
    );
    out.push_str("# TYPE onedrive_throttle_upload_limit_bytes_per_second gauge\n");
    for d in &snapshot.drives {
        out.push_str(&format!(
            "onedrive_throttle_upload_limit_bytes_per_second{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.throttle_upload_limit_bps
        ));
    }

    out.push_str(
        "# HELP onedrive_throttle_download_limit_bytes_per_second Effective scheduled download limit in bytes/sec (0 = unlimited).\n",
    );
    out.push_str("# TYPE onedrive_throttle_download_limit_bytes_per_second gauge\n");
    for d in &snapshot.drives {
        out.push_str(&format!(
            "onedrive_throttle_download_limit_bytes_per_second{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.throttle_download_limit_bps
        ));
    }

    out.push_str(
        "# HELP onedrive_vault_locked Whether the Personal Vault encrypted overlay is locked (1 = locked, 0 = unlocked).\n",
    );
    out.push_str("# TYPE onedrive_vault_locked gauge\n");
    for d in &snapshot.drives {
        out.push_str(&format!(
            "onedrive_vault_locked{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            if d.vault_locked { 1 } else { 0 }
        ));
    }

    out
}

/// Renders the complete unified Prometheus 0.0.4 exposition document combining per-drive status
/// gauges/counters (`onedrive_rs_*`) and Pass 10 sync/retention/CAS/throttle/vault telemetry
/// (`onedrive_sync_*`, `onedrive_sharepoint_*`, `onedrive_cas_*`, `onedrive_throttle_*`, `onedrive_vault_*`).
pub fn render_combined_prometheus(
    db: &SyncDb,
    cas_dir: Option<&Path>,
) -> Result<String, CoreError> {
    let now_ns = current_time_ns();
    let unix_secs = u64::try_from(now_ns.max(0)).unwrap_or(0) / 1_000_000_000;
    render_combined_prometheus_at(db, cas_dir, now_ns, unix_secs)
}

/// Deterministic wall-clock variant of `render_combined_prometheus`.
pub fn render_combined_prometheus_at(
    db: &SyncDb,
    cas_dir: Option<&Path>,
    now_ns: i64,
    unix_secs: u64,
) -> Result<String, CoreError> {
    let status = collect_status_report(db)?;
    let telemetry = collect_metrics_snapshot(db, cas_dir, now_ns, unix_secs)?;
    let mut combined = render_prometheus_metrics(&status);
    combined.push_str(&render_telemetry_prometheus(&telemetry));
    Ok(combined)
}

/// A parsed Prometheus 0.0.4 sample line.
#[derive(Debug, Clone, PartialEq)]
pub struct PrometheusSample {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub value: f64,
}

/// Parsed and grammar-validated Prometheus 0.0.4 exposition document.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedPrometheusDoc {
    pub helps: BTreeMap<String, String>,
    pub types: BTreeMap<String, String>,
    pub samples: Vec<PrometheusSample>,
}

impl ParsedPrometheusDoc {
    /// Looks up the numeric value of an unlabeled metric sample by name.
    #[must_use]
    pub fn get_unlabeled(&self, name: &str) -> Option<f64> {
        self.samples
            .iter()
            .find(|s| s.name == name && s.labels.is_empty())
            .map(|s| s.value)
    }

    /// Looks up the numeric value of a metric sample matching `(name, drive_id)`.
    #[must_use]
    pub fn get_for_drive(&self, name: &str, drive_id: &str) -> Option<f64> {
        self.samples
            .iter()
            .find(|s| {
                s.name == name && s.labels.get("drive_id").map(String::as_str) == Some(drive_id)
            })
            .map(|s| s.value)
    }
}

/// Strictly parses and validates a Prometheus 0.0.4 text exposition payload.
///
/// Enforces:
/// - Valid metric identifier names (`[a-zA-Z_:][a-zA-Z0-9_:]*`)
/// - Valid `# TYPE` kinds (`counter`, `gauge`, `histogram`, `summary`, `untyped`)
/// - Every emitted sample belongs to a metric family with both `# HELP` and `# TYPE`
/// - Valid label syntax and finite numeric values
/// - Zero duplicate `(metric_name, labels)` series in a single scrape
pub fn parse_prometheus_text(text: &str) -> Result<ParsedPrometheusDoc, CoreError> {
    let mut helps: BTreeMap<String, String> = BTreeMap::new();
    let mut types: BTreeMap<String, String> = BTreeMap::new();
    let mut samples: Vec<PrometheusSample> = Vec::new();
    let mut seen_series: BTreeSet<(String, BTreeMap<String, String>)> = BTreeSet::new();

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let Some((name, desc)) = rest.split_once(' ') else {
                return Err(CoreError::JournalCorrupt(format!(
                    "prometheus line {line_no}: malformed # HELP"
                )));
            };
            if !is_valid_metric_name(name) {
                return Err(CoreError::JournalCorrupt(format!(
                    "prometheus line {line_no}: invalid metric name '{name}'"
                )));
            }
            helps.insert(name.to_string(), desc.to_string());
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let Some((name, kind)) = rest.split_once(' ') else {
                return Err(CoreError::JournalCorrupt(format!(
                    "prometheus line {line_no}: malformed # TYPE"
                )));
            };
            if !is_valid_metric_name(name) {
                return Err(CoreError::JournalCorrupt(format!(
                    "prometheus line {line_no}: invalid metric name '{name}'"
                )));
            }
            if !matches!(
                kind.trim(),
                "counter" | "gauge" | "histogram" | "summary" | "untyped"
            ) {
                return Err(CoreError::JournalCorrupt(format!(
                    "prometheus line {line_no}: invalid metric type '{kind}'"
                )));
            }
            types.insert(name.to_string(), kind.trim().to_string());
            continue;
        }
        if line.starts_with('#') {
            continue;
        }

        let (metric_part, value_str) = split_metric_and_value(line).ok_or_else(|| {
            CoreError::JournalCorrupt(format!(
                "prometheus line {line_no}: missing whitespace between sample and value"
            ))
        })?;
        let (name, labels) = parse_metric_and_labels(metric_part, line_no)?;
        if !is_valid_metric_name(&name) {
            return Err(CoreError::JournalCorrupt(format!(
                "prometheus line {line_no}: invalid metric name '{name}'"
            )));
        }
        let value: f64 = value_str.parse().map_err(|_| {
            CoreError::JournalCorrupt(format!(
                "prometheus line {line_no}: invalid float value '{value_str}'"
            ))
        })?;
        if !value.is_finite() {
            return Err(CoreError::JournalCorrupt(format!(
                "prometheus line {line_no}: non-finite metric value '{value_str}'"
            )));
        }
        if !helps.contains_key(&name) || !types.contains_key(&name) {
            return Err(CoreError::JournalCorrupt(format!(
                "prometheus line {line_no}: metric '{name}' missing # HELP or # TYPE declaration"
            )));
        }
        if !seen_series.insert((name.clone(), labels.clone())) {
            return Err(CoreError::JournalCorrupt(format!(
                "prometheus line {line_no}: duplicate metric series for '{name}'"
            )));
        }
        samples.push(PrometheusSample {
            name,
            labels,
            value,
        });
    }

    Ok(ParsedPrometheusDoc {
        helps,
        types,
        samples,
    })
}

fn is_valid_metric_name(name: &str) -> bool {
    let mut chars = name.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b':') {
        return false;
    }
    chars.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

fn is_valid_label_name(name: &str) -> bool {
    let mut chars = name.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    chars.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn split_metric_and_value(line: &str) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch.is_ascii_whitespace() {
            let lhs = line.get(..idx)?;
            let rhs = line.get(idx..)?.trim();
            let val_tok = rhs.split_whitespace().next()?;
            return Some((lhs, val_tok));
        }
    }
    None
}

fn parse_metric_and_labels(
    metric_part: &str,
    line_no: usize,
) -> Result<(String, BTreeMap<String, String>), CoreError> {
    let Some((name, rest)) = metric_part.split_once('{') else {
        return Ok((metric_part.to_string(), BTreeMap::new()));
    };
    let Some(inner) = rest.strip_suffix('}') else {
        return Err(CoreError::JournalCorrupt(format!(
            "prometheus line {line_no}: unclosed label brace"
        )));
    };
    let mut labels = BTreeMap::new();
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while bytes
            .get(i)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b',')
        {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while bytes.get(i).is_some_and(|b| *b != b'=') {
            i += 1;
        }
        let key = inner.get(key_start..i).map(str::trim).unwrap_or_default();
        if !is_valid_label_name(key) {
            return Err(CoreError::JournalCorrupt(format!(
                "prometheus line {line_no}: invalid label name '{key}'"
            )));
        }
        if bytes.get(i) != Some(&b'=') || bytes.get(i + 1) != Some(&b'"') {
            return Err(CoreError::JournalCorrupt(format!(
                "prometheus line {line_no}: expected =\" after label '{key}'"
            )));
        }
        i += 2;
        let mut val_bytes: Vec<u8> = Vec::new();
        let mut closed = false;
        while let Some(&b) = bytes.get(i) {
            i += 1;
            if b == b'\\' {
                let next = bytes.get(i).copied().ok_or_else(|| {
                    CoreError::JournalCorrupt(format!(
                        "prometheus line {line_no}: dangling escape in label value"
                    ))
                })?;
                i += 1;
                match next {
                    b'n' => val_bytes.push(b'\n'),
                    b'"' => val_bytes.push(b'"'),
                    b'\\' => val_bytes.push(b'\\'),
                    other => val_bytes.push(other),
                }
            } else if b == b'"' {
                closed = true;
                break;
            } else {
                val_bytes.push(b);
            }
        }
        if !closed {
            return Err(CoreError::JournalCorrupt(format!(
                "prometheus line {line_no}: unclosed quote in label '{key}'"
            )));
        }
        let val = String::from_utf8(val_bytes).map_err(|_| {
            CoreError::JournalCorrupt(format!(
                "prometheus line {line_no}: invalid UTF-8 in label '{key}'"
            ))
        })?;
        labels.insert(key.to_string(), val);
    }
    Ok((name.to_string(), labels))
}

fn escape_prom_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_registry_renders_and_validates_strictly() {
        let reg = MetricsRegistry::new();
        reg.add_bytes_uploaded(12_345);
        reg.add_bytes_downloaded(6_789);
        reg.inc_conflicts_auto_merged(3);
        reg.inc_sharepoint_retention_blocked(2);
        reg.inc_sync_errors(1);
        reg.set_cas_bytes(100_000, 25_000);
        reg.set_throttle_state(true, 262_144, 1_048_576);
        reg.set_vault_state(true, true);

        let body = reg.render_prometheus("me");
        let parsed = parse_prometheus_text(&body).expect("valid prom 0.0.4");
        assert_eq!(
            parsed.get_for_drive("onedrive_sync_bytes_uploaded_total", "me"),
            Some(12_345.0)
        );
        assert_eq!(
            parsed.get_for_drive("onedrive_sync_conflicts_auto_merged_total", "me"),
            Some(3.0)
        );
        assert_eq!(
            parsed.get_for_drive("onedrive_sharepoint_retention_blocked_total", "me"),
            Some(2.0)
        );
        assert_eq!(parsed.get_unlabeled("onedrive_cas_dedup_ratio"), Some(0.75));
        assert_eq!(
            parsed.get_for_drive("onedrive_sync_errors_total", "me"),
            Some(1.0)
        );
        assert_eq!(
            parsed.get_for_drive("onedrive_throttle_paused", "me"),
            Some(1.0)
        );
        assert_eq!(
            parsed.get_for_drive("onedrive_vault_locked", "me"),
            Some(1.0)
        );
    }
}
