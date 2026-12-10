use crate::db::{PlaceholderState, SyncDb, DB_SCHEMA_VERSION};
use crate::local_sync::load_ignore_rules;
use crate::policy::{validate_directory_tree, IgnoreRules};
use crate::security::{classify_non_regular_entry, LocalSpecialKind};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Per-drive production observability snapshot derived from the SQLite WAL sync database.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveStatusSummary {
    pub drive_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    pub display_name: String,
    pub local_root: String,
    pub files_on_demand: bool,
    pub tracked_files: usize,
    pub tracked_dirs: usize,
    pub hydrated_files: usize,
    pub hydrated_bytes: u64,
    pub pinned_files: usize,
    pub pinned_bytes: u64,
    pub cloud_only_files: usize,
    pub cloud_only_bytes: u64,
    pub pending_uploads: usize,
    pub pending_upload_bytes: u64,
    pub pending_downloads: usize,
    pub pending_download_bytes: u64,
    pub active_conflicts: usize,
    pub active_conflict_paths: Vec<String>,
    pub delta_link_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_delta_timestamp_ns: Option<i64>,
    pub total_sync_cycles: u64,
    pub total_uploads: u64,
    pub total_downloads: u64,
    pub total_conflicts_resolved: u64,
    pub total_resync_410: u64,
}

/// Top-level JSON status report returned by `onedrive-rs status --json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncStatusReport {
    pub version: String,
    pub schema_version: u32,
    pub journal_mode: String,
    pub total_drives: usize,
    pub total_active_conflicts: usize,
    pub healthy: bool,
    pub drives: Vec<DriveStatusSummary>,
}

/// Collects a deterministic, read-only `SyncStatusReport` across all registered drives in `db`.
pub fn collect_status_report(db: &SyncDb) -> Result<SyncStatusReport, CoreError> {
    let journal_mode = db.journal_mode()?;
    let drives_meta = db.list_drives()?;
    let mut drives = Vec::with_capacity(drives_meta.len());
    let mut total_active_conflicts = 0usize;

    for drv in drives_meta {
        let items = db.list_items_for_drive(&drv.drive_id)?;
        let pending_uploads = db.list_pending_uploads_for_drive(&drv.drive_id)?;
        let pending_downloads = db.list_pending_downloads_for_drive(&drv.drive_id)?;
        let conflicts = db.list_active_conflicts_for_drive(&drv.drive_id)?;
        let last_delta_timestamp_ns = db.get_drive_last_sync_ns(&drv.drive_id)?;

        let mut tracked_files = 0usize;
        let mut tracked_dirs = 0usize;
        let mut hydrated_files = 0usize;
        let mut hydrated_bytes = 0u64;
        let mut pinned_files = 0usize;
        let mut pinned_bytes = 0u64;
        let mut cloud_only_files = 0usize;
        let mut cloud_only_bytes = 0u64;

        for item in &items {
            if item.is_dir {
                tracked_dirs += 1;
                continue;
            }
            tracked_files += 1;
            match item.placeholder_state {
                PlaceholderState::Hydrated => {
                    hydrated_files += 1;
                    hydrated_bytes = hydrated_bytes.saturating_add(item.size);
                }
                PlaceholderState::Pinned => {
                    pinned_files += 1;
                    pinned_bytes = pinned_bytes.saturating_add(item.size);
                }
                PlaceholderState::Dehydrated => {
                    cloud_only_files += 1;
                    cloud_only_bytes = cloud_only_bytes.saturating_add(item.size);
                }
            }
        }

        let pending_upload_bytes: u64 = pending_uploads
            .iter()
            .fold(0u64, |acc, u| acc.saturating_add(u.total_size));
        let pending_download_bytes: u64 = pending_downloads
            .iter()
            .fold(0u64, |acc, d| acc.saturating_add(d.bytes_downloaded));

        let active_conflict_paths: Vec<String> =
            conflicts.iter().map(|c| c.original_path.clone()).collect();
        total_active_conflicts = total_active_conflicts.saturating_add(conflicts.len());

        let total_sync_cycles = db.count_audit_events_for_drive(&drv.drive_id, "sync_complete")?;
        let uploads_simple = db.count_audit_events_for_drive(&drv.drive_id, "upload_simple")?;
        let uploads_conc =
            db.count_audit_events_for_drive(&drv.drive_id, "upload_simple_concurrent")?;
        let uploads_chunked =
            db.count_audit_events_for_drive(&drv.drive_id, "upload_chunked_complete")?;
        let total_uploads = uploads_simple
            .saturating_add(uploads_conc)
            .saturating_add(uploads_chunked);

        let dl_seq = db.count_audit_events_for_drive(&drv.drive_id, "download")?;
        let dl_conc = db.count_audit_events_for_drive(&drv.drive_id, "download_concurrent")?;
        let dl_hydrate = db.count_audit_events_for_drive(&drv.drive_id, "hydrate")?;
        let total_downloads = dl_seq.saturating_add(dl_conc).saturating_add(dl_hydrate);

        let total_conflicts_resolved =
            db.count_audit_events_for_drive(&drv.drive_id, "conflict_resolved")?;
        let total_resync_410 =
            db.count_audit_events_for_drive(&drv.drive_id, "delta_410_resync_required")?;

        drives.push(DriveStatusSummary {
            drive_id: drv.drive_id,
            site_id: drv.site_id,
            display_name: drv.display_name,
            local_root: drv.local_root,
            files_on_demand: drv.files_on_demand,
            tracked_files,
            tracked_dirs,
            hydrated_files,
            hydrated_bytes,
            pinned_files,
            pinned_bytes,
            cloud_only_files,
            cloud_only_bytes,
            pending_uploads: pending_uploads.len(),
            pending_upload_bytes,
            pending_downloads: pending_downloads.len(),
            pending_download_bytes,
            active_conflicts: conflicts.len(),
            active_conflict_paths,
            delta_link_present: drv.delta_link.is_some(),
            last_delta_timestamp_ns,
            total_sync_cycles,
            total_uploads,
            total_downloads,
            total_conflicts_resolved,
            total_resync_410,
        });
    }

    let total_drives = drives.len();
    let healthy = total_active_conflicts == 0;

    Ok(SyncStatusReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        schema_version: DB_SCHEMA_VERSION,
        journal_mode,
        total_drives,
        total_active_conflicts,
        healthy,
        drives,
    })
}

/// Structured diagnostic & repair report returned by `onedrive-rs doctor`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorReport {
    pub ok: bool,
    pub dry_run: bool,
    pub sqlite_integrity_ok: bool,
    pub sqlite_integrity_messages: Vec<String>,
    pub journal_mode: String,
    pub orphan_part_files_found: Vec<String>,
    pub orphan_part_files_removed: Vec<String>,
    pub stale_pending_downloads_removed: usize,
    pub broken_symlinks: Vec<String>,
    pub escaping_symlinks: Vec<String>,
    pub special_files: Vec<String>,
    pub policy_violations: usize,
    pub case_collisions: usize,
    pub active_conflicts: usize,
}

/// Runs `onedrive-rs doctor`: SQLite `PRAGMA integrity_check`, orphan `.part`/temp cleanup,
/// stale pending-download pruning, broken/escaping symlink & special-file scan, and OneDrive
/// filename/path policy audit.
pub fn run_doctor(
    db: &mut SyncDb,
    root_dir: &Path,
    repair: bool,
) -> Result<DoctorReport, CoreError> {
    let sqlite_integrity_messages = db.integrity_check()?;
    let sqlite_integrity_ok = sqlite_integrity_messages.len() == 1
        && sqlite_integrity_messages
            .first()
            .is_some_and(|m| m.eq_ignore_ascii_case("ok"));
    let journal_mode = db.journal_mode()?;

    // Collect every active `.part` path referenced by pending_downloads across all drives.
    let drives = db.list_drives()?;
    let mut active_part_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut stale_pending_downloads: Vec<(String, String)> = Vec::new();
    let mut active_conflicts = 0usize;

    for drv in &drives {
        let pds = db.list_pending_downloads_for_drive(&drv.drive_id)?;
        for pd in pds {
            let pb = PathBuf::from(&pd.part_path);
            if pb.is_file() {
                active_part_paths.insert(pb);
            } else {
                stale_pending_downloads.push((drv.drive_id.clone(), pd.local_path.clone()));
            }
        }
        active_conflicts = active_conflicts
            .saturating_add(db.list_active_conflicts_for_drive(&drv.drive_id)?.len());
    }

    let mut stale_pending_downloads_removed = 0usize;
    if repair && !stale_pending_downloads.is_empty() {
        let prev_drive = db.active_drive_id().to_string();
        for (drv_id, local_path) in &stale_pending_downloads {
            db.set_active_drive(drv_id)?;
            if db.remove_pending_download(local_path)? {
                stale_pending_downloads_removed += 1;
            }
        }
        db.set_active_drive(&prev_drive)?;
    }

    // Walk local sync root deterministically to detect orphan `.part`/tmp files, broken/escaping symlinks, special files.
    let mut orphan_part_files_found = Vec::new();
    let mut orphan_part_files_removed = Vec::new();
    let mut broken_symlinks = Vec::new();
    let mut escaping_symlinks = Vec::new();
    let mut special_files = Vec::new();

    if root_dir.is_dir() {
        let canonical_root = fs::canonicalize(root_dir).unwrap_or_else(|_| root_dir.to_path_buf());
        scan_doctor_tree(
            root_dir,
            &canonical_root,
            root_dir,
            &active_part_paths,
            &mut orphan_part_files_found,
            &mut broken_symlinks,
            &mut escaping_symlinks,
            &mut special_files,
        )?;
    }

    orphan_part_files_found.sort();
    broken_symlinks.sort();
    escaping_symlinks.sort();
    special_files.sort();

    if repair {
        for rel in &orphan_part_files_found {
            let full = root_dir.join(rel);
            if full.is_file() && fs::remove_file(&full).is_ok() {
                orphan_part_files_removed.push(rel.clone());
            }
        }
        orphan_part_files_removed.sort();
    }

    // Policy & case-collision scan
    let (policy_violations, case_collisions) = if root_dir.is_dir() {
        let rules = load_ignore_rules(root_dir, &IgnoreRules::default())?;
        let val = validate_directory_tree(root_dir, &rules)?;
        (val.violations.len(), val.case_collisions.len())
    } else {
        (0, 0)
    };

    if repair {
        let _ = db.append_audit(
            "doctor_run",
            None,
            None,
            &format!(
                "integrity_ok={sqlite_integrity_ok} orphan_removed={} stale_downloads_removed={} broken_symlinks={} escaping_symlinks={} policy_violations={} conflicts={active_conflicts}",
                orphan_part_files_removed.len(),
                stale_pending_downloads_removed,
                broken_symlinks.len(),
                escaping_symlinks.len(),
                policy_violations
            ),
        );
    }

    let unresolved_orphans = orphan_part_files_found
        .len()
        .saturating_sub(orphan_part_files_removed.len());
    let ok = sqlite_integrity_ok
        && unresolved_orphans == 0
        && broken_symlinks.is_empty()
        && escaping_symlinks.is_empty()
        && special_files.is_empty()
        && policy_violations == 0
        && case_collisions == 0
        && active_conflicts == 0;

    Ok(DoctorReport {
        ok,
        dry_run: !repair,
        sqlite_integrity_ok,
        sqlite_integrity_messages,
        journal_mode,
        orphan_part_files_found,
        orphan_part_files_removed,
        stale_pending_downloads_removed,
        broken_symlinks,
        escaping_symlinks,
        special_files,
        policy_violations,
        case_collisions,
        active_conflicts,
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_doctor_tree(
    root: &Path,
    canonical_root: &Path,
    current: &Path,
    active_parts: &BTreeSet<PathBuf>,
    orphan_parts: &mut Vec<String>,
    broken_symlinks: &mut Vec<String>,
    escaping_symlinks: &mut Vec<String>,
    special_files: &mut Vec<String>,
) -> Result<(), CoreError> {
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(current)? {
        entries.push(entry_res?.path());
    }
    entries.sort();

    for path in entries {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.starts_with(".onedrive-rs-state.db")
            || name == ".onedrive-rs-vault.session"
            || name == ".onedrive-rs-cas"
        {
            continue;
        }
        let Ok(rel_os) = path.strip_prefix(root) else {
            continue;
        };
        let rel = rel_os
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if rel.is_empty() {
            continue;
        }

        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };

        if meta.file_type().is_symlink() {
            match fs::canonicalize(&path) {
                Err(_) => broken_symlinks.push(rel),
                Ok(target) => {
                    if !target.starts_with(canonical_root) {
                        escaping_symlinks.push(rel);
                    }
                }
            }
            continue;
        }

        if let Some((kind, _detail)) = classify_non_regular_entry(root, &path, &meta) {
            if kind != LocalSpecialKind::Symlink && kind != LocalSpecialKind::SymlinkEscape {
                special_files.push(format!("{rel} ({kind:?})"));
            }
            continue;
        }

        if meta.is_dir() {
            scan_doctor_tree(
                root,
                canonical_root,
                &path,
                active_parts,
                orphan_parts,
                broken_symlinks,
                escaping_symlinks,
                special_files,
            )?;
        } else if meta.is_file() {
            let lower = name.to_ascii_lowercase();
            let is_orphan_candidate = lower.ends_with(".part")
                || name.starts_with(".onedrive-rs-tmp-")
                || name.starts_with(".onedrive-rs-cred-tmp-");
            if is_orphan_candidate && !active_parts.contains(&path) {
                orphan_parts.push(rel);
            }
        }
    }
    Ok(())
}

/// Renders a deterministic Prometheus 0.0.4 text exposition document from `SyncStatusReport`.
#[must_use]
pub fn render_prometheus_metrics(report: &SyncStatusReport) -> String {
    let mut out = String::with_capacity(2048);

    out.push_str(
        "# HELP onedrive_rs_up Whether the onedrive-rs state store is reachable (1 = up).\n",
    );
    out.push_str("# TYPE onedrive_rs_up gauge\n");
    out.push_str("onedrive_rs_up 1\n");

    out.push_str("# HELP onedrive_rs_info Build and SQLite schema information.\n");
    out.push_str("# TYPE onedrive_rs_info gauge\n");
    out.push_str(&format!(
        "onedrive_rs_info{{version=\"{}\",schema_version=\"{}\",journal_mode=\"{}\"}} 1\n",
        escape_prom_label(&report.version),
        report.schema_version,
        escape_prom_label(&report.journal_mode)
    ));

    out.push_str(
        "# HELP onedrive_rs_drives_total Total registered drives in the SQLite WAL database.\n",
    );
    out.push_str("# TYPE onedrive_rs_drives_total gauge\n");
    out.push_str(&format!(
        "onedrive_rs_drives_total {}\n",
        report.total_drives
    ));

    out.push_str("# HELP onedrive_rs_tracked_files Number of tracked files per drive.\n");
    out.push_str("# TYPE onedrive_rs_tracked_files gauge\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_tracked_files{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.tracked_files
        ));
    }

    out.push_str("# HELP onedrive_rs_tracked_dirs Number of tracked directories per drive.\n");
    out.push_str("# TYPE onedrive_rs_tracked_dirs gauge\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_tracked_dirs{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.tracked_dirs
        ));
    }

    out.push_str("# HELP onedrive_rs_hydrated_files Number of locally hydrated files per drive.\n");
    out.push_str("# TYPE onedrive_rs_hydrated_files gauge\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_hydrated_files{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.hydrated_files
        ));
    }

    out.push_str(
        "# HELP onedrive_rs_hydrated_bytes Total hydrated bytes on local disk per drive.\n",
    );
    out.push_str("# TYPE onedrive_rs_hydrated_bytes gauge\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_hydrated_bytes{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.hydrated_bytes
        ));
    }

    out.push_str("# HELP onedrive_rs_pinned_files Number of AlwaysKeep pinned files per drive.\n");
    out.push_str("# TYPE onedrive_rs_pinned_files gauge\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_pinned_files{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.pinned_files
        ));
    }

    out.push_str(
        "# HELP onedrive_rs_pinned_bytes Total bytes of AlwaysKeep pinned files per drive.\n",
    );
    out.push_str("# TYPE onedrive_rs_pinned_bytes gauge\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_pinned_bytes{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.pinned_bytes
        ));
    }

    out.push_str("# HELP onedrive_rs_cloud_only_files Number of CloudOnly dehydrated placeholders per drive.\n");
    out.push_str("# TYPE onedrive_rs_cloud_only_files gauge\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_cloud_only_files{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.cloud_only_files
        ));
    }

    out.push_str("# HELP onedrive_rs_cloud_only_bytes Total remote bytes represented by CloudOnly placeholders per drive.\n");
    out.push_str("# TYPE onedrive_rs_cloud_only_bytes gauge\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_cloud_only_bytes{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.cloud_only_bytes
        ));
    }

    out.push_str(
        "# HELP onedrive_rs_pending_uploads Number of active resumable uploads per drive.\n",
    );
    out.push_str("# TYPE onedrive_rs_pending_uploads gauge\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_pending_uploads{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.pending_uploads
        ));
    }

    out.push_str("# HELP onedrive_rs_pending_downloads Number of active resumable .part downloads per drive.\n");
    out.push_str("# TYPE onedrive_rs_pending_downloads gauge\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_pending_downloads{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.pending_downloads
        ));
    }

    out.push_str(
        "# HELP onedrive_rs_active_conflicts Number of unresolved sync conflicts per drive.\n",
    );
    out.push_str("# TYPE onedrive_rs_active_conflicts gauge\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_active_conflicts{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.active_conflicts
        ));
    }

    out.push_str("# HELP onedrive_rs_last_delta_timestamp_seconds Unix timestamp (seconds) of the last completed delta sync per drive.\n");
    out.push_str("# TYPE onedrive_rs_last_delta_timestamp_seconds gauge\n");
    for d in &report.drives {
        let secs = d
            .last_delta_timestamp_ns
            .map(|ns| (ns as f64) / 1_000_000_000.0)
            .unwrap_or(0.0);
        out.push_str(&format!(
            "onedrive_rs_last_delta_timestamp_seconds{{drive_id=\"{}\"}} {:.3}\n",
            escape_prom_label(&d.drive_id),
            secs
        ));
    }

    out.push_str("# HELP onedrive_rs_sync_cycles_total Total completed sync cycles per drive.\n");
    out.push_str("# TYPE onedrive_rs_sync_cycles_total counter\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_sync_cycles_total{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.total_sync_cycles
        ));
    }

    out.push_str("# HELP onedrive_rs_uploads_total Total completed file uploads per drive.\n");
    out.push_str("# TYPE onedrive_rs_uploads_total counter\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_uploads_total{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.total_uploads
        ));
    }

    out.push_str("# HELP onedrive_rs_downloads_total Total completed file downloads and hydrations per drive.\n");
    out.push_str("# TYPE onedrive_rs_downloads_total counter\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_downloads_total{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.total_downloads
        ));
    }

    out.push_str("# HELP onedrive_rs_conflicts_resolved_total Total explicitly resolved conflicts per drive.\n");
    out.push_str("# TYPE onedrive_rs_conflicts_resolved_total counter\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_conflicts_resolved_total{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.total_conflicts_resolved
        ));
    }

    out.push_str("# HELP onedrive_rs_resync_410_total Total HTTP 410 Gone / resyncRequired full delta recoveries per drive.\n");
    out.push_str("# TYPE onedrive_rs_resync_410_total counter\n");
    for d in &report.drives {
        out.push_str(&format!(
            "onedrive_rs_resync_410_total{{drive_id=\"{}\"}} {}\n",
            escape_prom_label(&d.drive_id),
            d.total_resync_410
        ));
    }

    out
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

/// Lightweight pure-`std` HTTP server exposing Prometheus `/metrics` and JSON `/healthz`
/// backed by live reads of the SQLite WAL sync database.
pub struct MetricsHttpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MetricsHttpServer {
    /// Starts a background HTTP `/metrics` & `/healthz` listener bound to `bind_addr` (e.g. `"127.0.0.1:0"`).
    pub fn start(bind_addr: &str, db_path: PathBuf) -> Result<Self, CoreError> {
        Self::start_with_cas(bind_addr, db_path, None)
    }

    /// Starts a background HTTP `/metrics` & `/healthz` listener with an optional external CAS directory.
    pub fn start_with_cas(
        bind_addr: &str,
        db_path: PathBuf,
        cas_dir: Option<PathBuf>,
    ) -> Result<Self, CoreError> {
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle_metrics_conn(stream, &db_path, cas_dir.as_deref());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    /// Returns the bound local socket address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the full `http://<addr>/metrics` URL.
    #[must_use]
    pub fn metrics_url(&self) -> String {
        format!("http://{}/metrics", self.addr)
    }

    /// Returns the full `http://<addr>/healthz` URL.
    #[must_use]
    pub fn healthz_url(&self) -> String {
        format!("http://{}/healthz", self.addr)
    }

    /// Gracefully stops the metrics HTTP server thread.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MetricsHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_metrics_conn(
    mut stream: TcpStream,
    db_path: &Path,
    cas_dir: Option<&Path>,
) -> Result<(), CoreError> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Ok(());
    }
    // Drain request headers cleanly.
    loop {
        let mut hdr = String::new();
        let read = reader.read_line(&mut hdr)?;
        if read == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }

    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/");

    match path {
        "/metrics" => {
            let db = SyncDb::open(db_path)?;
            let body = crate::metrics::render_combined_prometheus(&db, cas_dir)?;
            write_http_response(
                &mut stream,
                200,
                "OK",
                "text/plain; version=0.0.4; charset=utf-8",
                body.as_bytes(),
            )?;
        }
        "/healthz" => {
            let db = SyncDb::open(db_path)?;
            let report = collect_status_report(&db)?;
            let body = serde_json::to_vec_pretty(&report)?;
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/json; charset=utf-8",
                &body,
            )?;
        }
        _ => {
            let body = b"Not Found\n";
            write_http_response(
                &mut stream,
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                body,
            )?;
        }
    }
    Ok(())
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), CoreError> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}
