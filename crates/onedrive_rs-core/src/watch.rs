use crate::disk_sync::{DiskSyncClient, DiskSyncReport};
use crate::local_sync::{load_ignore_rules, load_sync_list};
use crate::policy::{normalize_rel_path, IgnoreRules, SyncList, SYNC_LIST_FILENAME};
use crate::sync_engine::SyncAction;
use crate::CoreError;
use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, PollWatcher, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Cooperative graceful shutdown token for the continuous `watch` daemon.
#[derive(Debug, Clone, Default)]
pub struct WatchShutdownToken {
    flag: Arc<AtomicBool>,
}

impl WatchShutdownToken {
    /// Creates a fresh active (non-triggered) shutdown token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals the watch daemon to complete any in-flight sync cycle and exit cleanly.
    pub fn trigger(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    /// Returns `true` once shutdown has been requested.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

/// Configuration for the continuous `watch` daemon.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchConfig {
    /// Debounce quiet window in milliseconds for coalescing event bursts and atomic editor saves.
    pub debounce_ms: u64,
    /// Periodic Microsoft Graph `/delta` polling interval in milliseconds for remote changes.
    pub poll_interval_ms: u64,
    /// Force deterministic polling watcher fallback instead of native OS notifications.
    pub use_poll_fallback: bool,
    /// Whether to run an initial `sync_once()` immediately upon daemon startup.
    pub initial_sync: bool,
    /// Optional upper bound on total sync cycles (useful for bounded CLI runs and tests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cycles: Option<usize>,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            debounce_ms: 250,
            poll_interval_ms: 2_000,
            use_poll_fallback: false,
            initial_sync: true,
            max_cycles: None,
        }
    }
}

/// Summary statistics returned when the continuous `watch` daemon shuts down.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchStats {
    pub sync_cycles: usize,
    pub fs_events_received: usize,
    pub coalesced_batches: usize,
    pub coalesced_paths_total: usize,
    pub uploads_triggered: usize,
    pub downloads_triggered: usize,
    pub resyncs_410: usize,
    pub used_poll_fallback: bool,
    pub stopped_cleanly: bool,
}

/// Low-level filesystem event kind fed into `EventCoalescer`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RawFsEventKind {
    Create,
    Modify,
    Remove,
    RenameFrom,
    RenameTo,
    RenamePair { to: String },
}

/// Raw filesystem event normalized to a slash-separated sync-root-relative path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawFsEvent {
    pub rel_path: String,
    pub kind: RawFsEventKind,
    pub timestamp_ms: u64,
    #[serde(default)]
    pub is_dir: bool,
}

/// Debounced and coalesced filesystem change emitted by `EventCoalescer`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CoalescedEventKind {
    Upsert,
    Delete,
    Rename { from: String },
}

/// A single clean, debounced change ready to trigger sync.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CoalescedEvent {
    pub rel_path: String,
    pub kind: CoalescedEventKind,
}

#[derive(Debug, Clone)]
struct PendingEntry {
    created_in_burst: bool,
    deleted_in_burst: bool,
    modified_in_burst: bool,
    renamed_from: Option<String>,
    is_dir: bool,
    last_event_ms: u64,
}

/// Deterministic filesystem event burst debouncer and atomic editor-save coalescer.
///
/// Coalesces rapid bursts of writes, cancels ephemeral create+delete pairs, and collapses
/// atomic editor save sequences (`create/write .tmp -> rename .tmp -> doc.md`) into a single
/// clean `Upsert("doc.md")` with zero spurious `.tmp` uploads.
#[derive(Debug, Clone)]
pub struct EventCoalescer {
    debounce_ms: u64,
    pending: BTreeMap<String, PendingEntry>,
    pending_rename_from: Option<(String, bool, u64)>,
}

impl EventCoalescer {
    /// Creates a new `EventCoalescer` with the specified debounce quiet window in milliseconds.
    #[must_use]
    pub fn new(debounce_ms: u64) -> Self {
        Self {
            debounce_ms,
            pending: BTreeMap::new(),
            pending_rename_from: None,
        }
    }

    /// Returns the configured debounce window in milliseconds.
    #[must_use]
    pub fn debounce_ms(&self) -> u64 {
        self.debounce_ms
    }

    /// Returns `true` when there are no buffered events waiting to settle.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty() && self.pending_rename_from.is_none()
    }

    /// Feeds a single raw filesystem event into the coalescer state machine.
    pub fn push(&mut self, event: RawFsEvent) {
        let rel = normalize_rel_path(&event.rel_path);
        if rel.is_empty() {
            return;
        }
        let ts = event.timestamp_ms;

        match event.kind {
            RawFsEventKind::Create => {
                self.flush_stale_rename_from(ts);
                self.record_create(rel, event.is_dir, ts);
            }
            RawFsEventKind::Modify => {
                self.flush_stale_rename_from(ts);
                self.record_modify(rel, event.is_dir, ts);
            }
            RawFsEventKind::Remove => {
                self.flush_stale_rename_from(ts);
                self.record_remove(rel, event.is_dir, ts);
            }
            RawFsEventKind::RenameFrom => {
                if let Some((prev_src, prev_is_dir, prev_ts)) = self.pending_rename_from.take() {
                    self.record_remove(prev_src, prev_is_dir, prev_ts);
                }
                self.pending_rename_from = Some((rel, event.is_dir, ts));
            }
            RawFsEventKind::RenameTo => {
                if let Some((src, src_is_dir, from_ts)) = self.pending_rename_from.take() {
                    if ts.saturating_sub(from_ts) <= self.debounce_ms.max(100) {
                        self.record_rename(src, rel, event.is_dir || src_is_dir, ts);
                    } else {
                        self.record_remove(src, src_is_dir, from_ts);
                        self.record_create(rel, event.is_dir, ts);
                    }
                } else {
                    // File moved into watched root from outside.
                    self.record_create(rel, event.is_dir, ts);
                }
            }
            RawFsEventKind::RenamePair { to } => {
                self.flush_stale_rename_from(ts);
                let dst = normalize_rel_path(&to);
                if dst.is_empty() {
                    self.record_remove(rel, event.is_dir, ts);
                } else {
                    self.record_rename(rel, dst, event.is_dir, ts);
                }
            }
        }
    }

    /// Flushes all events whose quiet window has elapsed by `now_ms`, applying ignore rules,
    /// selective-sync `sync_list`, and editor temp-file filtering.
    pub fn flush_ready(
        &mut self,
        now_ms: u64,
        ignore_rules: &IgnoreRules,
        sync_list: &SyncList,
    ) -> Vec<CoalescedEvent> {
        self.flush_stale_rename_from(now_ms);
        if self.pending_rename_from.is_some() {
            // Wait until an unpaired RenameFrom either pairs or times out.
            return Vec::new();
        }

        let ready_keys: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, entry)| now_ms.saturating_sub(entry.last_event_ms) >= self.debounce_ms)
            .map(|(k, _)| k.clone())
            .collect();

        let mut out = Vec::new();
        for key in ready_keys {
            if let Some(entry) = self.pending.remove(&key) {
                if let Some(evt) = finalize_entry(key, entry, ignore_rules, sync_list) {
                    out.push(evt);
                }
            }
        }
        out.sort();
        out
    }

    /// Force-flushes all buffered events regardless of elapsed quiet window.
    pub fn flush_all(
        &mut self,
        ignore_rules: &IgnoreRules,
        sync_list: &SyncList,
    ) -> Vec<CoalescedEvent> {
        if let Some((src, is_dir, ts)) = self.pending_rename_from.take() {
            self.record_remove(src, is_dir, ts);
        }
        let entries = std::mem::take(&mut self.pending);
        let mut out = Vec::new();
        for (key, entry) in entries {
            if let Some(evt) = finalize_entry(key, entry, ignore_rules, sync_list) {
                out.push(evt);
            }
        }
        out.sort();
        out
    }

    fn flush_stale_rename_from(&mut self, now_ms: u64) {
        if let Some((_, _, from_ts)) = &self.pending_rename_from {
            if now_ms.saturating_sub(*from_ts) >= self.debounce_ms {
                if let Some((src, is_dir, ts)) = self.pending_rename_from.take() {
                    self.record_remove(src, is_dir, ts);
                }
            }
        }
    }

    fn record_create(&mut self, rel: String, is_dir: bool, ts: u64) {
        if let Some(existing) = self.pending.get_mut(&rel) {
            if existing.deleted_in_burst {
                // Unlink + recreate (classic editor save) -> Upsert.
                existing.deleted_in_burst = false;
                existing.modified_in_burst = true;
                existing.is_dir = is_dir;
                existing.last_event_ms = ts;
                return;
            }
            existing.modified_in_burst = true;
            existing.is_dir = is_dir;
            existing.last_event_ms = ts;
            return;
        }
        self.pending.insert(
            rel,
            PendingEntry {
                created_in_burst: true,
                deleted_in_burst: false,
                modified_in_burst: true,
                renamed_from: None,
                is_dir,
                last_event_ms: ts,
            },
        );
    }

    fn record_modify(&mut self, rel: String, is_dir: bool, ts: u64) {
        if let Some(existing) = self.pending.get_mut(&rel) {
            existing.deleted_in_burst = false;
            existing.modified_in_burst = true;
            existing.is_dir = existing.is_dir || is_dir;
            existing.last_event_ms = ts;
            return;
        }
        self.pending.insert(
            rel,
            PendingEntry {
                created_in_burst: false,
                deleted_in_burst: false,
                modified_in_burst: true,
                renamed_from: None,
                is_dir,
                last_event_ms: ts,
            },
        );
    }

    fn record_remove(&mut self, rel: String, is_dir: bool, ts: u64) {
        if let Some(existing) = self.pending.get(&rel) {
            if existing.created_in_burst && existing.renamed_from.is_none() {
                // Ephemeral file created and deleted inside the same debounce burst: cancel cleanly!
                self.pending.remove(&rel);
                return;
            }
        }
        self.pending.insert(
            rel,
            PendingEntry {
                created_in_burst: false,
                deleted_in_burst: true,
                modified_in_burst: false,
                renamed_from: None,
                is_dir,
                last_event_ms: ts,
            },
        );
    }

    fn record_rename(&mut self, src: String, dst: String, is_dir: bool, ts: u64) {
        if src == dst {
            self.record_modify(dst, is_dir, ts);
            return;
        }

        let src_entry = self.pending.remove(&src);
        let src_is_atomic_temp = is_editor_temp_path(&src)
            || src_entry
                .as_ref()
                .is_some_and(|e| e.created_in_burst && e.renamed_from.is_none());

        if src_is_atomic_temp {
            // Atomic editor save: `write .tmp -> rename .tmp -> doc.md`!
            // Drop `.tmp` completely and emit one clean Upsert for `dst`.
            let dst_entry = self.pending.entry(dst).or_insert(PendingEntry {
                created_in_burst: false,
                deleted_in_burst: false,
                modified_in_burst: true,
                renamed_from: None,
                is_dir,
                last_event_ms: ts,
            });
            dst_entry.deleted_in_burst = false;
            dst_entry.modified_in_burst = true;
            dst_entry.created_in_burst = false;
            dst_entry.renamed_from = None;
            dst_entry.is_dir = is_dir;
            dst_entry.last_event_ms = ts;
            return;
        }

        // Genuine user rename (or chained rename A -> B -> C).
        let origin = src_entry
            .and_then(|e| e.renamed_from)
            .unwrap_or_else(|| src.clone());

        if origin == dst {
            // Renamed A -> B -> A back to original path within burst: treat as simple Modify.
            self.record_modify(dst, is_dir, ts);
            return;
        }

        self.pending.insert(
            dst,
            PendingEntry {
                created_in_burst: false,
                deleted_in_burst: false,
                modified_in_burst: true,
                renamed_from: Some(origin),
                is_dir,
                last_event_ms: ts,
            },
        );
    }
}

fn finalize_entry(
    path: String,
    entry: PendingEntry,
    ignore_rules: &IgnoreRules,
    sync_list: &SyncList,
) -> Option<CoalescedEvent> {
    if is_editor_temp_path(&path) {
        return None;
    }
    if ignore_rules.is_ignored(&path, entry.is_dir) || !sync_list.is_included(&path, entry.is_dir) {
        return None;
    }

    if entry.deleted_in_burst {
        return Some(CoalescedEvent {
            rel_path: path,
            kind: CoalescedEventKind::Delete,
        });
    }

    if let Some(from) = entry.renamed_from {
        if is_editor_temp_path(&from) || ignore_rules.is_ignored(&from, entry.is_dir) {
            return Some(CoalescedEvent {
                rel_path: path,
                kind: CoalescedEventKind::Upsert,
            });
        }
        return Some(CoalescedEvent {
            rel_path: path,
            kind: CoalescedEventKind::Rename { from },
        });
    }

    if entry.modified_in_burst || entry.created_in_burst {
        return Some(CoalescedEvent {
            rel_path: path,
            kind: CoalescedEventKind::Upsert,
        });
    }

    None
}

/// Returns `true` when `rel_path` matches a transient editor/atomic-save temp file or internal state file.
#[must_use]
pub fn is_editor_temp_path(rel_path: &str) -> bool {
    let norm = normalize_rel_path(rel_path);
    for seg in norm.split('/') {
        let lower = seg.to_ascii_lowercase();
        if seg.starts_with(".onedrive-rs-tmp-")
            || seg.starts_with(".onedrive-rs-state.db")
            || seg == ".onedrive-rs-state.json"
            || seg == ".onedrive-rs-vault.session"
            || seg.starts_with("~$")
            || seg.starts_with(".#")
            || seg.starts_with(".goutputstream-")
            || (seg.starts_with('#') && seg.ends_with('#'))
            || seg.ends_with('~')
            || lower.ends_with(".tmp")
            || lower.ends_with(".temp")
            || lower.ends_with(".swp")
            || lower.ends_with(".swo")
            || lower.ends_with(".swx")
            || lower.ends_with(".part")
            || lower.ends_with(".crdownload")
            || lower.ends_with(".partial")
            || lower.ends_with(".kate-swp")
        {
            return true;
        }
    }
    false
}

#[allow(dead_code)]
enum ActiveWatcher {
    Recommended(RecommendedWatcher),
    Poll(PollWatcher),
}

/// Runs the continuous live watch daemon against `DiskSyncClient`, combining OS filesystem
/// notifications (`notify` with automatic `PollWatcher` fallback), burst debouncing & atomic
/// editor-save coalescing, periodic remote Graph `/delta` polling, and graceful shutdown.
pub fn run_watch_loop(
    client: &mut DiskSyncClient,
    config: WatchConfig,
    shutdown: WatchShutdownToken,
) -> Result<WatchStats, CoreError> {
    let root_dir = client.root_dir().to_path_buf();
    fs::create_dir_all(&root_dir)?;
    let canonical_root = fs::canonicalize(&root_dir).unwrap_or_else(|_| root_dir.clone());

    let (tx, rx) = mpsc::channel::<notify::Result<Event>>();

    let mut used_poll_fallback = config.use_poll_fallback;
    let _watcher: ActiveWatcher = if config.use_poll_fallback {
        let poll_cfg = notify::Config::default()
            .with_poll_interval(Duration::from_millis(config.debounce_ms.clamp(25, 1_000)));
        let mut pw = PollWatcher::new(
            move |res| {
                let _ = tx.send(res);
            },
            poll_cfg,
        )
        .map_err(|e| CoreError::Watch(format!("failed to start PollWatcher: {e}")))?;
        pw.watch(&root_dir, RecursiveMode::Recursive)
            .map_err(|e| CoreError::Watch(format!("PollWatcher failed to watch root: {e}")))?;
        ActiveWatcher::Poll(pw)
    } else {
        let tx_rec = tx.clone();
        match RecommendedWatcher::new(
            move |res| {
                let _ = tx_rec.send(res);
            },
            notify::Config::default(),
        ) {
            Ok(mut rw) => match rw.watch(&root_dir, RecursiveMode::Recursive) {
                Ok(()) => ActiveWatcher::Recommended(rw),
                Err(_) => {
                    used_poll_fallback = true;
                    let poll_cfg = notify::Config::default().with_poll_interval(
                        Duration::from_millis(config.debounce_ms.clamp(25, 1_000)),
                    );
                    let mut pw = PollWatcher::new(
                        move |res| {
                            let _ = tx.send(res);
                        },
                        poll_cfg,
                    )
                    .map_err(|e| {
                        CoreError::Watch(format!("failed to start fallback PollWatcher: {e}"))
                    })?;
                    pw.watch(&root_dir, RecursiveMode::Recursive).map_err(|e| {
                        CoreError::Watch(format!("fallback PollWatcher failed: {e}"))
                    })?;
                    ActiveWatcher::Poll(pw)
                }
            },
            Err(_) => {
                used_poll_fallback = true;
                let poll_cfg = notify::Config::default()
                    .with_poll_interval(Duration::from_millis(config.debounce_ms.clamp(25, 1_000)));
                let mut pw = PollWatcher::new(
                    move |res| {
                        let _ = tx.send(res);
                    },
                    poll_cfg,
                )
                .map_err(|e| {
                    CoreError::Watch(format!("failed to start fallback PollWatcher: {e}"))
                })?;
                pw.watch(&root_dir, RecursiveMode::Recursive)
                    .map_err(|e| CoreError::Watch(format!("fallback PollWatcher failed: {e}")))?;
                ActiveWatcher::Poll(pw)
            }
        }
    };

    let mut stats = WatchStats {
        used_poll_fallback,
        ..WatchStats::default()
    };

    let start_instant = Instant::now();
    let mut coalescer = EventCoalescer::new(config.debounce_ms);
    let mut last_sync = Instant::now();
    let mut config_file_changed = false;

    if config.initial_sync && !shutdown.is_triggered() {
        let rep = client.sync_once()?;
        record_report_stats(&mut stats, &rep);
        drain_self_events(
            &rx,
            &root_dir,
            &canonical_root,
            &rep,
            &mut coalescer,
            start_instant,
            &mut stats,
            &mut config_file_changed,
        );
        last_sync = Instant::now();
        if let Some(max) = config.max_cycles {
            if stats.sync_cycles >= max {
                stats.stopped_cleanly = true;
                return Ok(stats);
            }
        }
    }

    let poll_interval = Duration::from_millis(config.poll_interval_ms.max(20));

    while !shutdown.is_triggered() {
        let tick = Duration::from_millis(15);
        match rx.recv_timeout(tick) {
            Ok(Ok(event)) => {
                ingest_notify_event(
                    &event,
                    &root_dir,
                    &canonical_root,
                    elapsed_ms(start_instant),
                    &mut coalescer,
                    &mut stats,
                    &mut config_file_changed,
                );
                // Drain any immediately queued events in the same burst before checking debounce.
                while let Ok(Ok(more)) = rx.try_recv() {
                    ingest_notify_event(
                        &more,
                        &root_dir,
                        &canonical_root,
                        elapsed_ms(start_instant),
                        &mut coalescer,
                        &mut stats,
                        &mut config_file_changed,
                    );
                }
            }
            Ok(Err(_)) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }

        let effective_ignore =
            load_ignore_rules(&root_dir, &client.config().sync_config.ignore_rules)?;
        let effective_sync_list =
            load_sync_list(&root_dir, &client.config().sync_config.sync_list)?;

        let ready = coalescer.flush_ready(
            elapsed_ms(start_instant),
            &effective_ignore,
            &effective_sync_list,
        );

        let local_dirty = !ready.is_empty() || config_file_changed;
        let poll_due = last_sync.elapsed() >= poll_interval;

        if local_dirty || poll_due {
            if !ready.is_empty() {
                stats.coalesced_batches += 1;
                stats.coalesced_paths_total += ready.len();
            }
            config_file_changed = false;

            let rep = client.sync_once()?;
            record_report_stats(&mut stats, &rep);
            drain_self_events(
                &rx,
                &root_dir,
                &canonical_root,
                &rep,
                &mut coalescer,
                start_instant,
                &mut stats,
                &mut config_file_changed,
            );
            last_sync = Instant::now();

            if let Some(max) = config.max_cycles {
                if stats.sync_cycles >= max {
                    break;
                }
            }
        }
    }

    stats.stopped_cleanly = true;
    Ok(stats)
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn record_report_stats(stats: &mut WatchStats, rep: &DiskSyncReport) {
    stats.sync_cycles += 1;
    if rep.resync_410_recovered {
        stats.resyncs_410 += 1;
    }
    for action in &rep.plan.actions {
        match action {
            SyncAction::Upload { .. } => stats.uploads_triggered += 1,
            SyncAction::Download { .. } => stats.downloads_triggered += 1,
            SyncAction::ResolveEditEditConflict { .. } => {
                stats.uploads_triggered += 1;
                stats.downloads_triggered += 1;
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn drain_self_events(
    rx: &mpsc::Receiver<notify::Result<Event>>,
    root_dir: &Path,
    canonical_root: &Path,
    rep: &DiskSyncReport,
    coalescer: &mut EventCoalescer,
    start_instant: Instant,
    stats: &mut WatchStats,
    config_file_changed: &mut bool,
) {
    let mut self_mutated: BTreeSet<String> = BTreeSet::new();
    for action in &rep.plan.actions {
        match action {
            SyncAction::Download { path, .. }
            | SyncAction::CreateLocalDir { path }
            | SyncAction::DeleteLocal { path, .. } => {
                self_mutated.insert(normalize_rel_path(path));
            }
            SyncAction::RenameLocal { from, to, .. } | SyncAction::MoveLocal { from, to } => {
                self_mutated.insert(normalize_rel_path(from));
                self_mutated.insert(normalize_rel_path(to));
            }
            SyncAction::ResolveEditEditConflict {
                path,
                conflict_copy_path,
                ..
            } => {
                self_mutated.insert(normalize_rel_path(path));
                self_mutated.insert(normalize_rel_path(conflict_copy_path));
            }
            SyncAction::ResolveEditDeleteConflict { path, .. } => {
                self_mutated.insert(normalize_rel_path(path));
            }
            _ => {}
        }
    }

    while let Ok(Ok(event)) = rx.try_recv() {
        let all_self = !event.paths.is_empty()
            && event.paths.iter().all(|p| {
                strip_to_rel(p, root_dir, canonical_root)
                    .is_none_or(|rel| is_editor_temp_path(&rel) || self_mutated.contains(&rel))
            });
        if all_self {
            continue;
        }
        ingest_notify_event(
            &event,
            root_dir,
            canonical_root,
            elapsed_ms(start_instant),
            coalescer,
            stats,
            config_file_changed,
        );
    }
}

fn ingest_notify_event(
    event: &Event,
    root_dir: &Path,
    canonical_root: &Path,
    ts_ms: u64,
    coalescer: &mut EventCoalescer,
    stats: &mut WatchStats,
    config_file_changed: &mut bool,
) {
    for raw in translate_notify_event(event, root_dir, canonical_root, ts_ms) {
        stats.fs_events_received += 1;
        if raw.rel_path == ".onedriveignore" || raw.rel_path == SYNC_LIST_FILENAME {
            *config_file_changed = true;
            continue;
        }
        coalescer.push(raw);
    }
}

fn translate_notify_event(
    event: &Event,
    root_dir: &Path,
    canonical_root: &Path,
    ts_ms: u64,
) -> Vec<RawFsEvent> {
    let mut out = Vec::new();
    match &event.kind {
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
            if let (Some(from_p), Some(to_p)) = (event.paths.first(), event.paths.get(1)) {
                let is_dir = to_p.is_dir();
                match (
                    strip_to_rel(from_p, root_dir, canonical_root),
                    strip_to_rel(to_p, root_dir, canonical_root),
                ) {
                    (Some(from_rel), Some(to_rel)) => {
                        out.push(RawFsEvent {
                            rel_path: from_rel,
                            kind: RawFsEventKind::RenamePair { to: to_rel },
                            timestamp_ms: ts_ms,
                            is_dir,
                        });
                    }
                    (None, Some(to_rel)) => {
                        out.push(RawFsEvent {
                            rel_path: to_rel,
                            kind: RawFsEventKind::Create,
                            timestamp_ms: ts_ms,
                            is_dir,
                        });
                    }
                    (Some(from_rel), None) => {
                        out.push(RawFsEvent {
                            rel_path: from_rel,
                            kind: RawFsEventKind::Remove,
                            timestamp_ms: ts_ms,
                            is_dir: false,
                        });
                    }
                    (None, None) => {}
                }
            }
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
            for p in &event.paths {
                if let Some(rel) = strip_to_rel(p, root_dir, canonical_root) {
                    out.push(RawFsEvent {
                        rel_path: rel,
                        kind: RawFsEventKind::RenameFrom,
                        timestamp_ms: ts_ms,
                        is_dir: false,
                    });
                }
            }
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::To)) => {
            for p in &event.paths {
                if let Some(rel) = strip_to_rel(p, root_dir, canonical_root) {
                    out.push(RawFsEvent {
                        rel_path: rel,
                        kind: RawFsEventKind::RenameTo,
                        timestamp_ms: ts_ms,
                        is_dir: p.is_dir(),
                    });
                }
            }
        }
        EventKind::Modify(ModifyKind::Name(_)) => {
            // Platform fallback (e.g. macOS FSEvents RenameMode::Any): infer Remove vs Modify from existence.
            for p in &event.paths {
                if let Some(rel) = strip_to_rel(p, root_dir, canonical_root) {
                    let exists = p.exists();
                    out.push(RawFsEvent {
                        rel_path: rel,
                        kind: if exists {
                            RawFsEventKind::Modify
                        } else {
                            RawFsEventKind::Remove
                        },
                        timestamp_ms: ts_ms,
                        is_dir: p.is_dir(),
                    });
                }
            }
        }
        EventKind::Create(_) => {
            for p in &event.paths {
                if let Some(rel) = strip_to_rel(p, root_dir, canonical_root) {
                    out.push(RawFsEvent {
                        rel_path: rel,
                        kind: RawFsEventKind::Create,
                        timestamp_ms: ts_ms,
                        is_dir: p.is_dir(),
                    });
                }
            }
        }
        EventKind::Modify(_) => {
            for p in &event.paths {
                if let Some(rel) = strip_to_rel(p, root_dir, canonical_root) {
                    out.push(RawFsEvent {
                        rel_path: rel,
                        kind: RawFsEventKind::Modify,
                        timestamp_ms: ts_ms,
                        is_dir: p.is_dir(),
                    });
                }
            }
        }
        EventKind::Remove(_) => {
            for p in &event.paths {
                if let Some(rel) = strip_to_rel(p, root_dir, canonical_root) {
                    out.push(RawFsEvent {
                        rel_path: rel,
                        kind: RawFsEventKind::Remove,
                        timestamp_ms: ts_ms,
                        is_dir: false,
                    });
                }
            }
        }
        EventKind::Access(_) | EventKind::Any | EventKind::Other => {}
    }
    out
}

fn strip_to_rel(path: &Path, root_dir: &Path, canonical_root: &Path) -> Option<String> {
    let rel = path
        .strip_prefix(root_dir)
        .or_else(|_| path.strip_prefix(canonical_root))
        .ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        parts.push(comp.as_os_str().to_string_lossy().into_owned());
    }
    let joined = parts.join("/");
    let norm = normalize_rel_path(&joined);
    if norm.is_empty() {
        None
    } else {
        Some(norm)
    }
}
