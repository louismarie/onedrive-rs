use crate::graph::UploadSessionState;
use crate::sync_engine::{SyncAction, SyncEntry, TreeSnapshot};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

/// Current serialized schema version of the crash-safe sync journal.
pub const JOURNAL_SCHEMA_VERSION: u32 = 1;

/// Execution state of a single journaled sync action.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JournalStepStatus {
    Pending,
    Committed,
}

/// Write-ahead log entry for a planned sync action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalStep {
    pub seq: u64,
    pub action: SyncAction,
    pub status: JournalStepStatus,
}

/// Summary returned when recovering a journal after an unexpected crash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RecoveryReport {
    pub had_unclean_shutdown: bool,
    pub committed_steps: usize,
    pub rolled_back_pending_steps: usize,
    pub resumable_uploads: usize,
}

/// Crash-safe write-ahead sync journal storing the persisted baseline snapshot,
/// Graph delta cursor, in-flight action log, and resumable chunked upload sessions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncJournal {
    pub schema_version: u32,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_token: Option<String>,
    #[serde(default)]
    pub baseline: TreeSnapshot,
    #[serde(default)]
    pub in_flight: Vec<JournalStep>,
    #[serde(default)]
    pub active_uploads: BTreeMap<String, UploadSessionState>,
}

impl SyncJournal {
    /// Creates an empty journal for a client host.
    #[must_use]
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            schema_version: JOURNAL_SCHEMA_VERSION,
            client_id: client_id.into(),
            delta_token: None,
            baseline: TreeSnapshot::new(),
            in_flight: Vec::new(),
            active_uploads: BTreeMap::new(),
        }
    }

    /// Records the planned actions in the write-ahead log before execution starts.
    pub fn begin_plan(&mut self, actions: &[SyncAction]) {
        self.in_flight = actions
            .iter()
            .enumerate()
            .map(|(idx, action)| JournalStep {
                seq: idx as u64,
                action: action.clone(),
                status: JournalStepStatus::Pending,
            })
            .collect();
    }

    /// Marks step `seq` as committed and applies its exact baseline mutations.
    pub fn commit_step(&mut self, seq: u64, baseline_mutations: Vec<(String, Option<SyncEntry>)>) {
        for step in &mut self.in_flight {
            if step.seq == seq {
                step.status = JournalStepStatus::Committed;
                break;
            }
        }
        for (path, entry_opt) in baseline_mutations {
            match entry_opt {
                Some(entry) => {
                    self.baseline.insert(path, entry);
                }
                None => {
                    self.baseline.remove(&path);
                }
            }
        }
    }

    /// Completes a clean sync cycle: clears `in_flight` and advances `delta_token`.
    pub fn finish_sync(&mut self, new_delta_token: Option<String>) {
        self.in_flight.clear();
        if let Some(tok) = new_delta_token {
            self.delta_token = Some(tok);
        }
    }

    /// Recovers journal state after an abrupt crash or restart.
    ///
    /// Committed steps have already been applied to `baseline`; pending steps are discarded
    /// so the next three-way scan safely re-plans from actual disk + remote truth without
    /// ever losing data or advancing `delta_token` prematurely.
    pub fn recover(&mut self) -> RecoveryReport {
        let had_unclean_shutdown = !self.in_flight.is_empty();
        let committed_steps = self
            .in_flight
            .iter()
            .filter(|s| s.status == JournalStepStatus::Committed)
            .count();
        let rolled_back_pending_steps = self
            .in_flight
            .iter()
            .filter(|s| s.status == JournalStepStatus::Pending)
            .count();
        self.in_flight.clear();
        let resumable_uploads = self
            .active_uploads
            .values()
            .filter(|u| !u.is_completed())
            .count();

        RecoveryReport {
            had_unclean_shutdown,
            committed_steps,
            rolled_back_pending_steps,
            resumable_uploads,
        }
    }

    /// Loads a journal from disk, returning a fresh journal if the file does not exist yet.
    pub fn load_or_new(path: &Path, client_id: impl Into<String>) -> Result<Self, CoreError> {
        if !path.exists() {
            return Ok(Self::new(client_id));
        }
        let raw = fs::read_to_string(path)?;
        let journal: Self = serde_json::from_str(&raw)?;
        if journal.schema_version != JOURNAL_SCHEMA_VERSION {
            return Err(CoreError::JournalCorrupt(format!(
                "unsupported journal schema version {} (expected {})",
                journal.schema_version, JOURNAL_SCHEMA_VERSION
            )));
        }
        Ok(journal)
    }

    /// Persists the journal atomically via sibling temp-file write + `sync_all` + rename.
    pub fn save_atomic(&self, path: &Path) -> Result<(), CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "journal.json".to_string());
        let tmp_name = format!(".onedrive-rs-tmp-{file_name}");
        let tmp_path = path.with_file_name(tmp_name);

        let payload = serde_json::to_string_pretty(self)?;
        {
            let mut file = File::create(&tmp_path)?;
            file.write_all(payload.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }
}
