use crate::db::{SyncDb, ThrottleStateRecord, DEFAULT_DRIVE_ID};
use crate::transfer::{
    BandwidthSchedule, BandwidthWindow, EffectiveBandwidthLimit, RateLimiterStats, TokenBucket,
    Weekday,
};
use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;

/// Default token-bucket burst capacity expressed in milliseconds of steady-state rate (1 second).
pub const DEFAULT_THROTTLE_BURST_MS: u64 = 1000;

/// Maximum permitted burst capacity window in milliseconds (60 seconds).
pub const MAX_THROTTLE_BURST_MS: u64 = 60_000;

/// Configuration for `ScheduledBandwidthThrottler` combining steady-state caps, burst sizing,
/// and daytime/off-peak time-of-day schedule windows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThrottleConfig {
    /// Fallback upload rate cap in bytes/sec when no schedule window matches (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_upload_bps: Option<u64>,
    /// Fallback download rate cap in bytes/sec when no schedule window matches (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_download_bps: Option<u64>,
    /// Optional parsed daytime/off-peak bandwidth schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<BandwidthSchedule>,
    /// Optional canonical schedule specification string preserved for SQLite persistence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_spec: Option<String>,
    /// Token-bucket burst capacity in milliseconds of steady-state rate (`1..=60_000`, default `1000`).
    #[serde(default = "default_burst_ms")]
    pub burst_ratio_ms: u64,
}

const fn default_burst_ms() -> u64 {
    DEFAULT_THROTTLE_BURST_MS
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self::unlimited()
    }
}

impl ThrottleConfig {
    /// Constructs an unlimited (unthrottled) configuration.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            default_upload_bps: None,
            default_download_bps: None,
            schedule: None,
            schedule_spec: None,
            burst_ratio_ms: DEFAULT_THROTTLE_BURST_MS,
        }
    }

    /// Constructs a fixed upload/download byte-rate configuration (`0` or `None` = unlimited).
    #[must_use]
    pub fn fixed(upload_bps: Option<u64>, download_bps: Option<u64>) -> Self {
        Self {
            default_upload_bps: upload_bps.filter(|&v| v > 0),
            default_download_bps: download_bps.filter(|&v| v > 0),
            schedule: None,
            schedule_spec: None,
            burst_ratio_ms: DEFAULT_THROTTLE_BURST_MS,
        }
    }

    /// Parses a schedule specification string (e.g. `"mon-fri@09:00-18:00=256K/1M;default=unlimited"`).
    pub fn from_schedule_spec(spec: &str) -> Result<Self, CoreError> {
        let sched = BandwidthSchedule::parse(spec)?;
        Ok(Self {
            default_upload_bps: sched.default_upload_bps,
            default_download_bps: sched.default_download_bps,
            schedule: Some(sched),
            schedule_spec: Some(spec.trim().to_string()),
            burst_ratio_ms: DEFAULT_THROTTLE_BURST_MS,
        })
    }

    /// Convenience constructor building a daytime vs off-peak schedule profile.
    pub fn daytime_offpeak(
        daytime_days: BTreeSet<Weekday>,
        day_start_minute: u16,
        day_end_minute: u16,
        daytime_upload_bps: Option<u64>,
        daytime_download_bps: Option<u64>,
        offpeak_upload_bps: Option<u64>,
        offpeak_download_bps: Option<u64>,
    ) -> Result<Self, CoreError> {
        let win = BandwidthWindow {
            name: "daytime".to_string(),
            days: daytime_days,
            start_minute: day_start_minute,
            end_minute: day_end_minute,
            max_upload_bps: daytime_upload_bps.filter(|&v| v > 0),
            max_download_bps: daytime_download_bps.filter(|&v| v > 0),
        };
        let sched = BandwidthSchedule {
            default_upload_bps: offpeak_upload_bps.filter(|&v| v > 0),
            default_download_bps: offpeak_download_bps.filter(|&v| v > 0),
            windows: vec![win],
        };
        sched.validate()?;
        Ok(Self {
            default_upload_bps: sched.default_upload_bps,
            default_download_bps: sched.default_download_bps,
            schedule: Some(sched),
            schedule_spec: None,
            burst_ratio_ms: DEFAULT_THROTTLE_BURST_MS,
        })
    }

    /// Sets custom burst ratio in milliseconds (`1..=60_000`).
    pub fn with_burst_ms(mut self, burst_ratio_ms: u64) -> Result<Self, CoreError> {
        self.burst_ratio_ms = burst_ratio_ms;
        self.validate()?;
        Ok(self)
    }

    /// Validates burst bounds and any configured bandwidth schedule.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.burst_ratio_ms == 0 || self.burst_ratio_ms > MAX_THROTTLE_BURST_MS {
            return Err(CoreError::ThrottleConfig(format!(
                "burst_ratio_ms ({}) must be in 1..={MAX_THROTTLE_BURST_MS}",
                self.burst_ratio_ms
            )));
        }
        if let Some(ref sched) = self.schedule {
            sched.validate()?;
        }
        Ok(())
    }

    /// Resolves the active bandwidth caps at `(day, minute_of_day)`.
    #[must_use]
    pub fn resolve_at(&self, day: Weekday, minute_of_day: u16) -> EffectiveBandwidthLimit {
        if let Some(ref sched) = self.schedule {
            sched.resolve_at(day, minute_of_day)
        } else {
            EffectiveBandwidthLimit {
                matched_window: "default".to_string(),
                upload_bps: self.default_upload_bps.filter(|&v| v > 0),
                download_bps: self.default_download_bps.filter(|&v| v > 0),
            }
        }
    }

    /// Resolves the active bandwidth caps at a UTC Unix timestamp in seconds.
    #[must_use]
    pub fn resolve_unix_utc_secs(&self, unix_secs: u64) -> EffectiveBandwidthLimit {
        if let Some(ref sched) = self.schedule {
            sched.resolve_unix_utc_secs(unix_secs)
        } else {
            EffectiveBandwidthLimit {
                matched_window: "default".to_string(),
                upload_bps: self.default_upload_bps.filter(|&v| v > 0),
                download_bps: self.default_download_bps.filter(|&v| v > 0),
            }
        }
    }
}

/// Persistent pause/resume status of a sync daemon or drive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PauseStatus {
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_at_ns: Option<i64>,
}

/// Resolved throttling & pause decision at a specific instant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThrottleDecision {
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_at_ns: Option<i64>,
    pub matched_window: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bps: Option<u64>,
}

/// Result of consuming upload or download bandwidth tokens from `ScheduledBandwidthThrottler`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThrottleOutcome {
    pub bytes: u64,
    pub wait: Duration,
    pub applied_rate_bps: Option<u64>,
    pub matched_window: String,
    pub window_changed: bool,
}

/// Serializable status snapshot of a `ScheduledBandwidthThrottler`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThrottlerSnapshot {
    pub drive_id: String,
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_at_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_spec: Option<String>,
    pub active_window: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_upload_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_download_bps: Option<u64>,
    pub burst_ratio_ms: u64,
    pub window_transitions: u64,
    pub upload_stats: RateLimiterStats,
    pub download_stats: RateLimiterStats,
}

/// Computes integer burst capacity in bytes from `rate_bps` and `burst_ratio_ms`.
#[must_use]
pub fn compute_burst_bytes(rate_bps: u64, burst_ratio_ms: u64) -> Option<u64> {
    if rate_bps == 0 {
        return None;
    }
    let scaled = u128::from(rate_bps).saturating_mul(u128::from(burst_ratio_ms.max(1))) / 1000u128;
    let burst = u64::try_from(scaled).unwrap_or(u64::MAX).max(1);
    Some(burst)
}

/// Deterministic scheduled token-bucket bandwidth throttler with SQLite WAL pause/resume
/// persistence across daemon restarts.
#[derive(Debug, Clone)]
pub struct ScheduledBandwidthThrottler {
    drive_id: String,
    config: ThrottleConfig,
    pause_status: PauseStatus,
    upload_bucket: TokenBucket,
    download_bucket: TokenBucket,
    active_window: String,
    active_upload_bps: Option<u64>,
    active_download_bps: Option<u64>,
    window_transitions: u64,
}

impl ScheduledBandwidthThrottler {
    /// Creates a new `ScheduledBandwidthThrottler` from `config`.
    pub fn new(drive_id: impl Into<String>, config: ThrottleConfig) -> Result<Self, CoreError> {
        config.validate()?;
        let up_bps = config.default_upload_bps.filter(|&v| v > 0);
        let down_bps = config.default_download_bps.filter(|&v| v > 0);
        let up_rate = up_bps.unwrap_or(0);
        let down_rate = down_bps.unwrap_or(0);
        let upload_bucket =
            TokenBucket::new(up_rate, compute_burst_bytes(up_rate, config.burst_ratio_ms));
        let download_bucket = TokenBucket::new(
            down_rate,
            compute_burst_bytes(down_rate, config.burst_ratio_ms),
        );
        let raw_id = drive_id.into();
        let drive_id = if raw_id.trim().is_empty() {
            DEFAULT_DRIVE_ID.to_string()
        } else {
            raw_id
        };
        Ok(Self {
            drive_id,
            config,
            pause_status: PauseStatus::default(),
            upload_bucket,
            download_bucket,
            active_window: "default".to_string(),
            active_upload_bps: up_bps,
            active_download_bps: down_bps,
            window_transitions: 0,
        })
    }

    /// Loads persisted pause/resume and schedule state from SQLite WAL v8 (`throttle_state`),
    /// seamlessly surviving daemon restarts.
    pub fn load_persistent(
        db: &SyncDb,
        fallback_config: Option<ThrottleConfig>,
    ) -> Result<Self, CoreError> {
        let drive_id = db.active_drive_id().to_string();
        let Some(rec) = db.get_throttle_state()? else {
            return Self::new(drive_id, fallback_config.unwrap_or_default());
        };

        let config = if let Some(ref spec) = rec.schedule_spec {
            let mut cfg = ThrottleConfig::from_schedule_spec(spec)?;
            if cfg.default_upload_bps.is_none() {
                cfg.default_upload_bps = rec.default_upload_bps.filter(|&v| v > 0);
            }
            if cfg.default_download_bps.is_none() {
                cfg.default_download_bps = rec.default_download_bps.filter(|&v| v > 0);
            }
            cfg.burst_ratio_ms = rec.burst_ratio_ms.clamp(1, MAX_THROTTLE_BURST_MS);
            cfg
        } else if let Some(mut fb) = fallback_config {
            if rec.default_upload_bps.is_some() {
                fb.default_upload_bps = rec.default_upload_bps.filter(|&v| v > 0);
            }
            if rec.default_download_bps.is_some() {
                fb.default_download_bps = rec.default_download_bps.filter(|&v| v > 0);
            }
            fb.burst_ratio_ms = rec.burst_ratio_ms.clamp(1, MAX_THROTTLE_BURST_MS);
            fb
        } else {
            ThrottleConfig {
                default_upload_bps: rec.default_upload_bps.filter(|&v| v > 0),
                default_download_bps: rec.default_download_bps.filter(|&v| v > 0),
                schedule: None,
                schedule_spec: None,
                burst_ratio_ms: rec.burst_ratio_ms.clamp(1, MAX_THROTTLE_BURST_MS),
            }
        };

        let mut throttler = Self::new(drive_id, config)?;
        throttler.pause_status = PauseStatus {
            paused: rec.paused,
            reason: rec.pause_reason,
            paused_at_ns: rec.paused_at_ns,
            resume_at_ns: rec.resume_at_ns,
            resumed_at_ns: rec.resumed_at_ns,
        };
        Ok(throttler)
    }

    /// Persists current schedule, limits, and pause/resume state into SQLite WAL v8.
    pub fn save_persistent(&self, db: &mut SyncDb, now_ns: i64) -> Result<(), CoreError> {
        let rec = ThrottleStateRecord {
            drive_id: self.drive_id.clone(),
            paused: self.pause_status.paused,
            pause_reason: self.pause_status.reason.clone(),
            paused_at_ns: self.pause_status.paused_at_ns,
            resume_at_ns: self.pause_status.resume_at_ns,
            resumed_at_ns: self.pause_status.resumed_at_ns,
            schedule_spec: self.config.schedule_spec.clone(),
            default_upload_bps: self.config.default_upload_bps,
            default_download_bps: self.config.default_download_bps,
            burst_ratio_ms: self.config.burst_ratio_ms,
            updated_at_ns: now_ns,
        };
        db.upsert_throttle_state(&rec)
    }

    /// Updates schedule/rate configuration dynamically and optionally persists it to SQLite WAL.
    pub fn update_config(
        &mut self,
        db: Option<&mut SyncDb>,
        config: ThrottleConfig,
        now_ns: i64,
    ) -> Result<(), CoreError> {
        config.validate()?;
        self.config = config;
        let up = self.config.default_upload_bps.filter(|&v| v > 0);
        let down = self.config.default_download_bps.filter(|&v| v > 0);
        self.apply_resolved_limits("default", up, down);
        if let Some(sync_db) = db {
            self.save_persistent(sync_db, now_ns)?;
            sync_db.append_audit(
                "throttle_config_updated",
                None,
                None,
                &format!(
                    "drive={} up={:?} down={:?} schedule={:?} burst_ms={}",
                    self.drive_id,
                    self.config.default_upload_bps,
                    self.config.default_download_bps,
                    self.config.schedule_spec,
                    self.config.burst_ratio_ms
                ),
            )?;
        }
        Ok(())
    }

    /// Pauses transfers indefinitely or for `duration_secs`, persisting state to SQLite WAL if supplied.
    pub fn pause(
        &mut self,
        db: Option<&mut SyncDb>,
        reason: Option<String>,
        duration_secs: Option<u64>,
        now_ns: i64,
    ) -> Result<PauseStatus, CoreError> {
        let resume_at_ns = duration_secs.map(|secs| {
            let delta =
                i64::try_from(u128::from(secs).saturating_mul(1_000_000_000)).unwrap_or(i64::MAX);
            now_ns.saturating_add(delta)
        });
        let pause_reason = reason
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "user_requested".to_string());
        self.pause_status = PauseStatus {
            paused: true,
            reason: Some(pause_reason.clone()),
            paused_at_ns: Some(now_ns),
            resume_at_ns,
            resumed_at_ns: self.pause_status.resumed_at_ns,
        };
        if let Some(sync_db) = db {
            self.save_persistent(sync_db, now_ns)?;
            sync_db.append_audit(
                "sync_paused",
                None,
                None,
                &format!(
                    "drive={} reason={} duration_secs={:?}",
                    self.drive_id, pause_reason, duration_secs
                ),
            )?;
        }
        Ok(self.pause_status.clone())
    }

    /// Resumes transfers immediately, persisting state to SQLite WAL if supplied.
    pub fn resume(
        &mut self,
        db: Option<&mut SyncDb>,
        now_ns: i64,
    ) -> Result<PauseStatus, CoreError> {
        self.pause_status.paused = false;
        self.pause_status.reason = None;
        self.pause_status.resume_at_ns = None;
        self.pause_status.resumed_at_ns = Some(now_ns);
        if let Some(sync_db) = db {
            self.save_persistent(sync_db, now_ns)?;
            sync_db.append_audit(
                "sync_resumed",
                None,
                None,
                &format!("drive={} resumed", self.drive_id),
            )?;
        }
        Ok(self.pause_status.clone())
    }

    /// Checks whether sync is currently paused at `now_ns`, automatically resuming and persisting
    /// when a timed pause (`resume_at_ns`) has expired.
    pub fn is_paused_at(
        &mut self,
        db: Option<&mut SyncDb>,
        now_ns: i64,
    ) -> Result<bool, CoreError> {
        if !self.pause_status.paused {
            return Ok(false);
        }
        if let Some(resume_at) = self.pause_status.resume_at_ns {
            if now_ns >= resume_at {
                let _ = self.resume(db, now_ns)?;
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Ensures sync is not paused at `now_ns`; returns `Err(CoreError::SyncPaused)` while paused.
    pub fn ensure_not_paused_at(
        &mut self,
        db: Option<&mut SyncDb>,
        now_ns: i64,
    ) -> Result<(), CoreError> {
        if self.is_paused_at(db, now_ns)? {
            return Err(CoreError::SyncPaused {
                reason: self
                    .pause_status
                    .reason
                    .clone()
                    .unwrap_or_else(|| "paused".to_string()),
                resume_at_ns: self.pause_status.resume_at_ns,
            });
        }
        Ok(())
    }

    /// Evaluates pause state and schedule window limits at `(now_wall_ns, unix_secs)`, updating
    /// internal token-bucket caps if a schedule window transition occurred.
    pub fn evaluate_at(
        &mut self,
        db: Option<&mut SyncDb>,
        now_wall_ns: i64,
        unix_secs: u64,
    ) -> Result<ThrottleDecision, CoreError> {
        let paused = self.is_paused_at(db, now_wall_ns)?;
        let eff = self.config.resolve_unix_utc_secs(unix_secs);
        self.apply_resolved_limits(&eff.matched_window, eff.upload_bps, eff.download_bps);
        Ok(ThrottleDecision {
            paused,
            pause_reason: self.pause_status.reason.clone(),
            resume_at_ns: self.pause_status.resume_at_ns,
            matched_window: eff.matched_window,
            upload_bps: eff.upload_bps,
            download_bps: eff.download_bps,
        })
    }

    /// Evaluates pause state and schedule window limits at an explicit `(day, minute_of_day)`.
    pub fn evaluate_day_minute(
        &mut self,
        db: Option<&mut SyncDb>,
        now_wall_ns: i64,
        day: Weekday,
        minute_of_day: u16,
    ) -> Result<ThrottleDecision, CoreError> {
        let paused = self.is_paused_at(db, now_wall_ns)?;
        let eff = self.config.resolve_at(day, minute_of_day);
        self.apply_resolved_limits(&eff.matched_window, eff.upload_bps, eff.download_bps);
        Ok(ThrottleDecision {
            paused,
            pause_reason: self.pause_status.reason.clone(),
            resume_at_ns: self.pause_status.resume_at_ns,
            matched_window: eff.matched_window,
            upload_bps: eff.upload_bps,
            download_bps: eff.download_bps,
        })
    }

    /// Consumes `bytes` of upload budget at monotonic time `now_mono_ns` and wall-clock UTC
    /// `(now_wall_ns, unix_secs)`. Refuses with `CoreError::SyncPaused` while paused.
    pub fn consume_upload_at(
        &mut self,
        db: Option<&mut SyncDb>,
        bytes: u64,
        now_mono_ns: u64,
        now_wall_ns: i64,
        unix_secs: u64,
    ) -> Result<ThrottleOutcome, CoreError> {
        self.ensure_not_paused_at(db, now_wall_ns)?;
        let eff = self.config.resolve_unix_utc_secs(unix_secs);
        let window_changed =
            self.apply_resolved_limits(&eff.matched_window, eff.upload_bps, eff.download_bps);
        let wait = self.upload_bucket.consume_at(bytes, now_mono_ns);
        Ok(ThrottleOutcome {
            bytes,
            wait,
            applied_rate_bps: eff.upload_bps,
            matched_window: eff.matched_window,
            window_changed,
        })
    }

    /// Consumes `bytes` of download budget at monotonic time `now_mono_ns` and wall-clock UTC
    /// `(now_wall_ns, unix_secs)`. Refuses with `CoreError::SyncPaused` while paused.
    pub fn consume_download_at(
        &mut self,
        db: Option<&mut SyncDb>,
        bytes: u64,
        now_mono_ns: u64,
        now_wall_ns: i64,
        unix_secs: u64,
    ) -> Result<ThrottleOutcome, CoreError> {
        self.ensure_not_paused_at(db, now_wall_ns)?;
        let eff = self.config.resolve_unix_utc_secs(unix_secs);
        let window_changed =
            self.apply_resolved_limits(&eff.matched_window, eff.upload_bps, eff.download_bps);
        let wait = self.download_bucket.consume_at(bytes, now_mono_ns);
        Ok(ThrottleOutcome {
            bytes,
            wait,
            applied_rate_bps: eff.download_bps,
            matched_window: eff.matched_window,
            window_changed,
        })
    }

    fn apply_resolved_limits(
        &mut self,
        window_name: &str,
        upload_bps: Option<u64>,
        download_bps: Option<u64>,
    ) -> bool {
        let up_clean = upload_bps.filter(|&v| v > 0);
        let down_clean = download_bps.filter(|&v| v > 0);
        let changed = self.active_window != window_name
            || self.active_upload_bps != up_clean
            || self.active_download_bps != down_clean;
        if changed {
            self.active_window = window_name.to_string();
            self.active_upload_bps = up_clean;
            self.active_download_bps = down_clean;
            let up_rate = up_clean.unwrap_or(0);
            let down_rate = down_clean.unwrap_or(0);
            self.upload_bucket.set_rate_with_burst(
                up_rate,
                compute_burst_bytes(up_rate, self.config.burst_ratio_ms),
            );
            self.download_bucket.set_rate_with_burst(
                down_rate,
                compute_burst_bytes(down_rate, self.config.burst_ratio_ms),
            );
            self.window_transitions = self.window_transitions.saturating_add(1);
        }
        changed
    }

    /// Returns a reference to the current `ThrottleConfig`.
    #[must_use]
    pub const fn config(&self) -> &ThrottleConfig {
        &self.config
    }

    /// Returns a reference to the current `PauseStatus`.
    #[must_use]
    pub const fn pause_status(&self) -> &PauseStatus {
        &self.pause_status
    }

    /// Returns an immutable observability snapshot of this throttler.
    #[must_use]
    pub fn snapshot(&self) -> ThrottlerSnapshot {
        ThrottlerSnapshot {
            drive_id: self.drive_id.clone(),
            paused: self.pause_status.paused,
            pause_reason: self.pause_status.reason.clone(),
            paused_at_ns: self.pause_status.paused_at_ns,
            resume_at_ns: self.pause_status.resume_at_ns,
            schedule_spec: self.config.schedule_spec.clone(),
            active_window: self.active_window.clone(),
            active_upload_bps: self.active_upload_bps,
            active_download_bps: self.active_download_bps,
            burst_ratio_ms: self.config.burst_ratio_ms,
            window_transitions: self.window_transitions,
            upload_stats: self.upload_bucket.stats(),
            download_stats: self.download_bucket.stats(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daytime_offpeak_schedule_and_timed_pause_roundtrip() {
        let cfg = ThrottleConfig::daytime_offpeak(
            Weekday::workdays(),
            9 * 60,
            18 * 60,
            Some(256 * 1024),
            Some(1024 * 1024),
            None,
            None,
        )
        .expect("cfg");
        let mut th = ScheduledBandwidthThrottler::new("me", cfg).expect("throttler");

        // Monday 10:00 UTC -> daytime throttled
        // 1970-01-05 was Monday (4 days * 86400 = 345600)
        let mon_1000 = 4 * 86_400 + 10 * 3600;
        let out1 = th
            .consume_upload_at(None, 512 * 1024, 0, 1_000_000_000, mon_1000)
            .expect("upload daytime");
        assert_eq!(out1.applied_rate_bps, Some(256 * 1024));
        assert_eq!(out1.matched_window, "daytime");
        assert_eq!(out1.wait, Duration::from_secs(1));

        // Monday 21:00 UTC -> off-peak unlimited
        let mon_2100 = 4 * 86_400 + 21 * 3600;
        let out2 = th
            .consume_upload_at(None, 512 * 1024, 2_000_000_000, 2_000_000_000, mon_2100)
            .expect("upload offpeak");
        assert_eq!(out2.applied_rate_bps, None);
        assert_eq!(out2.wait, Duration::ZERO);
        assert!(out2.window_changed);

        // Timed pause for 60s
        let t0 = 10_000_000_000i64;
        th.pause(None, Some("meeting".into()), Some(60), t0)
            .expect("pause");
        assert!(matches!(
            th.consume_upload_at(None, 1024, 0, t0 + 30_000_000_000, mon_2100),
            Err(CoreError::SyncPaused { .. })
        ));
        // Auto-resumes at t0 + 60s
        let out3 = th
            .consume_upload_at(None, 1024, 0, t0 + 60_000_000_000, mon_2100)
            .expect("auto resumed");
        assert_eq!(out3.wait, Duration::ZERO);
        assert!(!th.pause_status().paused);
    }
}
