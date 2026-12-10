use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const NANOS_PER_SEC: u128 = 1_000_000_000;

/// Default maximum concurrent transfer workers when running parallel multi-file sync.
pub const DEFAULT_MAX_CONCURRENT_TRANSFERS: usize = 4;

/// Hard upper bound on concurrent transfer worker threads to keep RAM & FD usage bounded.
pub const MAX_CONCURRENT_TRANSFERS_LIMIT: usize = 32;

/// Pure, deterministic integer token-bucket rate limiter (zero floating-point drift).
///
/// Tracks available tokens in scaled `byte * nanosecond` units so refill arithmetic is exact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBucket {
    rate_bytes_per_sec: u64,
    burst_bytes: u64,
    /// Available tokens scaled by `NANOS_PER_SEC` (`1 byte == 1_000_000_000` units).
    tokens_scaled: u128,
    capacity_scaled: u128,
    last_refill_ns: u64,
    total_bytes: u64,
    total_wait_ns: u64,
    throttle_events: u64,
}

impl TokenBucket {
    /// Creates a new `TokenBucket` allowing `rate_bytes_per_sec` steady-state throughput.
    ///
    /// A rate of `0` disables throttling (unlimited). When `burst_bytes` is `None`, the bucket
    /// capacity defaults to `rate_bytes_per_sec` (1 second of burst, minimum 1 byte).
    #[must_use]
    pub fn new(rate_bytes_per_sec: u64, burst_bytes: Option<u64>) -> Self {
        let burst = if rate_bytes_per_sec == 0 {
            0
        } else {
            burst_bytes.unwrap_or(rate_bytes_per_sec).max(1)
        };
        let capacity_scaled = u128::from(burst).saturating_mul(NANOS_PER_SEC);
        Self {
            rate_bytes_per_sec,
            burst_bytes: burst,
            tokens_scaled: capacity_scaled,
            capacity_scaled,
            last_refill_ns: 0,
            total_bytes: 0,
            total_wait_ns: 0,
            throttle_events: 0,
        }
    }

    /// Consumes `bytes` at deterministic monotonic timestamp `now_ns` and returns the exact
    /// wait duration required to honor `rate_bytes_per_sec`.
    pub fn consume_at(&mut self, bytes: u64, now_ns: u64) -> Duration {
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        if self.rate_bytes_per_sec == 0 || bytes == 0 {
            self.last_refill_ns = self.last_refill_ns.max(now_ns);
            return Duration::ZERO;
        }

        let effective_now = now_ns.max(self.last_refill_ns);
        let elapsed_ns = effective_now.saturating_sub(self.last_refill_ns);
        if elapsed_ns > 0 {
            let refill = u128::from(elapsed_ns).saturating_mul(u128::from(self.rate_bytes_per_sec));
            self.tokens_scaled = self
                .tokens_scaled
                .saturating_add(refill)
                .min(self.capacity_scaled);
            self.last_refill_ns = effective_now;
        }

        let cost_scaled = u128::from(bytes).saturating_mul(NANOS_PER_SEC);
        if self.tokens_scaled >= cost_scaled {
            self.tokens_scaled -= cost_scaled;
            return Duration::ZERO;
        }

        let deficit_scaled = cost_scaled - self.tokens_scaled;
        let rate = u128::from(self.rate_bytes_per_sec);
        // Ceiling division so we never exceed the configured bytes/sec rate.
        let wait_ns_u128 = deficit_scaled.div_ceil(rate);
        let wait_ns = u64::try_from(wait_ns_u128).unwrap_or(u64::MAX);

        self.tokens_scaled = 0;
        self.last_refill_ns = effective_now.saturating_add(wait_ns);
        self.total_wait_ns = self.total_wait_ns.saturating_add(wait_ns);
        self.throttle_events = self.throttle_events.saturating_add(1);
        Duration::from_nanos(wait_ns)
    }

    /// Dynamically updates the steady-state rate (e.g. when a quiet-hours bandwidth schedule
    /// transitions between peak work-hours throttle and off-peak unlimited speed).
    ///
    /// Preserves cumulative byte/wait/throttle accounting while clamping burst tokens safely.
    pub fn set_rate_bytes_per_sec(&mut self, rate_bytes_per_sec: u64) {
        self.set_rate_with_burst(rate_bytes_per_sec, None);
    }

    /// Dynamically updates the steady-state rate and explicit burst capacity while preserving
    /// cumulative byte, wait, and throttle-event accounting.
    pub fn set_rate_with_burst(&mut self, rate_bytes_per_sec: u64, burst_bytes: Option<u64>) {
        self.rate_bytes_per_sec = rate_bytes_per_sec;
        if rate_bytes_per_sec == 0 {
            self.burst_bytes = 0;
            self.capacity_scaled = 0;
            self.tokens_scaled = 0;
        } else {
            let burst = burst_bytes.unwrap_or(rate_bytes_per_sec).max(1);
            let capacity_scaled = u128::from(burst).saturating_mul(NANOS_PER_SEC);
            self.burst_bytes = burst;
            self.capacity_scaled = capacity_scaled;
            // Start the new rate window with a clean burst capacity (or clamped existing tokens).
            self.tokens_scaled = if self.tokens_scaled == 0 {
                capacity_scaled
            } else {
                self.tokens_scaled.min(capacity_scaled)
            };
        }
    }

    /// Returns cumulative metrics for this token bucket.
    #[must_use]
    pub fn stats(&self) -> RateLimiterStats {
        RateLimiterStats {
            rate_bytes_per_sec: self.rate_bytes_per_sec,
            burst_bytes: self.burst_bytes,
            total_bytes: self.total_bytes,
            total_wait_ms: self.total_wait_ns / 1_000_000,
            throttle_events: self.throttle_events,
        }
    }
}

/// Observability snapshot for a `TokenBucket` / `RateLimiter`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RateLimiterStats {
    pub rate_bytes_per_sec: u64,
    pub burst_bytes: u64,
    pub total_bytes: u64,
    pub total_wait_ms: u64,
    pub throttle_events: u64,
}

/// Thread-safe wall-clock bandwidth rate limiter wrapping `TokenBucket`.
#[derive(Debug)]
pub struct RateLimiter {
    bucket: Mutex<TokenBucket>,
    origin: Instant,
    sleep_enabled: bool,
}

impl RateLimiter {
    /// Creates a live wall-clock `RateLimiter` that sleeps when the token bucket is depleted.
    #[must_use]
    pub fn new(rate_bytes_per_sec: u64, burst_bytes: Option<u64>) -> Self {
        Self {
            bucket: Mutex::new(TokenBucket::new(rate_bytes_per_sec, burst_bytes)),
            origin: Instant::now(),
            sleep_enabled: true,
        }
    }

    /// Creates a `RateLimiter` with optional sleeping (useful for fast deterministic tests).
    #[must_use]
    pub fn with_sleep(
        rate_bytes_per_sec: u64,
        burst_bytes: Option<u64>,
        sleep_enabled: bool,
    ) -> Self {
        Self {
            bucket: Mutex::new(TokenBucket::new(rate_bytes_per_sec, burst_bytes)),
            origin: Instant::now(),
            sleep_enabled,
        }
    }

    /// Acquires bandwidth budget for `bytes`, sleeping for the computed pacing delay if enabled.
    pub fn acquire(&self, bytes: u64) -> Duration {
        let now_ns = u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let delay = {
            let mut guard = match self.bucket.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.consume_at(bytes, now_ns)
        };
        if self.sleep_enabled && !delay.is_zero() {
            thread::sleep(delay);
        }
        delay
    }

    /// Dynamically updates the live rate cap in bytes/sec (`0` = unlimited).
    pub fn set_rate_bytes_per_sec(&self, rate_bytes_per_sec: u64) {
        let mut guard = match self.bucket.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.set_rate_bytes_per_sec(rate_bytes_per_sec);
    }

    /// Returns cumulative rate-limiter metrics.
    #[must_use]
    pub fn stats(&self) -> RateLimiterStats {
        let guard = match self.bucket.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.stats()
    }
}

/// Bounded concurrent transfer worker pool using scoped OS threads (zero `unsafe`).
///
/// Guarantees:
/// - At most `max_concurrency` worker threads run simultaneously (clamped to `1..=32`).
/// - Results are always returned in the exact deterministic input order regardless of completion timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferPool {
    max_concurrency: usize,
}

impl TransferPool {
    /// Constructs a bounded `TransferPool`.
    #[must_use]
    pub fn new(max_concurrency: usize) -> Self {
        Self {
            max_concurrency: max_concurrency.clamp(1, MAX_CONCURRENT_TRANSFERS_LIMIT),
        }
    }

    /// Returns the effective bounded worker concurrency.
    #[must_use]
    pub const fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    /// Executes `jobs` across up to `max_concurrency` worker threads and returns results in
    /// the exact deterministic input order.
    pub fn execute<J, R, F>(&self, jobs: Vec<J>, worker: F) -> Vec<R>
    where
        J: Send,
        R: Send,
        F: Fn(J) -> R + Sync,
    {
        let total = jobs.len();
        if total == 0 {
            return Vec::new();
        }
        if self.max_concurrency == 1 || total == 1 {
            return jobs.into_iter().map(worker).collect();
        }

        let worker_count = self.max_concurrency.min(total);
        let queue: Mutex<VecDeque<(usize, J)>> = Mutex::new(jobs.into_iter().enumerate().collect());
        let results: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(total));

        thread::scope(|scope| {
            let queue_ref = &queue;
            let results_ref = &results;
            let worker_ref = &worker;

            for _ in 0..worker_count {
                scope.spawn(move || loop {
                    let next_item = {
                        let mut q = match queue_ref.lock() {
                            Ok(g) => g,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        q.pop_front()
                    };
                    let Some((idx, job)) = next_item else {
                        break;
                    };
                    let out = worker_ref(job);
                    let mut res = match results_ref.lock() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    res.push((idx, out));
                });
            }
        });

        let mut collected = match results.into_inner() {
            Ok(v) => v,
            Err(poisoned) => poisoned.into_inner(),
        };
        collected.sort_by_key(|(idx, _)| *idx);
        collected.into_iter().map(|(_, r)| r).collect()
    }
}

/// Day of week used by deterministic bandwidth quiet-hours scheduling.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    /// All seven weekdays in canonical Monday..Sunday order.
    pub const ALL: [Self; 7] = [
        Self::Mon,
        Self::Tue,
        Self::Wed,
        Self::Thu,
        Self::Fri,
        Self::Sat,
        Self::Sun,
    ];

    /// Standard Monday–Friday workweek.
    #[must_use]
    pub fn workdays() -> BTreeSet<Self> {
        [Self::Mon, Self::Tue, Self::Wed, Self::Thu, Self::Fri]
            .into_iter()
            .collect()
    }

    /// Weekend days (Saturday & Sunday).
    #[must_use]
    pub fn weekend() -> BTreeSet<Self> {
        [Self::Sat, Self::Sun].into_iter().collect()
    }

    /// Zero-based index where Monday = `0` and Sunday = `6`.
    #[must_use]
    pub const fn index(self) -> u8 {
        match self {
            Self::Mon => 0,
            Self::Tue => 1,
            Self::Wed => 2,
            Self::Thu => 3,
            Self::Fri => 4,
            Self::Sat => 5,
            Self::Sun => 6,
        }
    }

    /// Converts a zero-based Monday..Sunday index (`0..=6`) into a `Weekday`.
    #[must_use]
    pub const fn from_index(idx: u8) -> Option<Self> {
        match idx {
            0 => Some(Self::Mon),
            1 => Some(Self::Tue),
            2 => Some(Self::Wed),
            3 => Some(Self::Thu),
            4 => Some(Self::Fri),
            5 => Some(Self::Sat),
            6 => Some(Self::Sun),
            _ => None,
        }
    }

    /// Returns the previous weekday (used when checking midnight-wrapping windows).
    #[must_use]
    pub const fn prev(self) -> Self {
        match self {
            Self::Mon => Self::Sun,
            Self::Tue => Self::Mon,
            Self::Wed => Self::Tue,
            Self::Thu => Self::Wed,
            Self::Fri => Self::Thu,
            Self::Sat => Self::Fri,
            Self::Sun => Self::Sat,
        }
    }

    /// Parses a short or full English weekday name (`mon`, `monday`, etc.).
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mon" | "monday" => Ok(Self::Mon),
            "tue" | "tues" | "tuesday" => Ok(Self::Tue),
            "wed" | "wednesday" => Ok(Self::Wed),
            "thu" | "thur" | "thurs" | "thursday" => Ok(Self::Thu),
            "fri" | "friday" => Ok(Self::Fri),
            "sat" | "saturday" => Ok(Self::Sat),
            "sun" | "sunday" => Ok(Self::Sun),
            other => Err(CoreError::InvalidSchedule(format!(
                "unknown weekday '{other}'"
            ))),
        }
    }
}

/// Minutes in a 24-hour day.
pub const MINUTES_PER_DAY: u16 = 24 * 60;

/// A single deterministic time-of-day bandwidth window (supports both same-day and midnight-wrapping ranges).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BandwidthWindow {
    /// Human-readable rule label (e.g. `"work_hours"` or `"overnight"`).
    pub name: String,
    /// Active weekdays (empty means every day of the week).
    #[serde(default)]
    pub days: BTreeSet<Weekday>,
    /// Inclusive start minute of day (`0..1440`, e.g. `09:00` = `540`).
    pub start_minute: u16,
    /// Exclusive end minute of day (`0..=1440`; when `end_minute < start_minute`, wraps past midnight
    /// into the following day; when `start_minute == 0 && end_minute == 1440`, matches the full day).
    pub end_minute: u16,
    /// Optional upload cap in bytes/sec (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_upload_bps: Option<u64>,
    /// Optional download cap in bytes/sec (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_download_bps: Option<u64>,
}

impl BandwidthWindow {
    /// Validates window bounds (`start_minute < 1440`, `end_minute <= 1440`, non-zero span).
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.start_minute >= MINUTES_PER_DAY {
            return Err(CoreError::InvalidSchedule(format!(
                "window '{}' start_minute {} must be < {MINUTES_PER_DAY}",
                self.name, self.start_minute
            )));
        }
        if self.end_minute > MINUTES_PER_DAY {
            return Err(CoreError::InvalidSchedule(format!(
                "window '{}' end_minute {} must be <= {MINUTES_PER_DAY}",
                self.name, self.end_minute
            )));
        }
        if self.start_minute == self.end_minute {
            return Err(CoreError::InvalidSchedule(format!(
                "window '{}' has empty time range ({} == {})",
                self.name, self.start_minute, self.end_minute
            )));
        }
        Ok(())
    }

    /// Returns `true` if `(day, minute_of_day)` falls within this window.
    ///
    /// For midnight-wrapping windows (e.g. `22:00-06:00` on `mon-fri`), minutes `22:00..24:00`
    /// check `day`, while post-midnight minutes `00:00..06:00` check `day.prev()`.
    #[must_use]
    pub fn matches(&self, day: Weekday, minute_of_day: u16) -> bool {
        if minute_of_day >= MINUTES_PER_DAY {
            return false;
        }
        let day_ok = |d: Weekday| self.days.is_empty() || self.days.contains(&d);
        if self.start_minute < self.end_minute {
            day_ok(day) && minute_of_day >= self.start_minute && minute_of_day < self.end_minute
        } else {
            // Midnight-wrapping window: [start_minute, 1440) on `day`, OR [0, end_minute) continuing from `day.prev()`.
            (day_ok(day) && minute_of_day >= self.start_minute)
                || (day_ok(day.prev()) && minute_of_day < self.end_minute)
        }
    }
}

/// Resolved effective upload/download caps at a specific point in time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EffectiveBandwidthLimit {
    /// Name of the matching `BandwidthWindow`, or `"default"` when no window matched.
    pub matched_window: String,
    /// Active upload cap in bytes/sec (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bps: Option<u64>,
    /// Active download cap in bytes/sec (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bps: Option<u64>,
}

/// Deterministic bandwidth quiet-hours scheduler (e.g. work-hours throttle vs off-peak full speed).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BandwidthSchedule {
    /// Fallback upload cap when no scheduled window matches (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_upload_bps: Option<u64>,
    /// Fallback download cap when no scheduled window matches (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_download_bps: Option<u64>,
    /// Ordered schedule windows; the first matching window determines the active bandwidth caps.
    #[serde(default)]
    pub windows: Vec<BandwidthWindow>,
}

impl BandwidthSchedule {
    /// Convenience constructor for a standard work-hours throttle profile:
    /// Monday–Friday `09:00–18:00` capped at `(work_upload_bps, work_download_bps)`,
    /// evenings & weekends unlimited (`None`).
    #[must_use]
    pub fn work_hours_preset(work_upload_bps: u64, work_download_bps: u64) -> Self {
        Self {
            default_upload_bps: None,
            default_download_bps: None,
            windows: vec![BandwidthWindow {
                name: "work_hours".to_string(),
                days: Weekday::workdays(),
                start_minute: 9 * 60,
                end_minute: 18 * 60,
                max_upload_bps: (work_upload_bps > 0).then_some(work_upload_bps),
                max_download_bps: (work_download_bps > 0).then_some(work_download_bps),
            }],
        }
    }

    /// Validates all windows in this schedule.
    pub fn validate(&self) -> Result<(), CoreError> {
        for w in &self.windows {
            w.validate()?;
        }
        Ok(())
    }

    /// Resolves the effective bandwidth limit at `(day, minute_of_day)`.
    #[must_use]
    pub fn resolve_at(&self, day: Weekday, minute_of_day: u16) -> EffectiveBandwidthLimit {
        for w in &self.windows {
            if w.matches(day, minute_of_day) {
                return EffectiveBandwidthLimit {
                    matched_window: w.name.clone(),
                    upload_bps: w.max_upload_bps.filter(|&v| v > 0),
                    download_bps: w.max_download_bps.filter(|&v| v > 0),
                };
            }
        }
        EffectiveBandwidthLimit {
            matched_window: "default".to_string(),
            upload_bps: self.default_upload_bps.filter(|&v| v > 0),
            download_bps: self.default_download_bps.filter(|&v| v > 0),
        }
    }

    /// Resolves the effective bandwidth limit for a UTC Unix timestamp in seconds.
    ///
    /// Unix epoch (`1970-01-01 00:00:00 UTC`) was a Thursday (`Weekday::Thu`, index 3).
    #[must_use]
    pub fn resolve_unix_utc_secs(&self, unix_secs: u64) -> EffectiveBandwidthLimit {
        let days_since_epoch = unix_secs / 86_400;
        let secs_in_day = unix_secs % 86_400;
        let minute_of_day = u16::try_from(secs_in_day / 60).unwrap_or(0);
        // 1970-01-01 was Thursday (index 3 in Mon=0..Sun=6).
        let day_idx = ((days_since_epoch + 3) % 7) as u8;
        let day = Weekday::from_index(day_idx).unwrap_or(Weekday::Thu);
        self.resolve_at(day, minute_of_day)
    }

    /// Resolves the effective bandwidth limit at the current wall-clock UTC time.
    #[must_use]
    pub fn resolve_now_utc(&self) -> EffectiveBandwidthLimit {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.resolve_unix_utc_secs(secs)
    }

    /// Parses a concise CLI bandwidth schedule specification, e.g.:
    /// - `"mon-fri@09:00-18:00=512K/2M;default=unlimited"`
    /// - `"daily@22:00-06:00=unlimited;default=256K/1M"`
    /// - `"mon,wed,fri@08:30-17:30=1M/4M;sat-sun@00:00-24:00=unlimited"`
    ///
    /// Rate pairs are `<upload>/<download>` (or a single value applying to both), where values
    /// accept `unlimited` / `0`, plain bytes/sec, or `K` / `M` / `G` binary suffixes (`1024`-based).
    pub fn parse(spec: &str) -> Result<Self, CoreError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidSchedule(
                "bandwidth schedule specification cannot be empty".into(),
            ));
        }

        let mut schedule = Self::default();
        let mut window_idx = 0usize;

        for raw_entry in trimmed.split(';') {
            let entry = raw_entry.trim();
            if entry.is_empty() {
                continue;
            }
            let Some((lhs, rhs)) = entry.split_once('=') else {
                return Err(CoreError::InvalidSchedule(format!(
                    "expected '<window>=<rate>' entry, got '{entry}'"
                )));
            };
            let lhs = lhs.trim();
            let (up_bps, down_bps) = parse_rate_pair(rhs.trim())?;

            if lhs.eq_ignore_ascii_case("default") {
                schedule.default_upload_bps = up_bps;
                schedule.default_download_bps = down_bps;
                continue;
            }

            let (days, time_range_str) = match lhs.split_once('@') {
                Some((day_spec, time_spec)) => (parse_day_spec(day_spec.trim())?, time_spec.trim()),
                None => (BTreeSet::new(), lhs),
            };

            let Some((start_str, end_str)) = time_range_str.split_once('-') else {
                return Err(CoreError::InvalidSchedule(format!(
                    "expected 'HH:MM-HH:MM' time range, got '{time_range_str}'"
                )));
            };
            let start_minute = parse_hhmm(start_str.trim(), false)?;
            let end_minute = parse_hhmm(end_str.trim(), true)?;
            window_idx += 1;

            let window = BandwidthWindow {
                name: format!("window_{window_idx}"),
                days,
                start_minute,
                end_minute,
                max_upload_bps: up_bps,
                max_download_bps: down_bps,
            };
            window.validate()?;
            schedule.windows.push(window);
        }

        schedule.validate()?;
        Ok(schedule)
    }
}

fn parse_day_spec(spec: &str) -> Result<BTreeSet<Weekday>, CoreError> {
    if spec.is_empty() || spec.eq_ignore_ascii_case("daily") || spec == "*" {
        return Ok(BTreeSet::new());
    }
    if spec.eq_ignore_ascii_case("weekdays") || spec.eq_ignore_ascii_case("workdays") {
        return Ok(Weekday::workdays());
    }
    if spec.eq_ignore_ascii_case("weekend") || spec.eq_ignore_ascii_case("weekends") {
        return Ok(Weekday::weekend());
    }

    let mut out = BTreeSet::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = p.split_once('-') {
            let start = Weekday::parse(start_s)?;
            let end = Weekday::parse(end_s)?;
            let mut cur = start.index();
            let target = end.index();
            loop {
                if let Some(d) = Weekday::from_index(cur) {
                    out.insert(d);
                }
                if cur == target {
                    break;
                }
                cur = (cur + 1) % 7;
            }
        } else {
            out.insert(Weekday::parse(p)?);
        }
    }
    if out.is_empty() {
        return Err(CoreError::InvalidSchedule(format!(
            "empty weekday specification '{spec}'"
        )));
    }
    Ok(out)
}

fn parse_hhmm(raw: &str, allow_2400: bool) -> Result<u16, CoreError> {
    let Some((h_str, m_str)) = raw.split_once(':') else {
        return Err(CoreError::InvalidSchedule(format!(
            "expected HH:MM time, got '{raw}'"
        )));
    };
    let h: u16 = h_str
        .parse()
        .map_err(|_| CoreError::InvalidSchedule(format!("invalid hour in '{raw}'")))?;
    let m: u16 = m_str
        .parse()
        .map_err(|_| CoreError::InvalidSchedule(format!("invalid minute in '{raw}'")))?;
    if allow_2400 && h == 24 && m == 0 {
        return Ok(MINUTES_PER_DAY);
    }
    if h >= 24 || m >= 60 {
        return Err(CoreError::InvalidSchedule(format!(
            "time '{raw}' out of range"
        )));
    }
    Ok(h * 60 + m)
}

fn parse_rate_pair(raw: &str) -> Result<(Option<u64>, Option<u64>), CoreError> {
    if let Some((up_s, down_s)) = raw.split_once('/') {
        Ok((
            parse_single_rate(up_s.trim())?,
            parse_single_rate(down_s.trim())?,
        ))
    } else {
        let single = parse_single_rate(raw)?;
        Ok((single, single))
    }
}

fn parse_single_rate(raw: &str) -> Result<Option<u64>, CoreError> {
    let clean = raw.trim();
    if clean.eq_ignore_ascii_case("unlimited") || clean.eq_ignore_ascii_case("none") || clean == "0"
    {
        return Ok(None);
    }
    let upper = clean.to_ascii_uppercase();
    let (num_str, mult) = if let Some(n) = upper.strip_suffix("GB") {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = upper.strip_suffix("MB") {
        (n, 1024u64 * 1024)
    } else if let Some(n) = upper.strip_suffix("KB") {
        (n, 1024u64)
    } else if let Some(n) = upper.strip_suffix('G') {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = upper.strip_suffix('M') {
        (n, 1024u64 * 1024)
    } else if let Some(n) = upper.strip_suffix('K') {
        (n, 1024u64)
    } else if let Some(n) = upper.strip_suffix('B') {
        (n, 1u64)
    } else {
        (upper.as_str(), 1u64)
    };
    let val: u64 = num_str
        .trim()
        .parse()
        .map_err(|_| CoreError::InvalidSchedule(format!("invalid bandwidth rate '{raw}'")))?;
    let total = val
        .checked_mul(mult)
        .ok_or_else(|| CoreError::InvalidSchedule(format!("bandwidth rate overflow '{raw}'")))?;
    Ok((total > 0).then_some(total))
}
