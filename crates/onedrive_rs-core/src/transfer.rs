use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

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
