//! Rate limiting for DCPP APIs (Phase 5D Security Hardening)
//!
//! Provides token bucket and sliding window rate limiters to protect
//! against abuse and DoS attacks on HTTP APIs and peer connections.

use lru::LruCache;
use std::num::NonZeroUsize;
use std::sync::RwLock;
use std::time::{Duration, Instant};

/// Result of a rate limit check
#[derive(Debug, Clone, PartialEq)]
pub enum RateLimitResult {
    /// Request is allowed
    Allowed,
    /// Request is denied - rate limit exceeded
    Denied {
        /// Seconds until the client can retry
        retry_after_secs: u64,
    },
}

impl RateLimitResult {
    /// Returns true if the request is allowed
    pub fn is_allowed(&self) -> bool {
        matches!(self, RateLimitResult::Allowed)
    }
}

/// Configuration for the rate limiter
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Maximum number of requests allowed in the time window
    pub max_requests: u32,
    /// Time window in seconds
    pub window_secs: u64,
    /// Whether to use sliding window (true) or fixed window (false)
    pub sliding_window: bool,
    /// Maximum number of tracked keys (LRU eviction)
    pub max_entries: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests: 100,
            window_secs: 60,
            sliding_window: true,
            max_entries: 10_000,
        }
    }
}

impl RateLimitConfig {
    /// Create a new rate limit configuration
    pub fn new(max_requests: u32, window_secs: u64) -> Self {
        Self {
            max_requests,
            window_secs,
            sliding_window: true,
            max_entries: 10_000,
        }
    }

    /// Configuration for API endpoints (generous limits)
    pub fn api_default() -> Self {
        Self {
            max_requests: 100,
            window_secs: 60,
            sliding_window: true,
            max_entries: 10_000,
        }
    }

    /// Configuration for ingest endpoints (more restrictive)
    pub fn ingest_default() -> Self {
        Self {
            max_requests: 10,
            window_secs: 60,
            sliding_window: true,
            max_entries: 10_000,
        }
    }

    /// Configuration for health checks (very generous)
    pub fn health_default() -> Self {
        Self {
            max_requests: 1000,
            window_secs: 60,
            sliding_window: false, // Fixed window is faster
            max_entries: 10_000,
        }
    }

    /// Configuration for peer connections (per-peer limits)
    pub fn peer_default() -> Self {
        Self {
            max_requests: 50,
            window_secs: 10,
            sliding_window: true,
            max_entries: 10_000,
        }
    }
}

/// Entry tracking request timestamps for a single key
#[derive(Debug)]
struct RateLimitEntry {
    /// Timestamps of recent requests (for sliding window)
    timestamps: Vec<Instant>,
    /// Request count in current window (for fixed window)
    count: u32,
    /// Start of current fixed window
    window_start: Instant,
    /// Last time this key was seen (for LRU eviction)
    last_seen: Instant,
}

impl RateLimitEntry {
    fn new(now: Instant) -> Self {
        Self {
            timestamps: Vec::new(),
            count: 0,
            window_start: now,
            last_seen: now,
        }
    }
}

#[derive(Debug)]
struct BurstState {
    count: u32,
    window_start: Instant,
}

impl BurstState {
    fn new(now: Instant) -> Self {
        Self {
            count: 0,
            window_start: now,
        }
    }
}

/// Thread-safe rate limiter using sliding or fixed time windows
///
/// # Example
///
/// ```
/// use dcpp_wire_protocol::rate_limit::{RateLimiter, RateLimitConfig, RateLimitResult};
///
/// let config = RateLimitConfig::new(5, 60); // 5 requests per 60 seconds
/// let limiter = RateLimiter::new(config);
///
/// // First few requests should succeed
/// for _ in 0..5 {
///     assert!(limiter.check("client-1").is_allowed());
/// }
///
/// // 6th request should be denied
/// let result = limiter.check("client-1");
/// assert!(!result.is_allowed());
/// ```
pub struct RateLimiter {
    config: RateLimitConfig,
    entries: RwLock<LruCache<String, RateLimitEntry>>,
}

impl RateLimiter {
    /// Create a new rate limiter with the given configuration
    pub fn new(config: RateLimitConfig) -> Self {
        let capacity = NonZeroUsize::new(config.max_entries.max(1))
            .unwrap_or_else(|| NonZeroUsize::new(1).expect("non-zero capacity"));
        Self {
            config,
            entries: RwLock::new(LruCache::new(capacity)),
        }
    }

    /// Check if a request from the given key should be allowed
    ///
    /// # Arguments
    ///
    /// * `key` - Identifier for the client (e.g., IP address, API key, peer ID)
    ///
    /// # Returns
    ///
    /// `RateLimitResult::Allowed` if the request should proceed,
    /// `RateLimitResult::Denied` with retry information if rate limited.
    pub fn check(&self, key: &str) -> RateLimitResult {
        let now = Instant::now();
        let window = Duration::from_secs(self.config.window_secs);

        let mut entries = self.entries.write().unwrap();
        let entry = if let Some(entry) = entries.get_mut(key) {
            entry
        } else {
            entries.put(key.to_string(), RateLimitEntry::new(now));
            entries.get_mut(key).expect("entry inserted but missing")
        };
        entry.last_seen = now;

        if self.config.sliding_window {
            self.check_sliding_window(entry, now, window)
        } else {
            self.check_fixed_window(entry, now, window)
        }
    }

    /// Check using sliding window algorithm
    fn check_sliding_window(
        &self,
        entry: &mut RateLimitEntry,
        now: Instant,
        window: Duration,
    ) -> RateLimitResult {
        let cutoff = now.checked_sub(window).unwrap_or(now);

        // Remove expired timestamps
        entry.timestamps.retain(|t| *t > cutoff);

        if entry.timestamps.len() >= self.config.max_requests as usize {
            // Calculate retry-after based on oldest timestamp
            let oldest = entry.timestamps.first().copied().unwrap_or(now);
            let retry_after = window
                .checked_sub(now.duration_since(oldest))
                .map(|d| d.as_secs())
                .unwrap_or(1);

            RateLimitResult::Denied {
                retry_after_secs: retry_after.max(1),
            }
        } else {
            entry.timestamps.push(now);
            RateLimitResult::Allowed
        }
    }

    /// Check using fixed window algorithm (faster, less memory)
    fn check_fixed_window(
        &self,
        entry: &mut RateLimitEntry,
        now: Instant,
        window: Duration,
    ) -> RateLimitResult {
        // Check if we're in a new window
        if now.duration_since(entry.window_start) >= window {
            entry.window_start = now;
            entry.count = 0;
        }

        if entry.count >= self.config.max_requests {
            let elapsed = now.duration_since(entry.window_start);
            let retry_after = window
                .checked_sub(elapsed)
                .map(|d| d.as_secs())
                .unwrap_or(1);

            RateLimitResult::Denied {
                retry_after_secs: retry_after.max(1),
            }
        } else {
            entry.count += 1;
            RateLimitResult::Allowed
        }
    }

    /// Remove expired entries to free memory
    ///
    /// Call this periodically to clean up entries for clients that
    /// haven't made requests recently.
    pub fn cleanup(&self) {
        let now = Instant::now();
        let expiry = Duration::from_secs(self.config.window_secs * 2);

        let mut entries = self.entries.write().unwrap();
        loop {
            let should_evict = entries
                .peek_lru()
                .map(|(_, entry)| now.duration_since(entry.last_seen) >= expiry)
                .unwrap_or(false);
            if should_evict {
                entries.pop_lru();
            } else {
                break;
            }
        }
    }

    /// Get the number of tracked keys
    pub fn key_count(&self) -> usize {
        self.entries.read().unwrap().len()
    }

    /// Get remaining requests for a key (for rate limit headers)
    pub fn remaining(&self, key: &str) -> u32 {
        let now = Instant::now();
        let window = Duration::from_secs(self.config.window_secs);
        let mut entries = self.entries.write().unwrap();

        if let Some(entry) = entries.get_mut(key) {
            entry.last_seen = now;
            if self.config.sliding_window {
                let cutoff = now.checked_sub(window).unwrap_or(now);
                let active = entry.timestamps.iter().filter(|t| **t > cutoff).count();
                self.config.max_requests.saturating_sub(active as u32)
            } else if now.duration_since(entry.window_start) >= window {
                self.config.max_requests
            } else {
                self.config.max_requests.saturating_sub(entry.count)
            }
        } else {
            self.config.max_requests
        }
    }

    /// Reset rate limit for a specific key (e.g., after authentication)
    pub fn reset(&self, key: &str) {
        let mut entries = self.entries.write().unwrap();
        entries.pop(key);
    }
}

/// Rate limiter wrapper that allows a small, configurable burst above the limit.
pub struct RateLimiterWithBurst {
    limiter: RateLimiter,
    burst_allowance: u32,
    window_secs: u64,
    burst_entries: RwLock<LruCache<String, BurstState>>,
}

impl RateLimiterWithBurst {
    /// Create a new burst-aware rate limiter.
    pub fn new(config: RateLimitConfig, burst_allowance: u32) -> Self {
        let window_secs = config.window_secs;
        let capacity = NonZeroUsize::new(config.max_entries.max(1))
            .unwrap_or_else(|| NonZeroUsize::new(1).expect("non-zero capacity"));

        Self {
            limiter: RateLimiter::new(config),
            burst_allowance,
            window_secs,
            burst_entries: RwLock::new(LruCache::new(capacity)),
        }
    }

    /// Check if a request should be allowed, permitting a short burst above the limit.
    pub fn check(&self, key: &str) -> RateLimitResult {
        match self.limiter.check(key) {
            RateLimitResult::Allowed => RateLimitResult::Allowed,
            denied => {
                if self.burst_allowance == 0 {
                    return denied;
                }

                let now = Instant::now();
                let window = Duration::from_secs(self.window_secs);
                let mut bursts = self.burst_entries.write().unwrap();
                let state = if let Some(state) = bursts.get_mut(key) {
                    state
                } else {
                    bursts.put(key.to_string(), BurstState::new(now));
                    bursts
                        .get_mut(key)
                        .expect("burst entry inserted but missing")
                };

                if now.duration_since(state.window_start) >= window {
                    state.window_start = now;
                    state.count = 0;
                }

                if state.count < self.burst_allowance {
                    state.count += 1;
                    RateLimitResult::Allowed
                } else {
                    denied
                }
            }
        }
    }

    /// Remove expired burst entries to free memory.
    pub fn cleanup(&self) {
        let now = Instant::now();
        let expiry = Duration::from_secs(self.window_secs * 2);
        let mut bursts = self.burst_entries.write().unwrap();
        loop {
            let should_evict = bursts
                .peek_lru()
                .map(|(_, state)| now.duration_since(state.window_start) >= expiry)
                .unwrap_or(false);
            if should_evict {
                bursts.pop_lru();
            } else {
                break;
            }
        }
        self.limiter.cleanup();
    }
}

/// Multi-tier rate limiter for different endpoint categories
///
/// Allows different rate limits for different types of operations.
pub struct TieredRateLimiter {
    /// Rate limiter for general API requests
    pub api: RateLimiter,
    /// Rate limiter for ingest operations (more restrictive)
    pub ingest: RateLimiter,
    /// Rate limiter for health checks (very permissive)
    pub health: RateLimiter,
    /// Rate limiter for peer protocol messages
    pub peer: RateLimiter,
}

impl Default for TieredRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl TieredRateLimiter {
    /// Create a new tiered rate limiter with default configurations
    pub fn new() -> Self {
        Self {
            api: RateLimiter::new(RateLimitConfig::api_default()),
            ingest: RateLimiter::new(RateLimitConfig::ingest_default()),
            health: RateLimiter::new(RateLimitConfig::health_default()),
            peer: RateLimiter::new(RateLimitConfig::peer_default()),
        }
    }

    /// Create with custom configurations
    pub fn with_configs(
        api: RateLimitConfig,
        ingest: RateLimitConfig,
        health: RateLimitConfig,
        peer: RateLimitConfig,
    ) -> Self {
        Self {
            api: RateLimiter::new(api),
            ingest: RateLimiter::new(ingest),
            health: RateLimiter::new(health),
            peer: RateLimiter::new(peer),
        }
    }

    /// Cleanup all tiers
    pub fn cleanup_all(&self) {
        self.api.cleanup();
        self.ingest.cleanup();
        self.health.cleanup();
        self.peer.cleanup();
    }
}

/// Multi-tier rate limiter with burst allowance for different endpoint categories.
pub struct TieredRateLimiterWithBurst {
    /// Rate limiter for general API requests
    pub api: RateLimiterWithBurst,
    /// Rate limiter for ingest operations (more restrictive)
    pub ingest: RateLimiterWithBurst,
    /// Rate limiter for health checks (very permissive)
    pub health: RateLimiterWithBurst,
    /// Rate limiter for peer protocol messages
    pub peer: RateLimiterWithBurst,
}

impl TieredRateLimiterWithBurst {
    /// Create a new tiered rate limiter with burst allowance and default configs.
    pub fn new(burst_allowance: u32) -> Self {
        Self {
            api: RateLimiterWithBurst::new(RateLimitConfig::api_default(), burst_allowance),
            ingest: RateLimiterWithBurst::new(RateLimitConfig::ingest_default(), burst_allowance),
            health: RateLimiterWithBurst::new(RateLimitConfig::health_default(), burst_allowance),
            peer: RateLimiterWithBurst::new(RateLimitConfig::peer_default(), burst_allowance),
        }
    }

    /// Create with custom configurations and a shared burst allowance.
    pub fn with_configs(
        api: RateLimitConfig,
        ingest: RateLimitConfig,
        health: RateLimitConfig,
        peer: RateLimitConfig,
        burst_allowance: u32,
    ) -> Self {
        Self {
            api: RateLimiterWithBurst::new(api, burst_allowance),
            ingest: RateLimiterWithBurst::new(ingest, burst_allowance),
            health: RateLimiterWithBurst::new(health, burst_allowance),
            peer: RateLimiterWithBurst::new(peer, burst_allowance),
        }
    }

    /// Cleanup all tiers.
    pub fn cleanup_all(&self) {
        self.api.cleanup();
        self.ingest.cleanup();
        self.health.cleanup();
        self.peer.cleanup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rate_limiter_allows_under_limit() {
        let config = RateLimitConfig::new(5, 60);
        let limiter = RateLimiter::new(config);

        for i in 0..5 {
            let result = limiter.check("client-1");
            assert!(result.is_allowed(), "Request {} should be allowed", i + 1);
        }
    }

    #[test]
    fn test_rate_limiter_denies_over_limit() {
        let config = RateLimitConfig::new(3, 60);
        let limiter = RateLimiter::new(config);

        // Use up the limit
        for _ in 0..3 {
            assert!(limiter.check("client-1").is_allowed());
        }

        // Next request should be denied
        let result = limiter.check("client-1");
        assert!(!result.is_allowed());
        if let RateLimitResult::Denied { retry_after_secs } = result {
            assert!(retry_after_secs > 0);
            assert!(retry_after_secs <= 60);
        }
    }

    #[test]
    fn test_rate_limiter_separate_keys() {
        let config = RateLimitConfig::new(2, 60);
        let limiter = RateLimiter::new(config);

        // Exhaust limit for client-1
        limiter.check("client-1");
        limiter.check("client-1");
        assert!(!limiter.check("client-1").is_allowed());

        // client-2 should still have quota
        assert!(limiter.check("client-2").is_allowed());
        assert!(limiter.check("client-2").is_allowed());
        assert!(!limiter.check("client-2").is_allowed());
    }

    #[test]
    fn test_fixed_window_limiter() {
        let mut config = RateLimitConfig::new(3, 60);
        config.sliding_window = false;
        let limiter = RateLimiter::new(config);

        for _ in 0..3 {
            assert!(limiter.check("client-1").is_allowed());
        }
        assert!(!limiter.check("client-1").is_allowed());
    }

    #[test]
    fn test_remaining_requests() {
        let config = RateLimitConfig::new(5, 60);
        let limiter = RateLimiter::new(config);

        assert_eq!(limiter.remaining("client-1"), 5);

        limiter.check("client-1");
        assert_eq!(limiter.remaining("client-1"), 4);

        limiter.check("client-1");
        limiter.check("client-1");
        assert_eq!(limiter.remaining("client-1"), 2);
    }

    #[test]
    fn test_reset() {
        let config = RateLimitConfig::new(2, 60);
        let limiter = RateLimiter::new(config);

        limiter.check("client-1");
        limiter.check("client-1");
        assert!(!limiter.check("client-1").is_allowed());

        limiter.reset("client-1");
        assert!(limiter.check("client-1").is_allowed());
    }

    #[test]
    fn test_key_count() {
        let config = RateLimitConfig::new(5, 60);
        let limiter = RateLimiter::new(config);

        assert_eq!(limiter.key_count(), 0);

        limiter.check("client-1");
        assert_eq!(limiter.key_count(), 1);

        limiter.check("client-2");
        limiter.check("client-3");
        assert_eq!(limiter.key_count(), 3);
    }

    #[test]
    fn test_tiered_rate_limiter() {
        let tiered = TieredRateLimiter::new();

        // API has generous limits
        for _ in 0..50 {
            assert!(tiered.api.check("client").is_allowed());
        }

        // Ingest has more restrictive limits
        for _ in 0..10 {
            assert!(tiered.ingest.check("client").is_allowed());
        }
        assert!(!tiered.ingest.check("client").is_allowed());
    }

    #[test]
    fn test_rate_limit_result_is_allowed() {
        assert!(RateLimitResult::Allowed.is_allowed());
        assert!(!RateLimitResult::Denied {
            retry_after_secs: 30
        }
        .is_allowed());
    }

    #[test]
    fn test_default_configs() {
        let api = RateLimitConfig::api_default();
        assert_eq!(api.max_requests, 100);
        assert_eq!(api.window_secs, 60);

        let ingest = RateLimitConfig::ingest_default();
        assert_eq!(ingest.max_requests, 10);

        let health = RateLimitConfig::health_default();
        assert_eq!(health.max_requests, 1000);
        assert!(!health.sliding_window); // Fixed window for performance

        let peer = RateLimitConfig::peer_default();
        assert_eq!(peer.max_requests, 50);
        assert_eq!(peer.window_secs, 10);
    }
}
