//! DCPP Peer Management and Ranking
//!
//! This module implements the peer ranking algorithm as specified in Section 15.5
//! of the DCPP/1.0 Wire Protocol specification.

use std::collections::HashMap;

use crate::types::unix_timestamp_secs;

/// Maximum response time threshold for score calculation (5 seconds)
const MAX_RESPONSE_TIME_MS: f32 = 5000.0;

/// Default response quality for peers with no probe history
const DEFAULT_RESPONSE_QUALITY: f32 = 0.5;

/// Time threshold for "fresh" peer (1 hour)
const FRESHNESS_THRESHOLD_SECS: u64 = 3600;

/// Probe failure demotion thresholds - Section 10.2.1
pub mod demotion {
    /// Failures before marking peer as unhealthy
    pub const UNHEALTHY_THRESHOLD: u32 = 3;
    /// Failures before reducing response quality to 0.3
    pub const QUALITY_REDUCTION_THRESHOLD: u32 = 5;
    /// Failures before excluding from GET_PEERS responses
    pub const EXCLUDE_THRESHOLD: u32 = 10;
    /// Reduced response quality value
    pub const REDUCED_QUALITY: f32 = 0.3;
}

/// Peer health status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerHealth {
    /// Peer is healthy and responsive
    Healthy,
    /// Peer has some probe failures but still included
    Unhealthy,
    /// Peer excluded from responses due to repeated failures
    Excluded,
}

/// Probe history for a peer
#[derive(Debug, Clone)]
pub struct ProbeHistory {
    /// Response times in milliseconds (rolling window of last 10)
    response_times: Vec<u32>,
    /// Successful probe count
    successful_probes: u32,
    /// Total probe count
    total_probes: u32,
    /// Consecutive failures
    consecutive_failures: u32,
    /// Last probe timestamp
    last_probe: u64,
    /// Time when peer was marked unhealthy (if applicable)
    unhealthy_since: Option<u64>,
}

impl ProbeHistory {
    /// Create new probe history
    pub fn new() -> Self {
        Self {
            response_times: Vec::with_capacity(10),
            successful_probes: 0,
            total_probes: 0,
            consecutive_failures: 0,
            last_probe: 0,
            unhealthy_since: None,
        }
    }

    /// Record a successful probe
    pub fn record_success(&mut self, response_time_ms: u32) {
        self.total_probes += 1;
        self.successful_probes += 1;
        self.consecutive_failures = 0;
        self.last_probe = unix_timestamp_secs();
        self.unhealthy_since = None;

        // Maintain rolling window of 10 response times
        if self.response_times.len() >= 10 {
            self.response_times.remove(0);
        }
        self.response_times.push(response_time_ms);
    }

    /// Record a failed probe
    pub fn record_failure(&mut self) {
        self.total_probes += 1;
        self.consecutive_failures += 1;
        self.last_probe = unix_timestamp_secs();

        // Each successful probe reduces failure count by 1 (per spec)
        // So we don't do anything special here for that rule

        // Mark unhealthy if threshold reached
        if self.consecutive_failures >= demotion::UNHEALTHY_THRESHOLD
            && self.unhealthy_since.is_none()
        {
            self.unhealthy_since = Some(unix_timestamp_secs());
        }
    }

    /// Get average response time in milliseconds
    pub fn average_response_time(&self) -> Option<f32> {
        if self.response_times.is_empty() {
            return None;
        }
        let sum: u32 = self.response_times.iter().sum();
        Some(sum as f32 / self.response_times.len() as f32)
    }

    /// Get reliability (successful / total probes)
    pub fn reliability(&self) -> f32 {
        if self.total_probes == 0 {
            return DEFAULT_RESPONSE_QUALITY;
        }
        self.successful_probes as f32 / self.total_probes as f32
    }

    /// Get health status based on consecutive failures
    pub fn health(&self) -> PeerHealth {
        if self.consecutive_failures >= demotion::EXCLUDE_THRESHOLD {
            PeerHealth::Excluded
        } else if self.consecutive_failures >= demotion::UNHEALTHY_THRESHOLD {
            PeerHealth::Unhealthy
        } else {
            PeerHealth::Healthy
        }
    }

    /// Check if peer should be removed (unhealthy for > 24 hours)
    pub fn should_remove(&self) -> bool {
        if let Some(unhealthy_since) = self.unhealthy_since {
            let now = unix_timestamp_secs();
            now.saturating_sub(unhealthy_since) > 86400 // 24 hours
        } else {
            false
        }
    }

    /// Get response quality (0.0 - 1.0) for peer ranking
    pub fn response_quality(&self) -> f32 {
        if self.consecutive_failures >= demotion::QUALITY_REDUCTION_THRESHOLD {
            return demotion::REDUCED_QUALITY;
        }

        if let Some(avg_time) = self.average_response_time() {
            // Local disk reads typically < 100ms, IPFS gateway > 1-5s
            // Map response time to quality: faster = higher quality

            1.0 - (avg_time / MAX_RESPONSE_TIME_MS).min(1.0)
        } else {
            DEFAULT_RESPONSE_QUALITY
        }
    }

    /// Get consecutive failure count
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Get last probe timestamp
    pub fn last_probe(&self) -> u64 {
        self.last_probe
    }
}

impl Default for ProbeHistory {
    fn default() -> Self {
        Self::new()
    }
}

/// Peer information with ranking data
#[derive(Debug, Clone)]
pub struct PeerEntry {
    /// Peer ID
    pub node_id: Vec<u8>,
    /// Multiaddresses
    pub multiaddrs: Vec<String>,
    /// Coverage (0.0 - 1.0)
    pub coverage: f32,
    /// Last seen timestamp
    pub last_seen: u64,
    /// Probe history
    pub probe_history: ProbeHistory,
}

impl PeerEntry {
    /// Create new peer entry
    pub fn new(node_id: Vec<u8>, multiaddrs: Vec<String>, coverage: f32) -> Self {
        Self {
            node_id,
            multiaddrs,
            coverage,
            last_seen: unix_timestamp_secs(),
            probe_history: ProbeHistory::new(),
        }
    }

    /// Update last seen timestamp
    pub fn touch(&mut self) {
        self.last_seen = unix_timestamp_secs();
    }

    /// Calculate peer score for ranking - Section 15.5
    ///
    /// ```text
    /// score = (
    ///     0.4 * (1.0 - avg_response_time / 5.0).clamp(0, 1) +  // Speed
    ///     0.3 * successful_probes / total_probes +              // Reliability
    ///     0.2 * coverage +                                       // Coverage
    ///     0.1 * (1.0 if last_seen < 1hr else 0.5)               // Freshness
    /// )
    /// ```
    pub fn score(&self) -> f32 {
        // Speed component (40%)
        let speed = if let Some(avg_time) = self.probe_history.average_response_time() {
            (1.0 - avg_time / MAX_RESPONSE_TIME_MS).clamp(0.0, 1.0)
        } else {
            DEFAULT_RESPONSE_QUALITY
        };

        // Reliability component (30%)
        let reliability = self.probe_history.reliability();

        // Coverage component (20%)
        let coverage = self.coverage;

        // Freshness component (10%)
        let now = unix_timestamp_secs();
        let freshness = if now.saturating_sub(self.last_seen) < FRESHNESS_THRESHOLD_SECS {
            1.0
        } else {
            0.5
        };

        0.4 * speed + 0.3 * reliability + 0.2 * coverage + 0.1 * freshness
    }

    /// Get response quality for PEERS response
    pub fn response_quality(&self) -> f32 {
        self.probe_history.response_quality()
    }

    /// Check if peer should be included in GET_PEERS responses
    pub fn should_include_in_response(&self) -> bool {
        self.probe_history.health() != PeerHealth::Excluded
    }
}

/// Peer table for managing peers of a collection
pub struct PeerTable {
    /// Collection ID
    collection_id: String,
    /// Peers by node ID
    peers: HashMap<Vec<u8>, PeerEntry>,
    /// Maximum peers to track
    max_peers: usize,
}

impl PeerTable {
    /// Create new peer table
    pub fn new(collection_id: impl Into<String>) -> Self {
        Self {
            collection_id: collection_id.into(),
            peers: HashMap::new(),
            max_peers: 200, // Default max
        }
    }

    /// Create with custom max peers
    pub fn with_max_peers(collection_id: impl Into<String>, max_peers: usize) -> Self {
        Self {
            collection_id: collection_id.into(),
            peers: HashMap::new(),
            max_peers,
        }
    }

    /// Add or update a peer
    pub fn upsert(&mut self, node_id: Vec<u8>, multiaddrs: Vec<String>, coverage: f32) {
        if let Some(peer) = self.peers.get_mut(&node_id) {
            peer.multiaddrs = multiaddrs;
            peer.coverage = coverage;
            peer.touch();
        } else {
            // Check if we need to evict
            if self.peers.len() >= self.max_peers {
                self.evict_lowest_score();
            }
            self.peers.insert(
                node_id.clone(),
                PeerEntry::new(node_id, multiaddrs, coverage),
            );
        }
    }

    /// Get a peer by node_id
    pub fn get_peer(&self, node_id: &[u8]) -> Option<&PeerEntry> {
        self.peers.get(node_id)
    }

    /// Record probe success for a peer
    pub fn record_probe_success(&mut self, node_id: &[u8], response_time_ms: u32) {
        if let Some(peer) = self.peers.get_mut(node_id) {
            peer.probe_history.record_success(response_time_ms);
            peer.touch();
        }
    }

    /// Record probe failure for a peer
    pub fn record_probe_failure(&mut self, node_id: &[u8]) {
        if let Some(peer) = self.peers.get_mut(node_id) {
            peer.probe_history.record_failure();
        }
    }

    /// Remove a peer
    pub fn remove(&mut self, node_id: &[u8]) {
        self.peers.remove(node_id);
    }

    /// Get a peer by ID
    pub fn get(&self, node_id: &[u8]) -> Option<&PeerEntry> {
        self.peers.get(node_id)
    }

    /// Get top N peers for GET_PEERS response, sorted by score
    pub fn get_top_peers(&self, max: usize) -> Vec<&PeerEntry> {
        let mut eligible: Vec<_> = self
            .peers
            .values()
            .filter(|p| p.should_include_in_response())
            .collect();

        // Sort by score (descending)
        eligible.sort_by(|a, b| {
            b.score()
                .partial_cmp(&a.score())
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        eligible.into_iter().take(max).collect()
    }

    /// Get peers for a specific shard
    pub fn get_peers_for_shard(
        &self,
        shard_id: u32,
        shard_ids_fn: impl Fn(&[u8]) -> Vec<u32>,
        max: usize,
    ) -> Vec<&PeerEntry> {
        let mut eligible: Vec<_> = self
            .peers
            .values()
            .filter(|p| {
                p.should_include_in_response() && shard_ids_fn(&p.node_id).contains(&shard_id)
            })
            .collect();

        eligible.sort_by(|a, b| {
            b.score()
                .partial_cmp(&a.score())
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        eligible.into_iter().take(max).collect()
    }

    /// Cleanup stale peers (unhealthy for > 24 hours)
    pub fn cleanup_stale(&mut self) {
        self.peers
            .retain(|_, peer| !peer.probe_history.should_remove());
    }

    /// Get total peer count
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Get collection ID
    pub fn collection_id(&self) -> &str {
        &self.collection_id
    }

    /// Evict the peer with lowest score
    fn evict_lowest_score(&mut self) {
        if let Some((node_id, _)) = self
            .peers
            .iter()
            .min_by(|(_, a), (_, b)| {
                a.score()
                    .partial_cmp(&b.score())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|(k, v)| (k.clone(), v.clone()))
        {
            self.peers.remove(&node_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_probe_history_success() {
        let mut history = ProbeHistory::new();

        history.record_success(50);
        history.record_success(100);
        history.record_success(75);

        assert_eq!(history.successful_probes, 3);
        assert_eq!(history.total_probes, 3);
        assert_eq!(history.consecutive_failures, 0);
        assert_eq!(history.response_times.len(), 3);

        let avg = history.average_response_time().unwrap();
        assert!((avg - 75.0).abs() < 0.01);
    }

    #[test]
    fn test_probe_history_failure() {
        let mut history = ProbeHistory::new();

        history.record_failure();
        history.record_failure();
        history.record_failure();

        assert_eq!(history.successful_probes, 0);
        assert_eq!(history.total_probes, 3);
        assert_eq!(history.consecutive_failures, 3);
        assert_eq!(history.health(), PeerHealth::Unhealthy);
    }

    #[test]
    fn test_probe_history_mixed() {
        let mut history = ProbeHistory::new();

        history.record_success(100);
        history.record_success(100);
        history.record_failure();
        history.record_failure();
        history.record_success(100);

        assert_eq!(history.successful_probes, 3);
        assert_eq!(history.total_probes, 5);
        assert_eq!(history.consecutive_failures, 0); // Reset by success
        assert_eq!(history.health(), PeerHealth::Healthy);
    }

    #[test]
    fn test_probe_history_rolling_window() {
        let mut history = ProbeHistory::new();

        // Add 15 samples
        for i in 0..15 {
            history.record_success(i * 10);
        }

        // Should only keep last 10
        assert_eq!(history.response_times.len(), 10);

        // Average of 50,60,70,80,90,100,110,120,130,140 = 95
        let avg = history.average_response_time().unwrap();
        assert!((avg - 95.0).abs() < 0.01);
    }

    #[test]
    fn test_probe_history_health_states() {
        let mut history = ProbeHistory::new();

        // Start healthy
        assert_eq!(history.health(), PeerHealth::Healthy);

        // 3 failures -> unhealthy
        for _ in 0..3 {
            history.record_failure();
        }
        assert_eq!(history.health(), PeerHealth::Unhealthy);

        // Reset with success
        history.record_success(100);
        assert_eq!(history.health(), PeerHealth::Healthy);

        // 10 failures -> excluded
        for _ in 0..10 {
            history.record_failure();
        }
        assert_eq!(history.health(), PeerHealth::Excluded);
    }

    #[test]
    fn test_probe_history_response_quality() {
        let mut history = ProbeHistory::new();

        // Fast responses -> high quality
        for _ in 0..5 {
            history.record_success(50); // 50ms
        }
        let quality = history.response_quality();
        assert!(
            quality > 0.9,
            "Quality should be high for fast responses: {}",
            quality
        );

        // Slow responses -> lower quality
        let mut slow_history = ProbeHistory::new();
        for _ in 0..5 {
            slow_history.record_success(4000); // 4 seconds
        }
        let slow_quality = slow_history.response_quality();
        assert!(
            slow_quality < 0.3,
            "Quality should be low for slow responses: {}",
            slow_quality
        );
    }

    #[test]
    fn test_probe_history_quality_reduction() {
        let mut history = ProbeHistory::new();

        // Many failures -> reduced quality
        for _ in 0..5 {
            history.record_failure();
        }

        assert_eq!(history.response_quality(), demotion::REDUCED_QUALITY);
    }

    #[test]
    fn test_probe_history_reliability() {
        let mut history = ProbeHistory::new();

        history.record_success(100);
        history.record_success(100);
        history.record_failure();
        history.record_success(100);

        // 3 success, 1 failure = 75% reliability
        let reliability = history.reliability();
        assert!((reliability - 0.75).abs() < 0.01);
    }

    #[test]
    fn test_peer_entry_score() {
        let mut peer = PeerEntry::new(
            vec![1, 2, 3],
            vec!["/ip4/127.0.0.1/tcp/4001".to_string()],
            0.8,
        );

        // Record some fast probes
        for _ in 0..5 {
            peer.probe_history.record_success(50);
        }

        let score = peer.score();
        // High speed (fast response), high reliability (100%), high coverage (80%), fresh
        // 0.4 * 0.99 + 0.3 * 1.0 + 0.2 * 0.8 + 0.1 * 1.0 = 0.396 + 0.3 + 0.16 + 0.1 = 0.956
        assert!(score > 0.9, "Score should be high: {}", score);
    }

    #[test]
    fn test_peer_entry_low_score() {
        let mut peer = PeerEntry::new(vec![1, 2, 3], vec![], 0.2);

        // Record slow probes and failures
        for _ in 0..3 {
            peer.probe_history.record_success(4500); // Slow
        }
        for _ in 0..2 {
            peer.probe_history.record_failure();
        }

        let score = peer.score();
        // Low speed, moderate reliability, low coverage
        assert!(score < 0.5, "Score should be low: {}", score);
    }

    #[test]
    fn test_peer_table_upsert() {
        let mut table = PeerTable::new("test");

        table.upsert(
            vec![1, 2, 3],
            vec!["/ip4/127.0.0.1/tcp/4001".to_string()],
            0.8,
        );
        assert_eq!(table.len(), 1);

        // Update existing peer
        table.upsert(
            vec![1, 2, 3],
            vec!["/ip4/192.168.1.1/tcp/4001".to_string()],
            0.9,
        );
        assert_eq!(table.len(), 1);

        let peer = table.get(&[1, 2, 3]).unwrap();
        assert_eq!(peer.coverage, 0.9);
        assert_eq!(peer.multiaddrs[0], "/ip4/192.168.1.1/tcp/4001");
    }

    #[test]
    fn test_peer_table_probe_recording() {
        let mut table = PeerTable::new("test");
        table.upsert(vec![1, 2, 3], vec![], 0.8);

        table.record_probe_success(&[1, 2, 3], 50);
        table.record_probe_success(&[1, 2, 3], 60);
        table.record_probe_failure(&[1, 2, 3]);

        let peer = table.get(&[1, 2, 3]).unwrap();
        assert_eq!(peer.probe_history.successful_probes, 2);
        assert_eq!(peer.probe_history.total_probes, 3);
    }

    #[test]
    fn test_peer_table_get_top_peers() {
        let mut table = PeerTable::new("test");

        // Add peers with different scores
        table.upsert(vec![1], vec![], 0.9);
        table.record_probe_success(&[1], 50); // Fast, high coverage

        table.upsert(vec![2], vec![], 0.5);
        table.record_probe_success(&[2], 200); // Medium

        table.upsert(vec![3], vec![], 0.3);
        table.record_probe_success(&[3], 4000); // Slow, low coverage

        let top = table.get_top_peers(2);
        assert_eq!(top.len(), 2);

        // First should be highest score
        assert!(top[0].score() >= top[1].score());
    }

    #[test]
    fn test_peer_table_excludes_failed_peers() {
        let mut table = PeerTable::new("test");

        table.upsert(vec![1], vec![], 0.9);
        table.upsert(vec![2], vec![], 0.9);

        // Peer 1: excluded (10 failures)
        for _ in 0..10 {
            table.record_probe_failure(&[1]);
        }

        // Peer 2: healthy
        table.record_probe_success(&[2], 50);

        let top = table.get_top_peers(10);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].node_id, vec![2]);
    }

    #[test]
    fn test_peer_table_max_peers_eviction() {
        let mut table = PeerTable::with_max_peers("test", 3);

        table.upsert(vec![1], vec![], 0.9);
        table.record_probe_success(&[1], 50); // High score

        table.upsert(vec![2], vec![], 0.5);
        table.record_probe_success(&[2], 200); // Medium score

        table.upsert(vec![3], vec![], 0.3);
        table.record_probe_success(&[3], 4000); // Low score

        // Adding 4th peer should evict lowest score
        table.upsert(vec![4], vec![], 0.8);
        table.record_probe_success(&[4], 100);

        assert_eq!(table.len(), 3);

        // Peer 3 (lowest score) should be evicted
        assert!(table.get(&[3]).is_none());
        assert!(table.get(&[1]).is_some());
        assert!(table.get(&[2]).is_some());
        assert!(table.get(&[4]).is_some());
    }

    #[test]
    fn test_peer_table_remove() {
        let mut table = PeerTable::new("test");

        table.upsert(vec![1, 2, 3], vec![], 0.8);
        assert_eq!(table.len(), 1);

        table.remove(&[1, 2, 3]);
        assert_eq!(table.len(), 0);
        assert!(table.is_empty());
    }

    #[test]
    fn test_peer_entry_should_include() {
        let mut peer = PeerEntry::new(vec![1], vec![], 0.8);

        // Initially should be included
        assert!(peer.should_include_in_response());

        // After 10 failures, should be excluded
        for _ in 0..10 {
            peer.probe_history.record_failure();
        }
        assert!(!peer.should_include_in_response());
    }

    #[test]
    fn test_default_response_quality() {
        let history = ProbeHistory::new();

        // No probes yet should return default
        assert_eq!(history.reliability(), DEFAULT_RESPONSE_QUALITY);
        assert_eq!(history.response_quality(), DEFAULT_RESPONSE_QUALITY);
    }
}
