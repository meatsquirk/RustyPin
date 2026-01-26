//! Connection management for DCPP daemon.
//!
//! Provides connection pooling, health tracking, and automatic cleanup
//! for outbound TCP connections.

use std::collections::HashMap;
use std::net::TcpStream;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use crate::types::unix_timestamp_secs;
/// Connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Connection is being established
    Connecting,
    /// Connection is active and healthy
    Connected,
    /// Connection failed or was closed
    Failed,
    /// Connection is being closed gracefully
    Closing,
}

/// Health metrics for a managed connection.
#[derive(Debug, Clone)]
pub struct ConnectionHealth {
    /// Unix timestamp of last activity
    pub last_activity: u64,
    /// Number of consecutive failures
    pub consecutive_failures: u32,
    /// Estimated round-trip time in milliseconds
    pub rtt_estimate_ms: f64,
    /// Total successful operations
    pub total_successes: u64,
    /// Total failed operations
    pub total_failures: u64,
}

impl Default for ConnectionHealth {
    fn default() -> Self {
        Self {
            last_activity: unix_timestamp_secs(),
            consecutive_failures: 0,
            rtt_estimate_ms: 0.0,
            total_successes: 0,
            total_failures: 0,
        }
    }
}

impl ConnectionHealth {
    /// Create a new ConnectionHealth with current timestamp.
    pub fn new() -> Self {
        Self::default()
    }

    /// Update health after a successful operation.
    pub fn record_success(&mut self, rtt_ms: Option<f64>) {
        self.last_activity = unix_timestamp_secs();
        self.consecutive_failures = 0;
        self.total_successes += 1;

        // Update RTT estimate with exponential moving average
        if let Some(rtt) = rtt_ms {
            if self.rtt_estimate_ms == 0.0 {
                self.rtt_estimate_ms = rtt;
            } else {
                // EMA with alpha = 0.2
                self.rtt_estimate_ms = 0.8 * self.rtt_estimate_ms + 0.2 * rtt;
            }
        }
    }

    /// Update health after a failed operation.
    pub fn record_failure(&mut self) {
        self.consecutive_failures += 1;
        self.total_failures += 1;
    }

    /// Check if connection is unhealthy (too many consecutive failures).
    pub fn is_unhealthy(&self, max_failures: u32) -> bool {
        self.consecutive_failures >= max_failures
    }

    /// Check if connection is stale (no activity for given duration).
    pub fn is_stale(&self, max_idle_secs: u64) -> bool {
        let now = unix_timestamp_secs();
        now - self.last_activity > max_idle_secs
    }
}

/// A managed connection with its associated stream and health metrics.
pub struct ManagedConnection {
    /// Multiaddr of the peer
    pub multiaddr: String,
    /// TCP stream (if connected)
    stream: Option<TcpStream>,
    /// Connection state
    pub state: ConnectionState,
    /// Health metrics
    health: RwLock<ConnectionHealth>,
}

impl ManagedConnection {
    /// Create a new managed connection.
    pub fn new(multiaddr: String) -> Self {
        Self {
            multiaddr,
            stream: None,
            state: ConnectionState::Connecting,
            health: RwLock::new(ConnectionHealth::new()),
        }
    }

    /// Connect to the peer.
    pub fn connect(&mut self, timeout: Duration) -> bool {
        // Parse multiaddr to get host:port
        let addr = match parse_multiaddr_to_tcp(&self.multiaddr) {
            Some(a) => a,
            None => {
                self.state = ConnectionState::Failed;
                return false;
            }
        };

        match TcpStream::connect_timeout(
            &addr
                .parse()
                .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap()),
            timeout,
        ) {
            Ok(stream) => {
                // Set timeouts
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

                self.stream = Some(stream);
                self.state = ConnectionState::Connected;
                self.health.write().unwrap().last_activity = unix_timestamp_secs();
                true
            }
            Err(_) => {
                self.state = ConnectionState::Failed;
                self.health.write().unwrap().record_failure();
                false
            }
        }
    }

    /// Check if the connection is active.
    pub fn is_connected(&self) -> bool {
        self.state == ConnectionState::Connected && self.stream.is_some()
    }

    /// Get a mutable reference to the stream.
    pub fn stream_mut(&mut self) -> Option<&mut TcpStream> {
        if self.state == ConnectionState::Connected {
            self.stream.as_mut()
        } else {
            None
        }
    }

    /// Clone the stream handle for I/O without holding manager locks.
    pub fn stream_clone(&self) -> Option<TcpStream> {
        if self.state == ConnectionState::Connected {
            self.stream
                .as_ref()
                .and_then(|stream| stream.try_clone().ok())
        } else {
            None
        }
    }

    /// Close the connection.
    pub fn close(&mut self) {
        self.state = ConnectionState::Closing;
        if let Some(stream) = self.stream.take() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        self.state = ConnectionState::Failed;
    }

    /// Record a successful operation for this connection.
    pub fn record_success(&self, rtt_ms: Option<f64>) {
        self.health.write().unwrap().record_success(rtt_ms);
    }

    /// Record a failed operation for this connection.
    pub fn record_failure(&self) -> u32 {
        let mut health = self.health.write().unwrap();
        health.record_failure();
        health.consecutive_failures
    }

    /// Check if connection is unhealthy (too many consecutive failures).
    pub fn is_unhealthy(&self, max_failures: u32) -> bool {
        self.health.read().unwrap().is_unhealthy(max_failures)
    }

    /// Check if connection is stale (no activity for given duration).
    pub fn is_stale(&self, max_idle_secs: u64) -> bool {
        self.health.read().unwrap().is_stale(max_idle_secs)
    }

    /// Snapshot connection health metrics.
    pub fn health_snapshot(&self) -> ConnectionHealth {
        self.health.read().unwrap().clone()
    }
}

/// Configuration for the connection manager.
#[derive(Debug, Clone)]
pub struct ConnectionManagerConfig {
    /// Maximum number of connections
    pub max_connections: usize,
    /// Maximum consecutive failures before marking unhealthy
    pub max_consecutive_failures: u32,
    /// Connection timeout
    pub connection_timeout: Duration,
    /// Maximum idle time before connection is considered stale
    pub max_idle_secs: u64,
}

impl Default for ConnectionManagerConfig {
    fn default() -> Self {
        Self {
            max_connections: 100,
            max_consecutive_failures: 3,
            connection_timeout: Duration::from_secs(30),
            max_idle_secs: 3600, // 1 hour
        }
    }
}

/// Connection manager for pooling and health tracking.
pub struct ConnectionManager {
    config: ConnectionManagerConfig,
    connections: RwLock<HashMap<String, ManagedConnection>>,
}

impl ConnectionManager {
    /// Create a new connection manager.
    pub fn new(config: ConnectionManagerConfig) -> Self {
        Self {
            config,
            connections: RwLock::new(HashMap::new()),
        }
    }

    /// Get an existing connection or create a new one.
    ///
    /// Returns the multiaddr if successful (for use with the stream).
    pub fn get_or_create(&self, multiaddr: &str) -> Option<String> {
        // Check for existing connected connection
        {
            let connections = self.connections.read().unwrap();
            if let Some(conn) = connections.get(multiaddr) {
                if conn.is_connected() {
                    return Some(multiaddr.to_string());
                }
            }
        }

        // Need to create or reconnect
        let mut connections = self.connections.write().unwrap();

        // Remove stale entry if exists
        if connections.contains_key(multiaddr) {
            let conn = connections.get(multiaddr).unwrap();
            if !conn.is_connected() {
                connections.remove(multiaddr);
            } else {
                return Some(multiaddr.to_string());
            }
        }

        // Check connection limit
        if connections.len() >= self.config.max_connections {
            // Try to evict a stale connection
            if !self.evict_one_internal(&mut connections) {
                eprintln!(
                    "[CONNECTION] Connection limit reached ({})",
                    self.config.max_connections
                );
                return None;
            }
        }

        // Create new connection
        let mut conn = ManagedConnection::new(multiaddr.to_string());
        if conn.connect(self.config.connection_timeout) {
            connections.insert(multiaddr.to_string(), conn);
            Some(multiaddr.to_string())
        } else {
            None
        }
    }

    /// Execute a function with the connection's stream.
    ///
    /// This is the recommended way to use connections, as it handles
    /// health tracking and error recording.
    pub fn with_stream<F, T>(&self, multiaddr: &str, f: F) -> Option<T>
    where
        F: FnOnce(&mut TcpStream) -> Option<T>,
    {
        let mut stream = {
            let connections = self.connections.read().unwrap();
            connections
                .get(multiaddr)
                .and_then(|conn| conn.stream_clone())
        }?;

        let start = Instant::now();
        let result = f(&mut stream);
        let rtt = start.elapsed().as_secs_f64() * 1000.0;

        if let Some(conn) = self.connections.read().unwrap().get(multiaddr) {
            if result.is_some() {
                conn.record_success(Some(rtt));
            } else {
                conn.record_failure();
            }
        }

        result
    }

    /// Record a successful operation on a connection.
    pub fn record_success(&self, multiaddr: &str, rtt_ms: Option<f64>) {
        let connections = self.connections.read().unwrap();
        if let Some(conn) = connections.get(multiaddr) {
            conn.record_success(rtt_ms);
        }
    }

    /// Record a failed operation on a connection.
    pub fn record_failure(&self, multiaddr: &str) {
        let connections = self.connections.read().unwrap();
        if let Some(conn) = connections.get(multiaddr) {
            let failures = conn.record_failure();
            if failures >= self.config.max_consecutive_failures {
                eprintln!(
                    "[CONNECTION] {} marked unhealthy ({} consecutive failures)",
                    multiaddr, failures
                );
            }
        }
    }

    /// Clean up failed and stale connections.
    ///
    /// Returns the number of connections cleaned up.
    pub fn cleanup(&self) -> usize {
        let mut connections = self.connections.write().unwrap();
        self.cleanup_internal(&mut connections)
    }

    /// Internal cleanup without acquiring lock.
    fn cleanup_internal(&self, connections: &mut HashMap<String, ManagedConnection>) -> usize {
        let to_remove: Vec<String> = connections
            .iter()
            .filter(|(_, conn)| {
                conn.is_unhealthy(self.config.max_consecutive_failures)
                    || !conn.is_connected()
                    || conn.is_stale(self.config.max_idle_secs)
            })
            .map(|(addr, _)| addr.clone())
            .collect();

        for addr in &to_remove {
            if let Some(mut conn) = connections.remove(addr) {
                conn.close();
            }
        }

        if !to_remove.is_empty() {
            eprintln!("[CONNECTION] Cleaned up {} connection(s)", to_remove.len());
        }

        to_remove.len()
    }

    /// Evict one connection to make room for a new one.
    fn evict_one_internal(&self, connections: &mut HashMap<String, ManagedConnection>) -> bool {
        if connections.is_empty() {
            return false;
        }

        // Find worst connection (highest failures, then oldest)
        let now = unix_timestamp_secs();
        let worst = connections
            .iter()
            .max_by(|(_, a), (_, b)| {
                let health_a = a.health_snapshot();
                let health_b = b.health_snapshot();
                let score_a =
                    health_a.consecutive_failures as u64 * 10000 + (now - health_a.last_activity);
                let score_b =
                    health_b.consecutive_failures as u64 * 10000 + (now - health_b.last_activity);
                score_a.cmp(&score_b)
            })
            .map(|(addr, _)| addr.clone());

        if let Some(addr) = worst {
            if let Some(mut conn) = connections.remove(&addr) {
                conn.close();
                eprintln!("[CONNECTION] Evicted connection to {}", addr);
                return true;
            }
        }

        false
    }

    /// Get health metrics for a connection.
    pub fn get_health(&self, multiaddr: &str) -> Option<ConnectionHealth> {
        let connections = self.connections.read().unwrap();
        connections
            .get(multiaddr)
            .map(ManagedConnection::health_snapshot)
    }

    /// Get the number of active connections.
    pub fn active_connections(&self) -> usize {
        let connections = self.connections.read().unwrap();
        connections.values().filter(|c| c.is_connected()).count()
    }

    /// Close all connections.
    pub fn close_all(&self) {
        let mut connections = self.connections.write().unwrap();
        for (_, mut conn) in connections.drain() {
            conn.close();
        }
        eprintln!("[CONNECTION] Closed all connections");
    }
}

/// Parse a multiaddr string like "/ip4/192.168.1.10/tcp/4001" to "192.168.1.10:4001"
fn parse_multiaddr_to_tcp(multiaddr: &str) -> Option<String> {
    let parts: Vec<&str> = multiaddr.split('/').collect();
    let mut ip = None;
    let mut port = None;

    let mut i = 0;
    while i < parts.len() {
        match parts[i] {
            "ip4" | "ip6" => {
                if i + 1 < parts.len() {
                    ip = Some(parts[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "tcp" | "udp" => {
                if i + 1 < parts.len() {
                    port = Some(parts[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    match (ip, port) {
        (Some(ip), Some(port)) => Some(format!("{}:{}", ip, port)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connection_health_success() {
        let mut health = ConnectionHealth::new();
        assert_eq!(health.consecutive_failures, 0);
        assert_eq!(health.total_successes, 0);

        health.record_success(Some(100.0));
        assert_eq!(health.total_successes, 1);
        assert_eq!(health.consecutive_failures, 0);
        assert!((health.rtt_estimate_ms - 100.0).abs() < 0.1);

        // EMA should smooth out
        health.record_success(Some(200.0));
        assert_eq!(health.total_successes, 2);
        assert!((health.rtt_estimate_ms - 120.0).abs() < 0.1); // 0.8 * 100 + 0.2 * 200
    }

    #[test]
    fn test_connection_health_failure() {
        let mut health = ConnectionHealth::new();
        health.record_failure();
        health.record_failure();
        health.record_failure();

        assert_eq!(health.consecutive_failures, 3);
        assert_eq!(health.total_failures, 3);
        assert!(health.is_unhealthy(3));
        assert!(!health.is_unhealthy(4));
    }

    #[test]
    fn test_parse_multiaddr() {
        assert_eq!(
            parse_multiaddr_to_tcp("/ip4/127.0.0.1/tcp/4001"),
            Some("127.0.0.1:4001".to_string())
        );
        assert_eq!(
            parse_multiaddr_to_tcp("/ip4/192.168.1.10/tcp/4001/p2p/QmPeer"),
            Some("192.168.1.10:4001".to_string())
        );
        assert_eq!(parse_multiaddr_to_tcp("/invalid"), None);
    }

    #[test]
    fn test_connection_manager_config() {
        let config = ConnectionManagerConfig::default();
        assert_eq!(config.max_connections, 100);
        assert_eq!(config.max_consecutive_failures, 3);
    }
}
