//! Load Testing Module
//!
//! **TEST-ONLY MODULE**: Uses Profile1 framing for test simplicity.
//!
//! This module provides load testing capabilities for DCPP to verify
//! performance under high load with hundreds of nodes.

#![allow(missing_docs)] // Test-only module

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::error::Result;
use crate::framing::Profile1;
use crate::libp2p_host::{Host, HostConfig, SimulatedHost};
use crate::messages::{HelloMessage, Message};
use crate::signing::KeyPair;
use crate::types::{Capability, MessageType};

/// Load test configuration.
#[derive(Debug, Clone)]
pub struct LoadTestConfig {
    /// Number of nodes to simulate
    pub num_nodes: usize,
    /// Number of collections
    pub num_collections: usize,
    /// Messages per second target
    pub messages_per_second: usize,
    /// Test duration in seconds
    pub duration_seconds: u64,
    /// Number of connections per node
    pub connections_per_node: usize,
    /// Enable detailed metrics
    pub detailed_metrics: bool,
}

impl Default for LoadTestConfig {
    fn default() -> Self {
        Self {
            num_nodes: 100,
            num_collections: 10,
            messages_per_second: 1000,
            duration_seconds: 60,
            connections_per_node: 10,
            detailed_metrics: false,
        }
    }
}

/// Metrics collected during load test.
#[derive(Debug, Clone, Default)]
pub struct LoadTestMetrics {
    /// Total messages sent
    pub messages_sent: u64,
    /// Total messages received
    pub messages_received: u64,
    /// Total bytes sent
    pub bytes_sent: u64,
    /// Total bytes received
    pub bytes_received: u64,
    /// Average latency in microseconds
    pub avg_latency_us: u64,
    /// Maximum latency in microseconds
    pub max_latency_us: u64,
    /// Minimum latency in microseconds
    pub min_latency_us: u64,
    /// P99 latency in microseconds
    pub p99_latency_us: u64,
    /// Messages per second achieved
    pub actual_mps: f64,
    /// Error count
    pub errors: u64,
    /// Test duration
    pub duration: Duration,
}

/// A simulated node for load testing.
struct LoadTestNode {
    key_pair: KeyPair,
    host: SimulatedHost,
    collections: Vec<String>,
    connected_peers: Vec<Vec<u8>>,
}

/// Load test runner.
pub struct LoadTestRunner {
    config: LoadTestConfig,
    nodes: Vec<LoadTestNode>,
    metrics: Arc<RwLock<LoadTestMetrics>>,
    latencies: Arc<RwLock<Vec<u64>>>,
}

impl LoadTestRunner {
    /// Create a new load test runner.
    pub fn new(config: LoadTestConfig) -> Self {
        let mut nodes = Vec::with_capacity(config.num_nodes);

        for i in 0..config.num_nodes {
            let key_pair = KeyPair::generate();
            let host_config = HostConfig {
                listen_addrs: vec![format!("/ip4/127.0.0.1/tcp/{}", 5000 + i)],
                max_connections: config.connections_per_node * 2,
                ..Default::default()
            };
            let host = SimulatedHost::with_key_pair(key_pair.clone(), host_config);

            // Assign collections round-robin
            let collections: Vec<String> = (0..config.num_collections)
                .filter(|c| c % config.num_nodes == i)
                .map(|c| format!("collection:{}", c))
                .collect();

            nodes.push(LoadTestNode {
                key_pair,
                host,
                collections,
                connected_peers: Vec::new(),
            });
        }

        Self {
            config,
            nodes,
            metrics: Arc::new(RwLock::new(LoadTestMetrics::default())),
            latencies: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Start all nodes.
    pub fn start_nodes(&mut self) -> Result<()> {
        for node in &self.nodes {
            node.host.start()?;
        }
        Ok(())
    }

    /// Stop all nodes.
    pub fn stop_nodes(&mut self) -> Result<()> {
        for node in &self.nodes {
            node.host.stop()?;
        }
        Ok(())
    }

    /// Connect nodes in a mesh topology.
    pub fn connect_mesh(&mut self) -> Result<()> {
        let peer_infos: Vec<(Vec<u8>, Vec<String>)> = self
            .nodes
            .iter()
            .map(|n| (n.host.peer_id(), n.host.addrs().to_vec()))
            .collect();

        for (i, node) in self.nodes.iter_mut().enumerate() {
            // Connect to a subset of peers (not all, to simulate realistic topology)
            let connections = self.config.connections_per_node.min(peer_infos.len() - 1);
            for j in 0..connections {
                let target = (i + j + 1) % peer_infos.len();
                if target != i {
                    let (peer_id, addrs) = &peer_infos[target];
                    node.host.connect(peer_id, addrs)?;
                    node.connected_peers.push(peer_id.clone());
                }
            }
        }
        Ok(())
    }

    /// Run the load test.
    pub fn run(&mut self) -> Result<LoadTestMetrics> {
        self.start_nodes()?;
        self.connect_mesh()?;

        let start = Instant::now();
        let duration = Duration::from_secs(self.config.duration_seconds);
        let message_interval =
            Duration::from_micros(1_000_000 / self.config.messages_per_second as u64);

        let mut last_message = Instant::now();
        let mut message_count = 0u64;

        while start.elapsed() < duration {
            if last_message.elapsed() >= message_interval {
                // Send messages from random nodes
                let from_idx = (message_count as usize) % self.nodes.len();
                let to_idx = ((message_count as usize) + 1) % self.nodes.len();

                let msg_start = Instant::now();
                if self.send_message(from_idx, to_idx).is_err() {
                    self.metrics.write().unwrap().errors += 1;
                } else {
                    let latency = msg_start.elapsed().as_micros() as u64;
                    self.latencies.write().unwrap().push(latency);
                }

                message_count += 1;
                last_message = Instant::now();
            }
        }

        self.stop_nodes()?;
        self.calculate_final_metrics(start.elapsed())
    }

    /// Send a message between two nodes.
    fn send_message(&self, from: usize, to: usize) -> Result<()> {
        let from_node = &self.nodes[from];
        let _to_node = &self.nodes[to]; // TODO: Actually use this when network is implemented

        // Create a HELLO message
        let hello = HelloMessage::new(
            from_node.key_pair.peer_id(),
            vec![Capability::Guardian],
            from_node.collections.clone(),
        );

        // Serialize and frame
        let msg = Message::Hello(hello);
        let payload = msg.to_cbor()?;
        let framed = Profile1::encode(MessageType::Hello, &payload)?;

        // Update metrics
        {
            let mut metrics = self.metrics.write().unwrap();
            metrics.messages_sent += 1;
            metrics.bytes_sent += framed.len() as u64;
        }

        // Simulate receiving (decode)
        let (msg_type, decoded_payload) = Profile1::decode(&framed)?;
        let _ = Message::from_cbor(msg_type, &decoded_payload)?;

        // Update metrics
        {
            let mut metrics = self.metrics.write().unwrap();
            metrics.messages_received += 1;
            metrics.bytes_received += decoded_payload.len() as u64;
        }

        Ok(())
    }

    /// Calculate final metrics.
    fn calculate_final_metrics(&self, duration: Duration) -> Result<LoadTestMetrics> {
        let latencies = self.latencies.read().unwrap();
        let mut metrics = self.metrics.write().unwrap();

        metrics.duration = duration;

        if !latencies.is_empty() {
            let sum: u64 = latencies.iter().sum();
            metrics.avg_latency_us = sum / latencies.len() as u64;
            metrics.min_latency_us = *latencies.iter().min().unwrap_or(&0);
            metrics.max_latency_us = *latencies.iter().max().unwrap_or(&0);

            // Calculate P99
            let mut sorted = latencies.clone();
            sorted.sort();
            let p99_idx = (sorted.len() as f64 * 0.99) as usize;
            metrics.p99_latency_us = sorted.get(p99_idx).copied().unwrap_or(0);
        }

        metrics.actual_mps = metrics.messages_sent as f64 / duration.as_secs_f64();

        Ok(metrics.clone())
    }
}

/// Run a quick load test with default settings.
pub fn run_quick_load_test() -> Result<LoadTestMetrics> {
    let config = LoadTestConfig {
        num_nodes: 50,
        num_collections: 5,
        messages_per_second: 500,
        duration_seconds: 10,
        connections_per_node: 5,
        detailed_metrics: false,
    };

    let mut runner = LoadTestRunner::new(config);
    runner.run()
}

/// Run a stress test with many nodes.
pub fn run_stress_test(num_nodes: usize, duration_seconds: u64) -> Result<LoadTestMetrics> {
    let config = LoadTestConfig {
        num_nodes,
        num_collections: num_nodes / 10,
        messages_per_second: num_nodes * 10,
        duration_seconds,
        connections_per_node: 10,
        detailed_metrics: true,
    };

    let mut runner = LoadTestRunner::new(config);
    runner.run()
}

/// Throughput test result.
#[derive(Debug)]
pub struct ThroughputResult {
    pub messages_per_second: f64,
    pub bytes_per_second: f64,
    pub avg_message_size: f64,
}

/// Run a throughput benchmark.
pub fn benchmark_throughput(iterations: usize) -> Result<ThroughputResult> {
    let key_pair = KeyPair::generate();

    let start = Instant::now();
    let mut total_bytes = 0u64;

    for i in 0..iterations {
        let hello = HelloMessage::new(
            key_pair.peer_id(),
            vec![Capability::Guardian, Capability::Seeder],
            vec![format!("collection:{}", i % 10)],
        );

        let msg = Message::Hello(hello);
        let payload = msg.to_cbor()?;
        let framed = Profile1::encode(MessageType::Hello, &payload)?;
        total_bytes += framed.len() as u64;

        // Decode
        let _ = Profile1::decode(&framed)?;
    }

    let elapsed = start.elapsed();
    let mps = iterations as f64 / elapsed.as_secs_f64();
    let bps = total_bytes as f64 / elapsed.as_secs_f64();
    let avg_size = total_bytes as f64 / iterations as f64;

    Ok(ThroughputResult {
        messages_per_second: mps,
        bytes_per_second: bps,
        avg_message_size: avg_size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_test_runner_creation() {
        let config = LoadTestConfig {
            num_nodes: 10,
            num_collections: 2,
            messages_per_second: 100,
            duration_seconds: 1,
            connections_per_node: 3,
            detailed_metrics: false,
        };

        let runner = LoadTestRunner::new(config.clone());
        assert_eq!(runner.nodes.len(), config.num_nodes);
    }

    #[test]
    fn test_quick_load_test() {
        // Use minimal config for unit test
        let config = LoadTestConfig {
            num_nodes: 5,
            num_collections: 1,
            messages_per_second: 100,
            duration_seconds: 1,
            connections_per_node: 2,
            detailed_metrics: false,
        };

        let mut runner = LoadTestRunner::new(config);
        let metrics = runner.run().unwrap();

        assert!(metrics.messages_sent > 0);
        assert!(metrics.errors == 0 || metrics.errors < metrics.messages_sent);
    }

    #[test]
    fn test_benchmark_throughput() {
        let result = benchmark_throughput(1000).unwrap();

        println!("Throughput: {:.2} msgs/sec", result.messages_per_second);
        println!("Bandwidth: {:.2} bytes/sec", result.bytes_per_second);
        println!("Avg message size: {:.2} bytes", result.avg_message_size);

        assert!(result.messages_per_second > 0.0);
    }

    #[test]
    fn test_mesh_connectivity() {
        let config = LoadTestConfig {
            num_nodes: 10,
            num_collections: 2,
            messages_per_second: 10,
            duration_seconds: 1,
            connections_per_node: 3,
            detailed_metrics: false,
        };

        let mut runner = LoadTestRunner::new(config.clone());
        runner.start_nodes().unwrap();
        runner.connect_mesh().unwrap();

        // Each node should have connections
        for node in &runner.nodes {
            assert!(!node.connected_peers.is_empty());
            assert!(node.connected_peers.len() <= config.connections_per_node);
        }

        runner.stop_nodes().unwrap();
    }
}
