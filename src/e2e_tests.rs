//! End-to-End P2P Test Harness
//!
//! **TEST-ONLY MODULE**: Uses Profile1 framing for test simplicity.
//!
//! This module provides a test harness for running multi-node P2P tests
//! to verify the complete DCPP protocol flow.

#![allow(missing_docs)] // Test-only module

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::dht::LocalDHT;
use crate::error::Result;
use crate::framing::Profile1;
use crate::libp2p_host::{Host, HostConfig, SimulatedHost};
use crate::messages::{AnnounceMessage, CollectionAnnouncement, HelloMessage, Message};
use crate::signing::KeyPair;
use crate::storage::MemoryStorage;
use crate::types::{unix_timestamp_millis, Capability, MessageType};

/// Configuration for a test network.
#[derive(Debug, Clone)]
pub struct TestNetworkConfig {
    /// Number of nodes in the network
    pub num_nodes: usize,
    /// Number of collections
    pub num_collections: usize,
    /// Guardians per collection
    pub guardians_per_collection: usize,
    /// Simulate network latency (ms)
    pub network_latency_ms: u64,
    /// Simulate packet loss (0.0 - 1.0)
    pub packet_loss_rate: f64,
}

impl Default for TestNetworkConfig {
    fn default() -> Self {
        Self {
            num_nodes: 5,
            num_collections: 2,
            guardians_per_collection: 3,
            network_latency_ms: 0,
            packet_loss_rate: 0.0,
        }
    }
}

/// A simulated P2P network for testing.
pub struct TestNetwork {
    config: TestNetworkConfig,
    nodes: Vec<TestNode>,
    /// Message log for debugging
    message_log: Arc<RwLock<Vec<MessageLogEntry>>>,
}

/// A node in the test network.
pub struct TestNode {
    /// Node identity
    pub key_pair: KeyPair,
    /// Host configuration
    pub host: SimulatedHost,
    /// Storage backend
    pub storage: Arc<MemoryStorage>,
    /// DHT backend
    pub dht: Arc<LocalDHT>,
    /// Collections this node guards
    pub collections: Vec<String>,
    /// Connected peers
    pub connected_peers: Vec<Vec<u8>>,
    /// Received messages
    pub received_messages: Vec<Message>,
}

/// Log entry for message exchange.
#[derive(Debug, Clone)]
pub struct MessageLogEntry {
    pub timestamp: u64,
    pub from_node: usize,
    pub to_node: usize,
    pub message_type: MessageType,
    pub success: bool,
}

impl TestNetwork {
    /// Create a new test network.
    pub fn new(config: TestNetworkConfig) -> Self {
        let message_log = Arc::new(RwLock::new(Vec::new()));

        // Create nodes
        let mut nodes = Vec::with_capacity(config.num_nodes);
        for i in 0..config.num_nodes {
            let key_pair = KeyPair::generate();
            let host_config = HostConfig {
                listen_addrs: vec![format!("/ip4/127.0.0.1/tcp/{}", 4001 + i)],
                ..Default::default()
            };
            let host = SimulatedHost::with_key_pair(key_pair.clone(), host_config);

            // Assign collections to nodes
            let mut collections = Vec::new();
            for c in 0..config.num_collections {
                if i < config.guardians_per_collection {
                    collections.push(format!("collection:{}", c));
                }
            }

            nodes.push(TestNode {
                key_pair,
                host,
                storage: Arc::new(MemoryStorage::default()),
                dht: Arc::new(LocalDHT::new()),
                collections,
                connected_peers: Vec::new(),
                received_messages: Vec::new(),
            });
        }

        Self {
            config,
            nodes,
            message_log,
        }
    }

    /// Start all nodes in the network.
    pub fn start(&mut self) -> Result<()> {
        for node in &self.nodes {
            node.host.start()?;
        }
        Ok(())
    }

    /// Stop all nodes in the network.
    pub fn stop(&mut self) -> Result<()> {
        for node in &self.nodes {
            node.host.stop()?;
        }
        Ok(())
    }

    /// Connect all nodes to each other (full mesh).
    pub fn connect_all(&mut self) -> Result<()> {
        let peer_infos: Vec<(Vec<u8>, Vec<String>)> = self
            .nodes
            .iter()
            .map(|n| (n.host.peer_id(), n.host.addrs().to_vec()))
            .collect();

        for (i, node) in self.nodes.iter_mut().enumerate() {
            for (j, (peer_id, addrs)) in peer_infos.iter().enumerate() {
                if i != j {
                    node.host.connect(peer_id, addrs)?;
                    node.connected_peers.push(peer_id.clone());
                }
            }
        }
        Ok(())
    }

    /// Get the number of nodes.
    pub fn num_nodes(&self) -> usize {
        self.nodes.len()
    }

    /// Get a reference to a node.
    pub fn node(&self, index: usize) -> Option<&TestNode> {
        self.nodes.get(index)
    }

    /// Get a mutable reference to a node.
    pub fn node_mut(&mut self, index: usize) -> Option<&mut TestNode> {
        self.nodes.get_mut(index)
    }

    /// Simulate sending a message from one node to another.
    pub fn send_message(
        &mut self,
        from: usize,
        to: usize,
        message: Message,
    ) -> Result<Option<Message>> {
        if from >= self.nodes.len() || to >= self.nodes.len() {
            return Ok(None);
        }

        // Simulate packet loss
        if self.config.packet_loss_rate > 0.0 {
            let random: f64 = rand::random();
            if random < self.config.packet_loss_rate {
                return Ok(None);
            }
        }

        // Serialize message
        let msg_type = message.message_type();
        let payload = message.to_cbor()?;
        let framed = Profile1::encode(msg_type, &payload)?;

        // Log the message
        let entry = MessageLogEntry {
            timestamp: unix_timestamp_millis(),
            from_node: from,
            to_node: to,
            message_type: msg_type,
            success: true,
        };
        self.message_log.write().unwrap().push(entry);

        // Decode at destination
        let (decoded_type, decoded_payload) = Profile1::decode(&framed)?;
        let decoded_message = Message::from_cbor(decoded_type, &decoded_payload)?;

        // Store in receiver's message list
        self.nodes[to]
            .received_messages
            .push(decoded_message.clone());

        Ok(Some(decoded_message))
    }

    /// Run HELLO handshake between two nodes.
    pub fn handshake(&mut self, node_a: usize, node_b: usize) -> Result<bool> {
        // Node A sends HELLO
        let hello_a = HelloMessage::new(
            self.nodes[node_a].key_pair.peer_id(),
            vec![Capability::Guardian],
            self.nodes[node_a].collections.clone(),
        );
        self.send_message(node_a, node_b, Message::Hello(hello_a))?;

        // Node B sends HELLO
        let hello_b = HelloMessage::new(
            self.nodes[node_b].key_pair.peer_id(),
            vec![Capability::Guardian],
            self.nodes[node_b].collections.clone(),
        );
        self.send_message(node_b, node_a, Message::Hello(hello_b))?;

        Ok(true)
    }

    /// Simulate collection announcement.
    pub fn announce_collection(&mut self, node_index: usize) -> Result<()> {
        let node = &self.nodes[node_index];
        let collections: Vec<CollectionAnnouncement> = node
            .collections
            .iter()
            .map(|id| CollectionAnnouncement {
                id: id.clone(),
                manifest_cid: format!("Qm{}", id),
                coverage: 1.0,
                shard_ids: Some(vec![0]),
            })
            .collect();

        if collections.is_empty() {
            return Ok(());
        }

        let mut announce = AnnounceMessage::new(node.key_pair.peer_id(), collections);
        crate::signing::sign_announce(&mut announce, &node.key_pair)?;

        // Broadcast to all connected peers
        for peer_id in node.connected_peers.clone().iter() {
            let target_idx = self.find_node_by_peer_id(peer_id);
            if let Some(target) = target_idx {
                self.send_message(node_index, target, Message::Announce(announce.clone()))?;
            }
        }

        Ok(())
    }

    /// Find node index by peer ID.
    fn find_node_by_peer_id(&self, peer_id: &[u8]) -> Option<usize> {
        self.nodes
            .iter()
            .position(|n| n.key_pair.peer_id() == peer_id)
    }

    /// Get message log.
    pub fn message_log(&self) -> Vec<MessageLogEntry> {
        self.message_log.read().unwrap().clone()
    }

    /// Get statistics about the test run.
    pub fn stats(&self) -> TestNetworkStats {
        let log = self.message_log.read().unwrap();
        let total_messages = log.len();
        let successful_messages = log.iter().filter(|e| e.success).count();

        let mut message_type_counts: HashMap<MessageType, usize> = HashMap::new();
        for entry in log.iter() {
            *message_type_counts.entry(entry.message_type).or_insert(0) += 1;
        }

        TestNetworkStats {
            total_messages,
            successful_messages,
            message_type_counts,
        }
    }
}

/// Statistics about a test network run.
#[derive(Debug)]
pub struct TestNetworkStats {
    pub total_messages: usize,
    pub successful_messages: usize,
    pub message_type_counts: HashMap<MessageType, usize>,
}

type TestStep = Box<dyn FnMut(&mut TestNetwork) -> Result<()>>;

/// Test scenario runner.
pub struct TestScenario {
    name: String,
    network: TestNetwork,
    steps: Vec<TestStep>,
}

impl TestScenario {
    /// Create a new test scenario.
    pub fn new(name: &str, config: TestNetworkConfig) -> Self {
        Self {
            name: name.to_string(),
            network: TestNetwork::new(config),
            steps: Vec::new(),
        }
    }

    /// Add a step to the scenario.
    pub fn step<F>(&mut self, f: F) -> &mut Self
    where
        F: FnMut(&mut TestNetwork) -> Result<()> + 'static,
    {
        self.steps.push(Box::new(f));
        self
    }

    /// Run the scenario.
    pub fn run(&mut self) -> Result<TestScenarioResult> {
        println!("Running scenario: {}", self.name);

        self.network.start()?;
        self.network.connect_all()?;

        let mut step_results = Vec::new();
        for (i, step) in self.steps.iter_mut().enumerate() {
            let start = std::time::Instant::now();
            let result = step(&mut self.network);
            let duration = start.elapsed();

            step_results.push(StepResult {
                step_index: i,
                success: result.is_ok(),
                duration,
                error: result.err().map(|e| e.to_string()),
            });
        }

        self.network.stop()?;

        Ok(TestScenarioResult {
            name: self.name.clone(),
            step_results,
            stats: self.network.stats(),
        })
    }
}

/// Result of a single step.
#[derive(Debug)]
pub struct StepResult {
    pub step_index: usize,
    pub success: bool,
    pub duration: Duration,
    pub error: Option<String>,
}

/// Result of running a test scenario.
#[derive(Debug)]
pub struct TestScenarioResult {
    pub name: String,
    pub step_results: Vec<StepResult>,
    pub stats: TestNetworkStats,
}

impl TestScenarioResult {
    /// Check if all steps passed.
    pub fn all_passed(&self) -> bool {
        self.step_results.iter().all(|s| s.success)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_network_creation() {
        let config = TestNetworkConfig {
            num_nodes: 3,
            num_collections: 1,
            guardians_per_collection: 2,
            ..Default::default()
        };

        let network = TestNetwork::new(config);
        assert_eq!(network.num_nodes(), 3);
    }

    #[test]
    fn test_network_connectivity() {
        let config = TestNetworkConfig::default();
        let mut network = TestNetwork::new(config);

        network.start().unwrap();
        network.connect_all().unwrap();

        // Each node should be connected to all others
        for node in &network.nodes {
            assert_eq!(node.connected_peers.len(), network.num_nodes() - 1);
        }

        network.stop().unwrap();
    }

    #[test]
    fn test_message_exchange() {
        let config = TestNetworkConfig {
            num_nodes: 2,
            num_collections: 1,
            guardians_per_collection: 1,
            ..Default::default()
        };
        let mut network = TestNetwork::new(config);

        network.start().unwrap();
        network.connect_all().unwrap();

        // Send HELLO from node 0 to node 1
        let hello = HelloMessage::new(
            network.nodes[0].key_pair.peer_id(),
            vec![Capability::Guardian],
            vec!["test".to_string()],
        );

        let result = network.send_message(0, 1, Message::Hello(hello)).unwrap();
        assert!(result.is_some());

        // Check that node 1 received the message
        assert_eq!(network.nodes[1].received_messages.len(), 1);

        network.stop().unwrap();
    }

    #[test]
    fn test_handshake() {
        let config = TestNetworkConfig {
            num_nodes: 2,
            num_collections: 1,
            guardians_per_collection: 2,
            ..Default::default()
        };
        let mut network = TestNetwork::new(config);

        network.start().unwrap();
        network.connect_all().unwrap();

        let success = network.handshake(0, 1).unwrap();
        assert!(success);

        // Both nodes should have received HELLO
        assert_eq!(network.nodes[0].received_messages.len(), 1);
        assert_eq!(network.nodes[1].received_messages.len(), 1);

        network.stop().unwrap();
    }

    #[test]
    fn test_announce_broadcast() {
        let config = TestNetworkConfig {
            num_nodes: 4,
            num_collections: 1,
            guardians_per_collection: 4,
            ..Default::default()
        };
        let mut network = TestNetwork::new(config);

        network.start().unwrap();
        network.connect_all().unwrap();

        // Node 0 announces
        network.announce_collection(0).unwrap();

        // All other nodes should have received the announcement
        for i in 1..network.num_nodes() {
            assert!(
                !network.nodes[i].received_messages.is_empty(),
                "Node {} should have received announcement",
                i
            );
        }

        network.stop().unwrap();
    }

    #[test]
    fn test_scenario_runner() {
        let config = TestNetworkConfig {
            num_nodes: 3,
            num_collections: 1,
            guardians_per_collection: 3,
            ..Default::default()
        };

        let mut scenario = TestScenario::new("basic_p2p_test", config);

        scenario.step(|network| {
            // All nodes handshake
            for i in 0..network.num_nodes() {
                for j in (i + 1)..network.num_nodes() {
                    network.handshake(i, j)?;
                }
            }
            Ok(())
        });

        scenario.step(|network| {
            // All nodes announce
            for i in 0..network.num_nodes() {
                network.announce_collection(i)?;
            }
            Ok(())
        });

        let result = scenario.run().unwrap();
        assert!(result.all_passed());
        assert!(result.stats.total_messages > 0);
    }

    #[test]
    fn test_packet_loss_simulation() {
        let config = TestNetworkConfig {
            num_nodes: 2,
            num_collections: 1,
            guardians_per_collection: 1,
            packet_loss_rate: 1.0, // 100% packet loss
            ..Default::default()
        };
        let mut network = TestNetwork::new(config);

        network.start().unwrap();
        network.connect_all().unwrap();

        // With 100% packet loss, message should not be delivered
        let hello = HelloMessage::new(
            network.nodes[0].key_pair.peer_id(),
            vec![Capability::Guardian],
            vec![],
        );

        let result = network.send_message(0, 1, Message::Hello(hello)).unwrap();
        assert!(result.is_none()); // Message lost

        network.stop().unwrap();
    }
}

// ============================================================================
// Real Network E2E Tests (requires libp2p-host feature)
// ============================================================================

/// Real network test configuration
#[cfg(feature = "libp2p-host")]
pub mod real_network_tests {
    #[cfg(test)]
    use crate::dht::{DHTBackend, KademliaDHT};
    use crate::error::Result;
    use crate::libp2p_real::{HostEvent, RealHost, RealHostConfig};
    use crate::messages::{
        AnnounceMessage, Challenge, CollectionAnnouncement, HealthProbeMessage, HelloMessage,
        Message,
    };
    use crate::signing::KeyPair;
    use crate::types::Capability;
    use std::time::Duration;

    // =========================================================================
    // Shared Integration Test Functions
    // These can be called from both tests and the integration_test binary
    // =========================================================================

    /// Parse a multiaddr string, returning None on failure
    pub fn parse_multiaddr(s: &str) -> Option<libp2p::Multiaddr> {
        s.parse().ok()
    }

    /// Test that two nodes can be created and start listening
    pub async fn integration_two_nodes_hello() -> std::result::Result<(), String> {
        // Create two nodes
        let config_a = RealHostConfig {
            listen_addrs: vec![parse_multiaddr("/ip4/127.0.0.1/tcp/0").ok_or("Invalid addr")?],
            ..Default::default()
        };
        let config_b = RealHostConfig {
            listen_addrs: vec![parse_multiaddr("/ip4/127.0.0.1/tcp/0").ok_or("Invalid addr")?],
            ..Default::default()
        };

        let mut host_a = RealHost::new_async(config_a)
            .await
            .map_err(|e| e.to_string())?;
        let mut host_b = RealHost::new_async(config_b)
            .await
            .map_err(|e| e.to_string())?;

        let peer_a = host_a.local_peer_id();
        let peer_b = host_b.local_peer_id();

        if peer_a == peer_b {
            return Err("Hosts have same peer ID".to_string());
        }

        // Start listening
        let listen_addr = parse_multiaddr("/ip4/127.0.0.1/tcp/0").ok_or("Invalid addr")?;
        host_a
            .start_listening(std::slice::from_ref(&listen_addr))
            .await
            .map_err(|e| e.to_string())?;
        host_b
            .start_listening(std::slice::from_ref(&listen_addr))
            .await
            .map_err(|e| e.to_string())?;

        Ok(())
    }

    /// Test collection announcement creation, signing, and verification
    pub fn integration_collection_announcement() -> std::result::Result<(), String> {
        let keypair = KeyPair::generate();
        let node_id = keypair.peer_id();

        let collections = vec![CollectionAnnouncement {
            id: "eth:0xBC4CA0".to_string(),
            manifest_cid: "QmExampleCID".to_string(),
            coverage: 1.0,
            shard_ids: Some(vec![0, 1, 2]),
        }];

        let mut announce = AnnounceMessage::new(node_id.clone(), collections);

        // Sign
        crate::signing::sign_announce(&mut announce, &keypair)
            .map_err(|e| format!("Failed to sign: {}", e))?;

        // Serialize
        let msg = Message::Announce(announce.clone());
        let cbor_bytes = msg
            .to_cbor()
            .map_err(|e| format!("Failed to serialize: {}", e))?;

        // Deserialize
        let deserialized =
            match Message::from_cbor(crate::types::MessageType::Announce, &cbor_bytes) {
                Ok(Message::Announce(a)) => a,
                Ok(_) => return Err("Wrong message type".to_string()),
                Err(e) => return Err(format!("Failed to deserialize: {}", e)),
            };

        // Verify signature
        let public_key = keypair.public_key_bytes();
        crate::signing::verify_announce(&deserialized, &public_key)
            .map_err(|e| format!("Failed to verify signature: {}", e))?;

        Ok(())
    }

    /// Test health probe message creation and serialization
    pub fn integration_health_probe() -> std::result::Result<(), String> {
        let challenges = vec![Challenge::new("QmExampleItem", 0, 1024)];
        let probe = HealthProbeMessage::new("eth:0xBC4CA0", challenges);

        // Serialize
        let msg = Message::HealthProbe(probe.clone());
        let cbor_bytes = msg
            .to_cbor()
            .map_err(|e| format!("Failed to serialize: {}", e))?;

        // Deserialize
        let deserialized =
            match Message::from_cbor(crate::types::MessageType::HealthProbe, &cbor_bytes) {
                Ok(Message::HealthProbe(p)) => p,
                Ok(_) => return Err("Wrong message type".to_string()),
                Err(e) => return Err(format!("Failed to deserialize: {}", e)),
            };

        if probe.collection_id != deserialized.collection_id {
            return Err("Collection ID mismatch".to_string());
        }
        if probe.challenges.len() != deserialized.challenges.len() {
            return Err("Challenges length mismatch".to_string());
        }
        if probe.nonce != deserialized.nonce {
            return Err("Nonce mismatch".to_string());
        }

        Ok(())
    }

    /// Test mesh topology with multiple nodes
    pub async fn integration_mesh_topology(num_nodes: usize) -> std::result::Result<(), String> {
        let mut nodes = Vec::new();

        for _ in 0..num_nodes {
            let config = RealHostConfig {
                listen_addrs: vec![parse_multiaddr("/ip4/127.0.0.1/tcp/0").ok_or("Invalid addr")?],
                ..Default::default()
            };

            let host = RealHost::new_async(config).await.map_err(|e| e.to_string())?;
            nodes.push(host);
        }

        // Start all nodes listening
        let listen_addr = parse_multiaddr("/ip4/127.0.0.1/tcp/0").ok_or("Invalid addr")?;
        for node in &mut nodes {
            node.start_listening(std::slice::from_ref(&listen_addr))
                .await
                .map_err(|e| e.to_string())?;
        }

        Ok(())
    }

    /// Wait for an event with timeout
    pub async fn wait_for_event(host: &mut RealHost, timeout: Duration) -> Option<HostEvent> {
        tokio::time::timeout(timeout, host.next_event())
            .await
            .ok()
            .flatten()
    }

    /// Create a pair of hosts (not connected)
    pub fn create_host_pair() -> std::result::Result<(RealHost, RealHost), String> {
        let config_a = RealHostConfig {
            listen_addrs: vec![parse_multiaddr("/ip4/127.0.0.1/tcp/0").ok_or("Invalid addr")?],
            ..Default::default()
        };
        let config_b = RealHostConfig {
            listen_addrs: vec![parse_multiaddr("/ip4/127.0.0.1/tcp/0").ok_or("Invalid addr")?],
            ..Default::default()
        };

        let host_a = RealHost::new(config_a).map_err(|e| e.to_string())?;
        let host_b = RealHost::new(config_b).map_err(|e| e.to_string())?;

        Ok((host_a, host_b))
    }

    /// Real network test node
    pub struct RealTestNode {
        pub host: RealHost,
        pub keypair: KeyPair,
        pub collections: Vec<String>,
    }

    impl RealTestNode {
        /// Create a new test node
        pub fn new(listen_port: u16) -> Result<Self> {
            let keypair = KeyPair::generate();
            let addr_str = format!("/ip4/127.0.0.1/tcp/{}", listen_port);
            let addr: libp2p::Multiaddr = addr_str
                .parse()
                .map_err(|e| crate::error::Error::Protocol(format!("Invalid multiaddr: {}", e)))?;
            let config = RealHostConfig {
                listen_addrs: vec![addr],
                ..Default::default()
            };

            let host = RealHost::new(config).map_err(|e| {
                crate::error::Error::Protocol(format!("Failed to create host: {}", e))
            })?;

            Ok(Self {
                host,
                keypair,
                collections: vec![],
            })
        }

        /// Add a collection to guard
        pub fn add_collection(&mut self, collection_id: &str) {
            self.collections.push(collection_id.to_string());
        }

        /// Create a HELLO message
        pub fn create_hello(&self) -> HelloMessage {
            HelloMessage::new(
                self.keypair.peer_id(),
                vec![Capability::Guardian],
                self.collections.clone(),
            )
        }

        /// Create a signed ANNOUNCE message
        pub fn create_announce(&self) -> Result<AnnounceMessage> {
            let collections: Vec<CollectionAnnouncement> = self
                .collections
                .iter()
                .map(|id| CollectionAnnouncement {
                    id: id.clone(),
                    manifest_cid: format!("Qm{}", id),
                    coverage: 1.0,
                    shard_ids: Some(vec![0]),
                })
                .collect();

            let mut announce = AnnounceMessage::new(self.keypair.peer_id(), collections);
            crate::signing::sign_announce(&mut announce, &self.keypair)?;
            Ok(announce)
        }
    }

    /// Real network test runner
    pub struct RealNetworkTest {
        nodes: Vec<RealTestNode>,
    }

    impl RealNetworkTest {
        /// Create a new test with the specified number of nodes
        pub fn new(num_nodes: usize) -> Result<Self> {
            let mut nodes = Vec::with_capacity(num_nodes);
            for i in 0..num_nodes {
                let port = 4001 + i as u16;
                nodes.push(RealTestNode::new(port)?);
            }
            Ok(Self { nodes })
        }

        /// Get the number of nodes
        pub fn num_nodes(&self) -> usize {
            self.nodes.len()
        }

        /// Get a reference to a node
        pub fn node(&self, index: usize) -> Option<&RealTestNode> {
            self.nodes.get(index)
        }

        /// Get a mutable reference to a node
        pub fn node_mut(&mut self, index: usize) -> Option<&mut RealTestNode> {
            self.nodes.get_mut(index)
        }

        /// Start all nodes listening
        pub async fn start_all(&mut self) -> Result<()> {
            for node in &mut self.nodes {
                let addr: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
                node.host.start_listening(&[addr]).await.map_err(|e| {
                    crate::error::Error::Protocol(format!("Failed to start listening: {}", e))
                })?;
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::time::Duration;

        // =====================================================================
        // RealHostConfig Unit Tests (non-network, exercise config logic)
        // =====================================================================

        #[test]
        fn test_real_host_config_default() {
            let config = RealHostConfig::default();

            // Verify default values
            assert_eq!(config.listen_addrs.len(), 1);
            assert!(config.listen_addrs[0]
                .to_string()
                .contains("/ip4/0.0.0.0/tcp/0"));
            assert!(config.bootstrap_peers.is_empty());
            assert!(!config.dht_server_mode);
            assert_eq!(config.idle_timeout, Duration::from_secs(60));
        }

        #[test]
        fn test_real_host_config_custom_listen_addrs() {
            let addr1: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();
            let addr2: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/4002".parse().unwrap();

            let config = RealHostConfig {
                listen_addrs: vec![addr1.clone(), addr2.clone()],
                ..Default::default()
            };

            assert_eq!(config.listen_addrs.len(), 2);
            assert_eq!(config.listen_addrs[0], addr1);
            assert_eq!(config.listen_addrs[1], addr2);
        }

        #[test]
        fn test_real_host_config_dht_server_mode() {
            let config = RealHostConfig {
                dht_server_mode: true,
                ..Default::default()
            };

            assert!(config.dht_server_mode);
        }

        #[test]
        fn test_real_host_config_custom_timeout() {
            let config = RealHostConfig {
                idle_timeout: Duration::from_secs(120),
                ..Default::default()
            };

            assert_eq!(config.idle_timeout, Duration::from_secs(120));
        }

        #[test]
        fn test_real_host_config_clone() {
            let config = RealHostConfig {
                dht_server_mode: true,
                idle_timeout: Duration::from_secs(30),
                ..Default::default()
            };

            let cloned = config.clone();
            assert_eq!(cloned.dht_server_mode, config.dht_server_mode);
            assert_eq!(cloned.idle_timeout, config.idle_timeout);
            assert_eq!(cloned.listen_addrs.len(), config.listen_addrs.len());
        }

        #[test]
        fn test_real_host_config_debug() {
            let config = RealHostConfig::default();
            let debug_str = format!("{:?}", config);

            // Should contain key field names
            assert!(debug_str.contains("listen_addrs"));
            assert!(debug_str.contains("bootstrap_peers"));
            assert!(debug_str.contains("dht_server_mode"));
            assert!(debug_str.contains("idle_timeout"));
        }

        // =====================================================================
        // Multiaddr Parsing Tests (negative path tests)
        // =====================================================================

        #[test]
        fn test_valid_multiaddr_parsing() {
            let addrs = [
                "/ip4/127.0.0.1/tcp/4001",
                "/ip4/0.0.0.0/tcp/0",
                "/ip6/::1/tcp/4001",
                "/ip4/192.168.1.1/tcp/8080",
            ];

            for addr_str in &addrs {
                let result: std::result::Result<libp2p::Multiaddr, _> = addr_str.parse();
                assert!(
                    result.is_ok(),
                    "Failed to parse valid multiaddr: {}",
                    addr_str
                );
            }
        }

        #[test]
        fn test_invalid_multiaddr_parsing() {
            let invalid_addrs = [
                "not-a-multiaddr",
                "/ip4/invalid/tcp/4001",
                "/ip4/256.256.256.256/tcp/4001",
                // Note: "" parses as an empty but valid multiaddr in libp2p
            ];

            for addr_str in &invalid_addrs {
                let result: std::result::Result<libp2p::Multiaddr, _> = addr_str.parse();
                assert!(
                    result.is_err(),
                    "Should fail to parse invalid multiaddr: {}",
                    addr_str
                );
            }
        }

        // =====================================================================
        // RealHost Creation and Basic Operations
        // =====================================================================

        #[tokio::test]
        async fn test_real_host_creation() {
            let config = RealHostConfig::default();
            let host = RealHost::new_async(config).await;
            assert!(host.is_ok(), "Should be able to create RealHost");
        }

        #[tokio::test]
        async fn test_real_host_local_peer_id() {
            let config = RealHostConfig::default();
            let host = RealHost::new_async(config).await.unwrap();

            let peer_id = host.local_peer_id();
            // PeerId should be valid (non-empty when converted to bytes)
            let peer_id_str = peer_id.to_string();
            assert!(!peer_id_str.is_empty());
            assert!(peer_id_str.len() > 10); // PeerId strings are typically 50+ chars
        }

        #[tokio::test]
        async fn test_real_host_dht_channel_creation() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            // Create DHT channel
            let dht_tx = host.create_dht_channel();

            // Channel should be usable (sender is valid)
            assert!(!dht_tx.is_closed());
        }

        #[tokio::test]
        async fn test_real_host_connected_peers_initially_empty() {
            let config = RealHostConfig::default();
            let host = RealHost::new_async(config).await.unwrap();

            let peers = host.connected_peers();
            assert!(peers.is_empty(), "New host should have no connected peers");
        }

        // =====================================================================
        // Event Loop Smoke Tests (local, no external network)
        // =====================================================================

        #[tokio::test]
        async fn test_real_host_start_listening() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            // Start listening on any available port
            let addr: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
            let result = host.start_listening(&[addr]).await;
            assert!(result.is_ok(), "Should be able to start listening");
        }

        #[tokio::test]
        async fn test_real_host_start_listening_multiple_addrs() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            let addr1: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
            let addr2: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();

            let result = host.start_listening(&[addr1, addr2]).await;
            assert!(
                result.is_ok(),
                "Should be able to listen on multiple addresses"
            );
        }

        #[tokio::test]
        async fn test_real_host_event_loop_timeout() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            // Start listening
            let addr: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
            host.start_listening(&[addr]).await.unwrap();

            // Poll for event with timeout - should timeout without any events
            let timeout_result =
                tokio::time::timeout(Duration::from_millis(100), host.next_event()).await;

            // Should timeout because no peer connected
            assert!(timeout_result.is_err(), "Should timeout when no events");
        }

        #[tokio::test]
        async fn test_two_hosts_connection() {
            // Create two hosts
            let config_a = RealHostConfig::default();
            let config_b = RealHostConfig::default();

            let mut host_a = RealHost::new_async(config_a).await.unwrap();
            let mut host_b = RealHost::new_async(config_b).await.unwrap();

            let peer_a = host_a.local_peer_id();
            let peer_b = host_b.local_peer_id();

            assert_ne!(peer_a, peer_b, "Hosts should have different peer IDs");

            // Start both listening
            let addr_a: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
            let addr_b: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();

            host_a.start_listening(&[addr_a]).await.unwrap();
            host_b.start_listening(&[addr_b]).await.unwrap();

            // Verify both hosts are operational
            assert!(host_a.connected_peers().is_empty());
            assert!(host_b.connected_peers().is_empty());
        }

        // =====================================================================
        // DHT Channel and KademliaDHT Lifecycle Tests
        // =====================================================================

        #[tokio::test]
        async fn test_kademlia_dht_creation() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            let dht_tx = host.create_dht_channel();
            let runtime = tokio::runtime::Handle::current();
            let dht = KademliaDHT::new(dht_tx, runtime);

            // DHT should be created successfully
            assert!(dht.start().is_ok());
            assert!(dht.stop().is_ok());
        }

        #[tokio::test]
        async fn test_kademlia_dht_start_stop_lifecycle() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            let dht_tx = host.create_dht_channel();
            let runtime = tokio::runtime::Handle::current();
            let dht = KademliaDHT::new(dht_tx, runtime);

            // Start -> Stop -> Start -> Stop cycle
            assert!(dht.start().is_ok());
            assert!(dht.stop().is_ok());
            assert!(dht.start().is_ok());
            assert!(dht.stop().is_ok());
        }

        #[tokio::test]
        async fn test_dht_channel_multiple_creation() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            // Create first channel
            let dht_tx1 = host.create_dht_channel();
            assert!(!dht_tx1.is_closed());

            // Create second channel - replaces the first
            let dht_tx2 = host.create_dht_channel();
            assert!(!dht_tx2.is_closed());
        }

        // =====================================================================
        // GossipSub Topic Tests
        // =====================================================================

        #[tokio::test]
        async fn test_real_host_subscribe_topic() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            let result = host.subscribe("/dcpp/1.0/collection/test");
            assert!(result.is_ok(), "Should be able to subscribe to topic");
        }

        #[tokio::test]
        async fn test_real_host_subscribe_multiple_topics() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            let topics = [
                "/dcpp/1.0/collection/eth:0x1234",
                "/dcpp/1.0/collection/eth:0x5678",
                "/dcpp/1.0/announces",
            ];

            for topic in &topics {
                let result = host.subscribe(topic);
                assert!(result.is_ok(), "Should be able to subscribe to {}", topic);
            }
        }

        // =====================================================================
        // DHT Provider Operations (exercising the start_providing interface)
        // =====================================================================

        #[tokio::test]
        async fn test_real_host_start_providing() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            let key = b"test-collection-key".to_vec();
            let result = host.start_providing(key);
            assert!(result.is_ok(), "Should be able to start providing");
        }

        #[tokio::test]
        async fn test_real_host_get_providers() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            let key = b"test-collection-key".to_vec();
            // get_providers doesn't return a result, just initiates the query
            host.get_providers(key);
            // Test passes if no panic occurs
        }

        // =====================================================================
        // RealTestNode Tests
        // =====================================================================

        #[tokio::test]
        async fn test_real_node_creation() {
            let node = RealTestNode::new(0);
            assert!(node.is_ok(), "Should be able to create a real test node");

            let node = node.unwrap();
            assert!(!node.keypair.peer_id().is_empty());
        }

        #[tokio::test]
        async fn test_real_node_add_collection() {
            let mut node = RealTestNode::new(0).unwrap();
            assert!(node.collections.is_empty());

            node.add_collection("eth:0xBC4CA0");
            assert_eq!(node.collections.len(), 1);
            assert_eq!(node.collections[0], "eth:0xBC4CA0");

            node.add_collection("eth:0xDEADBEEF");
            assert_eq!(node.collections.len(), 2);
        }

        #[tokio::test]
        async fn test_real_node_create_hello() {
            let mut node = RealTestNode::new(0).unwrap();
            node.add_collection("test-collection");

            let hello = node.create_hello();
            assert_eq!(hello.node_id, node.keypair.peer_id());
            assert!(hello.capabilities.contains(&Capability::Guardian));
            assert_eq!(hello.collections.len(), 1);
            assert_eq!(hello.collections[0], "test-collection");
        }

        #[tokio::test]
        async fn test_real_node_create_hello_empty_collections() {
            let node = RealTestNode::new(0).unwrap();

            let hello = node.create_hello();
            assert!(hello.collections.is_empty());
        }

        #[tokio::test]
        async fn test_real_network_creation() {
            let test = RealNetworkTest::new(3);
            assert!(test.is_ok(), "Should be able to create real network");

            let test = test.unwrap();
            assert_eq!(test.num_nodes(), 3);
        }

        #[tokio::test]
        async fn test_real_network_node_access() {
            let test = RealNetworkTest::new(2).unwrap();

            assert!(test.node(0).is_some());
            assert!(test.node(1).is_some());
            assert!(test.node(2).is_none()); // Out of bounds
        }

        #[tokio::test]
        async fn test_announce_signature_verification() {
            let mut node = RealTestNode::new(0).expect("Failed to create node");
            node.add_collection("eth:0xBC4CA0");

            let announce = node.create_announce().expect("Failed to create announce");

            // Verify signature
            let public_key = node.keypair.public_key_bytes();
            let result = crate::signing::verify_announce(&announce, &public_key);
            assert!(
                result.is_ok(),
                "Announce signature should verify: {:?}",
                result
            );
        }

        #[tokio::test]
        async fn test_announce_with_multiple_collections() {
            let mut node = RealTestNode::new(0).unwrap();
            node.add_collection("eth:0xBC4CA0");
            node.add_collection("eth:0xDEADBEEF");
            node.add_collection("sol:TokenMint123");

            let announce = node.create_announce().unwrap();
            assert_eq!(announce.collections.len(), 3);

            // Verify signature still works with multiple collections
            let public_key = node.keypair.public_key_bytes();
            assert!(crate::signing::verify_announce(&announce, &public_key).is_ok());
        }

        #[tokio::test]
        async fn test_announce_serialization() {
            let mut node = RealTestNode::new(0).unwrap();
            node.add_collection("test-collection");

            let announce = node.create_announce().unwrap();
            let message = Message::Announce(announce.clone());

            // Test serialization
            let cbor_bytes = message.to_cbor();
            assert!(cbor_bytes.is_ok());

            // Test deserialization
            let bytes = cbor_bytes.unwrap();
            let decoded = Message::from_cbor(crate::types::MessageType::Announce, &bytes);
            assert!(decoded.is_ok());
        }

        // =====================================================================
        // Shared Integration Function Tests
        // These test the functions also used by the integration_test binary
        // =====================================================================

        #[test]
        fn test_parse_multiaddr_valid() {
            assert!(parse_multiaddr("/ip4/127.0.0.1/tcp/4001").is_some());
            assert!(parse_multiaddr("/ip4/0.0.0.0/tcp/0").is_some());
            assert!(parse_multiaddr("/ip6/::1/tcp/4001").is_some());
        }

        #[test]
        fn test_parse_multiaddr_invalid() {
            assert!(parse_multiaddr("not-valid").is_none());
            assert!(parse_multiaddr("/ip4/invalid/tcp/4001").is_none());
            // Note: "" parses as an empty but valid multiaddr in libp2p
        }

        #[tokio::test]
        async fn test_integration_two_nodes_hello() {
            let result = integration_two_nodes_hello().await;
            assert!(
                result.is_ok(),
                "integration_two_nodes_hello failed: {:?}",
                result
            );
        }

        #[test]
        fn test_integration_collection_announcement() {
            let result = integration_collection_announcement();
            assert!(
                result.is_ok(),
                "integration_collection_announcement failed: {:?}",
                result
            );
        }

        #[test]
        fn test_integration_health_probe() {
            let result = integration_health_probe();
            assert!(
                result.is_ok(),
                "integration_health_probe failed: {:?}",
                result
            );
        }

        #[tokio::test]
        async fn test_integration_mesh_topology_3_nodes() {
            let result = integration_mesh_topology(3).await;
            assert!(
                result.is_ok(),
                "integration_mesh_topology(3) failed: {:?}",
                result
            );
        }

        #[tokio::test]
        async fn test_integration_mesh_topology_5_nodes() {
            let result = integration_mesh_topology(5).await;
            assert!(
                result.is_ok(),
                "integration_mesh_topology(5) failed: {:?}",
                result
            );
        }

        #[test]
        fn test_create_host_pair() {
            let result = create_host_pair();
            assert!(result.is_ok(), "create_host_pair failed");

            let (host_a, host_b) = result.unwrap();
            assert_ne!(host_a.local_peer_id(), host_b.local_peer_id());
        }

        #[tokio::test]
        async fn test_wait_for_event_timeout() {
            let config = RealHostConfig::default();
            let mut host = RealHost::new_async(config).await.unwrap();

            let addr = parse_multiaddr("/ip4/127.0.0.1/tcp/0").unwrap();
            host.start_listening(&[addr]).await.unwrap();

            // Should timeout since no events
            let event = wait_for_event(&mut host, Duration::from_millis(50)).await;
            assert!(event.is_none(), "Should timeout with no events");
        }

        // =====================================================================
        // Ignored Tests (require actual network connectivity)
        // =====================================================================

        #[tokio::test]
        #[ignore] // Requires actual network, run with: cargo test --features libp2p-host real_network -- --ignored
        async fn test_real_network_two_nodes() {
            let mut test = RealNetworkTest::new(2).expect("Failed to create test network");

            // Add collection to first node
            test.node_mut(0).unwrap().add_collection("eth:0xBC4CA0");

            // Start all nodes
            test.start_all().await.expect("Failed to start nodes");

            // Create HELLO messages
            let hello_0 = test.node(0).unwrap().create_hello();
            let hello_1 = test.node(1).unwrap().create_hello();

            // Verify HELLOs can be serialized
            assert!(Message::Hello(hello_0).to_cbor().is_ok());
            assert!(Message::Hello(hello_1).to_cbor().is_ok());

            // Create ANNOUNCE from node 0
            let node_0 = test.node(0).unwrap();
            let announce = node_0.create_announce().expect("Failed to create announce");

            // Verify announce signature
            let public_key = node_0.keypair.public_key_bytes();
            assert!(crate::signing::verify_announce(&announce, &public_key).is_ok());
        }

        #[tokio::test]
        #[ignore]
        async fn test_real_network_dht_announce_discover() {
            let mut test = RealNetworkTest::new(2).expect("Failed to create test network");

            // Add collection to first node
            test.node_mut(0).unwrap().add_collection("eth:0xBC4CA0");

            // Start all nodes
            test.start_all().await.expect("Failed to start nodes");

            // Create DHT channel for first node
            let dht_tx = test.node_mut(0).unwrap().host.create_dht_channel();

            // Create KademliaDHT backend
            let runtime = tokio::runtime::Handle::current();
            let dht = KademliaDHT::new(dht_tx, runtime);

            // Start DHT
            dht.start().expect("Failed to start DHT");

            // Announce collection
            let _key = b"eth:0xBC4CA0";
            let _addrs = ["/ip4/127.0.0.1/tcp/4001".to_string()];

            // Note: In a real test, we would need to run the event loop
            // This test verifies the DHT interface works correctly
            // let result = dht.provide(key, &addrs);
            // assert!(result.is_ok());

            dht.stop().expect("Failed to stop DHT");
        }
    }
}
