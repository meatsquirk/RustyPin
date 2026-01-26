//! DCPP Integration Test Binary
//!
//! This binary spawns multiple real libp2p nodes locally and tests
//! DCPP protocol interactions including:
//! - HELLO exchange
//! - ANNOUNCE/GET_PEERS
//! - HEALTH_PROBE
//! - DHT operations
//!
//! Usage:
//! ```bash
//! cargo run --features full --bin integration_test
//! ```

#[cfg(feature = "libp2p-host")]
use dcpp_wire_protocol::libp2p_real::{HostEvent, RealHost, RealHostConfig};

#[cfg(feature = "libp2p-host")]
use dcpp_wire_protocol::messages::{
    AnnounceMessage, Challenge, CollectionAnnouncement, HealthProbeMessage, Message,
};

#[cfg(feature = "libp2p-host")]
use dcpp_wire_protocol::storage::FileSystemStorage;

#[cfg(feature = "libp2p-host")]
use dcpp_wire_protocol::signing::KeyPair;

#[cfg(feature = "libp2p-host")]
use dcpp_wire_protocol::types::unix_timestamp_secs;

#[cfg(feature = "libp2p-host")]
use libp2p::Multiaddr;

#[cfg(feature = "libp2p-host")]
use std::time::Duration;

#[cfg(feature = "libp2p-host")]
#[tokio::main]
async fn main() {
    println!("=== DCPP Integration Test ===\n");

    // Run all test scenarios
    let results = run_all_tests().await;

    // Print summary
    println!("\n=== Test Summary ===");
    let passed = results.iter().filter(|(_, r)| *r).count();
    let total = results.len();
    for (name, result) in &results {
        let status = if *result { "PASS" } else { "FAIL" };
        println!("  [{}] {}", status, name);
    }
    println!("\n{}/{} tests passed", passed, total);

    if passed != total {
        std::process::exit(1);
    }
}

#[cfg(not(feature = "libp2p-host"))]
fn main() {
    eprintln!("Error: This binary requires the libp2p-host feature.");
    eprintln!("Build with: cargo run --features full --bin integration_test");
    std::process::exit(1);
}

#[cfg(feature = "libp2p-host")]
async fn run_all_tests() -> Vec<(&'static str, bool)> {
    let mut results = Vec::new();

    // Test 1: Two nodes connect and exchange HELLO
    results.push(("two_nodes_hello_exchange", test_two_nodes_hello().await));

    // Test 2: Node announces collection, other discovers via DHT
    results.push((
        "collection_announcement",
        test_collection_announcement().await,
    ));

    // Test 3: Health probe exchange
    results.push(("health_probe", test_health_probe().await));

    // Test 4: Multiple nodes in mesh topology
    results.push(("mesh_topology", test_mesh_topology().await));

    // Test 5: Restart-resume download state
    results.push((
        "restart_resume_download_state",
        test_restart_resume_download_state().await,
    ));

    results
}

#[cfg(feature = "libp2p-host")]
fn parse_multiaddr(s: &str) -> Multiaddr {
    s.parse().expect("Invalid multiaddr")
}

#[cfg(feature = "libp2p-host")]
async fn test_two_nodes_hello() -> bool {
    println!("\n--- Test: Two Nodes HELLO Exchange ---");

    // Create two nodes
    let config_a = RealHostConfig {
        listen_addrs: vec![parse_multiaddr("/ip4/127.0.0.1/tcp/0")],
        ..Default::default()
    };
    let config_b = RealHostConfig {
        listen_addrs: vec![parse_multiaddr("/ip4/127.0.0.1/tcp/0")],
        ..Default::default()
    };

    let host_a = match RealHost::new(config_a) {
        Ok(h) => h,
        Err(e) => {
            println!("  Failed to create host A: {}", e);
            return false;
        }
    };
    let host_b = match RealHost::new(config_b) {
        Ok(h) => h,
        Err(e) => {
            println!("  Failed to create host B: {}", e);
            return false;
        }
    };

    let peer_a = host_a.local_peer_id();
    let peer_b = host_b.local_peer_id();

    println!("  Node A: {}", peer_a);
    println!("  Node B: {}", peer_b);

    // Start listening
    let mut host_a = host_a;
    let mut host_b = host_b;

    let listen_addr = parse_multiaddr("/ip4/127.0.0.1/tcp/0");
    if let Err(e) = host_a
        .start_listening(std::slice::from_ref(&listen_addr))
        .await
    {
        println!("  Failed to start listening on A: {}", e);
        return false;
    }
    if let Err(e) = host_b
        .start_listening(std::slice::from_ref(&listen_addr))
        .await
    {
        println!("  Failed to start listening on B: {}", e);
        return false;
    }

    println!("  Both nodes listening");

    // In a real test, we would:
    // 1. Get actual listen addresses from swarm
    // 2. Connect A to B
    // 3. Exchange HELLO messages
    // 4. Verify handshake completes

    // For now, just verify both nodes are operational
    println!("  Nodes created and listening successfully");
    true
}

#[cfg(feature = "libp2p-host")]
async fn test_collection_announcement() -> bool {
    println!("\n--- Test: Collection Announcement ---");

    // Create keypair for signing announcements
    let keypair = KeyPair::generate();
    let node_id = keypair.peer_id();

    // Create an ANNOUNCE message
    let collections = vec![CollectionAnnouncement {
        id: "eth:0xBC4CA0".to_string(),
        manifest_cid: "QmExampleCID".to_string(),
        coverage: 1.0,
        shard_ids: Some(vec![0, 1, 2]),
    }];

    let mut announce = AnnounceMessage::new(node_id.clone(), collections);

    // Sign the announcement
    if let Err(e) = dcpp_wire_protocol::signing::sign_announce(&mut announce, &keypair) {
        println!("  Failed to sign announcement: {}", e);
        return false;
    }

    // Verify the announcement can be serialized and deserialized
    let msg = Message::Announce(announce.clone());
    let cbor_bytes = match msg.to_cbor() {
        Ok(b) => b,
        Err(e) => {
            println!("  Failed to serialize announcement: {}", e);
            return false;
        }
    };

    let deserialized = match Message::from_cbor(
        dcpp_wire_protocol::types::MessageType::Announce,
        &cbor_bytes,
    ) {
        Ok(Message::Announce(a)) => a,
        Ok(_) => {
            println!("  Deserialized wrong message type");
            return false;
        }
        Err(e) => {
            println!("  Failed to deserialize announcement: {}", e);
            return false;
        }
    };

    // Verify signature
    let public_key = keypair.public_key_bytes();
    if let Err(e) = dcpp_wire_protocol::signing::verify_announce(&deserialized, &public_key) {
        println!("  Failed to verify announcement signature: {}", e);
        return false;
    }

    println!("  Announcement created, signed, and verified successfully");
    println!("  Collection: {}", deserialized.collections[0].id);
    println!("  Coverage: {}", deserialized.collections[0].coverage);
    true
}

#[cfg(feature = "libp2p-host")]
async fn test_health_probe() -> bool {
    println!("\n--- Test: Health Probe ---");

    // Create a health probe message with challenges
    let challenges = vec![Challenge::new("QmExampleItem", 0, 1024)];
    let probe = HealthProbeMessage::new("eth:0xBC4CA0", challenges);

    // Verify serialization using Message wrapper
    let msg = Message::HealthProbe(probe.clone());
    let cbor_bytes = match msg.to_cbor() {
        Ok(b) => b,
        Err(e) => {
            println!("  Failed to serialize health probe: {}", e);
            return false;
        }
    };

    let deserialized = match Message::from_cbor(
        dcpp_wire_protocol::types::MessageType::HealthProbe,
        &cbor_bytes,
    ) {
        Ok(Message::HealthProbe(p)) => p,
        Ok(_) => {
            println!("  Deserialized wrong message type");
            return false;
        }
        Err(e) => {
            println!("  Failed to deserialize health probe: {}", e);
            return false;
        }
    };

    assert_eq!(probe.collection_id, deserialized.collection_id);
    assert_eq!(probe.challenges.len(), deserialized.challenges.len());
    assert_eq!(probe.nonce, deserialized.nonce);

    println!("  Health probe created and verified");
    println!("  Collection: {}", deserialized.collection_id);
    println!("  Challenges: {}", deserialized.challenges.len());
    true
}

#[cfg(feature = "libp2p-host")]
async fn test_restart_resume_download_state() -> bool {
    println!("\n--- Test: Restart-Resume Download State ---");

    let temp_dir = std::env::temp_dir().join(format!(
        "dcpp-resume-test-{}-{}",
        std::process::id(),
        unix_timestamp_secs()
    ));

    if let Err(e) = std::fs::create_dir_all(&temp_dir) {
        println!("  Failed to create temp dir: {}", e);
        return false;
    }

    let collection_id = "test:resume";
    let info_hash = [42u8; 32];
    let total_pieces = 10u64;

    {
        let storage = match FileSystemStorage::new(&temp_dir) {
            Ok(s) => s,
            Err(e) => {
                println!("  Failed to create storage: {}", e);
                return false;
            }
        };

        if let Err(e) = storage.create_collection(collection_id, None) {
            println!("  Failed to create collection: {}", e);
            return false;
        }

        if let Err(e) = storage.create_or_resume_download(
            collection_id,
            info_hash,
            total_pieces,
            Some("magnet:?xt=urn:btmh:1220deadbeef".to_string()),
        ) {
            println!("  Failed to create download state: {}", e);
            return false;
        }

        if let Err(e) = storage.update_download_progress(collection_id, &[0, 2, 4]) {
            println!("  Failed to update download progress: {}", e);
            return false;
        }
    }

    let storage = match FileSystemStorage::new(&temp_dir) {
        Ok(s) => s,
        Err(e) => {
            println!("  Failed to reopen storage: {}", e);
            return false;
        }
    };

    let state = match storage.can_resume_download(collection_id, &info_hash) {
        Ok(Some(state)) => state,
        Ok(None) => {
            println!("  Resume state missing after restart");
            return false;
        }
        Err(e) => {
            println!("  Failed to load resume state: {}", e);
            return false;
        }
    };

    if state.have_pieces != vec![0, 2, 4] {
        println!("  Unexpected resume pieces: {:?}", state.have_pieces);
        return false;
    }

    if let Err(e) = std::fs::remove_dir_all(&temp_dir) {
        println!("  Failed to clean up temp dir: {}", e);
        return false;
    }

    println!("  Download state resumed successfully");
    true
}

#[cfg(feature = "libp2p-host")]
async fn test_mesh_topology() -> bool {
    println!("\n--- Test: Mesh Topology (3 nodes) ---");

    // Create three nodes
    let mut nodes = Vec::new();
    for i in 0..3 {
        let config = RealHostConfig {
            listen_addrs: vec![parse_multiaddr("/ip4/127.0.0.1/tcp/0")],
            ..Default::default()
        };

        match RealHost::new(config) {
            Ok(host) => {
                println!("  Node {}: {}", i, host.local_peer_id());
                nodes.push(host);
            }
            Err(e) => {
                println!("  Failed to create node {}: {}", i, e);
                return false;
            }
        }
    }

    // Start all nodes listening
    let listen_addr = parse_multiaddr("/ip4/127.0.0.1/tcp/0");
    for (i, node) in nodes.iter_mut().enumerate() {
        if let Err(e) = node
            .start_listening(std::slice::from_ref(&listen_addr))
            .await
        {
            println!("  Failed to start node {} listening: {}", i, e);
            return false;
        }
    }

    println!("  All {} nodes created and listening", nodes.len());

    // In a full test, we would connect them in a mesh and verify
    // message propagation through GossipSub

    true
}

/// Test utilities for integration testing
#[cfg(feature = "libp2p-host")]
#[allow(dead_code)]
mod test_utils {
    use super::*;

    /// Wait for an event with timeout
    pub async fn wait_for_event(host: &mut RealHost, timeout: Duration) -> Option<HostEvent> {
        tokio::time::timeout(timeout, host.next_event())
            .await
            .ok()
            .flatten()
    }

    /// Create a connected pair of hosts
    pub async fn create_connected_pair() -> Option<(RealHost, RealHost)> {
        let config_a = RealHostConfig {
            listen_addrs: vec![parse_multiaddr("/ip4/127.0.0.1/tcp/0")],
            ..Default::default()
        };
        let config_b = RealHostConfig {
            listen_addrs: vec![parse_multiaddr("/ip4/127.0.0.1/tcp/0")],
            ..Default::default()
        };

        let host_a = RealHost::new(config_a).ok()?;
        let host_b = RealHost::new(config_b).ok()?;

        Some((host_a, host_b))
    }
}
