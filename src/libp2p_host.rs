//! DCPP libp2p Host Integration
//!
//! **TEST-ONLY MODULE**: This module provides simulated libp2p host functionality
//! for unit testing. It is NOT intended for production use. For production deployments,
//! use the [`crate::libp2p_real`] module with full envelope framing.
//!
//! Implements the libp2p-based control plane for DCPP (RFC Section 4, 9).
//! Provides peer-to-peer networking with:
//! - Ed25519 identity
//! - TCP/QUIC transports
//! - Noise encryption
//! - Stream multiplexing (yamux/mplex)
//! - Kademlia DHT
//! - GossipSub pub/sub

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::error::{Error, Result};
use crate::signing::KeyPair;
use crate::types::{unix_timestamp_millis, unix_timestamp_secs, PROTOCOL_ID};

/// Stream state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    /// Stream is open and ready
    Open,
    /// Stream is being closed
    Closing,
    /// Stream is closed
    Closed,
    /// Stream encountered an error
    Error,
}

/// Information about a stream.
#[derive(Debug, Clone)]
pub struct StreamInfo {
    /// Unique stream identifier
    pub stream_id: String,
    /// Protocol ID for this stream
    pub protocol_id: String,
    /// Remote peer's ID
    pub remote_peer: Vec<u8>,
    /// Remote peer's addresses
    pub remote_addrs: Vec<String>,
    /// Direction: "inbound" or "outbound"
    pub direction: String,
    /// Unix timestamp when opened
    pub opened_at: u64,
}

impl StreamInfo {
    /// Create new stream info.
    pub fn new(stream_id: &str, protocol_id: &str, remote_peer: Vec<u8>, direction: &str) -> Self {
        Self {
            stream_id: stream_id.to_string(),
            protocol_id: protocol_id.to_string(),
            remote_peer,
            remote_addrs: vec![],
            direction: direction.to_string(),
            opened_at: unix_timestamp_secs(),
        }
    }
}

/// Stream trait for reading and writing data.
pub trait Stream: Send + Sync {
    /// Get stream information.
    fn info(&self) -> &StreamInfo;

    /// Get stream state.
    fn state(&self) -> StreamState;

    /// Read data from stream.
    fn read(&self, max_bytes: usize) -> Result<Vec<u8>>;

    /// Write data to stream.
    fn write(&self, data: &[u8]) -> Result<usize>;

    /// Close the stream.
    fn close(&self) -> Result<()>;
}

/// Host configuration.
#[derive(Debug, Clone)]
pub struct HostConfig {
    /// Listen addresses (multiaddr format)
    pub listen_addrs: Vec<String>,
    /// Bootstrap peers
    pub bootstrap_peers: Vec<String>,
    /// Enable relay (for NAT traversal)
    pub enable_relay: bool,
    /// Enable DHT server mode
    pub dht_server_mode: bool,
    /// Maximum connections (global limit)
    pub max_connections: usize,
    /// Maximum streams per connection (global limit)
    pub max_streams_per_conn: usize,
    /// Per-peer resource limits (enforced per peer)
    pub peer_limits: crate::types::PeerLimits,
    /// Dial timeout in seconds
    pub dial_timeout: u64,
    /// Stream timeout in seconds
    pub stream_timeout: u64,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            listen_addrs: vec!["/ip4/0.0.0.0/tcp/4001".to_string()],
            bootstrap_peers: vec![],
            enable_relay: true,
            dht_server_mode: false,
            max_connections: 100,
            max_streams_per_conn: 256,
            peer_limits: crate::types::PeerLimits::default(),
            dial_timeout: 30,
            stream_timeout: 60,
        }
    }
}

/// Host trait for libp2p host operations.
pub trait Host: Send + Sync {
    /// Get this host's peer ID.
    fn peer_id(&self) -> Vec<u8>;

    /// Get this host's listen addresses.
    fn addrs(&self) -> &[String];

    /// Start the host.
    fn start(&self) -> Result<()>;

    /// Stop the host.
    fn stop(&self) -> Result<()>;

    /// Connect to a peer.
    fn connect(&self, peer_id: &[u8], addrs: &[String]) -> Result<bool>;

    /// Disconnect from a peer.
    fn disconnect(&self, peer_id: &[u8]) -> Result<()>;

    /// Open a new stream to a peer.
    fn new_stream(&self, peer_id: &[u8], protocol_id: &str) -> Result<Box<dyn Stream>>;

    /// Register a handler for incoming streams.
    fn set_stream_handler<F>(&self, protocol_id: &str, handler: F) -> Result<()>
    where
        F: Fn(Box<dyn Stream>) + Send + Sync + 'static;

    /// Get list of connected peer IDs.
    fn connected_peers(&self) -> Vec<Vec<u8>>;
}

/// Simulated stream for testing.
pub struct SimulatedStream {
    info: StreamInfo,
    state: RwLock<StreamState>,
    read_buffer: RwLock<Vec<u8>>,
    write_buffer: RwLock<Vec<u8>>,
}

impl SimulatedStream {
    /// Create a new simulated stream.
    pub fn new(info: StreamInfo) -> Self {
        Self {
            info,
            state: RwLock::new(StreamState::Open),
            read_buffer: RwLock::new(Vec::new()),
            write_buffer: RwLock::new(Vec::new()),
        }
    }

    /// Push data to the read buffer (for testing).
    pub fn push_read_data(&self, data: &[u8]) {
        self.read_buffer.write().unwrap().extend_from_slice(data);
    }

    /// Get data from the write buffer (for testing).
    pub fn get_written_data(&self) -> Vec<u8> {
        self.write_buffer.read().unwrap().clone()
    }
}

impl Stream for SimulatedStream {
    fn info(&self) -> &StreamInfo {
        &self.info
    }

    fn state(&self) -> StreamState {
        *self.state.read().unwrap()
    }

    fn read(&self, max_bytes: usize) -> Result<Vec<u8>> {
        if self.state() != StreamState::Open {
            return Ok(vec![]);
        }

        let mut buffer = self.read_buffer.write().unwrap();
        let len = max_bytes.min(buffer.len());
        let data = buffer.drain(..len).collect();
        Ok(data)
    }

    fn write(&self, data: &[u8]) -> Result<usize> {
        if self.state() != StreamState::Open {
            return Ok(0);
        }

        self.write_buffer.write().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn close(&self) -> Result<()> {
        *self.state.write().unwrap() = StreamState::Closed;
        Ok(())
    }
}

type StreamHandler = Arc<dyn Fn(Box<dyn Stream>) + Send + Sync>;

/// Simulated libp2p host for testing.
///
/// Multiple instances can be connected to simulate a network.
pub struct SimulatedHost {
    key_pair: KeyPair,
    config: HostConfig,
    started: RwLock<bool>,
    connected_peers: RwLock<HashMap<Vec<u8>, Vec<String>>>,
    handlers: RwLock<HashMap<String, StreamHandler>>,
    streams: RwLock<HashMap<String, Arc<SimulatedStream>>>,
    stream_counter: std::sync::atomic::AtomicU64,
}

impl SimulatedHost {
    /// Create a new simulated host.
    pub fn new(config: HostConfig) -> Self {
        Self {
            key_pair: KeyPair::generate(),
            config,
            started: RwLock::new(false),
            stream_counter: std::sync::atomic::AtomicU64::new(0),
            connected_peers: RwLock::new(HashMap::new()),
            handlers: RwLock::new(HashMap::new()),
            streams: RwLock::new(HashMap::new()),
        }
    }

    /// Create a new simulated host with existing key pair.
    pub fn with_key_pair(key_pair: KeyPair, config: HostConfig) -> Self {
        Self {
            key_pair,
            config,
            started: RwLock::new(false),
            stream_counter: std::sync::atomic::AtomicU64::new(0),
            connected_peers: RwLock::new(HashMap::new()),
            handlers: RwLock::new(HashMap::new()),
            streams: RwLock::new(HashMap::new()),
        }
    }

    /// Get the key pair.
    pub fn key_pair(&self) -> &KeyPair {
        &self.key_pair
    }
}

impl Host for SimulatedHost {
    fn peer_id(&self) -> Vec<u8> {
        self.key_pair.peer_id()
    }

    fn addrs(&self) -> &[String] {
        &self.config.listen_addrs
    }

    fn start(&self) -> Result<()> {
        *self.started.write().unwrap() = true;
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        *self.started.write().unwrap() = false;
        self.connected_peers.write().unwrap().clear();
        Ok(())
    }

    fn connect(&self, peer_id: &[u8], addrs: &[String]) -> Result<bool> {
        if !*self.started.read().unwrap() {
            return Ok(false);
        }

        self.connected_peers
            .write()
            .unwrap()
            .insert(peer_id.to_vec(), addrs.to_vec());
        Ok(true)
    }

    fn disconnect(&self, peer_id: &[u8]) -> Result<()> {
        self.connected_peers.write().unwrap().remove(peer_id);
        Ok(())
    }

    fn new_stream(&self, peer_id: &[u8], protocol_id: &str) -> Result<Box<dyn Stream>> {
        if !self.connected_peers.read().unwrap().contains_key(peer_id) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                format!(
                    "Not connected to {}",
                    hex::encode(&peer_id[..8.min(peer_id.len())])
                ),
            )));
        }

        let counter = self
            .stream_counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let stream_id = format!(
            "{}-{}-{}-{}",
            hex::encode(&self.peer_id()[..8.min(self.peer_id().len())]),
            hex::encode(&peer_id[..8.min(peer_id.len())]),
            unix_timestamp_millis(),
            counter
        );

        let info = StreamInfo::new(&stream_id, protocol_id, peer_id.to_vec(), "outbound");
        let stream = Arc::new(SimulatedStream::new(info));
        self.streams
            .write()
            .unwrap()
            .insert(stream_id.clone(), Arc::clone(&stream));

        Ok(Box::new(SimulatedStreamWrapper(stream)))
    }

    fn set_stream_handler<F>(&self, protocol_id: &str, handler: F) -> Result<()>
    where
        F: Fn(Box<dyn Stream>) + Send + Sync + 'static,
    {
        self.handlers
            .write()
            .unwrap()
            .insert(protocol_id.to_string(), Arc::new(handler));
        Ok(())
    }

    fn connected_peers(&self) -> Vec<Vec<u8>> {
        self.connected_peers
            .read()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    }
}

/// Wrapper to make Arc<SimulatedStream> implement Stream.
struct SimulatedStreamWrapper(Arc<SimulatedStream>);

impl Stream for SimulatedStreamWrapper {
    fn info(&self) -> &StreamInfo {
        self.0.info()
    }

    fn state(&self) -> StreamState {
        self.0.state()
    }

    fn read(&self, max_bytes: usize) -> Result<Vec<u8>> {
        self.0.read(max_bytes)
    }

    fn write(&self, data: &[u8]) -> Result<usize> {
        self.0.write(data)
    }

    fn close(&self) -> Result<()> {
        self.0.close()
    }
}

/// DCPP Protocol handler for message exchange.
///
/// **TEST-ONLY**: This handler uses Profile1 framing in simulated scenarios.
/// Production code should use [`crate::libp2p_real`] with full envelope framing.
pub struct DCPPProtocolHandler<H: Host> {
    host: Arc<H>,
    peer_streams: RwLock<HashMap<Vec<u8>, Box<dyn Stream>>>,
}

impl<H: Host> DCPPProtocolHandler<H> {
    /// Create a new protocol handler.
    pub fn new(host: Arc<H>) -> Self {
        Self {
            host,
            peer_streams: RwLock::new(HashMap::new()),
        }
    }

    /// Register this handler with the host.
    pub fn register(&self) -> Result<()> {
        // In a real implementation, this would register a stream handler
        // For now, this is a placeholder
        Ok(())
    }

    /// Send a message to a peer.
    ///
    /// **TEST-ONLY**: Uses Profile1 framing.
    pub fn send_message(
        &self,
        peer_id: &[u8],
        msg_type: u16,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        // Get or create stream
        let mut streams = self.peer_streams.write().unwrap();

        let stream = if let Some(existing) = streams.get(peer_id) {
            if existing.state() == StreamState::Open {
                existing
            } else {
                // Need a new stream
                let new_stream = self.host.new_stream(peer_id, PROTOCOL_ID)?;
                streams.insert(peer_id.to_vec(), new_stream);
                streams.get(peer_id).unwrap()
            }
        } else {
            let new_stream = self.host.new_stream(peer_id, PROTOCOL_ID)?;
            streams.insert(peer_id.to_vec(), new_stream);
            streams.get(peer_id).unwrap()
        };

        // Frame and send message (Profile 1 full envelope)
        use crate::framing::Profile1;
        use crate::types::MessageType;

        let msg_type_enum =
            MessageType::from_u16(msg_type).ok_or(Error::UnknownMessageType(msg_type))?;

        let frame = Profile1::encode(msg_type_enum, payload)?;
        stream.write(&frame)?;

        // Read response
        let response_data = stream.read(65536)?;
        if response_data.is_empty() {
            return Ok(None);
        }

        let (_, response_payload) = Profile1::decode(&response_data)?;
        Ok(Some(response_payload.to_vec()))
    }
}

/// Complete DCPP node combining all components.
pub struct DCPPNode<H: Host, D: crate::dht::DHTBackend, S: crate::storage::StorageBackend> {
    /// The libp2p host
    pub host: Arc<H>,
    /// Storage backend
    pub storage: Arc<S>,
    /// DHT backend
    pub dht: Arc<D>,
    /// Collection discovery service
    pub discovery: crate::dht::CollectionDiscovery<D>,
    /// Collections this node guards
    pub collections: Vec<String>,
    /// Whether the node is started
    started: RwLock<bool>,
}

impl<H: Host, D: crate::dht::DHTBackend, S: crate::storage::StorageBackend> DCPPNode<H, D, S> {
    /// Create a new DCPP node.
    pub fn new(host: Arc<H>, storage: Arc<S>, dht: Arc<D>, collections: Vec<String>) -> Self {
        let discovery = crate::dht::CollectionDiscovery::new(
            Arc::clone(&dht),
            host.peer_id().to_vec(),
            crate::dht::DHTConfig::default(),
        );

        Self {
            host,
            storage,
            dht,
            discovery,
            collections,
            started: RwLock::new(false),
        }
    }

    /// Start the node.
    pub fn start(&self) -> Result<()> {
        self.host.start()?;
        self.discovery.start()?;

        // Announce collections
        for collection_id in &self.collections {
            self.discovery
                .announce_collection(collection_id, self.host.addrs(), None)?;
        }

        *self.started.write().unwrap() = true;
        Ok(())
    }

    /// Stop the node.
    pub fn stop(&self) -> Result<()> {
        self.discovery.stop()?;
        self.host.stop()?;
        *self.started.write().unwrap() = false;
        Ok(())
    }

    /// Check if the node is started.
    pub fn is_started(&self) -> bool {
        *self.started.read().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // =========================================================================
    // StreamInfo Tests
    // =========================================================================

    #[test]
    fn test_stream_info_new() {
        let info = StreamInfo::new("stream-123", "/dcpp/1.0", b"peer-abc".to_vec(), "inbound");

        assert_eq!(info.stream_id, "stream-123");
        assert_eq!(info.protocol_id, "/dcpp/1.0");
        assert_eq!(info.remote_peer, b"peer-abc".to_vec());
        assert_eq!(info.direction, "inbound");
        assert!(info.opened_at > 0);
        assert!(info.remote_addrs.is_empty());
    }

    #[test]
    fn test_stream_info_outbound() {
        let info = StreamInfo::new("stream-456", PROTOCOL_ID, b"remote".to_vec(), "outbound");
        assert_eq!(info.direction, "outbound");
    }

    // =========================================================================
    // StreamState Tests
    // =========================================================================

    #[test]
    fn test_stream_state_equality() {
        assert_eq!(StreamState::Open, StreamState::Open);
        assert_ne!(StreamState::Open, StreamState::Closed);
        assert_ne!(StreamState::Closing, StreamState::Error);
    }

    #[test]
    fn test_stream_state_debug() {
        let state = StreamState::Open;
        let debug_str = format!("{:?}", state);
        assert_eq!(debug_str, "Open");
    }

    #[test]
    fn test_stream_state_clone() {
        let state = StreamState::Closing;
        let cloned = state;
        assert_eq!(state, cloned);
    }

    // =========================================================================
    // SimulatedStream Tests
    // =========================================================================

    #[test]
    fn test_simulated_stream() {
        let info = StreamInfo::new("test-stream", PROTOCOL_ID, b"peer1".to_vec(), "outbound");
        let stream = SimulatedStream::new(info);

        assert_eq!(stream.state(), StreamState::Open);

        // Write
        let written = stream.write(b"hello").unwrap();
        assert_eq!(written, 5);

        // Push read data
        stream.push_read_data(b"response");

        // Read
        let data = stream.read(100).unwrap();
        assert_eq!(data, b"response");

        // Close
        stream.close().unwrap();
        assert_eq!(stream.state(), StreamState::Closed);
    }

    #[test]
    fn test_simulated_stream_read_write_when_closed() {
        let info = StreamInfo::new("test-stream", PROTOCOL_ID, b"peer1".to_vec(), "outbound");
        let stream = SimulatedStream::new(info);

        // Close the stream first
        stream.close().unwrap();
        assert_eq!(stream.state(), StreamState::Closed);

        // Write should return 0 bytes written when closed
        let written = stream.write(b"hello").unwrap();
        assert_eq!(written, 0, "Write to closed stream should return 0");

        // Read should return empty when closed
        stream.push_read_data(b"data");
        let data = stream.read(100).unwrap();
        assert!(
            data.is_empty(),
            "Read from closed stream should return empty"
        );
    }

    #[test]
    fn test_simulated_stream_partial_read() {
        let info = StreamInfo::new("test-stream", PROTOCOL_ID, b"peer1".to_vec(), "outbound");
        let stream = SimulatedStream::new(info);

        // Push more data than we'll read
        stream.push_read_data(b"hello world");

        // Read only part
        let data = stream.read(5).unwrap();
        assert_eq!(data, b"hello");

        // Read the rest
        let data = stream.read(100).unwrap();
        assert_eq!(data, b" world");
    }

    #[test]
    fn test_simulated_stream_empty_read() {
        let info = StreamInfo::new("test-stream", PROTOCOL_ID, b"peer1".to_vec(), "outbound");
        let stream = SimulatedStream::new(info);

        // Read without pushing any data
        let data = stream.read(100).unwrap();
        assert!(data.is_empty());
    }

    #[test]
    fn test_simulated_stream_multiple_writes() {
        let info = StreamInfo::new("test-stream", PROTOCOL_ID, b"peer1".to_vec(), "outbound");
        let stream = SimulatedStream::new(info);

        stream.write(b"hello ").unwrap();
        stream.write(b"world").unwrap();

        let written = stream.get_written_data();
        assert_eq!(written, b"hello world");
    }

    #[test]
    fn test_simulated_stream_info_accessor() {
        let info = StreamInfo::new("test-stream", "/custom/proto", b"peer1".to_vec(), "inbound");
        let stream = SimulatedStream::new(info);

        let retrieved_info = stream.info();
        assert_eq!(retrieved_info.stream_id, "test-stream");
        assert_eq!(retrieved_info.protocol_id, "/custom/proto");
        assert_eq!(retrieved_info.direction, "inbound");
    }

    // =========================================================================
    // HostConfig Tests
    // =========================================================================

    #[test]
    fn test_host_config_default() {
        let config = HostConfig::default();

        assert_eq!(
            config.listen_addrs,
            vec!["/ip4/0.0.0.0/tcp/4001".to_string()]
        );
        assert!(config.bootstrap_peers.is_empty());
        assert!(config.enable_relay);
        assert!(!config.dht_server_mode);
        assert_eq!(config.max_connections, 100);
        assert_eq!(config.max_streams_per_conn, 256);
        assert_eq!(config.dial_timeout, 30);
        assert_eq!(config.stream_timeout, 60);
    }

    #[test]
    fn test_host_config_custom() {
        let config = HostConfig {
            listen_addrs: vec!["/ip4/127.0.0.1/tcp/5000".to_string()],
            bootstrap_peers: vec!["/ip4/1.2.3.4/tcp/4001".to_string()],
            enable_relay: false,
            dht_server_mode: true,
            max_connections: 50,
            max_streams_per_conn: 128,
            dial_timeout: 15,
            stream_timeout: 30,
            ..Default::default()
        };

        assert_eq!(config.listen_addrs.len(), 1);
        assert!(!config.enable_relay);
        assert!(config.dht_server_mode);
        assert_eq!(config.max_connections, 50);
    }

    #[test]
    fn test_host_config_clone() {
        let config = HostConfig::default();
        let cloned = config.clone();

        assert_eq!(config.listen_addrs, cloned.listen_addrs);
        assert_eq!(config.enable_relay, cloned.enable_relay);
        assert_eq!(config.dial_timeout, cloned.dial_timeout);
    }

    #[test]
    fn test_host_config_debug() {
        let config = HostConfig::default();
        let debug_str = format!("{:?}", config);

        assert!(debug_str.contains("listen_addrs"));
        assert!(debug_str.contains("enable_relay"));
        assert!(debug_str.contains("max_connections"));
    }

    // =========================================================================
    // SimulatedHost Tests
    // =========================================================================

    #[test]
    fn test_simulated_host() {
        let config = HostConfig::default();
        let host = SimulatedHost::new(config);

        assert!(!host.peer_id().is_empty());

        // Start
        host.start().unwrap();

        // Connect
        let peer_id = b"peer1".to_vec();
        let addrs = vec!["/ip4/127.0.0.1/tcp/4001".to_string()];
        assert!(host.connect(&peer_id, &addrs).unwrap());

        // Check connected
        let connected = host.connected_peers();
        assert!(connected.contains(&peer_id));

        // New stream
        let stream = host.new_stream(&peer_id, PROTOCOL_ID).unwrap();
        assert_eq!(stream.state(), StreamState::Open);

        // Disconnect
        host.disconnect(&peer_id).unwrap();
        assert!(!host.connected_peers().contains(&peer_id));

        // Stop
        host.stop().unwrap();
    }

    #[test]
    fn test_simulated_host_connect_before_start() {
        let config = HostConfig::default();
        let host = SimulatedHost::new(config);

        // Don't start the host
        let peer_id = b"peer1".to_vec();
        let addrs = vec!["/ip4/127.0.0.1/tcp/4001".to_string()];

        // Connect should return false when not started
        let result = host.connect(&peer_id, &addrs).unwrap();
        assert!(!result, "Connect before start should return false");

        // Peer should not be in connected list
        assert!(!host.connected_peers().contains(&peer_id));
    }

    #[test]
    fn test_simulated_host_new_stream_not_connected() {
        let config = HostConfig::default();
        let host = SimulatedHost::new(config);
        host.start().unwrap();

        // Try to open stream to peer we're not connected to
        let unknown_peer = b"unknown_peer".to_vec();
        let result = host.new_stream(&unknown_peer, PROTOCOL_ID);

        match result {
            Err(Error::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::NotConnected);
            }
            Err(_) => panic!("Expected Io error with NotConnected kind"),
            Ok(_) => panic!("Expected error, got Ok"),
        }
    }

    #[test]
    fn test_simulated_host_with_key_pair() {
        let key_pair = KeyPair::generate();
        let expected_peer_id = key_pair.peer_id();
        let config = HostConfig::default();

        let host = SimulatedHost::with_key_pair(key_pair, config);

        assert_eq!(host.peer_id(), expected_peer_id);
        assert_eq!(host.key_pair().peer_id(), expected_peer_id);
    }

    #[test]
    fn test_simulated_host_addrs() {
        let config = HostConfig {
            listen_addrs: vec![
                "/ip4/127.0.0.1/tcp/4001".to_string(),
                "/ip4/192.168.1.1/tcp/4001".to_string(),
            ],
            ..Default::default()
        };
        let host = SimulatedHost::new(config);

        let addrs = host.addrs();
        assert_eq!(addrs.len(), 2);
        assert!(addrs.contains(&"/ip4/127.0.0.1/tcp/4001".to_string()));
    }

    #[test]
    fn test_simulated_host_disconnect_unknown_peer() {
        let config = HostConfig::default();
        let host = SimulatedHost::new(config);
        host.start().unwrap();

        // Disconnect from peer we were never connected to
        let unknown_peer = b"never_connected".to_vec();
        let result = host.disconnect(&unknown_peer);

        // Should succeed (no error) even if peer wasn't connected
        assert!(result.is_ok());
    }

    #[test]
    fn test_simulated_host_stop_clears_peers() {
        let config = HostConfig::default();
        let host = SimulatedHost::new(config);
        host.start().unwrap();

        // Connect some peers
        host.connect(b"peer1", &["/ip4/1.1.1.1/tcp/4001".to_string()])
            .unwrap();
        host.connect(b"peer2", &["/ip4/2.2.2.2/tcp/4001".to_string()])
            .unwrap();
        assert_eq!(host.connected_peers().len(), 2);

        // Stop should clear all peers
        host.stop().unwrap();
        assert!(host.connected_peers().is_empty());
    }

    #[test]
    fn test_simulated_host_set_stream_handler() {
        let config = HostConfig::default();
        let host = SimulatedHost::new(config);

        let result = host.set_stream_handler(PROTOCOL_ID, |_stream| {
            // Handler logic here
        });

        assert!(result.is_ok());
    }

    #[test]
    fn test_simulated_host_multiple_streams_same_peer() {
        let config = HostConfig::default();
        let host = SimulatedHost::new(config);
        host.start().unwrap();

        let peer_id = b"peer1".to_vec();
        host.connect(&peer_id, &["/ip4/127.0.0.1/tcp/4001".to_string()])
            .unwrap();

        // Create multiple streams to same peer
        let stream1 = host.new_stream(&peer_id, PROTOCOL_ID).unwrap();
        let stream2 = host.new_stream(&peer_id, "/another/proto").unwrap();

        assert_eq!(stream1.state(), StreamState::Open);
        assert_eq!(stream2.state(), StreamState::Open);
        // Streams should have different IDs
        assert_ne!(stream1.info().stream_id, stream2.info().stream_id);
    }

    #[test]
    fn test_stream_id_uniqueness_rapid_succession() {
        // Test that stream IDs are unique even when created in rapid succession.
        // This validates the stream_counter atomic increment fix.
        use std::collections::HashSet;

        let config = HostConfig::default();
        let host = SimulatedHost::new(config);
        host.start().unwrap();

        let peer_id = b"peer1".to_vec();
        host.connect(&peer_id, &["/ip4/127.0.0.1/tcp/4001".to_string()])
            .unwrap();

        const NUM_STREAMS: usize = 100;
        let mut stream_ids: HashSet<String> = HashSet::new();
        let mut streams: Vec<Box<dyn Stream>> = Vec::new();

        // Create many streams as fast as possible
        for i in 0..NUM_STREAMS {
            let stream = host
                .new_stream(&peer_id, PROTOCOL_ID)
                .unwrap_or_else(|_| panic!("Failed to create stream {}", i));
            let id = stream.info().stream_id.clone();

            // Verify this ID is unique
            assert!(
                stream_ids.insert(id.clone()),
                "Stream ID '{}' was not unique at iteration {}",
                id,
                i
            );

            streams.push(stream);
        }

        // Verify we have the expected number of unique IDs
        assert_eq!(
            stream_ids.len(),
            NUM_STREAMS,
            "Expected {} unique stream IDs, got {}",
            NUM_STREAMS,
            stream_ids.len()
        );

        // Verify all streams are open
        for (i, stream) in streams.iter().enumerate() {
            assert_eq!(
                stream.state(),
                StreamState::Open,
                "Stream {} should be open",
                i
            );
        }
    }

    #[test]
    fn test_stream_id_uniqueness_multiple_peers() {
        // Test stream ID uniqueness across different peers
        use std::collections::HashSet;

        let config = HostConfig::default();
        let host = SimulatedHost::new(config);
        host.start().unwrap();

        // Connect to multiple peers
        let peers: Vec<Vec<u8>> = (0..10).map(|i| format!("peer{}", i).into_bytes()).collect();

        for peer_id in &peers {
            host.connect(peer_id, &["/ip4/127.0.0.1/tcp/4001".to_string()])
                .unwrap();
        }

        let mut stream_ids: HashSet<String> = HashSet::new();

        // Create streams to each peer
        for peer_id in &peers {
            for _ in 0..10 {
                let stream = host.new_stream(peer_id, PROTOCOL_ID).unwrap();
                let id = stream.info().stream_id.clone();
                assert!(
                    stream_ids.insert(id.clone()),
                    "Stream ID '{}' was duplicated across peers",
                    id
                );
            }
        }

        // Should have 10 peers * 10 streams = 100 unique IDs
        assert_eq!(stream_ids.len(), 100);
    }

    #[test]
    fn test_stream_counter_persists_across_disconnects() {
        // Verify stream counter continues incrementing after disconnect/reconnect
        let config = HostConfig::default();
        let host = SimulatedHost::new(config);
        host.start().unwrap();

        let peer_id = b"peer1".to_vec();
        host.connect(&peer_id, &["/ip4/127.0.0.1/tcp/4001".to_string()])
            .unwrap();

        // Create some streams
        let stream1 = host.new_stream(&peer_id, PROTOCOL_ID).unwrap();
        let stream2 = host.new_stream(&peer_id, PROTOCOL_ID).unwrap();
        let id1 = stream1.info().stream_id.clone();
        let id2 = stream2.info().stream_id.clone();

        // Disconnect and reconnect
        host.disconnect(&peer_id).unwrap();
        host.connect(&peer_id, &["/ip4/127.0.0.1/tcp/4001".to_string()])
            .unwrap();

        // Create more streams
        let stream3 = host.new_stream(&peer_id, PROTOCOL_ID).unwrap();
        let stream4 = host.new_stream(&peer_id, PROTOCOL_ID).unwrap();
        let id3 = stream3.info().stream_id.clone();
        let id4 = stream4.info().stream_id.clone();

        // All IDs should be unique
        let ids = [id1, id2, id3, id4];
        let unique_ids: std::collections::HashSet<_> = ids.iter().collect();
        assert_eq!(
            unique_ids.len(),
            4,
            "Stream IDs should remain unique after disconnect/reconnect"
        );
    }

    // =========================================================================
    // DCPPProtocolHandler Tests
    // =========================================================================

    #[test]
    fn test_dcpp_protocol_handler_creation() {
        let config = HostConfig::default();
        let host = Arc::new(SimulatedHost::new(config));

        let handler = DCPPProtocolHandler::new(Arc::clone(&host));
        let result = handler.register();
        assert!(result.is_ok());
    }

    #[test]
    fn test_dcpp_protocol_handler_send_to_unconnected_peer() {
        let config = HostConfig::default();
        let host = Arc::new(SimulatedHost::new(config));
        host.start().unwrap();

        let handler = DCPPProtocolHandler::new(Arc::clone(&host));

        // Try to send to peer we're not connected to
        let unknown_peer = b"unknown_peer".to_vec();
        let result = handler.send_message(&unknown_peer, 0x0001, b"hello");

        assert!(result.is_err(), "Should fail to send to unconnected peer");
    }

    // =========================================================================
    // SimulatedStreamWrapper Tests
    // =========================================================================

    #[test]
    fn test_simulated_stream_wrapper() {
        let info = StreamInfo::new("test-stream", PROTOCOL_ID, b"peer1".to_vec(), "outbound");
        let inner = Arc::new(SimulatedStream::new(info));
        let wrapper = SimulatedStreamWrapper(Arc::clone(&inner));

        // Test that wrapper delegates to inner
        assert_eq!(wrapper.state(), StreamState::Open);
        assert_eq!(wrapper.info().stream_id, "test-stream");

        // Write through wrapper
        let written = wrapper.write(b"test").unwrap();
        assert_eq!(written, 4);

        // Read through wrapper
        inner.push_read_data(b"response");
        let data = wrapper.read(100).unwrap();
        assert_eq!(data, b"response");

        // Close through wrapper
        wrapper.close().unwrap();
        assert_eq!(wrapper.state(), StreamState::Closed);
    }
}
