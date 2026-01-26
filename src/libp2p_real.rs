//! Real libp2p Host Implementation
//!
//! This module provides a production-ready libp2p host implementation for DCPP.
//! It requires the `libp2p-host` feature to be enabled.
//!
//! # Features
//!
//! - TCP and QUIC transports (spec 3.1 MUST)
//! - Noise encryption for TCP, TLS for QUIC
//! - Yamux stream multiplexing (TCP)
//! - Kademlia DHT for peer discovery
//! - GossipSub for collection announcements
//! - Ed25519 identity
//! - DCPP protocol stream handler (`/dcpp/1.0.0`) with full envelope framing

#[cfg(feature = "libp2p-host")]
/// Real libp2p-based network host implementation.
///
/// This module provides the actual libp2p networking stack including
/// peer discovery, message routing, and NAT traversal capabilities.
pub mod real_host {
    // Allow missing docs for NetworkBehaviour derive-generated event enum
    #![allow(missing_docs)]
    use std::collections::HashMap;
    use std::error::Error;
    use std::io;
    use std::time::Duration;

    use async_trait::async_trait;
    use futures::prelude::*;
    use futures::StreamExt;
    use libp2p::{
        dcutr, gossipsub, identify, kad,
        kad::store::MemoryStore,
        mdns, noise, relay,
        request_response::{self, Codec, ProtocolSupport},
        swarm::{behaviour::toggle::Toggle, NetworkBehaviour, SwarmEvent},
        tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
    };
    use tokio::runtime::{Handle, Runtime};
    use tokio::sync::mpsc;

    use crate::dht::{DHTCommand, ProviderRecord};
    use crate::framing::{Profile1, PROFILE1_HEADER_SIZE, PROTOCOL_VERSION_1_0};
    use crate::types::{MessageType, MAGIC_BYTES, PROTOCOL_ID};

    /// The DCPP protocol identifier for libp2p streams
    pub const DCPP_PROTOCOL_ID: &str = "/dcpp/1.0.0";
    const EVENT_CHANNEL_CAPACITY: usize = 1000;
    const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 60;
    const GOSSIPSUB_HEARTBEAT_SECS: u64 = 10;
    const REQUEST_TIMEOUT_SECS: u64 = 30;
    const DHT_REPLICATION_FACTOR: usize = 20;
    const DEFAULT_PROVIDER_TTL_SECS: u64 = 86_400;

    /// DCPP protocol request - a framed message sent to a peer
    #[derive(Debug, Clone)]
    pub struct DCPPRequest {
        /// Message type
        pub message_type: MessageType,
        /// Request ID for correlation
        pub request_id: u32,
        /// CBOR-encoded payload
        pub payload: Vec<u8>,
    }

    /// DCPP protocol response - a framed message received from a peer
    #[derive(Debug, Clone)]
    pub struct DCPPResponse {
        /// Message type
        pub message_type: MessageType,
        /// Request ID (echoed from request for correlation)
        pub request_id: u32,
        /// CBOR-encoded payload
        pub payload: Vec<u8>,
    }

    /// Codec for DCPP protocol using full envelope framing
    ///
    /// This implements the libp2p request-response codec trait to handle
    /// DCPP messages over libp2p streams with full envelope framing:
    /// Magic(4) + Version(2) + Type(2) + RequestID(4) + Length(4) + CRC32(4) + Payload
    #[derive(Debug, Clone, Default)]
    pub struct DCPPCodec;

    #[async_trait]
    impl Codec for DCPPCodec {
        type Protocol = StreamProtocol;
        type Request = DCPPRequest;
        type Response = DCPPResponse;

        async fn read_request<T>(
            &mut self,
            _protocol: &Self::Protocol,
            io: &mut T,
        ) -> io::Result<Self::Request>
        where
            T: AsyncRead + Unpin + Send,
        {
            // Read with full envelope framing
            let (message_type, request_id, payload) = read_full_envelope(io).await?;

            Ok(DCPPRequest {
                message_type,
                request_id,
                payload,
            })
        }

        async fn read_response<T>(
            &mut self,
            _protocol: &Self::Protocol,
            io: &mut T,
        ) -> io::Result<Self::Response>
        where
            T: AsyncRead + Unpin + Send,
        {
            // Read with full envelope framing
            let (message_type, request_id, payload) = read_full_envelope(io).await?;

            Ok(DCPPResponse {
                message_type,
                request_id,
                payload,
            })
        }

        async fn write_request<T>(
            &mut self,
            _protocol: &Self::Protocol,
            io: &mut T,
            req: Self::Request,
        ) -> io::Result<()>
        where
            T: AsyncWrite + Unpin + Send,
        {
            // Encode with full envelope framing
            let encoded =
                Profile1::encode_with_request_id(req.message_type, &req.payload, req.request_id)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            io.write_all(&encoded).await?;
            io.flush().await?;
            Ok(())
        }

        async fn write_response<T>(
            &mut self,
            _protocol: &Self::Protocol,
            io: &mut T,
            res: Self::Response,
        ) -> io::Result<()>
        where
            T: AsyncWrite + Unpin + Send,
        {
            // Encode with full envelope framing, echoing the request_id
            let encoded =
                Profile1::encode_with_request_id(res.message_type, &res.payload, res.request_id)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            io.write_all(&encoded).await?;
            io.flush().await?;
            Ok(())
        }
    }

    /// Read a full envelope frame from an async reader
    ///
    /// Format: Magic(4) + Version(2) + Type(2) + RequestID(4) + Length(4) + CRC32(4) + Payload
    async fn read_full_envelope<T: AsyncRead + Unpin>(
        io: &mut T,
    ) -> io::Result<(MessageType, u32, Vec<u8>)> {
        // Read header (20 bytes)
        let mut header = [0u8; PROFILE1_HEADER_SIZE];
        io.read_exact(&mut header).await?;

        // Validate magic bytes
        let magic = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        if magic != MAGIC_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid magic bytes: 0x{:08X}", magic),
            ));
        }

        // Validate version (strict: only 0x0100)
        let version = u16::from_be_bytes([header[4], header[5]]);
        if version != PROTOCOL_VERSION_1_0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported protocol version: 0x{:04X}", version),
            ));
        }

        // Read message type
        let type_code = u16::from_be_bytes([header[6], header[7]]);
        let message_type = MessageType::from_u16(type_code)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Unknown message type"))?;

        // Read request ID
        let request_id = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);

        // Read length
        let length = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
        if length > crate::types::MAX_MESSAGE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Message too large",
            ));
        }

        // Read expected CRC32
        let expected_crc = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);

        // Read payload
        let mut payload = vec![0u8; length];
        io.read_exact(&mut payload).await?;

        // Verify CRC32C
        let actual_crc = crc32c::crc32c(&payload);
        if actual_crc != expected_crc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "CRC mismatch: expected 0x{:08X}, got 0x{:08X}",
                    expected_crc, actual_crc
                ),
            ));
        }

        Ok((message_type, request_id, payload))
    }

    /// Channel for responding to a DCPP request
    pub type DCPPResponseChannel = request_response::ResponseChannel<DCPPResponse>;

    /// Events emitted by the libp2p host.
    #[derive(Debug)]
    pub enum HostEvent {
        /// New peer connected
        PeerConnected(PeerId),
        /// Peer disconnected
        PeerDisconnected(PeerId),
        /// Network connectivity lost (no active peer connections)
        NetworkLost,
        /// Network connectivity restored (first active peer connection)
        NetworkRestored,
        /// DCPP protocol message received (request from peer)
        /// Use send_dcpp_response with the channel to respond, echoing the dcpp_request_id
        DCPPRequest {
            /// The peer that sent the request.
            peer: PeerId,
            /// Channel to send the response back to the peer.
            channel: DCPPResponseChannel,
            /// DCPP protocol request ID from the wire (for correlation/echo)
            dcpp_request_id: u32,
            /// The type of DCPP message.
            message_type: MessageType,
            /// The serialized message payload.
            payload: Vec<u8>,
        },
        /// DCPP protocol response received
        DCPPResponse {
            /// The peer that sent the response.
            peer: PeerId,
            /// libp2p request-response outbound request ID
            request_id: request_response::OutboundRequestId,
            /// DCPP protocol request ID from the wire (echoed from request)
            dcpp_request_id: u32,
            /// The type of DCPP message.
            message_type: MessageType,
            /// The serialized message payload.
            payload: Vec<u8>,
        },
        /// DHT provider found
        ProviderFound {
            /// The key for which a provider was found.
            key: Vec<u8>,
            /// The peer ID of the provider.
            provider: PeerId,
        },
        /// GossipSub message received
        GossipMessage {
            /// The topic the message was published to.
            topic: String,
            /// The message data.
            data: Vec<u8>,
            /// The peer that published the message (if known).
            source: Option<PeerId>,
        },
        /// Outbound DCPP request failed
        DCPPRequestFailed {
            /// The peer the request was sent to.
            peer: PeerId,
            /// The request ID that failed.
            request_id: request_response::OutboundRequestId,
            /// Human-readable error description.
            error: String,
        },
        /// Relay reservation accepted - inbound connections can now be received via this relay
        RelayReservationAccepted {
            /// The relay peer that accepted the reservation.
            relay_peer_id: PeerId,
        },
        /// Outbound relay circuit established
        RelayCircuitEstablished {
            /// The relay peer through which the circuit was established.
            relay_peer_id: PeerId,
        },
        /// Inbound circuit from a peer through a relay
        RelayInboundCircuit {
            /// The source peer connecting through the relay.
            src_peer_id: PeerId,
        },
        /// Hole punch (DCUtR) succeeded - direct connection established
        HolePunchSucceeded {
            /// The peer with which a direct connection was established.
            remote_peer_id: PeerId,
        },
    }

    /// Type alias for DCPP request-response behaviour
    pub type DCPPRequestResponse = request_response::Behaviour<DCPPCodec>;

    /// Combined network behaviour for DCPP.
    #[derive(NetworkBehaviour)]
    pub struct DCPPBehaviour {
        /// Kademlia DHT for peer discovery
        pub kademlia: kad::Behaviour<MemoryStore>,
        /// GossipSub for collection announcements
        pub gossipsub: gossipsub::Behaviour,
        /// Identify protocol for peer info exchange
        pub identify: identify::Behaviour,
        /// mDNS for local peer discovery (optional)
        pub mdns: Toggle<mdns::tokio::Behaviour>,
        /// DCPP protocol request-response for direct message exchange
        pub dcpp: DCPPRequestResponse,
        /// Relay client for NAT traversal (circuit relay v2)
        pub relay_client: relay::client::Behaviour,
        /// DCUtR (Direct Connection Upgrade through Relay) for hole punching
        pub dcutr: dcutr::Behaviour,
    }

    /// Configuration for the real libp2p host.
    #[derive(Debug, Clone)]
    pub struct RealHostConfig {
        /// Listen addresses
        pub listen_addrs: Vec<Multiaddr>,
        /// Bootstrap peers for DHT
        pub bootstrap_peers: Vec<(PeerId, Multiaddr)>,
        /// Enable DHT server mode
        pub dht_server_mode: bool,
        /// Idle connection timeout
        pub idle_timeout: Duration,
        /// External addresses to advertise (for NAT traversal)
        /// These are added to the swarm and included in Identify protocol
        pub external_addrs: Vec<Multiaddr>,
        /// Enable relay client for NAT traversal
        pub enable_relay: bool,
        /// Enable hole punching (DCUtR) for direct connections through relays
        pub enable_hole_punch: bool,
        /// Enable mDNS for local peer discovery
        pub enable_mdns: bool,
    }

    impl Default for RealHostConfig {
        fn default() -> Self {
            Self {
                listen_addrs: vec!["/ip4/0.0.0.0/tcp/0".parse().unwrap()],
                bootstrap_peers: vec![],
                dht_server_mode: false,
                idle_timeout: Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
                external_addrs: vec![],
                enable_relay: false,
                enable_hole_punch: false,
                enable_mdns: false,
            }
        }
    }

    /// Real libp2p host for DCPP.
    pub struct RealHost {
        swarm: Swarm<DCPPBehaviour>,
        event_tx: mpsc::Sender<HostEvent>,
        event_rx: mpsc::Receiver<HostEvent>,
        local_peer_id: PeerId,
        dht_command_rx: Option<mpsc::Receiver<DHTCommand>>,
        /// Pending find_providers queries
        pending_provider_queries: std::collections::HashMap<
            libp2p::kad::QueryId,
            tokio::sync::oneshot::Sender<Vec<ProviderRecord>>,
        >,
        /// Pending get_value queries
        pending_value_queries: std::collections::HashMap<
            libp2p::kad::QueryId,
            tokio::sync::oneshot::Sender<Option<Vec<u8>>>,
        >,
        /// Active connection counts per peer to detect network connectivity changes.
        peer_connection_counts: HashMap<PeerId, usize>,
        /// Peers discovered via identify that should be added to Kademlia
        /// (for peer-id-less bootstrap support)
        pending_kademlia_additions: std::collections::HashSet<PeerId>,
    }

    impl RealHost {
        /// Create a new real libp2p host.
        pub fn new(config: RealHostConfig) -> Result<Self, Box<dyn Error + Send + Sync>> {
            let (event_tx, event_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
            let mut swarm = Self::build_swarm(config.clone())?;

            let local_peer_id = *swarm.local_peer_id();

            // Add external addresses to swarm (for NAT traversal)
            // These will be included in Identify protocol responses
            for addr in &config.external_addrs {
                swarm.add_external_address(addr.clone());
            }

            Ok(Self {
                swarm,
                event_tx,
                event_rx,
                local_peer_id,
                dht_command_rx: None,
                pending_provider_queries: std::collections::HashMap::new(),
                pending_value_queries: std::collections::HashMap::new(),
                peer_connection_counts: HashMap::new(),
                pending_kademlia_additions: std::collections::HashSet::new(),
            })
        }

        /// Create a new real libp2p host inside an async context.
        pub async fn new_async(
            config: RealHostConfig,
        ) -> Result<Self, Box<dyn Error + Send + Sync>> {
            let (event_tx, event_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
            let mut swarm = Self::build_swarm_async(config.clone()).await?;

            let local_peer_id = *swarm.local_peer_id();

            for addr in &config.external_addrs {
                swarm.add_external_address(addr.clone());
            }

            Ok(Self {
                swarm,
                event_tx,
                event_rx,
                local_peer_id,
                dht_command_rx: None,
                pending_provider_queries: std::collections::HashMap::new(),
                pending_value_queries: std::collections::HashMap::new(),
                peer_connection_counts: HashMap::new(),
                pending_kademlia_additions: std::collections::HashSet::new(),
            })
        }

        fn build_swarm(
            config: RealHostConfig,
        ) -> Result<Swarm<DCPPBehaviour>, Box<dyn Error + Send + Sync>> {
            if Handle::try_current().is_ok() {
                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let result = Runtime::new()
                        .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })
                        .and_then(|runtime| runtime.block_on(Self::build_swarm_async(config)));
                    let _ = tx.send(result);
                });
                return rx.recv().unwrap_or_else(|err| {
                    Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        format!("Failed to receive swarm build result: {}", err),
                    )))
                });
            }

            let runtime = Runtime::new()?;
            runtime.block_on(Self::build_swarm_async(config))
        }

        async fn build_swarm_async(
            config: RealHostConfig,
        ) -> Result<Swarm<DCPPBehaviour>, Box<dyn Error + Send + Sync>> {
            let dht_server_mode = config.dht_server_mode;
            let idle_timeout = config.idle_timeout;
            let enable_mdns = config.enable_mdns;

            // Build the swarm with TCP, QUIC, WebSocket, and relay transports (spec 3.1 MUST)
            // Always include relay client transport - it enables /p2p-circuit addresses
            // and only activates when dialing through relay nodes
            let swarm = SwarmBuilder::with_new_identity()
                .with_tokio()
                .with_tcp(
                    tcp::Config::default(),
                    noise::Config::new,
                    yamux::Config::default,
                )?
                .with_quic()
                .with_dns()?
                .with_websocket(noise::Config::new, yamux::Config::default)
                .await?
                .with_relay_client(noise::Config::new, yamux::Config::default)?
                .with_behaviour(move |key, relay_client| {
                    // Kademlia DHT
                    let kad_protocol =
                        StreamProtocol::try_from_owned("/dcpp/kad/1.0.0".to_string())
                            .expect("valid protocol");
                    let mut kad_config = kad::Config::new(kad_protocol);
                    if dht_server_mode {
                        kad_config.set_replication_factor(
                            std::num::NonZeroUsize::new(DHT_REPLICATION_FACTOR).unwrap(),
                        );
                    }
                    let store = MemoryStore::new(key.public().to_peer_id());
                    let kademlia = kad::Behaviour::with_config(
                        key.public().to_peer_id(),
                        store,
                        kad_config,
                    );

                    // GossipSub
                    let gossipsub_config = gossipsub::ConfigBuilder::default()
                        .heartbeat_interval(Duration::from_secs(GOSSIPSUB_HEARTBEAT_SECS))
                        .validation_mode(gossipsub::ValidationMode::Strict)
                        .build()
                        .expect("valid gossipsub config");

                    let gossipsub = gossipsub::Behaviour::new(
                        gossipsub::MessageAuthenticity::Signed(key.clone()),
                        gossipsub_config,
                    )
                    .expect("valid gossipsub behaviour");

                    // Identify
                    let identify = identify::Behaviour::new(identify::Config::new(
                        PROTOCOL_ID.to_string(),
                        key.public(),
                    ));

                    let mdns = if enable_mdns {
                        Some(mdns::tokio::Behaviour::new(
                            mdns::Config::default(),
                            key.public().to_peer_id(),
                        )?)
                    } else {
                        None
                    };

                    // DCPP request-response protocol
                    let dcpp_protocol = StreamProtocol::new(DCPP_PROTOCOL_ID);
                    let dcpp = request_response::Behaviour::new(
                        [(dcpp_protocol, ProtocolSupport::Full)],
                        request_response::Config::default()
                            .with_request_timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS)),
                    );

                    // DCUtR (Direct Connection Upgrade through Relay) for hole punching
                    let dcutr = dcutr::Behaviour::new(key.public().to_peer_id());

                    Ok(DCPPBehaviour {
                        kademlia,
                        gossipsub,
                        identify,
                        mdns: Toggle::from(mdns),
                        dcpp,
                        relay_client,
                        dcutr,
                    })
                })?
                .with_swarm_config(|c| c.with_idle_connection_timeout(idle_timeout))
                .build();

            Ok::<_, Box<dyn Error + Send + Sync>>(swarm)
        }

        /// Get the local peer ID.
        pub fn local_peer_id(&self) -> PeerId {
            self.local_peer_id
        }

        /// Add an external address to the swarm.
        /// External addresses are included in Identify protocol and used for NAT traversal.
        pub fn add_external_address(&mut self, addr: Multiaddr) {
            self.swarm.add_external_address(addr);
        }

        /// Get all external addresses registered with the swarm.
        /// These addresses are used in Identify protocol and DHT provider records.
        pub fn external_addresses(&self) -> Vec<Multiaddr> {
            self.swarm.external_addresses().cloned().collect()
        }

        /// Set the DHT command receiver for processing DHT operations.
        ///
        /// Returns the sender that should be passed to KademliaDHT.
        pub fn create_dht_channel(&mut self) -> mpsc::Sender<DHTCommand> {
            let (tx, rx) = mpsc::channel(100);
            self.dht_command_rx = Some(rx);
            tx
        }

        /// Start listening on configured addresses.
        pub async fn start_listening(
            &mut self,
            addrs: &[Multiaddr],
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            for addr in addrs {
                self.swarm.listen_on(addr.clone())?;
            }
            Ok(())
        }

        /// Connect to a peer with known peer ID (adds to DHT).
        pub async fn dial(
            &mut self,
            peer_id: PeerId,
            addr: Multiaddr,
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            self.swarm
                .behaviour_mut()
                .kademlia
                .add_address(&peer_id, addr.clone());
            self.swarm.dial(addr)?;
            Ok(())
        }

        /// Dial a multiaddr directly without known peer ID.
        /// The peer ID will be discovered via the identify protocol and added to Kademlia.
        pub fn swarm_dial(&mut self, addr: Multiaddr) -> Result<(), Box<dyn Error + Send + Sync>> {
            use libp2p::swarm::dial_opts::DialOpts;
            // Use DialOpts to allow dialing without peer ID
            let opts = DialOpts::unknown_peer_id().address(addr).build();
            self.swarm.dial(opts)?;
            Ok(())
        }

        /// Bootstrap the DHT with known peers.
        pub async fn bootstrap(
            &mut self,
            peers: &[(PeerId, Multiaddr)],
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            for (peer_id, addr) in peers {
                self.swarm
                    .behaviour_mut()
                    .kademlia
                    .add_address(peer_id, addr.clone());
            }

            if !peers.is_empty() {
                self.swarm.behaviour_mut().kademlia.bootstrap()?;
            }

            Ok(())
        }

        /// Announce as provider for a DHT key.
        pub fn start_providing(
            &mut self,
            key: Vec<u8>,
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            let record_key = kad::RecordKey::new(&key);
            self.swarm
                .behaviour_mut()
                .kademlia
                .start_providing(record_key)?;
            Ok(())
        }

        /// Find providers for a DHT key.
        pub fn get_providers(&mut self, key: Vec<u8>) {
            let record_key = kad::RecordKey::new(&key);
            self.swarm
                .behaviour_mut()
                .kademlia
                .get_providers(record_key);
        }

        /// Subscribe to a GossipSub topic.
        pub fn subscribe(&mut self, topic: &str) -> Result<(), Box<dyn Error + Send + Sync>> {
            let topic = gossipsub::IdentTopic::new(topic);
            self.swarm.behaviour_mut().gossipsub.subscribe(&topic)?;
            Ok(())
        }

        /// Publish to a GossipSub topic.
        pub fn publish(
            &mut self,
            topic: &str,
            data: Vec<u8>,
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            let topic = gossipsub::IdentTopic::new(topic);
            self.swarm.behaviour_mut().gossipsub.publish(topic, data)?;
            Ok(())
        }

        /// Get connected peers.
        pub fn connected_peers(&self) -> Vec<PeerId> {
            self.swarm.connected_peers().cloned().collect()
        }

        /// Send a DCPP protocol message to a peer.
        ///
        /// Generates a random request_id for correlation. Returns the OutboundRequestId
        /// and the generated dcpp_request_id that will be echoed in the response.
        pub fn send_dcpp_request(
            &mut self,
            peer_id: PeerId,
            message_type: MessageType,
            payload: Vec<u8>,
        ) -> (request_response::OutboundRequestId, u32) {
            let dcpp_request_id: u32 = rand::random();
            let request = DCPPRequest {
                message_type,
                request_id: dcpp_request_id,
                payload,
            };
            let outbound_id = self
                .swarm
                .behaviour_mut()
                .dcpp
                .send_request(&peer_id, request);
            (outbound_id, dcpp_request_id)
        }

        /// Send a DCPP protocol message to a peer with a specific request ID.
        ///
        /// Use this when you need to control the DCPP request_id value.
        pub fn send_dcpp_request_with_id(
            &mut self,
            peer_id: PeerId,
            message_type: MessageType,
            payload: Vec<u8>,
            dcpp_request_id: u32,
        ) -> request_response::OutboundRequestId {
            let request = DCPPRequest {
                message_type,
                request_id: dcpp_request_id,
                payload,
            };
            self.swarm
                .behaviour_mut()
                .dcpp
                .send_request(&peer_id, request)
        }

        /// Respond to an incoming DCPP protocol request via the channel.
        ///
        /// This should be called with the channel from a DCPPRequest event.
        /// The dcpp_request_id MUST be echoed from the original request for proper correlation.
        pub fn send_dcpp_response(
            &mut self,
            channel: DCPPResponseChannel,
            dcpp_request_id: u32,
            message_type: MessageType,
            payload: Vec<u8>,
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            let response = DCPPResponse {
                message_type,
                request_id: dcpp_request_id,
                payload,
            };
            self.swarm
                .behaviour_mut()
                .dcpp
                .send_response(channel, response)
                .map_err(|_| "Failed to send response".into())
        }

        /// Inject a host event into the event loop.
        #[allow(clippy::result_large_err)]
        pub fn send_event(
            &self,
            event: HostEvent,
        ) -> Result<(), mpsc::error::TrySendError<HostEvent>> {
            self.event_tx.try_send(event)
        }

        /// Poll for events.
        pub async fn next_event(&mut self) -> Option<HostEvent> {
            loop {
                tokio::select! {
                    event = self.swarm.select_next_some() => {
                        if let Some(host_event) = self.handle_swarm_event(event) {
                            return Some(host_event);
                        }
                    }
                    event = self.event_rx.recv() => {
                        return event;
                    }
                    Some(cmd) = async {
                        if let Some(ref mut rx) = self.dht_command_rx {
                            rx.recv().await
                        } else {
                            std::future::pending::<Option<DHTCommand>>().await
                        }
                    } => {
                        self.handle_dht_command(cmd);
                    }
                }
            }
        }

        /// Handle a DHT command from the KademliaDHT backend.
        fn handle_dht_command(&mut self, cmd: DHTCommand) {
            match cmd {
                DHTCommand::Provide {
                    key,
                    reply,
                    multiaddrs,
                } => {
                    self.handle_dht_provide(key, multiaddrs, reply);
                }
                DHTCommand::FindProviders { key, reply } => {
                    self.handle_dht_find_providers(key, reply);
                }
                DHTCommand::PutValue { key, value, reply } => {
                    self.handle_dht_put_value(key, value, reply);
                }
                DHTCommand::GetValue { key, reply } => {
                    self.handle_dht_get_value(key, reply);
                }
            }
        }

        fn handle_dht_provide(
            &mut self,
            key: Vec<u8>,
            _multiaddrs: Vec<String>,
            reply: tokio::sync::oneshot::Sender<bool>,
        ) {
            let record_key = kad::RecordKey::new(&key);
            match self
                .swarm
                .behaviour_mut()
                .kademlia
                .start_providing(record_key)
            {
                Ok(_query_id) => {
                    let _ = reply.send(true);
                }
                Err(_) => {
                    let _ = reply.send(false);
                }
            }
        }

        fn handle_dht_find_providers(
            &mut self,
            key: Vec<u8>,
            reply: tokio::sync::oneshot::Sender<Vec<ProviderRecord>>,
        ) {
            let record_key = kad::RecordKey::new(&key);
            let query_id = self
                .swarm
                .behaviour_mut()
                .kademlia
                .get_providers(record_key);
            self.pending_provider_queries.insert(query_id, reply);
        }

        fn handle_dht_put_value(
            &mut self,
            key: Vec<u8>,
            value: Vec<u8>,
            reply: tokio::sync::oneshot::Sender<bool>,
        ) {
            let record_key = kad::RecordKey::new(&key);
            let record = kad::Record::new(record_key, value);
            match self
                .swarm
                .behaviour_mut()
                .kademlia
                .put_record(record, kad::Quorum::One)
            {
                Ok(_query_id) => {
                    let _ = reply.send(true);
                }
                Err(_) => {
                    let _ = reply.send(false);
                }
            }
        }

        fn handle_dht_get_value(
            &mut self,
            key: Vec<u8>,
            reply: tokio::sync::oneshot::Sender<Option<Vec<u8>>>,
        ) {
            let record_key = kad::RecordKey::new(&key);
            let query_id = self.swarm.behaviour_mut().kademlia.get_record(record_key);
            self.pending_value_queries.insert(query_id, reply);
        }

        fn handle_swarm_event(
            &mut self,
            event: SwarmEvent<DCPPBehaviourEvent>,
        ) -> Option<HostEvent> {
            match event {
                SwarmEvent::Behaviour(DCPPBehaviourEvent::Kademlia(kad_event)) => {
                    self.handle_kad_event(kad_event)
                }
                SwarmEvent::Behaviour(DCPPBehaviourEvent::Gossipsub(gossip_event)) => {
                    self.handle_gossipsub_event(gossip_event)
                }
                SwarmEvent::Behaviour(DCPPBehaviourEvent::Dcpp(dcpp_event)) => {
                    self.handle_dcpp_event(dcpp_event)
                }
                SwarmEvent::Behaviour(DCPPBehaviourEvent::Identify(identify_event)) => {
                    self.handle_identify_event(identify_event)
                }
                SwarmEvent::Behaviour(DCPPBehaviourEvent::Mdns(mdns_event)) => {
                    self.handle_mdns_event(mdns_event)
                }
                SwarmEvent::Behaviour(DCPPBehaviourEvent::RelayClient(relay_event)) => {
                    self.handle_relay_client_event(relay_event)
                }
                SwarmEvent::Behaviour(DCPPBehaviourEvent::Dcutr(dcutr_event)) => {
                    self.handle_dcutr_event(dcutr_event)
                }
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    // Mark peer for Kademlia addition when identify completes
                    self.pending_kademlia_additions.insert(peer_id);
                    let was_disconnected = self.peer_connection_counts.is_empty();
                    let entry = self.peer_connection_counts.entry(peer_id).or_insert(0);
                    *entry += 1;
                    if was_disconnected {
                        if let Err(e) = self.send_event(HostEvent::NetworkRestored) {
                            log::warn!("Failed to emit NetworkRestored event: {}", e);
                        }
                    }
                    Some(HostEvent::PeerConnected(peer_id))
                }
                SwarmEvent::ConnectionClosed { peer_id, .. } => {
                    if let Some(entry) = self.peer_connection_counts.get_mut(&peer_id) {
                        *entry = entry.saturating_sub(1);
                        if *entry == 0 {
                            self.peer_connection_counts.remove(&peer_id);
                            if self.peer_connection_counts.is_empty() {
                                if let Err(e) = self.send_event(HostEvent::NetworkLost) {
                                    log::warn!("Failed to emit NetworkLost event: {}", e);
                                }
                            }
                        }
                    }
                    Some(HostEvent::PeerDisconnected(peer_id))
                }
                _ => None,
            }
        }

        fn handle_dcpp_event(
            &mut self,
            event: request_response::Event<DCPPRequest, DCPPResponse>,
        ) -> Option<HostEvent> {
            match event {
                request_response::Event::Message { peer, message, .. } => match message {
                    request_response::Message::Request {
                        request, channel, ..
                    } => Some(HostEvent::DCPPRequest {
                        peer,
                        channel,
                        dcpp_request_id: request.request_id,
                        message_type: request.message_type,
                        payload: request.payload,
                    }),
                    request_response::Message::Response {
                        request_id,
                        response,
                    } => Some(HostEvent::DCPPResponse {
                        peer,
                        request_id,
                        dcpp_request_id: response.request_id,
                        message_type: response.message_type,
                        payload: response.payload,
                    }),
                },
                request_response::Event::OutboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                } => Some(HostEvent::DCPPRequestFailed {
                    peer,
                    request_id,
                    error: error.to_string(),
                }),
                request_response::Event::InboundFailure { peer, error, .. } => {
                    log::warn!("DCPP inbound failure from {}: {}", peer, error);
                    None
                }
                request_response::Event::ResponseSent { peer, request_id, .. } => {
                    log::debug!("DCPP response sent to {} (req_id={:?})", peer, request_id);
                    None
                }
            }
        }

        fn handle_kad_event(&mut self, event: kad::Event) -> Option<HostEvent> {
            match event {
                kad::Event::OutboundQueryProgressed {
                    id,
                    result:
                        kad::QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders {
                            key,
                            providers,
                        })),
                    ..
                } => self.handle_kad_providers_found(id, key, providers),
                kad::Event::OutboundQueryProgressed {
                    id,
                    result:
                        kad::QueryResult::GetProviders(Ok(
                            kad::GetProvidersOk::FinishedWithNoAdditionalRecord { .. },
                        )),
                    ..
                } => self.handle_kad_providers_finished(id),
                kad::Event::OutboundQueryProgressed {
                    id,
                    result:
                        kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(peer_record))),
                    ..
                } => self.handle_kad_record_found(id, peer_record),
                kad::Event::OutboundQueryProgressed {
                    id,
                    result:
                        kad::QueryResult::GetRecord(Ok(
                            kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. },
                        )),
                    ..
                } => self.handle_kad_record_finished(id),
                kad::Event::OutboundQueryProgressed {
                    id,
                    result: kad::QueryResult::GetRecord(Err(_)),
                    ..
                } => self.handle_kad_record_failed(id),
                kad::Event::OutboundQueryProgressed {
                    id,
                    result: kad::QueryResult::GetProviders(Err(_)),
                    ..
                } => self.handle_kad_providers_failed(id),
                _ => None,
            }
        }

        fn respond_provider_query(&mut self, id: kad::QueryId, records: Vec<ProviderRecord>) {
            if let Some(reply) = self.pending_provider_queries.remove(&id) {
                let _ = reply.send(records);
            }
        }

        fn respond_value_query(&mut self, id: kad::QueryId, value: Option<Vec<u8>>) {
            if let Some(reply) = self.pending_value_queries.remove(&id) {
                let _ = reply.send(value);
            }
        }

        fn handle_kad_providers_found(
            &mut self,
            id: kad::QueryId,
            key: kad::RecordKey,
            providers: std::collections::HashSet<PeerId>,
        ) -> Option<HostEvent> {
            let records: Vec<ProviderRecord> = providers
                .iter()
                .map(|peer_id| {
                    ProviderRecord::new(
                        peer_id.to_bytes(),
                        vec![], // We don't have multiaddrs from this event
                        "",     // Collection ID unknown
                        DEFAULT_PROVIDER_TTL_SECS,
                    )
                })
                .collect();
            self.respond_provider_query(id, records);

            providers
                .into_iter()
                .next()
                .map(|provider| HostEvent::ProviderFound {
                    key: key.to_vec(),
                    provider,
                })
        }

        fn handle_kad_providers_finished(&mut self, id: kad::QueryId) -> Option<HostEvent> {
            self.respond_provider_query(id, vec![]);
            None
        }

        fn handle_kad_providers_failed(&mut self, id: kad::QueryId) -> Option<HostEvent> {
            self.respond_provider_query(id, vec![]);
            None
        }

        fn handle_kad_record_found(
            &mut self,
            id: kad::QueryId,
            peer_record: kad::PeerRecord,
        ) -> Option<HostEvent> {
            self.respond_value_query(id, Some(peer_record.record.value));
            None
        }

        fn handle_kad_record_finished(&mut self, id: kad::QueryId) -> Option<HostEvent> {
            self.respond_value_query(id, None);
            None
        }

        fn handle_kad_record_failed(&mut self, id: kad::QueryId) -> Option<HostEvent> {
            self.respond_value_query(id, None);
            None
        }

        fn handle_identify_event(&mut self, event: identify::Event) -> Option<HostEvent> {
            match event {
                identify::Event::Received { peer_id, info, .. } => {
                    // If this peer was pending Kademlia addition (e.g., from peer-id-less bootstrap),
                    // add their addresses to Kademlia now
                    if self.pending_kademlia_additions.remove(&peer_id) {
                        for addr in info.listen_addrs {
                            self.swarm
                                .behaviour_mut()
                                .kademlia
                                .add_address(&peer_id, addr);
                        }
                        // Trigger bootstrap to populate routing table
                        let _ = self.swarm.behaviour_mut().kademlia.bootstrap();
                    }
                    None
                }
                _ => None,
            }
        }

        fn handle_mdns_event(&mut self, event: mdns::Event) -> Option<HostEvent> {
            match event {
                mdns::Event::Discovered(peers) => {
                    for (peer_id, addr) in peers {
                        self.swarm
                            .behaviour_mut()
                            .kademlia
                            .add_address(&peer_id, addr);
                    }
                    None
                }
                mdns::Event::Expired(peers) => {
                    for (peer_id, addr) in peers {
                        self.swarm
                            .behaviour_mut()
                            .kademlia
                            .remove_address(&peer_id, &addr);
                    }
                    None
                }
            }
        }

        fn handle_gossipsub_event(&mut self, event: gossipsub::Event) -> Option<HostEvent> {
            match event {
                gossipsub::Event::Message {
                    propagation_source,
                    message,
                    ..
                } => Some(HostEvent::GossipMessage {
                    topic: message.topic.to_string(),
                    data: message.data,
                    source: Some(propagation_source),
                }),
                _ => None,
            }
        }

        fn handle_relay_client_event(&mut self, event: relay::client::Event) -> Option<HostEvent> {
            match event {
                relay::client::Event::ReservationReqAccepted { relay_peer_id, .. } => {
                    // Relay reservation accepted - we can now receive inbound connections via this relay
                    Some(HostEvent::RelayReservationAccepted { relay_peer_id })
                }
                relay::client::Event::OutboundCircuitEstablished { relay_peer_id, .. } => {
                    // Outbound circuit established - we can communicate through this relay
                    Some(HostEvent::RelayCircuitEstablished { relay_peer_id })
                }
                relay::client::Event::InboundCircuitEstablished { src_peer_id, .. } => {
                    // Inbound circuit from another peer through a relay
                    Some(HostEvent::RelayInboundCircuit { src_peer_id })
                }
            }
        }

        fn handle_dcutr_event(&mut self, event: dcutr::Event) -> Option<HostEvent> {
            // dcutr::Event is a struct with remote_peer_id and result fields
            let dcutr::Event {
                remote_peer_id,
                result,
            } = event;
            match result {
                Ok(_connection_id) => {
                    // Hole punch succeeded - we now have a direct connection
                    Some(HostEvent::HolePunchSucceeded { remote_peer_id })
                }
                Err(error) => {
                    // Log hole punch failure for debugging
                    log::debug!("Hole punch failed with peer {}: {}", remote_peer_id, error);
                    None
                }
            }
        }
    }

    /// DCPP Node using real libp2p.
    pub struct DCPPRealNode {
        host: RealHost,
        collections: Vec<String>,
        subscribed_topics: Vec<String>,
    }

    impl DCPPRealNode {
        /// Create a new DCPP node.
        pub fn new(
            config: RealHostConfig,
            collections: Vec<String>,
        ) -> Result<Self, Box<dyn Error + Send + Sync>> {
            let host = RealHost::new(config)?;
            Ok(Self {
                host,
                collections,
                subscribed_topics: Vec::new(),
            })
        }

        /// Get local peer ID.
        pub fn peer_id(&self) -> PeerId {
            self.host.local_peer_id()
        }

        /// Start the node.
        pub async fn start(
            &mut self,
            addrs: &[Multiaddr],
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            // Start listening
            self.host.start_listening(addrs).await?;

            // Subscribe to collection topics
            for collection_id in &self.collections.clone() {
                let topic = format!("/dcpp/1.0/collection/{}", collection_id);
                self.host.subscribe(&topic)?;
                self.subscribed_topics.push(topic);
            }

            Ok(())
        }

        /// Bootstrap with known peers.
        pub async fn bootstrap(
            &mut self,
            peers: &[(PeerId, Multiaddr)],
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            self.host.bootstrap(peers).await
        }

        /// Announce collection guardianship.
        pub fn announce_collection(
            &mut self,
            collection_id: &str,
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            // Derive DHT key
            let dht_key = crate::signing::derive_public_dht_key(collection_id);
            self.host.start_providing(dht_key)?;
            Ok(())
        }

        /// Find guardians for a collection.
        pub fn find_guardians(&mut self, collection_id: &str) {
            let dht_key = crate::signing::derive_public_dht_key(collection_id);
            self.host.get_providers(dht_key);
        }

        /// Publish announcement to collection topic.
        pub fn publish_announcement(
            &mut self,
            collection_id: &str,
            data: Vec<u8>,
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            let topic = format!("/dcpp/1.0/collection/{}", collection_id);
            self.host.publish(&topic, data)
        }

        /// Poll for events.
        pub async fn next_event(&mut self) -> Option<HostEvent> {
            self.host.next_event().await
        }

        /// Get connected peers.
        pub fn connected_peers(&self) -> Vec<PeerId> {
            self.host.connected_peers()
        }
    }
}

#[cfg(not(feature = "libp2p-host"))]
pub mod real_host {
    //! Stub module when libp2p-host feature is not enabled.

    /// Stub error for when libp2p is not available.
    #[derive(Debug)]
    pub struct LibP2PNotAvailable;

    impl std::fmt::Display for LibP2PNotAvailable {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "libp2p-host feature is not enabled. Enable it with: cargo build --features libp2p-host")
        }
    }

    impl std::error::Error for LibP2PNotAvailable {}
}

// Re-export for convenience
pub use real_host::*;
