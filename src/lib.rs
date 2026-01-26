//! DCPP Wire Protocol Implementation
//!
//! This crate provides a Rust implementation of the Distributed Content Preservation
//! Protocol (DCPP) wire protocol as specified in the DCPP/1.0 RFC.
//!
//! # Overview
//!
//! DCPP is a protocol for collective preservation of content across distributed networks.
//! This implementation provides:
//!
//! - Full envelope message framing (Magic + Version + Type + RequestID + Length + CRC32 + Payload)
//! - All message types (core and membership)
//! - Manifest and item structures
//! - Shard assignment algorithms
//! - Peer ranking and management
//! - Ed25519 message signing and verification
//!
//! # Framing
//!
//! DCPP uses full envelope framing for all connections:
//! - **Profile1 (Full Envelope)**: Production framing with magic bytes, version, CRC32, and request ID
//!
//! # Example Usage
//!
//! ```rust
//! use dcpp_wire_protocol::{
//!     framing::Profile1,
//!     messages::{HelloMessage, Message},
//!     types::{Capability, MessageType},
//!     signing::KeyPair,
//! };
//!
//! // Create a HELLO message
//! let key_pair = KeyPair::generate();
//! let hello = HelloMessage::new(
//!     key_pair.peer_id(),
//!     vec![Capability::Guardian, Capability::Seeder],
//!     vec!["eth:0xBC4CA0".to_string()],
//! );
//!
//! // Serialize to CBOR
//! let message = Message::Hello(hello);
//! let payload = message.to_cbor().unwrap();
//!
//! // Frame with Profile1 (full envelope - production)
//! let framed = Profile1::encode(MessageType::Hello, &payload).unwrap();
//!
//! // Decode
//! let decoded = Profile1::decode_full(&framed).unwrap();
//! assert_eq!(decoded.message_type, MessageType::Hello);
//! ```
//!
//! # Modules
//!
//! - [`types`] - Protocol constants, message types, error codes, and enums
//! - [`error`] - Error types and result alias
//! - [`framing`] - Message framing (Profile1 full envelope)
//! - [`messages`] - All DCPP message structures
//! - [`manifest`] - Collection manifest and item structures
//! - [`sharding`] - Shard assignment algorithms
//! - [`peer`] - Peer management and ranking
//! - [`signing`] - Message signing and verification
//! - [`storage`] - Content storage backends
//! - [`dht`] - DHT discovery integration
//! - [`libp2p_host`] - libp2p host integration (test-only, requires `test-utils` feature or `#[cfg(test)]`)
//! - [`libp2p_real`] - Real libp2p implementation (requires `libp2p-host` feature)
//! - [`bittorrent`] - BitTorrent data plane integration

#![warn(missing_docs)]
#![warn(rustdoc::missing_crate_level_docs)]

pub mod bittorrent;
pub mod bittorrent_real;
pub mod cid_verify;
pub mod connection;
pub mod dht;
#[cfg(feature = "encryption")]
pub mod encryption;
pub mod error;
pub mod framing;
pub mod libp2p_real;
pub mod manifest;
pub mod manifest_verify;
pub mod messages;
pub mod peer;
pub mod platform_tests;
pub mod security_audit;
pub mod sharding;
pub mod signing;
pub mod state_machine;
pub mod storage;
pub mod types;
pub mod uci;
pub mod validation;

// Optional S3 storage backend
#[cfg(feature = "s3")]
pub mod storage_s3;

// Dynamic Content Ingestion API (Phase 3)
// Requires `ingest-api` feature for HTTP server and job processing
#[cfg(feature = "ingest-api")]
pub mod ingest;

// Prometheus Metrics (Phase 5A)
// Requires `metrics` feature for prometheus endpoint
#[cfg(feature = "metrics")]
pub mod metrics;

// Rate Limiting (Phase 5D Security Hardening)
pub mod rate_limit;

// Test-only modules for protocol and load testing.
// Production code should use libp2p_real with Profile1 framing.
#[cfg(any(test, feature = "test-utils"))]
pub mod e2e_tests;
#[cfg(any(test, feature = "test-utils"))]
pub mod libp2p_host;
#[cfg(any(test, feature = "test-utils"))]
pub mod load_tests;

// Re-export commonly used items
pub use error::{Error, Result};
pub use framing::{DecodedFrame, FrameReader, FrameWriter, FramingProfile, Profile1};
pub use manifest::{Item, Manifest, ShardManifest};
pub use messages::{
    AnnounceMessage, CollectionAnnouncement, ErrorMessage, GetManifestMessage, GetPeersMessage,
    GoodbyeMessage, HealthProbeMessage, HealthResponseMessage, HelloMessage, ManifestMessage,
    Message, PeerInfo, PeersMessage,
};
pub use peer::{PeerEntry, PeerHealth, PeerTable, ProbeHistory};
pub use sharding::{ShardAssignment, ShardBuilder, ShardCalculator};
pub use signing::{
    derive_private_collection_id, derive_private_dht_key, derive_public_dht_key,
    derive_pubsub_topic, pubkey_from_peer_id, sign_announce, verify_announce, KeyPair,
};
pub use types::{
    is_timestamp_too_new, is_timestamp_too_old, unix_timestamp_millis, unix_timestamp_secs,
    validate_timestamp, AccessMode, Capability, CollectionType, ConnectionHealth, ErrorCode,
    GoodbyeReason, ItemStatus, MediaType, MessageType, PeerLimits, Permission, RetryConfig,
    StorageType, BUSY_TRY_LATER, CLOCK_SKEW_TOLERANCE_SECONDS, MAGIC_BYTES, MAX_MESSAGE_SIZE,
    PROTOCOL_ID,
};
pub use uci::{parse_uci, UCIConfig, UCIScheme, UCI};
pub use validation::{
    filter_capabilities, is_known_capability, parse_capabilities, MessageValidator, PendingRequest,
    ValidationResult,
};

/// Curated re-exports for convenient imports.
pub mod prelude {
    pub use crate::error::{Error, Result};
    pub use crate::framing::{DecodedFrame, FrameReader, FrameWriter, FramingProfile, Profile1};
    pub use crate::manifest::{Item, Manifest, ShardManifest};
    pub use crate::messages::{
        AnnounceMessage, CollectionAnnouncement, ErrorMessage, GetManifestMessage, GetPeersMessage,
        GoodbyeMessage, HealthProbeMessage, HealthResponseMessage, HelloMessage, ManifestMessage,
        Message, PeerInfo, PeersMessage,
    };
    pub use crate::peer::{PeerEntry, PeerHealth, PeerTable, ProbeHistory};
    pub use crate::sharding::{ShardAssignment, ShardBuilder, ShardCalculator};
    pub use crate::signing::{
        derive_private_collection_id, derive_private_dht_key, derive_public_dht_key,
        derive_pubsub_topic, pubkey_from_peer_id, sign_announce, verify_announce, KeyPair,
    };
    pub use crate::state_machine::{
        convert_host_event_to_state_event, HostEventInfo, LogLevel as StateLogLevel,
        NodeStateMachine, StateAction, StateDurations, StateEvent,
    };
    pub use crate::types::{
        is_timestamp_too_new, is_timestamp_too_old, unix_timestamp_millis, unix_timestamp_secs,
        validate_timestamp, AccessMode, Capability, CollectionType, ConnectionHealth, ErrorCode,
        GoodbyeReason, ItemStatus, MediaType, MessageType, PeerLimits, Permission, RetryConfig,
        StorageType, BUSY_TRY_LATER, CLOCK_SKEW_TOLERANCE_SECONDS, MAGIC_BYTES, MAX_MESSAGE_SIZE,
        PROTOCOL_ID,
    };
    pub use crate::uci::{parse_uci, UCIConfig, UCIScheme, UCI};
    pub use crate::validation::{
        filter_capabilities, is_known_capability, parse_capabilities, MessageValidator,
        PendingRequest, ValidationResult,
    };
}

// State machine re-exports
pub use state_machine::{
    convert_host_event_to_state_event, HostEventInfo, LogLevel as StateLogLevel, NodeStateMachine,
    StateAction, StateDurations, StateEvent,
};

/// Protocol version string
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Protocol name
pub const NAME: &str = "DCPP Wire Protocol";

#[cfg(test)]
mod integration_tests {
    use super::*;

    #[test]
    fn test_full_message_roundtrip_profile1() {
        // Create an ANNOUNCE message
        let key_pair = KeyPair::generate();
        let mut announce = AnnounceMessage::new(
            key_pair.peer_id(),
            vec![messages::CollectionAnnouncement {
                id: "eth:0xBC4CA0".to_string(),
                manifest_cid: "QmTest123".to_string(),
                coverage: 0.85,
                shard_ids: Some(vec![0, 1, 2]),
            }],
        );

        // Sign the message
        sign_announce(&mut announce, &key_pair).unwrap();

        // Serialize
        let message = Message::Announce(announce.clone());
        let payload = message.to_cbor().unwrap();

        // Frame with Profile 1
        let framed = Profile1::encode(MessageType::Announce, &payload).unwrap();

        // Verify CRC is present (Profile 1 feature)
        assert!(Profile1::has_magic(&framed));

        // Decode
        let (msg_type, decoded_payload) = Profile1::decode(&framed).unwrap();
        assert_eq!(msg_type, MessageType::Announce);

        // Deserialize
        let decoded_message = Message::from_cbor(msg_type, &decoded_payload).unwrap();

        if let Message::Announce(decoded_announce) = decoded_message {
            // Verify signature
            assert!(verify_announce(&decoded_announce, &key_pair.public_key_bytes()).unwrap());
            assert_eq!(decoded_announce.collections.len(), 1);
            assert_eq!(decoded_announce.collections[0].coverage, 0.85);
        } else {
            panic!("Expected Announce message");
        }
    }

    #[test]
    fn test_streaming_frame_reader() {
        let mut reader = FrameReader::new(FramingProfile::Profile1);

        // Create multiple messages
        let msg1 = Message::Hello(HelloMessage::new(vec![1, 2, 3], vec![], vec![]));
        let msg2 = Message::Goodbye(GoodbyeMessage::shutdown());

        let payload1 = msg1.to_cbor().unwrap();
        let payload2 = msg2.to_cbor().unwrap();

        let framed1 = Profile1::encode(MessageType::Hello, &payload1).unwrap();
        let framed2 = Profile1::encode(MessageType::Goodbye, &payload2).unwrap();

        // Feed data byte by byte
        let all_data: Vec<u8> = framed1.iter().chain(framed2.iter()).copied().collect();

        for (i, byte) in all_data.iter().enumerate() {
            reader.extend(&[*byte]).unwrap();

            // Try to read frames
            if let Some((msg_type, _)) = reader.try_read_frame().unwrap() {
                if i < framed1.len() {
                    assert_eq!(msg_type, MessageType::Hello);
                } else {
                    assert_eq!(msg_type, MessageType::Goodbye);
                }
            }
        }
    }

    #[test]
    fn test_manifest_creation_and_serialization() {
        let torrent = manifest::TorrentInfo::new(
            "abc123def456",
            "magnet:?xt=urn:btih:abc123",
            manifest::TorrentInfo::recommended_piece_length(500_000_000),
        );

        let items = vec![
            Item::nft("1", "BAYC #1", "QmItem1", 1_000_000, "image/png"),
            Item::nft("2", "BAYC #2", "QmItem2", 1_500_000, "image/png"),
            Item::nft("3", "BAYC #3", "QmItem3", 2_000_000, "image/png"),
        ];

        let manifest = Manifest::new_public(
            "eth:0xBC4CA0EdBa4FdB7e6944C6Ef82a61dD0f41B09",
            "Bored Ape Yacht Club",
            CollectionType::NftCollection,
            torrent,
        )
        .with_description("A collection of 10,000 unique Bored Ape NFTs")
        .with_source(manifest::SourceInfo::blockchain(
            "eth",
            "0xBC4CA0EdBa4FdB7e6944C6Ef82a61dD0f41B09",
        ))
        .with_items(items);

        // Serialize and deserialize
        let cbor = manifest.to_cbor().unwrap();
        let decoded = Manifest::from_cbor(&cbor).unwrap();

        assert_eq!(manifest.collection_id, decoded.collection_id);
        assert_eq!(manifest.name, decoded.name);
        assert_eq!(manifest.total_items, decoded.total_items);
        assert_eq!(manifest.total_size_bytes, decoded.total_size_bytes);
    }

    #[test]
    fn test_shard_assignment_for_nft_collection() {
        let calc = ShardCalculator::new("eth:0xBC4CA0", 10);

        // Simulate a node that owns tokens 2500, 5001, 7777
        let node_id = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let owned_tokens = vec!["2500".to_string(), "5001".to_string(), "7777".to_string()];

        let assignment = calc.assign_shards(&node_id, &owned_tokens, Some(1000));

        // Should be assigned shards 2, 5, 7 (based on token_id / 1000)
        assert!(assignment.required_shards.contains(&2));
        assert!(assignment.required_shards.contains(&5));
        assert!(assignment.required_shards.contains(&7));
        assert_eq!(assignment.required_shards.len(), 3);
    }

    #[test]
    fn test_peer_ranking() {
        let mut table = PeerTable::new("eth:0xBC4CA0");

        // Add peers with different characteristics
        table.upsert(vec![1], vec!["/ip4/1.1.1.1/tcp/4001".to_string()], 1.0);
        table.upsert(vec![2], vec!["/ip4/2.2.2.2/tcp/4001".to_string()], 0.5);
        table.upsert(vec![3], vec!["/ip4/3.3.3.3/tcp/4001".to_string()], 0.8);

        // Peer 1: fast, full coverage
        for _ in 0..5 {
            table.record_probe_success(&[1], 50);
        }

        // Peer 2: slow, partial coverage
        for _ in 0..5 {
            table.record_probe_success(&[2], 3000);
        }

        // Peer 3: medium speed, good coverage
        for _ in 0..5 {
            table.record_probe_success(&[3], 200);
        }

        let top = table.get_top_peers(3);
        assert_eq!(top.len(), 3);

        // Peer 1 should be ranked highest (fast + full coverage)
        assert_eq!(top[0].node_id, vec![1]);
    }

    #[test]
    fn test_private_collection_flow() {
        let admin_kp = KeyPair::generate();
        let member_kp = KeyPair::generate();

        // Admin creates private collection
        let collection_key = b"super-secret-key-for-family-photos";
        let collection_id = derive_private_collection_id(collection_key);

        assert!(collection_id.starts_with("private:"));

        // Create DHT key for discovery (only members can compute this)
        let dht_key = derive_private_dht_key(collection_key);
        assert_eq!(dht_key.len(), 32);

        // Create invite message
        let invite = messages::InviteMessage::new(
            &collection_id,
            vec![1, 2, 3, 4], // invite token
            admin_kp.peer_id(),
            Permission::Member,
            86400, // 24 hour expiry
        );

        assert!(!invite.is_expired());

        // Member joins
        let _join =
            messages::JoinMessage::new(&collection_id, vec![1, 2, 3, 4], member_kp.peer_id());

        // Admin acknowledges
        let join_ack = messages::JoinAckMessage::new(
            &collection_id,
            member_kp.peer_id(),
            collection_key.to_vec(), // Would be encrypted in real implementation
            Permission::Member,
        );

        assert_eq!(join_ack.permissions, Permission::Member);
    }

    #[test]
    fn test_health_probe_roundtrip() {
        let collection_id = "eth:0xBC4CA0";
        let challenges = vec![
            messages::Challenge::new("QmItem1", 0, 256),
            messages::Challenge::new("QmItem2", 1024, 512),
        ];

        let probe = HealthProbeMessage::new(collection_id, challenges);
        assert_eq!(probe.challenges.len(), 2);
        assert_eq!(probe.nonce.len(), 16);

        // Simulate response
        let responses = vec![
            messages::ChallengeResponse::success("QmItem1", vec![0u8; 256]),
            messages::ChallengeResponse::error("QmItem2", "Content not available"),
        ];

        let response = HealthResponseMessage::new(probe.nonce.clone(), responses);
        assert_eq!(response.nonce, probe.nonce);
        assert_eq!(response.responses.len(), 2);
        assert!(response.responses[0].data.is_some());
        assert!(response.responses[1].error.is_some());
    }

    #[test]
    fn test_error_message_creation() {
        let err = ErrorMessage::new(
            ErrorCode::UnknownCollection,
            "Collection eth:0xINVALID not found",
            MessageType::GetManifest,
        );

        assert_eq!(err.code, 1);
        assert_eq!(err.error_code(), Some(ErrorCode::UnknownCollection));
        assert_eq!(err.request_message_type(), Some(MessageType::GetManifest));
    }
}
