//! DCPP Wire Protocol Message Types
//!
//! This module defines all message structures as specified in Section 6 of the
//! DCPP/1.0 Wire Protocol specification.

use crate::error::{Error, Result};
use crate::manifest::Manifest;
use crate::types::{
    unix_timestamp_secs, Capability, ErrorCode, GoodbyeReason, KeyRotationReason, MemberStatus,
    MessageType, Permission,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Type alias for node/peer ID (libp2p Peer ID as bytes)
pub type NodeId = Vec<u8>;

/// Serde helper for Option<Vec<u8>> to serialize as CBOR bytes (not array)
mod option_bytes {
    use super::*;

    pub fn serialize<S>(
        data: &Option<Vec<u8>>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match data {
            Some(bytes) => serde_bytes::serialize(bytes, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<serde_bytes::ByteBuf>::deserialize(deserializer)
            .map(|opt| opt.map(|bb| bb.into_vec()))
    }
}

/// Type alias for signature bytes
pub type Signature = Vec<u8>;

// =============================================================================
// Core Messages (Section 6.1.1)
// =============================================================================

/// HELLO message (0x0001) - Section 6.2
///
/// Sent immediately after libp2p stream is established. Both peers send HELLO.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelloMessage {
    /// Protocol version (e.g., "1.0.0") - REQUIRED per RFC Section 6.2
    pub version: String,
    /// libp2p Peer ID (MUST match stream peer ID)
    #[serde(with = "serde_bytes")]
    pub node_id: NodeId,
    /// Supported capabilities
    pub capabilities: Vec<Capability>,
    /// Collection IDs this node is interested in
    pub collections: Vec<String>,
    /// Unix timestamp (seconds)
    pub timestamp: u64,
    /// Implementation identifier (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

/// Default protocol version
pub const PROTOCOL_VERSION: &str = "1.0.0";

impl HelloMessage {
    /// Create a new HELLO message
    pub fn new(node_id: NodeId, capabilities: Vec<Capability>, collections: Vec<String>) -> Self {
        Self {
            version: PROTOCOL_VERSION.to_string(),
            node_id,
            capabilities,
            collections,
            timestamp: unix_timestamp_secs(),
            user_agent: None,
        }
    }

    /// Set the user agent
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Check if node has a specific capability
    pub fn has_capability(&self, cap: &Capability) -> bool {
        self.capabilities.contains(cap)
    }
}

/// Collection announcement entry for ANNOUNCE message
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CollectionAnnouncement {
    /// Collection ID (e.g., "eth:0xBC4CA0...")
    pub id: String,
    /// CID of current manifest
    pub manifest_cid: String,
    /// Fraction of collection stored (0.0-1.0)
    pub coverage: f32,
    /// Which shards this node holds (if sharded)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shard_ids: Option<Vec<u32>>,
}

/// ANNOUNCE message (0x0002) - Section 6.3
///
/// Broadcast to pub/sub topic to announce guardianship.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnnounceMessage {
    /// libp2p Peer ID
    #[serde(with = "serde_bytes")]
    pub node_id: NodeId,
    /// Monotonically increasing sequence number per node
    pub announce_seq: u64,
    /// Collections being announced
    pub collections: Vec<CollectionAnnouncement>,
    /// Unix timestamp (seconds)
    pub timestamp: u64,
    /// Unix timestamp when this ANNOUNCE expires
    pub expires_at: u64,
    /// Signature (Ed25519, signed by node's libp2p key)
    /// Note: This is excluded during signing (canonical CBOR)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "option_bytes"
    )]
    pub signature: Option<Signature>,
}

impl AnnounceMessage {
    /// Create a new ANNOUNCE message
    pub fn new(node_id: NodeId, collections: Vec<CollectionAnnouncement>) -> Self {
        let now = unix_timestamp_secs();

        Self {
            node_id,
            announce_seq: now, // Use timestamp as initial sequence number
            collections,
            timestamp: now,
            expires_at: now + 3600, // Default: 1 hour expiry
            signature: None,
        }
    }

    /// Set the sequence number
    pub fn with_seq(mut self, seq: u64) -> Self {
        self.announce_seq = seq;
        self
    }

    /// Set custom expiry duration (in seconds from now)
    pub fn with_expiry_duration(mut self, duration_secs: u64) -> Self {
        self.expires_at = self.timestamp + duration_secs;
        self
    }

    /// Check if the announcement has expired
    pub fn is_expired(&self) -> bool {
        let now = unix_timestamp_secs();
        now >= self.expires_at
    }

    /// Check if timestamp is within acceptable clock skew (±5 minutes)
    pub fn has_acceptable_clock_skew(&self) -> bool {
        let now = unix_timestamp_secs();
        let skew = now.abs_diff(self.timestamp);
        skew <= 300 // 5 minutes
    }
}

/// GET_MANIFEST message (0x0003) - Section 6.4
///
/// Request a collection's manifest from a peer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetManifestMessage {
    /// Collection ID
    pub collection_id: String,
    /// Specific version, or None for latest
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// If set, return diff since this version
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since_version: Option<u32>,
}

impl GetManifestMessage {
    /// Create a request for the latest manifest
    pub fn latest(collection_id: impl Into<String>) -> Self {
        Self {
            collection_id: collection_id.into(),
            version: None,
            since_version: None,
        }
    }

    /// Create a request for a specific version
    pub fn version(collection_id: impl Into<String>, version: u32) -> Self {
        Self {
            collection_id: collection_id.into(),
            version: Some(version),
            since_version: None,
        }
    }

    /// Create a request for changes since a version
    pub fn since(collection_id: impl Into<String>, since_version: u32) -> Self {
        Self {
            collection_id: collection_id.into(),
            version: None,
            since_version: Some(since_version),
        }
    }
}

/// MANIFEST message (0x0004) - Section 6.5
///
/// Response containing collection manifest.
/// Per RFC Section 6.5, the manifest field is a nested Manifest object, NOT raw bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManifestMessage {
    /// Collection ID
    pub collection_id: String,
    /// Full manifest object (nested, per RFC Section 6.5)
    pub manifest: Manifest,
    /// Optional: curator signature
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

impl ManifestMessage {
    /// Create a new MANIFEST response
    pub fn new(collection_id: impl Into<String>, manifest: Manifest) -> Self {
        Self {
            collection_id: collection_id.into(),
            manifest,
            signature: None,
        }
    }

    /// Add curator signature
    pub fn with_signature(mut self, signature: Signature) -> Self {
        self.signature = Some(signature);
        self
    }
}

/// GET_PEERS message (0x0005) - Section 6.6
///
/// Request peers who guard a specific collection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetPeersMessage {
    /// Collection ID
    pub collection_id: String,
    /// Specific shard, or None for any
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shard_id: Option<u32>,
    /// Maximum peers to return (default: 20)
    #[serde(default = "default_max_peers")]
    pub max_peers: u32,
}

fn default_max_peers() -> u32 {
    20
}

impl GetPeersMessage {
    /// Create a request for any peers
    pub fn new(collection_id: impl Into<String>) -> Self {
        Self {
            collection_id: collection_id.into(),
            shard_id: None,
            max_peers: 20,
        }
    }

    /// Create a request for specific shard peers
    pub fn for_shard(collection_id: impl Into<String>, shard_id: u32) -> Self {
        Self {
            collection_id: collection_id.into(),
            shard_id: Some(shard_id),
            max_peers: 20,
        }
    }

    /// Set maximum peers to return
    pub fn with_max_peers(mut self, max: u32) -> Self {
        self.max_peers = max;
        self
    }
}

/// Peer information in PEERS response
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerInfo {
    /// libp2p Peer ID
    pub node_id: NodeId,
    /// libp2p multiaddresses
    pub multiaddrs: Vec<String>,
    /// Fraction of collection stored (0.0-1.0)
    pub coverage: f32,
    /// Unix timestamp of last seen
    pub last_seen: u64,
    /// Response quality based on probe times (0.0-1.0)
    pub response_quality: f32,
}

impl PeerInfo {
    /// Create new peer info
    pub fn new(node_id: NodeId, multiaddrs: Vec<String>, coverage: f32) -> Self {
        Self {
            node_id,
            multiaddrs,
            coverage,
            last_seen: unix_timestamp_secs(),
            response_quality: 0.5, // Default: unknown
        }
    }

    /// Set response quality
    pub fn with_response_quality(mut self, quality: f32) -> Self {
        self.response_quality = quality.clamp(0.0, 1.0);
        self
    }
}

/// PEERS message (0x0006) - Section 6.7
///
/// Response with peer information.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeersMessage {
    /// Collection ID
    pub collection_id: String,
    /// List of peers
    pub peers: Vec<PeerInfo>,
}

impl PeersMessage {
    /// Create a new PEERS response
    pub fn new(collection_id: impl Into<String>, peers: Vec<PeerInfo>) -> Self {
        Self {
            collection_id: collection_id.into(),
            peers,
        }
    }

    /// Create an empty PEERS response
    pub fn empty(collection_id: impl Into<String>) -> Self {
        Self {
            collection_id: collection_id.into(),
            peers: Vec::new(),
        }
    }
}

/// Health probe challenge
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Challenge {
    /// CID to verify
    pub cid: String,
    /// Byte offset into content
    pub offset: u64,
    /// Number of bytes to return (max 1024)
    pub length: u32,
}

impl Challenge {
    /// Create a new challenge without validation (for simple cases)
    pub fn new(cid: impl Into<String>, offset: u64, length: u32) -> Self {
        Self {
            cid: cid.into(),
            offset,
            length: length.min(1024), // Enforce max
        }
    }

    /// Create a new challenge with validation against item size
    ///
    /// Returns an error if the requested byte range exceeds the item's size.
    /// Length is clamped to MAX_CHALLENGE_LENGTH (1024) before validation.
    pub fn new_validated(
        cid: impl Into<String>,
        offset: u64,
        length: u32,
        item_size: u64,
    ) -> crate::Result<Self> {
        // Clamp length BEFORE validation to avoid rejecting valid requests
        let clamped_length = length.min(crate::types::MAX_CHALLENGE_LENGTH);

        if offset + clamped_length as u64 > item_size {
            return Err(crate::Error::InvalidOffset {
                offset,
                length: clamped_length,
                item_size,
            });
        }

        Ok(Self {
            cid: cid.into(),
            offset,
            length: clamped_length,
        })
    }
}

/// HEALTH_PROBE message (0x0007) - Section 6.8
///
/// Request to verify node has specific content.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthProbeMessage {
    /// Collection ID
    pub collection_id: String,
    /// List of challenges
    pub challenges: Vec<Challenge>,
    /// Random nonce to prevent replay
    pub nonce: Vec<u8>,
}

impl HealthProbeMessage {
    /// Create a new health probe
    pub fn new(collection_id: impl Into<String>, challenges: Vec<Challenge>) -> Self {
        use rand::Rng;
        let mut nonce = vec![0u8; 16];
        rand::thread_rng().fill(&mut nonce[..]);

        Self {
            collection_id: collection_id.into(),
            challenges,
            nonce,
        }
    }

    /// Create with a specific nonce (for testing)
    pub fn with_nonce(
        collection_id: impl Into<String>,
        challenges: Vec<Challenge>,
        nonce: Vec<u8>,
    ) -> Self {
        Self {
            collection_id: collection_id.into(),
            challenges,
            nonce,
        }
    }
}

/// Challenge response in HEALTH_RESPONSE
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChallengeResponse {
    /// CID that was challenged
    pub cid: String,
    /// Requested bytes, or None if not available
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Vec<u8>>,
    /// Error message if data unavailable
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ChallengeResponse {
    /// Create a successful response
    pub fn success(cid: impl Into<String>, data: Vec<u8>) -> Self {
        Self {
            cid: cid.into(),
            data: Some(data),
            error: None,
        }
    }

    /// Create an error response
    pub fn error(cid: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            cid: cid.into(),
            data: None,
            error: Some(error.into()),
        }
    }
}

/// HEALTH_RESPONSE message (0x0008) - Section 6.9
///
/// Response to health probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthResponseMessage {
    /// Echo back nonce
    pub nonce: Vec<u8>,
    /// Challenge responses
    pub responses: Vec<ChallengeResponse>,
}

impl HealthResponseMessage {
    /// Create a new health response
    pub fn new(nonce: Vec<u8>, responses: Vec<ChallengeResponse>) -> Self {
        Self { nonce, responses }
    }
}

/// GOODBYE message (0x0009) - Section 6.10
///
/// Graceful disconnect notification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoodbyeMessage {
    /// Reason for disconnect
    pub reason: GoodbyeReason,
    /// Collections being abandoned (if leaving)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collections: Option<Vec<String>>,
}

impl GoodbyeMessage {
    /// Create a shutdown goodbye
    pub fn shutdown() -> Self {
        Self {
            reason: GoodbyeReason::Shutdown,
            collections: None,
        }
    }

    /// Create a maintenance goodbye
    pub fn maintenance() -> Self {
        Self {
            reason: GoodbyeReason::Maintenance,
            collections: None,
        }
    }

    /// Create a leaving collection goodbye
    pub fn leaving(collections: Vec<String>) -> Self {
        Self {
            reason: GoodbyeReason::LeavingCollection,
            collections: Some(collections),
        }
    }
}

/// ERROR message (0x00FF) - Section 6.11
///
/// Error response to any request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorMessage {
    /// Error code
    pub code: u32,
    /// Human-readable message
    pub message: String,
    /// Type of request that caused error
    pub request_type: u16,
}

impl ErrorMessage {
    /// Create a new error message
    pub fn new(code: ErrorCode, message: impl Into<String>, request_type: MessageType) -> Self {
        Self {
            code: code.to_u32(),
            message: message.into(),
            request_type: request_type.to_u16(),
        }
    }

    /// Create from error code
    pub fn from_code(code: ErrorCode, request_type: MessageType) -> Self {
        Self {
            code: code.to_u32(),
            message: code.to_string(),
            request_type: request_type.to_u16(),
        }
    }

    /// Get the error code
    pub fn error_code(&self) -> Option<ErrorCode> {
        ErrorCode::from_u32(self.code)
    }

    /// Get the request type
    pub fn request_message_type(&self) -> Option<MessageType> {
        MessageType::from_u16(self.request_type)
    }
}

// =============================================================================
// Membership Messages (Section 6.1.2) - Private Collections
// =============================================================================

/// INVITE message (0x0010) - Section 6.12
///
/// Create and send an invitation token to a potential member.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InviteMessage {
    /// Collection ID
    pub collection_id: String,
    /// Signed invitation token
    #[serde(with = "serde_bytes")]
    pub invite_token: Vec<u8>,
    /// Unix timestamp when invite expires
    pub expires_at: u64,
    /// Peer ID of admin creating invite
    #[serde(with = "serde_bytes")]
    pub inviter_id: NodeId,
    /// Permission level granted
    pub permissions: Permission,
}

impl InviteMessage {
    /// Create a new invite message
    pub fn new(
        collection_id: impl Into<String>,
        invite_token: Vec<u8>,
        inviter_id: NodeId,
        permissions: Permission,
        expires_in_secs: u64,
    ) -> Self {
        let now = unix_timestamp_secs();

        Self {
            collection_id: collection_id.into(),
            invite_token,
            expires_at: now + expires_in_secs,
            inviter_id,
            permissions,
        }
    }

    /// Check if the invite has expired
    pub fn is_expired(&self) -> bool {
        let now = unix_timestamp_secs();
        now >= self.expires_at
    }
}

/// Invitation token structure (CBOR encoded within invite_token field)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InviteToken {
    /// Collection ID
    pub collection_id: String,
    /// Unix timestamp when created
    pub created_at: u64,
    /// Unix timestamp when expires
    pub expires_at: u64,
    /// Permission level
    pub permissions: Permission,
    /// Signature (signed by Collection Key)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

/// JOIN message (0x0011) - Section 6.13
///
/// Request to join a private collection using an invitation token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JoinMessage {
    /// Collection ID
    pub collection_id: String,
    /// The invitation token
    #[serde(with = "serde_bytes")]
    pub invite_token: Vec<u8>,
    /// Requesting node's Peer ID
    #[serde(with = "serde_bytes")]
    pub node_id: NodeId,
    /// Unix timestamp
    pub timestamp: u64,
}

impl JoinMessage {
    /// Create a new join request
    pub fn new(collection_id: impl Into<String>, invite_token: Vec<u8>, node_id: NodeId) -> Self {
        Self {
            collection_id: collection_id.into(),
            invite_token,
            node_id,
            timestamp: unix_timestamp_secs(),
        }
    }
}

/// JOIN_ACK message (0x0012) - Section 6.14
///
/// Acknowledge successful join and provide Collection Key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JoinAckMessage {
    /// Collection ID
    pub collection_id: String,
    /// Joined node's Peer ID
    #[serde(with = "serde_bytes")]
    pub node_id: NodeId,
    /// Encrypted Collection Key (encrypted to joining node's public key)
    #[serde(with = "serde_bytes")]
    pub collection_key: Vec<u8>,
    /// Unix timestamp when membership started
    pub member_since: u64,
    /// Permission level granted
    pub permissions: Permission,
}

impl JoinAckMessage {
    /// Create a new join acknowledgment
    pub fn new(
        collection_id: impl Into<String>,
        node_id: NodeId,
        collection_key: Vec<u8>,
        permissions: Permission,
    ) -> Self {
        Self {
            collection_id: collection_id.into(),
            node_id,
            collection_key,
            member_since: unix_timestamp_secs(),
            permissions,
        }
    }
}

/// LEAVE message (0x0013) - Section 6.15
///
/// Voluntarily leave a private collection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeaveMessage {
    /// Collection ID
    pub collection_id: String,
    /// Node's Peer ID
    #[serde(with = "serde_bytes")]
    pub node_id: NodeId,
    /// Optional reason
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl LeaveMessage {
    /// Create a new leave message
    pub fn new(collection_id: impl Into<String>, node_id: NodeId) -> Self {
        Self {
            collection_id: collection_id.into(),
            node_id,
            reason: None,
        }
    }

    /// Add a reason
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

/// REVOKE message (0x0014) - Section 6.16
///
/// Admin revokes a member's access. Broadcast to all members.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RevokeMessage {
    /// Collection ID
    pub collection_id: String,
    /// Peer ID being revoked
    #[serde(with = "serde_bytes")]
    pub revoked_node_id: NodeId,
    /// Admin performing revocation
    #[serde(with = "serde_bytes")]
    pub admin_id: NodeId,
    /// Optional reason
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Unix timestamp
    pub timestamp: u64,
    /// Signature (signed by admin)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "option_bytes"
    )]
    pub signature: Option<Signature>,
}

impl RevokeMessage {
    /// Create a new revoke message
    pub fn new(
        collection_id: impl Into<String>,
        revoked_node_id: NodeId,
        admin_id: NodeId,
    ) -> Self {
        Self {
            collection_id: collection_id.into(),
            revoked_node_id,
            admin_id,
            reason: None,
            timestamp: unix_timestamp_secs(),
            signature: None,
        }
    }

    /// Add a reason
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

/// GET_MEMBERS message (0x0015) - Section 6.17
///
/// Request member list. Only admins may request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetMembersMessage {
    /// Collection ID
    pub collection_id: String,
    /// Requesting node's Peer ID
    #[serde(with = "serde_bytes")]
    pub requester_id: NodeId,
}

impl GetMembersMessage {
    /// Create a new get members request
    pub fn new(collection_id: impl Into<String>, requester_id: NodeId) -> Self {
        Self {
            collection_id: collection_id.into(),
            requester_id,
        }
    }
}

/// Member information in MEMBERS response
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemberInfo {
    /// Node's Peer ID
    #[serde(with = "serde_bytes")]
    pub node_id: NodeId,
    /// Permission level
    pub permissions: Permission,
    /// Unix timestamp when joined
    pub joined_at: u64,
    /// Unix timestamp of last seen
    pub last_seen: u64,
    /// Member status
    pub status: MemberStatus,
}

impl MemberInfo {
    /// Create new member info
    pub fn new(node_id: NodeId, permissions: Permission, joined_at: u64) -> Self {
        Self {
            node_id,
            permissions,
            joined_at,
            last_seen: unix_timestamp_secs(),
            status: MemberStatus::Active,
        }
    }
}

/// MEMBERS message (0x0016) - Section 6.18
///
/// Response with member list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MembersMessage {
    /// Collection ID
    pub collection_id: String,
    /// List of members
    pub members: Vec<MemberInfo>,
    /// Total member count
    pub total_count: u32,
}

impl MembersMessage {
    /// Create a new members response
    pub fn new(collection_id: impl Into<String>, members: Vec<MemberInfo>) -> Self {
        let total = members.len() as u32;
        Self {
            collection_id: collection_id.into(),
            members,
            total_count: total,
        }
    }
}

/// KEY_ROTATE message structure - RFC Section 13.7.2 describes key rotation
/// but does NOT define a message type code for this. This struct is provided
/// for future use when the RFC specifies a code (likely 0x0017).
///
/// NOTE: Not currently part of the Message enum - awaiting RFC standardization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyRotateMessage {
    /// Old collection ID
    pub collection_id: String,
    /// New collection ID (derived from new key)
    pub new_collection_id: String,
    /// New Collection Key (encrypted to recipient's public key)
    pub new_key: Vec<u8>,
    /// Reason for rotation
    pub reason: KeyRotationReason,
    /// Admin signature
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_signature: Option<Signature>,
}

impl KeyRotateMessage {
    /// Create a new key rotate message
    pub fn new(
        collection_id: impl Into<String>,
        new_collection_id: impl Into<String>,
        new_key: Vec<u8>,
        reason: KeyRotationReason,
    ) -> Self {
        Self {
            collection_id: collection_id.into(),
            new_collection_id: new_collection_id.into(),
            new_key,
            reason,
            admin_signature: None,
        }
    }
}

// =============================================================================
// Message Enum (for unified handling)
// =============================================================================

/// Unified message enum for all DCPP message types
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum Message {
    /// Initial handshake (0x0001)
    Hello(HelloMessage),
    /// Collection availability broadcast (0x0002)
    Announce(AnnounceMessage),
    /// Request manifest (0x0003)
    GetManifest(GetManifestMessage),
    /// Manifest response (0x0004)
    Manifest(ManifestMessage),
    /// Request peer list (0x0005)
    GetPeers(GetPeersMessage),
    /// Peer list response (0x0006)
    Peers(PeersMessage),
    /// Content verification challenge (0x0007)
    HealthProbe(HealthProbeMessage),
    /// Content verification response (0x0008)
    HealthResponse(HealthResponseMessage),
    /// Connection termination (0x0009)
    Goodbye(GoodbyeMessage),
    /// Error response (0x00FF)
    Error(ErrorMessage),
    /// Membership invitation (0x0010)
    Invite(InviteMessage),
    /// Join request (0x0011)
    Join(JoinMessage),
    /// Join acknowledgment (0x0012)
    JoinAck(JoinAckMessage),
    /// Leave notification (0x0013)
    Leave(LeaveMessage),
    /// Membership revocation (0x0014)
    Revoke(RevokeMessage),
    /// Request member list (0x0015)
    GetMembers(GetMembersMessage),
    /// Member list response (0x0016)
    Members(MembersMessage),
    /// Key rotation notification (0x0017)
    KeyRotate(KeyRotateMessage),
}

impl Message {
    /// Get the message type code
    pub fn message_type(&self) -> MessageType {
        match self {
            Message::Hello(_) => MessageType::Hello,
            Message::Announce(_) => MessageType::Announce,
            Message::GetManifest(_) => MessageType::GetManifest,
            Message::Manifest(_) => MessageType::Manifest,
            Message::GetPeers(_) => MessageType::GetPeers,
            Message::Peers(_) => MessageType::Peers,
            Message::HealthProbe(_) => MessageType::HealthProbe,
            Message::HealthResponse(_) => MessageType::HealthResponse,
            Message::Goodbye(_) => MessageType::Goodbye,
            Message::Error(_) => MessageType::Error,
            Message::Invite(_) => MessageType::Invite,
            Message::Join(_) => MessageType::Join,
            Message::JoinAck(_) => MessageType::JoinAck,
            Message::Leave(_) => MessageType::Leave,
            Message::Revoke(_) => MessageType::Revoke,
            Message::GetMembers(_) => MessageType::GetMembers,
            Message::Members(_) => MessageType::Members,
            Message::KeyRotate(_) => MessageType::KeyRotate,
        }
    }

    /// Serialize the message to CBOR
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        match self {
            Message::Hello(m) => ciborium::into_writer(m, &mut buf),
            Message::Announce(m) => ciborium::into_writer(m, &mut buf),
            Message::GetManifest(m) => ciborium::into_writer(m, &mut buf),
            Message::Manifest(m) => ciborium::into_writer(m, &mut buf),
            Message::GetPeers(m) => ciborium::into_writer(m, &mut buf),
            Message::Peers(m) => ciborium::into_writer(m, &mut buf),
            Message::HealthProbe(m) => ciborium::into_writer(m, &mut buf),
            Message::HealthResponse(m) => ciborium::into_writer(m, &mut buf),
            Message::Goodbye(m) => ciborium::into_writer(m, &mut buf),
            Message::Error(m) => ciborium::into_writer(m, &mut buf),
            Message::Invite(m) => ciborium::into_writer(m, &mut buf),
            Message::Join(m) => ciborium::into_writer(m, &mut buf),
            Message::JoinAck(m) => ciborium::into_writer(m, &mut buf),
            Message::Leave(m) => ciborium::into_writer(m, &mut buf),
            Message::Revoke(m) => ciborium::into_writer(m, &mut buf),
            Message::GetMembers(m) => ciborium::into_writer(m, &mut buf),
            Message::Members(m) => ciborium::into_writer(m, &mut buf),
            Message::KeyRotate(m) => ciborium::into_writer(m, &mut buf),
        }
        .map_err(|e| Error::CborSerialize(e.to_string()))?;
        Ok(buf)
    }

    /// Deserialize from CBOR given the message type
    ///
    /// On decode errors, logs debug information including message type and payload
    /// hex dump to help identify non-conforming senders.
    pub fn from_cbor(message_type: MessageType, data: &[u8]) -> Result<Self> {
        match message_type {
            MessageType::Hello => {
                let m: HelloMessage = ciborium::from_reader(data).map_err(|e| {
                    // Log debug info for HELLO decode failures to identify non-conforming senders
                    // This helps diagnose "missing field version" errors (RFC Section 6.2 violation)
                    let payload_preview = if data.len() > 256 {
                        format!(
                            "{}... ({} bytes total)",
                            hex::encode(&data[..256]),
                            data.len()
                        )
                    } else {
                        hex::encode(data)
                    };
                    log::warn!(
                        "HELLO decode failed: {}. Message type: {:?}, Payload (hex): {}",
                        e,
                        message_type,
                        payload_preview
                    );
                    Error::CborDeserialize(e.to_string())
                })?;
                Ok(Message::Hello(m))
            }
            MessageType::Announce => {
                let m: AnnounceMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::Announce(m))
            }
            MessageType::GetManifest => {
                let m: GetManifestMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::GetManifest(m))
            }
            MessageType::Manifest => {
                let m: ManifestMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::Manifest(m))
            }
            MessageType::GetPeers => {
                let m: GetPeersMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::GetPeers(m))
            }
            MessageType::Peers => {
                let m: PeersMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::Peers(m))
            }
            MessageType::HealthProbe => {
                let m: HealthProbeMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::HealthProbe(m))
            }
            MessageType::HealthResponse => {
                let m: HealthResponseMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::HealthResponse(m))
            }
            MessageType::Goodbye => {
                let m: GoodbyeMessage = ciborium::from_reader(data)
                    .map_err(|e| {
                        // Log debug info for GOODBYE decode failures to identify invalid reasons
                        // RFC Section 6.10 only allows: shutdown, maintenance, leaving_collection
                        let payload_preview = if data.len() > 256 {
                            format!("{}... ({} bytes total)", hex::encode(&data[..256]), data.len())
                        } else {
                            hex::encode(data)
                        };
                        log::warn!(
                            "GOODBYE decode failed: {}. Payload (hex): {}. Valid reasons: shutdown, maintenance, leaving_collection",
                            e, payload_preview
                        );
                        Error::CborDeserialize(e.to_string())
                    })?;
                // Check for unknown reason after successful decode (forward compatibility)
                // #[serde(other)] silently maps unknown variants to Unknown without error,
                // so we must explicitly check and warn here per RFC Section 6.10
                if m.reason.is_unknown() {
                    log::warn!(
                        "GOODBYE received with unknown reason (forward compatibility). \
                         Valid reasons: shutdown, maintenance, leaving_collection. \
                         Treating as shutdown for behavior."
                    );
                }
                Ok(Message::Goodbye(m))
            }
            MessageType::Error => {
                let m: ErrorMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::Error(m))
            }
            MessageType::Invite => {
                let m: InviteMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::Invite(m))
            }
            MessageType::Join => {
                let m: JoinMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::Join(m))
            }
            MessageType::JoinAck => {
                let m: JoinAckMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::JoinAck(m))
            }
            MessageType::Leave => {
                let m: LeaveMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::Leave(m))
            }
            MessageType::Revoke => {
                let m: RevokeMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::Revoke(m))
            }
            MessageType::GetMembers => {
                let m: GetMembersMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::GetMembers(m))
            }
            MessageType::Members => {
                let m: MembersMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::Members(m))
            }
            MessageType::KeyRotate => {
                let m: KeyRotateMessage = ciborium::from_reader(data)
                    .map_err(|e| Error::CborDeserialize(e.to_string()))?;
                Ok(Message::KeyRotate(m))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hello_message_creation() {
        let node_id = vec![1, 2, 3, 4];
        let caps = vec![Capability::Guardian, Capability::Seeder];
        let collections = vec!["eth:0xBC4CA0".to_string()];

        let msg = HelloMessage::new(node_id.clone(), caps.clone(), collections.clone())
            .with_user_agent("dcpp-rs/0.1.0");

        assert_eq!(msg.node_id, node_id);
        assert_eq!(msg.capabilities, caps);
        assert_eq!(msg.collections, collections);
        assert_eq!(msg.user_agent, Some("dcpp-rs/0.1.0".to_string()));
        assert!(msg.timestamp > 0);
    }

    #[test]
    fn test_hello_message_has_capability() {
        let msg = HelloMessage::new(
            vec![1, 2, 3],
            vec![Capability::Guardian, Capability::Private],
            vec![],
        );

        assert!(msg.has_capability(&Capability::Guardian));
        assert!(msg.has_capability(&Capability::Private));
        assert!(!msg.has_capability(&Capability::Seeder));
    }

    #[test]
    fn test_announce_message_creation() {
        let node_id = vec![1, 2, 3, 4];
        let collections = vec![CollectionAnnouncement {
            id: "eth:0xBC4CA0".to_string(),
            manifest_cid: "Qm...".to_string(),
            coverage: 1.0,
            shard_ids: None,
        }];

        let msg = AnnounceMessage::new(node_id.clone(), collections.clone());

        assert_eq!(msg.node_id, node_id);
        assert_eq!(msg.collections, collections);
        assert!(msg.timestamp > 0);
        assert!(msg.expires_at > msg.timestamp);
    }

    #[test]
    fn test_announce_expiry() {
        let msg = AnnounceMessage::new(vec![1, 2, 3], vec![]).with_expiry_duration(0);
        assert!(msg.is_expired());

        let msg = AnnounceMessage::new(vec![1, 2, 3], vec![]).with_expiry_duration(3600);
        assert!(!msg.is_expired());
    }

    #[test]
    fn test_get_manifest_message_variants() {
        let msg = GetManifestMessage::latest("eth:0xBC4CA0");
        assert_eq!(msg.collection_id, "eth:0xBC4CA0");
        assert!(msg.version.is_none());
        assert!(msg.since_version.is_none());

        let msg = GetManifestMessage::version("eth:0xBC4CA0", 5);
        assert_eq!(msg.version, Some(5));

        let msg = GetManifestMessage::since("eth:0xBC4CA0", 3);
        assert_eq!(msg.since_version, Some(3));
    }

    #[test]
    fn test_get_peers_message() {
        let msg = GetPeersMessage::new("eth:0xBC4CA0").with_max_peers(50);
        assert_eq!(msg.collection_id, "eth:0xBC4CA0");
        assert!(msg.shard_id.is_none());
        assert_eq!(msg.max_peers, 50);

        let msg = GetPeersMessage::for_shard("eth:0xBC4CA0", 3);
        assert_eq!(msg.shard_id, Some(3));
    }

    #[test]
    fn test_peer_info() {
        let peer = PeerInfo::new(
            vec![1, 2, 3],
            vec!["/ip4/127.0.0.1/tcp/4001".to_string()],
            0.85,
        )
        .with_response_quality(0.9);

        assert_eq!(peer.coverage, 0.85);
        assert_eq!(peer.response_quality, 0.9);
    }

    #[test]
    fn test_challenge_max_length() {
        let challenge = Challenge::new("Qm...", 0, 2048);
        assert_eq!(challenge.length, 1024); // Should be clamped
    }

    #[test]
    fn test_health_probe_message() {
        let challenges = vec![
            Challenge::new("Qm1", 0, 256),
            Challenge::new("Qm2", 1024, 512),
        ];
        let msg = HealthProbeMessage::new("eth:0xBC4CA0", challenges);

        assert_eq!(msg.collection_id, "eth:0xBC4CA0");
        assert_eq!(msg.challenges.len(), 2);
        assert_eq!(msg.nonce.len(), 16);
    }

    #[test]
    fn test_challenge_response() {
        let success = ChallengeResponse::success("Qm...", vec![1, 2, 3, 4]);
        assert!(success.data.is_some());
        assert!(success.error.is_none());

        let error = ChallengeResponse::error("Qm...", "Not found");
        assert!(error.data.is_none());
        assert_eq!(error.error, Some("Not found".to_string()));
    }

    #[test]
    fn test_goodbye_message_variants() {
        let msg = GoodbyeMessage::shutdown();
        assert_eq!(msg.reason, GoodbyeReason::Shutdown);
        assert!(msg.collections.is_none());

        let msg = GoodbyeMessage::maintenance();
        assert_eq!(msg.reason, GoodbyeReason::Maintenance);

        let msg = GoodbyeMessage::leaving(vec!["col1".to_string(), "col2".to_string()]);
        assert_eq!(msg.reason, GoodbyeReason::LeavingCollection);
        assert_eq!(
            msg.collections,
            Some(vec!["col1".to_string(), "col2".to_string()])
        );
    }

    #[test]
    fn test_error_message() {
        let msg = ErrorMessage::new(
            ErrorCode::UnknownCollection,
            "Collection not found",
            MessageType::GetManifest,
        );

        assert_eq!(msg.code, 1);
        assert_eq!(msg.message, "Collection not found");
        assert_eq!(msg.request_type, 0x0003);
        assert_eq!(msg.error_code(), Some(ErrorCode::UnknownCollection));
        assert_eq!(msg.request_message_type(), Some(MessageType::GetManifest));
    }

    #[test]
    fn test_invite_message() {
        let msg = InviteMessage::new(
            "private:abc123",
            vec![1, 2, 3, 4],
            vec![5, 6, 7, 8],
            Permission::Member,
            3600,
        );

        assert_eq!(msg.collection_id, "private:abc123");
        assert!(!msg.is_expired());
    }

    #[test]
    fn test_join_message() {
        let msg = JoinMessage::new("private:abc123", vec![1, 2, 3], vec![4, 5, 6]);

        assert_eq!(msg.collection_id, "private:abc123");
        assert!(msg.timestamp > 0);
    }

    #[test]
    fn test_leave_message() {
        let msg =
            LeaveMessage::new("private:abc123", vec![1, 2, 3]).with_reason("Moving to new device");

        assert_eq!(msg.reason, Some("Moving to new device".to_string()));
    }

    #[test]
    fn test_message_cbor_roundtrip() {
        let hello = Message::Hello(HelloMessage::new(
            vec![1, 2, 3, 4],
            vec![Capability::Guardian],
            vec!["eth:0xBC4CA0".to_string()],
        ));

        let cbor = hello.to_cbor().unwrap();
        let decoded = Message::from_cbor(MessageType::Hello, &cbor).unwrap();

        if let (Message::Hello(original), Message::Hello(decoded)) = (&hello, &decoded) {
            assert_eq!(original.node_id, decoded.node_id);
            assert_eq!(original.capabilities, decoded.capabilities);
            assert_eq!(original.collections, decoded.collections);
        } else {
            panic!("Expected Hello messages");
        }
    }

    #[test]
    fn test_message_type_mapping() {
        let hello = Message::Hello(HelloMessage::new(vec![1], vec![], vec![]));
        assert_eq!(hello.message_type(), MessageType::Hello);

        let announce = Message::Announce(AnnounceMessage::new(vec![1], vec![]));
        assert_eq!(announce.message_type(), MessageType::Announce);

        let error = Message::Error(ErrorMessage::from_code(
            ErrorCode::InternalError,
            MessageType::Hello,
        ));
        assert_eq!(error.message_type(), MessageType::Error);
    }

    #[test]
    fn test_all_core_messages_cbor_roundtrip() {
        // Test each core message type
        let messages: Vec<Message> = vec![
            Message::Hello(HelloMessage::new(
                vec![1],
                vec![Capability::Guardian],
                vec![],
            )),
            Message::Announce(AnnounceMessage::new(vec![1], vec![])),
            Message::GetManifest(GetManifestMessage::latest("test")),
            Message::Manifest(ManifestMessage::new(
                "test",
                crate::manifest::Manifest::new_public(
                    "test",
                    "Test Collection",
                    crate::types::CollectionType::Dataset,
                    crate::manifest::TorrentInfo::new("abc123", "magnet:?xt=...", 262144),
                ),
            )),
            Message::GetPeers(GetPeersMessage::new("test")),
            Message::Peers(PeersMessage::empty("test")),
            Message::HealthProbe(HealthProbeMessage::with_nonce(
                "test",
                vec![],
                vec![1, 2, 3],
            )),
            Message::HealthResponse(HealthResponseMessage::new(vec![1, 2, 3], vec![])),
            Message::Goodbye(GoodbyeMessage::shutdown()),
            Message::Error(ErrorMessage::from_code(
                ErrorCode::InternalError,
                MessageType::Hello,
            )),
        ];

        for msg in messages {
            let msg_type = msg.message_type();
            let cbor = msg.to_cbor().expect("Failed to serialize");
            let decoded = Message::from_cbor(msg_type, &cbor).expect("Failed to deserialize");
            assert_eq!(msg.message_type(), decoded.message_type());
        }
    }

    #[test]
    fn test_all_membership_messages_cbor_roundtrip() {
        let messages: Vec<Message> = vec![
            Message::Invite(InviteMessage::new(
                "test",
                vec![1],
                vec![2],
                Permission::Member,
                3600,
            )),
            Message::Join(JoinMessage::new("test", vec![1], vec![2])),
            Message::JoinAck(JoinAckMessage::new(
                "test",
                vec![1],
                vec![2],
                Permission::Member,
            )),
            Message::Leave(LeaveMessage::new("test", vec![1])),
            Message::Revoke(RevokeMessage::new("test", vec![1], vec![2])),
            Message::GetMembers(GetMembersMessage::new("test", vec![1])),
            Message::Members(MembersMessage::new("test", vec![])),
        ];

        for msg in messages {
            let msg_type = msg.message_type();
            let cbor = msg.to_cbor().expect("Failed to serialize");
            let decoded = Message::from_cbor(msg_type, &cbor).expect("Failed to deserialize");
            assert_eq!(msg.message_type(), decoded.message_type());
        }
    }
}
