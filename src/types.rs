//! DCPP Wire Protocol Types
//!
//! This module defines the core type codes, error codes, and capabilities
//! as specified in the DCPP/1.0 Wire Protocol specification.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::{SystemTime, SystemTimeError, UNIX_EPOCH};

/// Protocol identifier for libp2p streams
pub const PROTOCOL_ID: &str = "/dcpp/1.0.0";

/// Magic bytes for Profile 1 framing: "DCPP" in ASCII
pub const MAGIC_BYTES: u32 = 0x44435050;

/// Maximum message size: 32 MB
pub const MAX_MESSAGE_SIZE: usize = 33_554_432;

/// Maximum bytes per health probe challenge
pub const MAX_CHALLENGE_LENGTH: u32 = 1024;

/// Maximum challenges per health probe
pub const MAX_CHALLENGES_PER_PROBE: usize = 10;

/// Clock skew tolerance in seconds (RFC Section 13.2 - Replay Protection & Time)
/// Messages with timestamps deviating more than this from local time MUST be rejected
pub const CLOCK_SKEW_TOLERANCE_SECONDS: u64 = 300; // 5 minutes

/// Current UNIX timestamp in seconds.
pub fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Current UNIX timestamp in seconds with error reporting.
pub(crate) fn unix_timestamp_secs_checked() -> Result<u64, SystemTimeError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
}

/// Current UNIX timestamp in milliseconds.
pub fn unix_timestamp_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Validate message timestamp is within acceptable clock skew window
///
/// Per RFC Section 13.2: Messages with timestamps deviating more than
/// 5 minutes from local time MUST be rejected.
pub fn validate_timestamp(message_timestamp: u64, local_timestamp: u64) -> bool {
    let skew = message_timestamp.abs_diff(local_timestamp);
    skew <= CLOCK_SKEW_TOLERANCE_SECONDS
}

/// Check if message timestamp is too old (potential replay attack)
pub fn is_timestamp_too_old(message_timestamp: u64, local_timestamp: u64) -> bool {
    message_timestamp < local_timestamp.saturating_sub(CLOCK_SKEW_TOLERANCE_SECONDS)
}

/// Check if message timestamp is too far in the future
pub fn is_timestamp_too_new(message_timestamp: u64, local_timestamp: u64) -> bool {
    message_timestamp > local_timestamp + CLOCK_SKEW_TOLERANCE_SECONDS
}

/// Per-peer resource limits (Section 13.5)
///
/// These limits prevent a single malicious peer from exhausting node resources.
/// All limits are enforced independently per peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerLimits {
    /// Maximum concurrent streams from a single peer (default: 10)
    pub max_concurrent_streams: usize,
    /// Maximum requests per minute from a single peer (default: 100)
    pub max_requests_per_minute: usize,
    /// Maximum response data per minute to a single peer in bytes (default: 10 MB)
    pub max_response_data_per_minute: usize,
    /// Maximum ANNOUNCE messages per 5 minutes per collection (default: 1)
    pub max_announces_per_5min: usize,
}

impl Default for PeerLimits {
    fn default() -> Self {
        Self {
            max_concurrent_streams: 10,
            max_requests_per_minute: 100,
            max_response_data_per_minute: 10 * 1024 * 1024, // 10 MB
            max_announces_per_5min: 1,
        }
    }
}

impl PeerLimits {
    /// Create limits for high-trust peers (e.g., known guardians)
    pub fn high_trust() -> Self {
        Self {
            max_concurrent_streams: 50,
            max_requests_per_minute: 500,
            max_response_data_per_minute: 100 * 1024 * 1024, // 100 MB
            max_announces_per_5min: 5,
        }
    }

    /// Create restrictive limits for unknown peers
    pub fn restrictive() -> Self {
        Self {
            max_concurrent_streams: 3,
            max_requests_per_minute: 30,
            max_response_data_per_minute: 1024 * 1024, // 1 MB
            max_announces_per_5min: 1,
        }
    }
}

/// Retry configuration with exponential backoff (Section 13.2.6)
///
/// Used for connection retries, request retries, and reconnection attempts.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetryConfig {
    /// Initial delay before first retry (default: 100ms)
    pub initial_delay_ms: u64,
    /// Maximum delay between retries (default: 30s)
    pub max_delay_ms: u64,
    /// Multiplier for exponential backoff (default: 2.0)
    pub multiplier: f64,
    /// Maximum number of retry attempts (default: 5)
    pub max_attempts: u32,
    /// Add jitter to prevent thundering herd (default: true)
    pub add_jitter: bool,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            initial_delay_ms: 100,
            max_delay_ms: 30_000,
            multiplier: 2.0,
            max_attempts: 5,
            add_jitter: true,
        }
    }
}

impl RetryConfig {
    /// Create a new retry config with custom settings.
    pub fn new(max_attempts: u32, initial_delay_ms: u64) -> Self {
        Self {
            initial_delay_ms,
            max_attempts,
            ..Default::default()
        }
    }

    /// Calculate delay for a given attempt number (0-indexed)
    pub fn delay_for_attempt(&self, attempt: u32) -> u64 {
        if attempt >= self.max_attempts {
            return self.max_delay_ms;
        }

        let delay = self.initial_delay_ms as f64 * self.multiplier.powi(attempt as i32);
        let clamped = delay.min(self.max_delay_ms as f64) as u64;

        if self.add_jitter {
            // Add up to 25% jitter
            let jitter = (clamped as f64 * 0.25 * rand::random::<f64>()) as u64;
            clamped + jitter
        } else {
            clamped
        }
    }

    /// Calculate delay as Duration for a given attempt number (0-indexed)
    pub fn delay_duration(&self, attempt: u32) -> std::time::Duration {
        std::time::Duration::from_millis(self.delay_for_attempt(attempt))
    }

    /// Check if more retries are allowed
    pub fn should_retry(&self, attempt: u32) -> bool {
        attempt < self.max_attempts
    }

    /// Create aggressive retry config for critical operations
    pub fn aggressive() -> Self {
        Self {
            initial_delay_ms: 50,
            max_delay_ms: 5_000,
            multiplier: 1.5,
            max_attempts: 10,
            add_jitter: true,
        }
    }

    /// Create conservative retry config for non-critical operations
    pub fn conservative() -> Self {
        Self {
            initial_delay_ms: 500,
            max_delay_ms: 60_000,
            multiplier: 2.0,
            max_attempts: 3,
            add_jitter: true,
        }
    }

    /// Create quick retry config (short delays, few attempts).
    /// Suitable for operations that should fail fast.
    pub fn quick() -> Self {
        Self {
            initial_delay_ms: 100,
            max_delay_ms: 1_000,
            multiplier: 2.0,
            max_attempts: 3,
            add_jitter: true,
        }
    }

    /// Create persistent retry config (longer delays, many attempts).
    /// Suitable for operations that should keep trying.
    pub fn persistent() -> Self {
        Self {
            initial_delay_ms: 5_000,
            max_delay_ms: 300_000, // 5 minutes
            multiplier: 1.5,
            max_attempts: 10,
            add_jitter: true,
        }
    }
}

/// Connection health tracking (Section 13.2.6)
///
/// Monitors connection quality and detects unhealthy connections.
#[derive(Debug, Clone)]
pub struct ConnectionHealth {
    /// Timestamp of last successful message (Unix timestamp in seconds)
    pub last_success_timestamp: u64,
    /// Number of consecutive failures
    pub consecutive_failures: u32,
    /// Total messages sent/received
    pub total_messages: u64,
    /// Total failed messages
    pub total_failures: u64,
    /// Estimated round-trip time in milliseconds
    pub rtt_estimate_ms: u64,
}

impl Default for ConnectionHealth {
    fn default() -> Self {
        Self {
            last_success_timestamp: 0,
            consecutive_failures: 0,
            total_messages: 0,
            total_failures: 0,
            rtt_estimate_ms: 100, // Initial estimate
        }
    }
}

impl ConnectionHealth {
    /// Check if connection is healthy
    ///
    /// A connection is unhealthy if:
    /// - No successful message in the last 5 minutes, OR
    /// - 3 or more consecutive failures
    pub fn is_healthy(&self, current_timestamp: u64) -> bool {
        let time_since_success = current_timestamp.saturating_sub(self.last_success_timestamp);
        time_since_success < 300 && self.consecutive_failures < 3
    }

    /// Record a successful message
    pub fn record_success(&mut self, timestamp: u64, rtt_ms: u64) {
        self.last_success_timestamp = timestamp;
        self.consecutive_failures = 0;
        self.total_messages += 1;

        // Update RTT estimate using exponential moving average
        // new_estimate = 0.875 * old_estimate + 0.125 * new_sample
        self.rtt_estimate_ms = (self.rtt_estimate_ms * 7 + rtt_ms) / 8;
    }

    /// Record a failed message
    pub fn record_failure(&mut self) {
        self.consecutive_failures += 1;
        self.total_failures += 1;
        self.total_messages += 1;
    }

    /// Get success rate as a fraction (0.0 to 1.0)
    pub fn success_rate(&self) -> f64 {
        if self.total_messages == 0 {
            return 1.0;
        }
        (self.total_messages - self.total_failures) as f64 / self.total_messages as f64
    }

    /// Calculate adaptive timeout based on RTT
    pub fn adaptive_timeout_ms(&self) -> u64 {
        // Timeout = RTT + 4 * RTT_variance (simplified: use 4x RTT)
        let timeout = self.rtt_estimate_ms * 4;
        timeout.clamp(1000, 60_000) // Between 1s and 60s
    }
}

/// Message type codes as specified in Section 6.1
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum MessageType {
    // Core Messages (Section 6.1.1)
    /// Initial handshake
    Hello = 0x0001,
    /// Collection broadcast
    Announce = 0x0002,
    /// Request manifest
    GetManifest = 0x0003,
    /// Manifest response
    Manifest = 0x0004,
    /// Request peers
    GetPeers = 0x0005,
    /// Peers response
    Peers = 0x0006,
    /// Content challenge
    HealthProbe = 0x0007,
    /// Challenge response
    HealthResponse = 0x0008,
    /// Disconnect
    Goodbye = 0x0009,
    /// Error response
    Error = 0x00FF,

    // Membership Messages (Section 6.1.2) - Private Collections
    /// Membership invite
    Invite = 0x0010,
    /// Join request
    Join = 0x0011,
    /// Join acknowledgment
    JoinAck = 0x0012,
    /// Leave notification
    Leave = 0x0013,
    /// Revoke membership
    Revoke = 0x0014,
    /// Request members
    GetMembers = 0x0015,
    /// Members response
    Members = 0x0016,
    /// Key rotation
    KeyRotate = 0x0017,
}

impl MessageType {
    /// Convert a u16 to a MessageType
    pub fn from_u16(value: u16) -> Option<Self> {
        match value {
            0x0001 => Some(MessageType::Hello),
            0x0002 => Some(MessageType::Announce),
            0x0003 => Some(MessageType::GetManifest),
            0x0004 => Some(MessageType::Manifest),
            0x0005 => Some(MessageType::GetPeers),
            0x0006 => Some(MessageType::Peers),
            0x0007 => Some(MessageType::HealthProbe),
            0x0008 => Some(MessageType::HealthResponse),
            0x0009 => Some(MessageType::Goodbye),
            0x00FF => Some(MessageType::Error),
            0x0010 => Some(MessageType::Invite),
            0x0011 => Some(MessageType::Join),
            0x0012 => Some(MessageType::JoinAck),
            0x0013 => Some(MessageType::Leave),
            0x0014 => Some(MessageType::Revoke),
            0x0015 => Some(MessageType::GetMembers),
            0x0016 => Some(MessageType::Members),
            0x0017 => Some(MessageType::KeyRotate),
            _ => None,
        }
    }

    /// Convert to u16
    pub fn to_u16(self) -> u16 {
        self as u16
    }

    /// Check if this is a core message type
    pub fn is_core(&self) -> bool {
        matches!(
            self,
            MessageType::Hello
                | MessageType::Announce
                | MessageType::GetManifest
                | MessageType::Manifest
                | MessageType::GetPeers
                | MessageType::Peers
                | MessageType::HealthProbe
                | MessageType::HealthResponse
                | MessageType::Goodbye
                | MessageType::Error
        )
    }

    /// Check if this is a membership message type (for private collections)
    pub fn is_membership(&self) -> bool {
        matches!(
            self,
            MessageType::Invite
                | MessageType::Join
                | MessageType::JoinAck
                | MessageType::Leave
                | MessageType::Revoke
                | MessageType::GetMembers
                | MessageType::Members
                | MessageType::KeyRotate
        )
    }
}

impl fmt::Display for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MessageType::Hello => write!(f, "HELLO"),
            MessageType::Announce => write!(f, "ANNOUNCE"),
            MessageType::GetManifest => write!(f, "GET_MANIFEST"),
            MessageType::Manifest => write!(f, "MANIFEST"),
            MessageType::GetPeers => write!(f, "GET_PEERS"),
            MessageType::Peers => write!(f, "PEERS"),
            MessageType::HealthProbe => write!(f, "HEALTH_PROBE"),
            MessageType::HealthResponse => write!(f, "HEALTH_RESPONSE"),
            MessageType::Goodbye => write!(f, "GOODBYE"),
            MessageType::Error => write!(f, "ERROR"),
            MessageType::Invite => write!(f, "INVITE"),
            MessageType::Join => write!(f, "JOIN"),
            MessageType::JoinAck => write!(f, "JOIN_ACK"),
            MessageType::Leave => write!(f, "LEAVE"),
            MessageType::Revoke => write!(f, "REVOKE"),
            MessageType::GetMembers => write!(f, "GET_MEMBERS"),
            MessageType::Members => write!(f, "MEMBERS"),
            MessageType::KeyRotate => write!(f, "KEY_ROTATE"),
        }
    }
}

/// Error codes as specified in Section 6.11 (DCPP/1.0 Registry)
/// Unknown codes MUST be preserved; display as "UNKNOWN (N)"
///
/// Code ranges:
/// - Core error codes (RFC Section 6.11): 0-6
/// - Extended protocol error codes: 10-14
/// - Membership error codes (private collections): 16-19
/// - UCI/Verification error codes: 0x0100-0x0114
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum ErrorCode {
    // Core error codes (RFC Section 6.11)
    /// Unknown/unspecified error
    Unknown = 0,
    /// Collection ID not recognized
    UnknownCollection = 1,
    /// Manifest not available
    ManifestNotFound = 2,
    /// Malformed request
    InvalidRequest = 3,
    /// Too many requests
    RateLimited = 4,
    /// Node internal error
    InternalError = 5,
    /// Node overloaded, retry after backoff (RFC Section 6.11)
    BusyTryLater = 6,

    // Extended protocol error codes
    /// Protocol error - invalid message format
    ProtocolError = 10,
    /// Identity mismatch - node_id doesn't match stream peer
    InvalidIdentity = 11,
    /// Message too large
    MessageTooLarge = 12,
    /// Invalid offset in health probe
    InvalidOffset = 13,
    /// Invalid signature
    InvalidSignature = 14,

    // Membership error codes (private collections extension)
    /// Invitation token invalid or expired
    InvalidInvite = 16,
    /// Operation requires admin privileges
    NotAuthorized = 17,
    /// Node is already a member of collection
    AlreadyMember = 18,
    /// Node is not a member of collection
    NotMember = 19,

    // UCI and Verification Error Codes (Section 4.3, 7.4, 7.5)
    /// Malformed UCI string (0x0100)
    InvalidUci = 0x0100,
    /// Unrecognized UCI scheme (0x0101)
    UnknownUciScheme = 0x0101,
    /// Scheme verification failed (0x0110)
    VerificationFailed = 0x0110,
    /// key: scheme needs signature (0x0111)
    SignatureRequired = 0x0111,
    /// hash: merkle_root mismatch (0x0112)
    HashMismatch = 0x0112,
    /// uuid: conflicts with genesis (0x0113)
    TofuConflict = 0x0113,
    /// dns: fetch error (0x0114)
    DnsFetchFailed = 0x0114,
}

/// Alias for backward compatibility (same as BusyTryLater)
pub const BUSY_TRY_LATER: ErrorCode = ErrorCode::BusyTryLater;
/// Alias for backward compatibility (same as BusyTryLater)
pub const OVERLOADED: ErrorCode = ErrorCode::BusyTryLater;

impl ErrorCode {
    /// Convert a u32 to an ErrorCode (returns None for unknown codes)
    pub fn from_u32(value: u32) -> Option<Self> {
        match value {
            // Core error codes (RFC Section 6.11)
            0 => Some(ErrorCode::Unknown),
            1 => Some(ErrorCode::UnknownCollection),
            2 => Some(ErrorCode::ManifestNotFound),
            3 => Some(ErrorCode::InvalidRequest),
            4 => Some(ErrorCode::RateLimited),
            5 => Some(ErrorCode::InternalError),
            6 => Some(ErrorCode::BusyTryLater),
            // Extended protocol error codes
            10 => Some(ErrorCode::ProtocolError),
            11 => Some(ErrorCode::InvalidIdentity),
            12 => Some(ErrorCode::MessageTooLarge),
            13 => Some(ErrorCode::InvalidOffset),
            14 => Some(ErrorCode::InvalidSignature),
            // Membership error codes (private collections)
            16 => Some(ErrorCode::InvalidInvite),
            17 => Some(ErrorCode::NotAuthorized),
            18 => Some(ErrorCode::AlreadyMember),
            19 => Some(ErrorCode::NotMember),
            // UCI and Verification errors
            0x0100 => Some(ErrorCode::InvalidUci),
            0x0101 => Some(ErrorCode::UnknownUciScheme),
            0x0110 => Some(ErrorCode::VerificationFailed),
            0x0111 => Some(ErrorCode::SignatureRequired),
            0x0112 => Some(ErrorCode::HashMismatch),
            0x0113 => Some(ErrorCode::TofuConflict),
            0x0114 => Some(ErrorCode::DnsFetchFailed),
            _ => None,
        }
    }

    /// Convert a u32 to an ErrorCode with fallback to Unknown
    /// Per RFC: Unknown codes MUST be preserved; display as "UNKNOWN (N)"
    pub fn from_u32_with_fallback(value: u32) -> Self {
        Self::from_u32(value).unwrap_or(ErrorCode::Unknown)
    }

    /// Convert to u32
    pub fn to_u32(self) -> u32 {
        self as u32
    }

    /// Display name for unknown codes (for user-facing messages)
    pub fn display_name(code: u32) -> String {
        match Self::from_u32(code) {
            Some(e) => format!("{}", e),
            None => format!("UNKNOWN ({})", code),
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Core error codes
            ErrorCode::Unknown => write!(f, "UNKNOWN"),
            ErrorCode::UnknownCollection => write!(f, "UNKNOWN_COLLECTION"),
            ErrorCode::ManifestNotFound => write!(f, "MANIFEST_NOT_FOUND"),
            ErrorCode::InvalidRequest => write!(f, "INVALID_REQUEST"),
            ErrorCode::RateLimited => write!(f, "RATE_LIMITED"),
            ErrorCode::InternalError => write!(f, "INTERNAL_ERROR"),
            ErrorCode::BusyTryLater => write!(f, "BUSY_TRY_LATER"),
            // Extended protocol error codes
            ErrorCode::ProtocolError => write!(f, "PROTOCOL_ERROR"),
            ErrorCode::InvalidIdentity => write!(f, "INVALID_IDENTITY"),
            ErrorCode::MessageTooLarge => write!(f, "MESSAGE_TOO_LARGE"),
            ErrorCode::InvalidOffset => write!(f, "INVALID_OFFSET"),
            ErrorCode::InvalidSignature => write!(f, "INVALID_SIGNATURE"),
            // Membership error codes
            ErrorCode::InvalidInvite => write!(f, "INVALID_INVITE"),
            ErrorCode::NotAuthorized => write!(f, "NOT_AUTHORIZED"),
            ErrorCode::AlreadyMember => write!(f, "ALREADY_MEMBER"),
            ErrorCode::NotMember => write!(f, "NOT_MEMBER"),
            // UCI and Verification errors
            ErrorCode::InvalidUci => write!(f, "INVALID_UCI"),
            ErrorCode::UnknownUciScheme => write!(f, "UNKNOWN_UCI_SCHEME"),
            ErrorCode::VerificationFailed => write!(f, "VERIFICATION_FAILED"),
            ErrorCode::SignatureRequired => write!(f, "SIGNATURE_REQUIRED"),
            ErrorCode::HashMismatch => write!(f, "HASH_MISMATCH"),
            ErrorCode::TofuConflict => write!(f, "TOFU_CONFLICT"),
            ErrorCode::DnsFetchFailed => write!(f, "DNS_FETCH_FAILED"),
        }
    }
}

/// Node capabilities as specified in Section 6.2
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Capability {
    /// Node stores and serves content
    #[serde(rename = "guardian")]
    Guardian,
    /// Node participates in BitTorrent seeding
    #[serde(rename = "seeder")]
    Seeder,
    /// Node monitors health but does not store content
    #[serde(rename = "observer")]
    Observer,
    /// Node only queries, does not serve
    #[serde(rename = "light")]
    Light,
    /// Node supports private collection encryption
    #[serde(rename = "private")]
    Private,
    /// Node participates in pub/sub gossip
    #[serde(rename = "gossip")]
    Gossip,
    /// Unknown capability (for forward compatibility)
    #[serde(untagged)]
    Unknown(String),
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Capability::Guardian => write!(f, "guardian"),
            Capability::Seeder => write!(f, "seeder"),
            Capability::Observer => write!(f, "observer"),
            Capability::Light => write!(f, "light"),
            Capability::Private => write!(f, "private"),
            Capability::Gossip => write!(f, "gossip"),
            Capability::Unknown(s) => write!(f, "{}", s),
        }
    }
}

/// Goodbye reasons as specified in Section 6.10
/// Unknown reasons are accepted with a warning and treated as "shutdown" (forward compatibility)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoodbyeReason {
    /// Node shutting down
    Shutdown,
    /// Scheduled maintenance
    Maintenance,
    /// Leaving this collection
    LeavingCollection,
    /// Unknown reason (for forward compatibility)
    /// When deserialized from an unknown string, treated as shutdown for behavior
    #[serde(other)]
    Unknown,
}

impl fmt::Display for GoodbyeReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GoodbyeReason::Shutdown => write!(f, "shutdown"),
            GoodbyeReason::Maintenance => write!(f, "maintenance"),
            GoodbyeReason::LeavingCollection => write!(f, "leaving_collection"),
            GoodbyeReason::Unknown => write!(f, "unknown"),
        }
    }
}

impl GoodbyeReason {
    /// Check if this is an unknown/unrecognized reason
    pub fn is_unknown(&self) -> bool {
        matches!(self, GoodbyeReason::Unknown)
    }

    /// Get the effective behavior reason (Unknown is treated as Shutdown)
    pub fn effective_reason(&self) -> &GoodbyeReason {
        if self.is_unknown() {
            &GoodbyeReason::Shutdown
        } else {
            self
        }
    }
}

/// Permission levels for private collections
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    /// Read-only access
    Member,
    /// Full management access
    Admin,
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Permission::Member => write!(f, "member"),
            Permission::Admin => write!(f, "admin"),
        }
    }
}

/// Member status in private collections
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberStatus {
    /// Currently connected
    Active,
    /// Not connected
    Offline,
    /// Access removed
    Revoked,
}

impl fmt::Display for MemberStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemberStatus::Active => write!(f, "active"),
            MemberStatus::Offline => write!(f, "offline"),
            MemberStatus::Revoked => write!(f, "revoked"),
        }
    }
}

/// Access mode for collections
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    /// Open to all peers
    Public,
    /// Requires membership
    Private,
}

impl fmt::Display for AccessMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AccessMode::Public => write!(f, "public"),
            AccessMode::Private => write!(f, "private"),
        }
    }
}

/// Collection types as specified in Section 8.1.1
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CollectionType {
    /// NFT metadata and assets
    NftCollection,
    /// Photo/image archive
    PhotoLibrary,
    /// General backup
    BackupArchive,
    /// Collaborative folder
    SharedFolder,
    /// ML/research dataset
    Dataset,
    /// User-defined type
    Custom,
}

impl fmt::Display for CollectionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CollectionType::NftCollection => write!(f, "nft-collection"),
            CollectionType::PhotoLibrary => write!(f, "photo-library"),
            CollectionType::BackupArchive => write!(f, "backup-archive"),
            CollectionType::SharedFolder => write!(f, "shared-folder"),
            CollectionType::Dataset => write!(f, "dataset"),
            CollectionType::Custom => write!(f, "custom"),
        }
    }
}

/// Storage types as specified in Section 8.2.1
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageType {
    /// IPFS network
    Ipfs,
    /// Arweave permaweb
    Arweave,
    /// Filecoin storage
    Filecoin,
    /// Ethereum Swarm
    Swarm,
    /// Blockchain-embedded
    Onchain,
    /// HTTP/HTTPS URL
    Http,
    /// Local filesystem
    Local,
}

impl fmt::Display for StorageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageType::Ipfs => write!(f, "ipfs"),
            StorageType::Arweave => write!(f, "arweave"),
            StorageType::Filecoin => write!(f, "filecoin"),
            StorageType::Swarm => write!(f, "swarm"),
            StorageType::Onchain => write!(f, "onchain"),
            StorageType::Http => write!(f, "http"),
            StorageType::Local => write!(f, "local"),
        }
    }
}

/// Item status as specified in Section 8.2.2
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemStatus {
    /// Status not determined
    Unknown,
    /// Content accessible
    Available,
    /// Few guardians remain
    AtRisk,
    /// Content unretrievable
    Broken,
    /// Only on this node
    LocalOnly,
}

impl fmt::Display for ItemStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ItemStatus::Unknown => write!(f, "unknown"),
            ItemStatus::Available => write!(f, "available"),
            ItemStatus::AtRisk => write!(f, "at_risk"),
            ItemStatus::Broken => write!(f, "broken"),
            ItemStatus::LocalOnly => write!(f, "local_only"),
        }
    }
}

/// Media types for items
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaType {
    /// Image file (PNG, JPEG, etc.)
    Image,
    /// Video file
    Video,
    /// Audio file
    Audio,
    /// 3D model
    Model,
    /// HTML document
    Html,
    /// Generic file
    File,
}

impl fmt::Display for MediaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MediaType::Image => write!(f, "image"),
            MediaType::Video => write!(f, "video"),
            MediaType::Audio => write!(f, "audio"),
            MediaType::Model => write!(f, "model"),
            MediaType::Html => write!(f, "html"),
            MediaType::File => write!(f, "file"),
        }
    }
}

/// Source types for collections
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceType {
    /// From on-chain data
    Blockchain,
    /// User-created content
    UserGenerated,
    /// Imported from external source
    Import,
}

impl fmt::Display for SourceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceType::Blockchain => write!(f, "blockchain"),
            SourceType::UserGenerated => write!(f, "user-generated"),
            SourceType::Import => write!(f, "import"),
        }
    }
}

/// Key rotation reasons (DCPP/1.0 Registry)
/// Unknown values MUST be accepted and treated as "unspecified"
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRotationReason {
    /// Member access revoked
    MemberRevoked,
    /// Scheduled rotation
    Periodic,
    /// Security incident
    Security,
    /// Unknown reason (for forward compatibility)
    #[serde(other)]
    Unspecified,
}

impl fmt::Display for KeyRotationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyRotationReason::MemberRevoked => write!(f, "member_revoked"),
            KeyRotationReason::Periodic => write!(f, "periodic"),
            KeyRotationReason::Security => write!(f, "security"),
            KeyRotationReason::Unspecified => write!(f, "unspecified"),
        }
    }
}

impl KeyRotationReason {
    /// Get fallback value for unknown reasons
    pub fn fallback() -> Self {
        KeyRotationReason::Unspecified
    }
}

// =============================================================================
// Local-Only State Types (NOT transmitted over wire)
// =============================================================================

/// Node states (DCPP/1.0 - Section 7.1)
/// These are LOCAL-ONLY and NOT transmitted over the wire.
/// Finite set: OFFLINE | CONNECTING | READY | SYNCING | GUARDING | SEEDING | DEGRADED
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeState {
    /// Node not running
    Offline,
    /// Establishing libp2p connections
    Connecting,
    /// Connected to network, not yet guarding any collections
    Ready,
    /// Downloading collection content
    Syncing,
    /// Have content, responding to probes and DCPP requests
    Guarding,
    /// Actively seeding via BitTorrent in addition to GUARDING
    Seeding,
    /// Connectivity issues, limited functionality
    Degraded,
}

impl fmt::Display for NodeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeState::Offline => write!(f, "OFFLINE"),
            NodeState::Connecting => write!(f, "CONNECTING"),
            NodeState::Ready => write!(f, "READY"),
            NodeState::Syncing => write!(f, "SYNCING"),
            NodeState::Guarding => write!(f, "GUARDING"),
            NodeState::Seeding => write!(f, "SEEDING"),
            NodeState::Degraded => write!(f, "DEGRADED"),
        }
    }
}

/// Collection states (DCPP/1.0 - Section 7.3)
/// These are LOCAL-ONLY and NOT transmitted over the wire.
/// Finite set: UNKNOWN | INTERESTED | SYNCING | COMPLETE | PARTIAL | STALE
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CollectionState {
    /// Not tracking this collection
    Unknown,
    /// Want to guard, haven't started sync
    Interested,
    /// Downloading content
    Syncing,
    /// Have full collection/shard
    Complete,
    /// Have partial content (resumable)
    Partial,
    /// Have old manifest version
    Stale,
}

impl fmt::Display for CollectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CollectionState::Unknown => write!(f, "UNKNOWN"),
            CollectionState::Interested => write!(f, "INTERESTED"),
            CollectionState::Syncing => write!(f, "SYNCING"),
            CollectionState::Complete => write!(f, "COMPLETE"),
            CollectionState::Partial => write!(f, "PARTIAL"),
            CollectionState::Stale => write!(f, "STALE"),
        }
    }
}

// =============================================================================
// Unknown Value Handling Helpers
// =============================================================================

/// Helper functions for handling unknown registry values per RFC Section 14.3
pub mod registry {
    use super::*;

    /// Handle unknown GOODBYE reason - returns Unknown variant with warning flag
    /// Returns (parsed value, was_unknown flag)
    /// Note: With #[serde(other)], unknown reasons deserialize to GoodbyeReason::Unknown
    pub fn goodbye_reason_fallback(reason: &str) -> (GoodbyeReason, bool) {
        match reason {
            "shutdown" => (GoodbyeReason::Shutdown, false),
            "maintenance" => (GoodbyeReason::Maintenance, false),
            "leaving_collection" => (GoodbyeReason::LeavingCollection, false),
            _ => {
                // Log warning for unknown reason (forward compatibility)
                log::warn!(
                    "Unknown GOODBYE reason '{}' - treating as Unknown (behaves like shutdown)",
                    reason
                );
                (GoodbyeReason::Unknown, true)
            }
        }
    }

    /// Handle unknown member status - fallback to "offline"
    /// Returns (parsed value, was_unknown flag)
    pub fn member_status_fallback(status: &str) -> (MemberStatus, bool) {
        match status {
            "active" => (MemberStatus::Active, false),
            "offline" => (MemberStatus::Offline, false),
            "revoked" => (MemberStatus::Revoked, false),
            _ => (MemberStatus::Offline, true), // Unknown falls back to offline
        }
    }

    /// Handle unknown permission - fallback to "member"
    /// Returns (parsed value, was_unknown flag)
    pub fn permission_fallback(permission: &str) -> (Permission, bool) {
        match permission {
            "member" => (Permission::Member, false),
            "admin" => (Permission::Admin, false),
            _ => (Permission::Member, true), // Unknown falls back to member
        }
    }

    /// Handle unknown item status - fallback to "unknown"
    /// Returns (parsed value, was_unknown flag)
    pub fn item_status_fallback(status: &str) -> (ItemStatus, bool) {
        match status {
            "unknown" => (ItemStatus::Unknown, false),
            "available" => (ItemStatus::Available, false),
            "at_risk" => (ItemStatus::AtRisk, false),
            "broken" => (ItemStatus::Broken, false),
            "local_only" => (ItemStatus::LocalOnly, false),
            _ => (ItemStatus::Unknown, true), // Unknown falls back to unknown
        }
    }

    /// Handle unknown collection type - fallback to "custom"
    /// Returns (CollectionType for behavior, was_unknown flag)
    /// Original value should be preserved in storage/retransmission
    pub fn collection_type_fallback(collection_type: &str) -> (CollectionType, bool) {
        match collection_type {
            "nft-collection" => (CollectionType::NftCollection, false),
            "photo-library" => (CollectionType::PhotoLibrary, false),
            "backup-archive" => (CollectionType::BackupArchive, false),
            "shared-folder" => (CollectionType::SharedFolder, false),
            "dataset" => (CollectionType::Dataset, false),
            "custom" => (CollectionType::Custom, false),
            _ => (CollectionType::Custom, true), // Unknown falls back to custom
        }
    }

    /// Handle unknown storage type - preserve original but treat as "http" for retrieval
    /// Returns (StorageType for behavior, was_unknown flag)
    pub fn storage_type_for_retrieval(storage_type: &str) -> (StorageType, bool) {
        match storage_type {
            "ipfs" => (StorageType::Ipfs, false),
            "arweave" => (StorageType::Arweave, false),
            "filecoin" => (StorageType::Filecoin, false),
            "swarm" => (StorageType::Swarm, false),
            "onchain" => (StorageType::Onchain, false),
            "http" => (StorageType::Http, false),
            "local" => (StorageType::Local, false),
            _ => (StorageType::Http, true), // Unknown falls back to http for retrieval
        }
    }

    /// Check if access_mode is valid - REJECT unknown values (security critical)
    pub fn validate_access_mode(mode: &str) -> Result<AccessMode, &'static str> {
        match mode {
            "public" => Ok(AccessMode::Public),
            "private" => Ok(AccessMode::Private),
            _ => Err("Unknown access_mode - MUST reject (security critical)"),
        }
    }

    /// Filter capabilities list, skipping unknown entries
    /// Per RFC Section 14.3: Unknown capabilities MUST be ignored (skipped)
    pub fn filter_capabilities(capabilities: &[Capability]) -> Vec<Capability> {
        capabilities
            .iter()
            .filter(|c| !matches!(c, Capability::Unknown(_)))
            .cloned()
            .collect()
    }

    /// Check if a capability is known (not Unknown variant)
    pub fn is_known_capability(cap: &Capability) -> bool {
        !matches!(cap, Capability::Unknown(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_type_from_u16() {
        assert_eq!(MessageType::from_u16(0x0001), Some(MessageType::Hello));
        assert_eq!(MessageType::from_u16(0x0002), Some(MessageType::Announce));
        assert_eq!(MessageType::from_u16(0x00FF), Some(MessageType::Error));
        assert_eq!(MessageType::from_u16(0x0010), Some(MessageType::Invite));
        assert_eq!(MessageType::from_u16(0xFFFF), None);
    }

    #[test]
    fn test_message_type_to_u16() {
        assert_eq!(MessageType::Hello.to_u16(), 0x0001);
        assert_eq!(MessageType::Announce.to_u16(), 0x0002);
        assert_eq!(MessageType::Error.to_u16(), 0x00FF);
        assert_eq!(MessageType::Invite.to_u16(), 0x0010);
    }

    #[test]
    fn test_message_type_is_core() {
        assert!(MessageType::Hello.is_core());
        assert!(MessageType::Announce.is_core());
        assert!(MessageType::Error.is_core());
        assert!(!MessageType::Invite.is_core());
        assert!(!MessageType::Join.is_core());
    }

    #[test]
    fn test_message_type_is_membership() {
        assert!(!MessageType::Hello.is_membership());
        assert!(MessageType::Invite.is_membership());
        assert!(MessageType::Join.is_membership());
        assert!(MessageType::JoinAck.is_membership());
        assert!(MessageType::Leave.is_membership());
        assert!(MessageType::Revoke.is_membership());
        assert!(MessageType::GetMembers.is_membership());
        assert!(MessageType::Members.is_membership());
    }

    #[test]
    fn test_error_code_from_u32() {
        assert_eq!(ErrorCode::from_u32(0), Some(ErrorCode::Unknown));
        assert_eq!(ErrorCode::from_u32(1), Some(ErrorCode::UnknownCollection));
        assert_eq!(ErrorCode::from_u32(4), Some(ErrorCode::RateLimited));
        assert_eq!(ErrorCode::from_u32(19), Some(ErrorCode::NotMember));
        assert_eq!(ErrorCode::from_u32(100), None);
    }

    #[test]
    fn test_error_code_to_u32() {
        assert_eq!(ErrorCode::Unknown.to_u32(), 0);
        assert_eq!(ErrorCode::UnknownCollection.to_u32(), 1);
        assert_eq!(ErrorCode::RateLimited.to_u32(), 4);
        assert_eq!(ErrorCode::NotMember.to_u32(), 19);
    }

    #[test]
    fn test_error_code_fallback() {
        assert_eq!(
            ErrorCode::from_u32_with_fallback(1),
            ErrorCode::UnknownCollection
        );
        assert_eq!(ErrorCode::from_u32_with_fallback(100), ErrorCode::Unknown);
        assert_eq!(ErrorCode::from_u32_with_fallback(999), ErrorCode::Unknown);
    }

    #[test]
    fn test_error_code_display_name() {
        assert_eq!(ErrorCode::display_name(1), "UNKNOWN_COLLECTION");
        assert_eq!(ErrorCode::display_name(100), "UNKNOWN (100)");
        assert_eq!(ErrorCode::display_name(999), "UNKNOWN (999)");
    }

    #[test]
    fn test_message_type_display() {
        assert_eq!(format!("{}", MessageType::Hello), "HELLO");
        assert_eq!(format!("{}", MessageType::HealthProbe), "HEALTH_PROBE");
        assert_eq!(format!("{}", MessageType::JoinAck), "JOIN_ACK");
    }

    #[test]
    fn test_error_code_display() {
        assert_eq!(
            format!("{}", ErrorCode::UnknownCollection),
            "UNKNOWN_COLLECTION"
        );
        assert_eq!(format!("{}", ErrorCode::RateLimited), "RATE_LIMITED");
    }

    #[test]
    fn test_capability_display() {
        assert_eq!(format!("{}", Capability::Guardian), "guardian");
        assert_eq!(format!("{}", Capability::Seeder), "seeder");
        assert_eq!(format!("{}", Capability::Private), "private");
    }

    #[test]
    fn test_constants() {
        assert_eq!(PROTOCOL_ID, "/dcpp/1.0.0");
        assert_eq!(MAGIC_BYTES, 0x44435050);
        assert_eq!(MAX_MESSAGE_SIZE, 33_554_432);
        assert_eq!(MAX_CHALLENGE_LENGTH, 1024);
        assert_eq!(MAX_CHALLENGES_PER_PROBE, 10);
    }

    // Registry fallback tests
    #[test]
    fn test_goodbye_reason_fallback() {
        assert_eq!(
            registry::goodbye_reason_fallback("shutdown"),
            (GoodbyeReason::Shutdown, false)
        );
        assert_eq!(
            registry::goodbye_reason_fallback("maintenance"),
            (GoodbyeReason::Maintenance, false)
        );
        assert_eq!(
            registry::goodbye_reason_fallback("leaving_collection"),
            (GoodbyeReason::LeavingCollection, false)
        );
        // Unknown reasons return Unknown variant with was_unknown=true
        assert_eq!(
            registry::goodbye_reason_fallback("future_reason"),
            (GoodbyeReason::Unknown, true)
        );
        assert_eq!(
            registry::goodbye_reason_fallback("bootstrap_complete"),
            (GoodbyeReason::Unknown, true)
        );
    }

    #[test]
    fn test_goodbye_reason_unknown_effective() {
        // Unknown should behave like Shutdown
        let unknown = GoodbyeReason::Unknown;
        assert!(unknown.is_unknown());
        assert_eq!(unknown.effective_reason(), &GoodbyeReason::Shutdown);

        let shutdown = GoodbyeReason::Shutdown;
        assert!(!shutdown.is_unknown());
        assert_eq!(shutdown.effective_reason(), &GoodbyeReason::Shutdown);
    }

    #[test]
    fn test_member_status_fallback() {
        assert_eq!(
            registry::member_status_fallback("active"),
            (MemberStatus::Active, false)
        );
        assert_eq!(
            registry::member_status_fallback("offline"),
            (MemberStatus::Offline, false)
        );
        assert_eq!(
            registry::member_status_fallback("revoked"),
            (MemberStatus::Revoked, false)
        );
        // Unknown falls back to offline with was_unknown=true
        assert_eq!(
            registry::member_status_fallback("suspended"),
            (MemberStatus::Offline, true)
        );
    }

    #[test]
    fn test_permission_fallback() {
        assert_eq!(
            registry::permission_fallback("member"),
            (Permission::Member, false)
        );
        assert_eq!(
            registry::permission_fallback("admin"),
            (Permission::Admin, false)
        );
        // Unknown falls back to member with was_unknown=true
        assert_eq!(
            registry::permission_fallback("superadmin"),
            (Permission::Member, true)
        );
    }

    #[test]
    fn test_item_status_fallback() {
        assert_eq!(
            registry::item_status_fallback("unknown"),
            (ItemStatus::Unknown, false)
        );
        assert_eq!(
            registry::item_status_fallback("available"),
            (ItemStatus::Available, false)
        );
        assert_eq!(
            registry::item_status_fallback("at_risk"),
            (ItemStatus::AtRisk, false)
        );
        assert_eq!(
            registry::item_status_fallback("broken"),
            (ItemStatus::Broken, false)
        );
        assert_eq!(
            registry::item_status_fallback("local_only"),
            (ItemStatus::LocalOnly, false)
        );
        // Unknown falls back to unknown with was_unknown=true
        assert_eq!(
            registry::item_status_fallback("future_status"),
            (ItemStatus::Unknown, true)
        );
    }

    #[test]
    fn test_storage_type_for_retrieval() {
        assert_eq!(
            registry::storage_type_for_retrieval("ipfs"),
            (StorageType::Ipfs, false)
        );
        assert_eq!(
            registry::storage_type_for_retrieval("http"),
            (StorageType::Http, false)
        );
        // Unknown falls back to http for retrieval with was_unknown=true
        assert_eq!(
            registry::storage_type_for_retrieval("vendor.custom"),
            (StorageType::Http, true)
        );
    }

    #[test]
    fn test_collection_type_fallback() {
        assert_eq!(
            registry::collection_type_fallback("nft-collection"),
            (CollectionType::NftCollection, false)
        );
        assert_eq!(
            registry::collection_type_fallback("custom"),
            (CollectionType::Custom, false)
        );
        // Unknown falls back to custom with was_unknown=true
        assert_eq!(
            registry::collection_type_fallback("future-type"),
            (CollectionType::Custom, true)
        );
    }

    #[test]
    fn test_filter_capabilities() {
        let caps = vec![
            Capability::Guardian,
            Capability::Unknown("future-cap".to_string()),
            Capability::Seeder,
        ];
        let filtered = registry::filter_capabilities(&caps);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0], Capability::Guardian);
        assert_eq!(filtered[1], Capability::Seeder);
    }

    #[test]
    fn test_is_known_capability() {
        assert!(registry::is_known_capability(&Capability::Guardian));
        assert!(registry::is_known_capability(&Capability::Seeder));
        assert!(!registry::is_known_capability(&Capability::Unknown(
            "future".to_string()
        )));
    }

    #[test]
    fn test_validate_access_mode() {
        assert!(registry::validate_access_mode("public").is_ok());
        assert!(registry::validate_access_mode("private").is_ok());
        // Unknown MUST be rejected (security critical)
        assert!(registry::validate_access_mode("restricted").is_err());
        assert!(registry::validate_access_mode("future_mode").is_err());
    }

    #[test]
    fn test_node_state_display() {
        assert_eq!(format!("{}", NodeState::Offline), "OFFLINE");
        assert_eq!(format!("{}", NodeState::Guarding), "GUARDING");
        assert_eq!(format!("{}", NodeState::Degraded), "DEGRADED");
    }

    #[test]
    fn test_collection_state_display() {
        assert_eq!(format!("{}", CollectionState::Unknown), "UNKNOWN");
        assert_eq!(format!("{}", CollectionState::Complete), "COMPLETE");
        assert_eq!(format!("{}", CollectionState::Stale), "STALE");
    }
}
