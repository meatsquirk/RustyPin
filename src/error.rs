//! DCPP Wire Protocol Error Types
//!
//! This module defines all error types used throughout the DCPP wire protocol implementation.

use crate::types::ErrorCode;
use thiserror::Error;

/// Result type for DCPP operations
pub type Result<T> = std::result::Result<T, Error>;

/// DCPP Wire Protocol errors
#[derive(Error, Debug)]
pub enum Error {
    /// I/O error
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Message exceeds maximum allowed size
    #[error("Message too large: {0} bytes (max {max})", max = crate::types::MAX_MESSAGE_SIZE)]
    MessageTooLarge(usize),

    /// Insufficient data to decode message
    #[error("Insufficient data: expected {expected} bytes, got {actual}")]
    InsufficientData {
        /// Bytes required
        expected: usize,
        /// Bytes received
        actual: usize,
    },

    /// Invalid magic bytes in Profile 1 framing
    #[error("Invalid magic bytes: expected 0x44435050, got 0x{0:08X}")]
    InvalidMagic(u32),

    /// CRC checksum mismatch in Profile 1 framing
    #[error("CRC mismatch: expected 0x{expected:08X}, got 0x{actual:08X}")]
    CrcMismatch {
        /// Expected CRC value
        expected: u32,
        /// Actual CRC value
        actual: u32,
    },

    /// Unknown message type code
    #[error("Unknown message type: 0x{0:04X}")]
    UnknownMessageType(u16),

    /// CBOR serialization error
    #[error("CBOR serialization error: {0}")]
    CborSerialize(String),

    /// CBOR deserialization error
    #[error("CBOR deserialization error: {0}")]
    CborDeserialize(String),

    /// Invalid signature
    #[error("Invalid signature: {0}")]
    InvalidSignature(String),

    /// Signature verification failed
    #[error("Signature verification failed")]
    SignatureVerificationFailed,

    /// Missing required field
    #[error("Missing required field: {0}")]
    MissingField(String),

    /// Invalid field value
    #[error("Invalid field value for {field}: {reason}")]
    InvalidField {
        /// Field name
        field: String,
        /// Validation failure reason
        reason: String,
    },

    /// Protocol error (generic)
    #[error("Protocol error: {0}")]
    Protocol(String),

    /// Invalid collection ID format
    #[error("Invalid collection ID: {0}")]
    InvalidCollectionId(String),

    /// Invalid CID format
    #[error("Invalid CID: {0}")]
    InvalidCid(String),

    /// Invalid peer ID
    #[error("Invalid peer ID: {0}")]
    InvalidPeerId(String),

    /// Timestamp error
    #[error("Timestamp error: {0}")]
    Timestamp(String),

    /// Replay attack detected
    #[error("Replay detected: sequence {0} is not greater than last seen {1}")]
    ReplayDetected(u64, u64),

    /// Message expired
    #[error("Message expired at timestamp {0}")]
    MessageExpired(u64),

    /// Clock skew too large
    #[error("Clock skew too large: message timestamp {message_ts}, local time {local_ts}")]
    ClockSkew {
        /// Message timestamp (Unix seconds)
        message_ts: u64,
        /// Local timestamp (Unix seconds)
        local_ts: u64,
    },

    /// Rate limited
    #[error("Rate limited: {0}")]
    RateLimited(String),

    /// Not authorized
    #[error("Not authorized: {0}")]
    NotAuthorized(String),

    /// Collection not found
    #[error("Collection not found: {0}")]
    CollectionNotFound(String),

    /// Manifest not found
    #[error("Manifest not found for collection: {0}")]
    ManifestNotFound(String),

    /// Invalid invite token
    #[error("Invalid invite token: {0}")]
    InvalidInvite(String),

    /// Already a member
    #[error("Already a member of collection: {0}")]
    AlreadyMember(String),

    /// Not a member
    #[error("Not a member of collection: {0}")]
    NotMember(String),

    /// Encryption error
    #[error("Encryption error: {0}")]
    Encryption(String),

    /// Decryption error
    #[error("Decryption error: {0}")]
    Decryption(String),

    /// Invalid offset in health probe
    #[error("Invalid offset: offset {offset} + length {length} exceeds item size {item_size}")]
    InvalidOffset {
        /// Byte offset requested
        offset: u64,
        /// Length requested
        length: u32,
        /// Actual item size
        item_size: u64,
    },

    /// Buffer overflow - prevents memory exhaustion
    #[error("Buffer overflow: size {size} exceeds maximum {max}")]
    BufferOverflow {
        /// Requested size
        size: usize,
        /// Maximum allowed
        max: usize,
    },

    /// Shard assignment error
    #[error("Shard assignment error: {0}")]
    ShardAssignment(String),

    /// Path traversal attempt detected
    #[error("Path traversal detected: {0}")]
    PathTraversal(String),
}

impl Error {
    /// Convert to an ErrorCode for wire protocol error messages
    pub fn to_error_code(&self) -> ErrorCode {
        match self {
            Error::Io(_) => ErrorCode::InternalError,
            Error::MessageTooLarge(_) => ErrorCode::MessageTooLarge,
            Error::InsufficientData { .. } => ErrorCode::ProtocolError,
            Error::InvalidMagic(_) => ErrorCode::ProtocolError,
            Error::CrcMismatch { .. } => ErrorCode::ProtocolError,
            Error::UnknownMessageType(_) => ErrorCode::ProtocolError,
            Error::CborSerialize(_) => ErrorCode::ProtocolError,
            Error::CborDeserialize(_) => ErrorCode::ProtocolError,
            Error::InvalidSignature(_) => ErrorCode::InvalidSignature,
            Error::SignatureVerificationFailed => ErrorCode::InvalidSignature,
            Error::MissingField(_) => ErrorCode::InvalidRequest,
            Error::InvalidField { .. } => ErrorCode::InvalidRequest,
            Error::Protocol(_) => ErrorCode::ProtocolError,
            Error::InvalidCollectionId(_) => ErrorCode::InvalidRequest,
            Error::InvalidCid(_) => ErrorCode::InvalidRequest,
            Error::InvalidPeerId(_) => ErrorCode::InvalidIdentity,
            Error::Timestamp(_) => ErrorCode::InvalidRequest,
            Error::ReplayDetected(_, _) => ErrorCode::InvalidRequest,
            Error::MessageExpired(_) => ErrorCode::InvalidRequest,
            Error::ClockSkew { .. } => ErrorCode::InvalidRequest,
            Error::RateLimited(_) => ErrorCode::RateLimited,
            Error::NotAuthorized(_) => ErrorCode::NotAuthorized,
            Error::CollectionNotFound(_) => ErrorCode::UnknownCollection,
            Error::ManifestNotFound(_) => ErrorCode::ManifestNotFound,
            Error::InvalidInvite(_) => ErrorCode::InvalidInvite,
            Error::AlreadyMember(_) => ErrorCode::AlreadyMember,
            Error::NotMember(_) => ErrorCode::NotMember,
            Error::Encryption(_) => ErrorCode::InternalError,
            Error::Decryption(_) => ErrorCode::InternalError,
            Error::InvalidOffset { .. } => ErrorCode::InvalidOffset,
            Error::BufferOverflow { .. } => ErrorCode::MessageTooLarge,
            Error::ShardAssignment(_) => ErrorCode::InternalError,
            Error::PathTraversal(_) => ErrorCode::InvalidRequest,
        }
    }
}

/// DCPP protocol error response that can be sent over the wire
#[derive(Debug, Clone)]
pub struct ProtocolError {
    /// Error code from DCPP registry
    pub code: ErrorCode,
    /// Human-readable error description
    pub message: String,
    /// Message type that caused the error
    pub request_type: u16,
}

impl ProtocolError {
    /// Create a new protocol error
    pub fn new(code: ErrorCode, message: impl Into<String>, request_type: u16) -> Self {
        let message = format_protocol_message(message.into());
        Self {
            code,
            message,
            request_type,
        }
    }

    /// Create from an Error
    pub fn from_error(error: &Error, request_type: u16) -> Self {
        Self {
            code: error.to_error_code(),
            message: format_protocol_message(error.to_string()),
            request_type,
        }
    }
}

fn format_protocol_message(message: String) -> String {
    if message.starts_with("protocol: ") {
        message
    } else {
        format!("protocol: {}", message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_to_code_mapping() {
        assert_eq!(
            Error::MessageTooLarge(100).to_error_code(),
            ErrorCode::MessageTooLarge
        );
        assert_eq!(
            Error::RateLimited("test".to_string()).to_error_code(),
            ErrorCode::RateLimited
        );
        assert_eq!(
            Error::NotAuthorized("test".to_string()).to_error_code(),
            ErrorCode::NotAuthorized
        );
        assert_eq!(
            Error::CollectionNotFound("test".to_string()).to_error_code(),
            ErrorCode::UnknownCollection
        );
        assert_eq!(
            Error::ManifestNotFound("test".to_string()).to_error_code(),
            ErrorCode::ManifestNotFound
        );
        assert_eq!(
            Error::InvalidInvite("test".to_string()).to_error_code(),
            ErrorCode::InvalidInvite
        );
        assert_eq!(
            Error::AlreadyMember("test".to_string()).to_error_code(),
            ErrorCode::AlreadyMember
        );
        assert_eq!(
            Error::NotMember("test".to_string()).to_error_code(),
            ErrorCode::NotMember
        );
        assert_eq!(
            Error::SignatureVerificationFailed.to_error_code(),
            ErrorCode::InvalidSignature
        );
    }

    #[test]
    fn test_protocol_error_creation() {
        let err = ProtocolError::new(ErrorCode::UnknownCollection, "Collection not found", 0x0003);
        assert_eq!(err.code, ErrorCode::UnknownCollection);
        assert_eq!(err.message, "protocol: Collection not found");
        assert_eq!(err.request_type, 0x0003);
    }

    #[test]
    fn test_protocol_error_from_error() {
        let error = Error::CollectionNotFound("test-collection".to_string());
        let proto_err = ProtocolError::from_error(&error, 0x0003);

        assert_eq!(proto_err.code, ErrorCode::UnknownCollection);
        assert!(proto_err.message.contains("test-collection"));
        assert_eq!(proto_err.request_type, 0x0003);
    }

    #[test]
    fn test_error_display() {
        let err = Error::MessageTooLarge(50_000_000);
        assert!(err.to_string().contains("50000000"));
        assert!(err.to_string().contains("bytes"));

        let err = Error::CrcMismatch {
            expected: 0x12345678,
            actual: 0xABCDEF00,
        };
        assert!(err.to_string().contains("12345678"));
        assert!(err.to_string().contains("ABCDEF00"));

        let err = Error::InvalidOffset {
            offset: 1000,
            length: 500,
            item_size: 1200,
        };
        assert!(err.to_string().contains("1000"));
        assert!(err.to_string().contains("500"));
        assert!(err.to_string().contains("1200"));
    }
}
