//! DCPP Wire Protocol Framing
//!
//! This module implements DCPP framing as defined in Section 5 of the RFC.
//!
//! The framing format is the full envelope (formerly "Profile 1"):
//! - Magic + Version + Type + RequestID + Length + CRC32C + CBOR payload

use crate::error::{Error, Result};
use crate::types::{MessageType, MAGIC_BYTES, MAX_MESSAGE_SIZE};
use bytes::{BufMut, BytesMut};
use std::io::Read;

/// Profile 1 framing: Full envelope for raw TCP/UDP
///
/// Format (per RFC Section 5.1):
/// ```text
/// ┌─────────────────────────────────────────┐
/// │  Magic (4 bytes): 0x44435050 ("DCPP")   │
/// ├─────────────────────────────────────────┤
/// │  Version (2 bytes): 0x0100 (v1.0)       │  <- Big-endian, major.minor
/// ├─────────────────────────────────────────┤
/// │  Type (2 bytes): Message type code      │  <- Big-endian
/// ├─────────────────────────────────────────┤
/// │  Request ID (4 bytes): Correlation ID   │  <- For request/response matching
/// ├─────────────────────────────────────────┤
/// │  Length (4 bytes): Payload length       │  <- Big-endian, unsigned
/// ├─────────────────────────────────────────┤
/// │  CRC32 (4 bytes): Payload checksum      │  <- CRC-32C (Castagnoli)
/// ├─────────────────────────────────────────┤
/// │  Payload (variable): CBOR message       │
/// └─────────────────────────────────────────┘
/// ```
///
/// Total header size: 20 bytes (4+2+2+4+4+4)
pub struct Profile1;

/// Profile 1 header size in bytes (with Request ID per RFC Section 5.1.2)
/// Format: Magic(4) + Version(2) + Type(2) + RequestID(4) + Length(4) + CRC32(4) = 20 bytes
pub const PROFILE1_HEADER_SIZE: usize = 20;

/// Protocol version for DCPP/1.0 (0x0100 = major 1, minor 0)
pub const PROTOCOL_VERSION_1_0: u16 = 0x0100;

/// Decoded Profile 1 frame with request ID
#[derive(Debug, Clone)]
pub struct DecodedFrame {
    /// Message type
    pub message_type: MessageType,
    /// Request ID for correlation
    pub request_id: u32,
    /// Decoded payload
    pub payload: Vec<u8>,
}

impl Profile1 {
    /// Encode a message with Profile 1 framing
    ///
    /// Uses a random request ID for correlation. Use `encode_with_request_id` for specific ID.
    pub fn encode(message_type: MessageType, payload: &[u8]) -> Result<Vec<u8>> {
        // Generate random request ID
        let request_id: u32 = rand::random();
        Self::encode_with_request_id(message_type, payload, request_id)
    }

    /// Encode a message with Profile 1 framing and specific request ID
    ///
    /// Request ID is used for request/response correlation and distributed tracing.
    pub fn encode_with_request_id(
        message_type: MessageType,
        payload: &[u8],
        request_id: u32,
    ) -> Result<Vec<u8>> {
        if payload.len() > MAX_MESSAGE_SIZE {
            return Err(Error::MessageTooLarge(payload.len()));
        }

        let mut buf = Vec::with_capacity(PROFILE1_HEADER_SIZE + payload.len());

        // Write magic bytes (4 bytes)
        buf.put_u32(MAGIC_BYTES);

        // Write version (2 bytes, big-endian) - 0x0100 for DCPP/1.0
        buf.put_u16(PROTOCOL_VERSION_1_0);

        // Write message type (2 bytes, big-endian)
        buf.put_u16(message_type.to_u16());

        // Write request ID (4 bytes, big-endian) - for correlation
        buf.put_u32(request_id);

        // Write length (4 bytes, big-endian)
        buf.put_u32(payload.len() as u32);

        // Calculate and write CRC32C checksum of payload
        let crc = crc32c::crc32c(payload);
        buf.put_u32(crc);

        // Write payload
        buf.extend_from_slice(payload);

        Ok(buf)
    }

    /// Decode a message with Profile 1 framing
    ///
    /// Returns (message_type, payload). Use `decode_full` to also get the request ID.
    pub fn decode(data: &[u8]) -> Result<(MessageType, Vec<u8>)> {
        let frame = Self::decode_full(data)?;
        Ok((frame.message_type, frame.payload))
    }

    /// Decode a message with Profile 1 framing, including request ID
    ///
    /// Returns DecodedFrame with message_type, request_id, and payload.
    pub fn decode_full(data: &[u8]) -> Result<DecodedFrame> {
        if data.len() < PROFILE1_HEADER_SIZE {
            return Err(Error::InsufficientData {
                expected: PROFILE1_HEADER_SIZE,
                actual: data.len(),
            });
        }

        let mut cursor = std::io::Cursor::new(data);

        // Read and verify magic bytes (4 bytes)
        let mut magic_buf = [0u8; 4];
        cursor.read_exact(&mut magic_buf).map_err(Error::Io)?;
        let magic = u32::from_be_bytes(magic_buf);
        if magic != MAGIC_BYTES {
            return Err(Error::InvalidMagic(magic));
        }

        // Read version (2 bytes, big-endian)
        let mut version_buf = [0u8; 2];
        cursor.read_exact(&mut version_buf).map_err(Error::Io)?;
        let version = u16::from_be_bytes(version_buf);

        // Validate version: only accept 0x0100 (DCPP/1.0)
        // No legacy version support - strict validation per spec
        if version != PROTOCOL_VERSION_1_0 {
            return Err(Error::Protocol(format!(
                "Unsupported protocol version: 0x{:04X}. Expected 0x0100 (DCPP/1.0)",
                version
            )));
        }

        // Read message type (2 bytes, big-endian)
        let mut type_buf = [0u8; 2];
        cursor.read_exact(&mut type_buf).map_err(Error::Io)?;
        let type_code = u16::from_be_bytes(type_buf);
        let message_type =
            MessageType::from_u16(type_code).ok_or(Error::UnknownMessageType(type_code))?;

        // Read request ID (4 bytes, big-endian) - for correlation
        let mut request_id_buf = [0u8; 4];
        cursor.read_exact(&mut request_id_buf).map_err(Error::Io)?;
        let request_id = u32::from_be_bytes(request_id_buf);

        // Read length (4 bytes, big-endian)
        let mut length_buf = [0u8; 4];
        cursor.read_exact(&mut length_buf).map_err(Error::Io)?;
        let length = u32::from_be_bytes(length_buf) as usize;

        if length > MAX_MESSAGE_SIZE {
            return Err(Error::MessageTooLarge(length));
        }

        // Read expected CRC32C (4 bytes)
        let mut crc_buf = [0u8; 4];
        cursor.read_exact(&mut crc_buf).map_err(Error::Io)?;
        let expected_crc = u32::from_be_bytes(crc_buf);

        // Read payload
        let pos = cursor.position() as usize;
        let remaining = &data[pos..];

        if remaining.len() < length {
            return Err(Error::InsufficientData {
                expected: length,
                actual: remaining.len(),
            });
        }

        let payload = &remaining[..length];

        // Verify CRC32C checksum
        let actual_crc = crc32c::crc32c(payload);
        if actual_crc != expected_crc {
            return Err(Error::CrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        Ok(DecodedFrame {
            message_type,
            request_id,
            payload: payload.to_vec(),
        })
    }

    /// Calculate the total message size for a given payload length
    pub fn total_size(payload_len: usize) -> usize {
        PROFILE1_HEADER_SIZE + payload_len
    }

    /// Check if data starts with DCPP magic bytes
    pub fn has_magic(data: &[u8]) -> bool {
        if data.len() < 4 {
            return false;
        }
        let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        magic == MAGIC_BYTES
    }
}

/// Maximum buffer size for frame reader (1 MB)
/// Prevents memory exhaustion from malicious peers sending unbounded data
pub const MAX_FRAME_BUFFER_SIZE: usize = 1024 * 1024;

/// Frame reader for streaming data
pub struct FrameReader {
    profile: FramingProfile,
    buffer: BytesMut,
    /// Maximum allowed buffer size (default: 1 MB)
    max_buffer_size: usize,
}

/// Framing profile selection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramingProfile {
    /// Full envelope framing (production)
    Profile1,
}

impl FrameReader {
    /// Create a new frame reader with the specified profile
    pub fn new(profile: FramingProfile) -> Self {
        Self {
            profile,
            buffer: BytesMut::with_capacity(4096),
            max_buffer_size: MAX_FRAME_BUFFER_SIZE,
        }
    }

    /// Create a new frame reader with custom buffer size limit
    pub fn with_max_buffer_size(profile: FramingProfile, max_buffer_size: usize) -> Self {
        Self {
            profile,
            buffer: BytesMut::with_capacity(4096.min(max_buffer_size)),
            max_buffer_size,
        }
    }

    /// Add data to the internal buffer
    ///
    /// Returns an error if the buffer would exceed the maximum size.
    pub fn extend(&mut self, data: &[u8]) -> Result<()> {
        if self.buffer.len() + data.len() > self.max_buffer_size {
            return Err(Error::BufferOverflow {
                size: self.buffer.len() + data.len(),
                max: self.max_buffer_size,
            });
        }
        self.buffer.extend_from_slice(data);
        Ok(())
    }

    /// Add data to the internal buffer (legacy, panics on overflow)
    #[deprecated(note = "Use extend() which returns Result")]
    pub fn extend_unchecked(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }

    /// Get current buffer size
    pub fn buffer_len(&self) -> usize {
        self.buffer.len()
    }

    /// Get maximum buffer size
    pub fn max_buffer_size(&self) -> usize {
        self.max_buffer_size
    }

    /// Try to read a complete frame from the buffer
    ///
    /// Returns None if more data is needed.
    /// Note: For Profile1, this discards the request ID. Use `try_read_frame_full()`
    /// to get the request ID for request/response correlation per RFC 5.1.2.
    pub fn try_read_frame(&mut self) -> Result<Option<(MessageType, Vec<u8>)>> {
        match self.profile {
            FramingProfile::Profile1 => self.try_read_profile1(),
        }
    }

    /// Try to read a complete frame from the buffer, including request ID (Profile1 only)
    ///
    /// Returns None if more data is needed.
    /// For Profile1, returns `DecodedFrame` which includes the request ID for
    /// request/response correlation per RFC Section 5.1.2.
    pub fn try_read_frame_full(&mut self) -> Result<Option<DecodedFrame>> {
        match self.profile {
            FramingProfile::Profile1 => self.try_read_profile1_full(),
        }
    }

    fn try_read_profile1(&mut self) -> Result<Option<(MessageType, Vec<u8>)>> {
        if self.buffer.len() < PROFILE1_HEADER_SIZE {
            return Ok(None);
        }

        // Read length from header (bytes 12-15, after Magic+Version+Type+RequestID)
        let length = u32::from_be_bytes([
            self.buffer[12],
            self.buffer[13],
            self.buffer[14],
            self.buffer[15],
        ]) as usize;

        if length > MAX_MESSAGE_SIZE {
            return Err(Error::MessageTooLarge(length));
        }

        let total_size = PROFILE1_HEADER_SIZE + length;

        if self.buffer.len() < total_size {
            return Ok(None); // Need more data
        }

        // We have a complete frame
        let frame_data = self.buffer.split_to(total_size);
        Profile1::decode(&frame_data).map(Some)
    }

    fn try_read_profile1_full(&mut self) -> Result<Option<DecodedFrame>> {
        if self.buffer.len() < PROFILE1_HEADER_SIZE {
            return Ok(None);
        }

        // Read length from header (bytes 12-15, after Magic+Version+Type+RequestID)
        let length = u32::from_be_bytes([
            self.buffer[12],
            self.buffer[13],
            self.buffer[14],
            self.buffer[15],
        ]) as usize;

        if length > MAX_MESSAGE_SIZE {
            return Err(Error::MessageTooLarge(length));
        }

        let total_size = PROFILE1_HEADER_SIZE + length;

        if self.buffer.len() < total_size {
            return Ok(None); // Need more data
        }

        // We have a complete frame
        let frame_data = self.buffer.split_to(total_size);
        Profile1::decode_full(&frame_data).map(Some)
    }
}

/// Frame writer for streaming data
pub struct FrameWriter {
    profile: FramingProfile,
}

impl FrameWriter {
    /// Create a new frame writer with the specified profile
    pub fn new(profile: FramingProfile) -> Self {
        Self { profile }
    }

    /// Encode a message according to the configured profile
    ///
    /// Generates a new random request ID. For responses that must echo
    /// the request ID per RFC 5.1.2, use `encode_with_request_id` instead.
    pub fn encode(&self, message_type: MessageType, payload: &[u8]) -> Result<Vec<u8>> {
        match self.profile {
            FramingProfile::Profile1 => Profile1::encode(message_type, payload),
        }
    }

    /// Encode a message with a specific request ID (for response correlation)
    ///
    /// Per RFC Section 5.1.2, responses MUST echo the request's ID.
    /// Use this method when encoding responses to include the request ID
    /// from the incoming request.
    ///
    pub fn encode_with_request_id(
        &self,
        message_type: MessageType,
        payload: &[u8],
        request_id: u32,
    ) -> Result<Vec<u8>> {
        match self.profile {
            FramingProfile::Profile1 => {
                Profile1::encode_with_request_id(message_type, payload, request_id)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profile1_encode_decode_hello() {
        let payload = b"test payload";
        let encoded = Profile1::encode(MessageType::Hello, payload).unwrap();

        // Check magic bytes
        assert!(Profile1::has_magic(&encoded));

        let (msg_type, decoded_payload) = Profile1::decode(&encoded).unwrap();
        assert_eq!(msg_type, MessageType::Hello);
        assert_eq!(decoded_payload, payload);
    }

    #[test]
    fn test_profile1_encode_decode_all_message_types() {
        let test_types = [
            MessageType::Hello,
            MessageType::Announce,
            MessageType::GetManifest,
            MessageType::Manifest,
            MessageType::GetPeers,
            MessageType::Peers,
            MessageType::HealthProbe,
            MessageType::HealthResponse,
            MessageType::Goodbye,
            MessageType::Error,
            MessageType::Invite,
            MessageType::Join,
            MessageType::JoinAck,
            MessageType::Leave,
            MessageType::Revoke,
            MessageType::GetMembers,
            MessageType::Members,
        ];

        for msg_type in test_types {
            let payload = format!("payload for {:?}", msg_type).into_bytes();
            let encoded = Profile1::encode(msg_type, &payload).unwrap();
            let (decoded_type, decoded_payload) = Profile1::decode(&encoded).unwrap();
            assert_eq!(decoded_type, msg_type);
            assert_eq!(decoded_payload, payload);
        }
    }

    #[test]
    fn test_profile1_empty_payload() {
        let encoded = Profile1::encode(MessageType::Goodbye, &[]).unwrap();
        let (msg_type, payload) = Profile1::decode(&encoded).unwrap();
        assert_eq!(msg_type, MessageType::Goodbye);
        assert!(payload.is_empty());
    }

    #[test]
    fn test_profile1_crc_verification() {
        let payload = b"test payload";
        let mut encoded = Profile1::encode(MessageType::Hello, payload).unwrap();

        // Corrupt the payload
        let last_idx = encoded.len() - 1;
        encoded[last_idx] ^= 0xFF;

        let result = Profile1::decode(&encoded);
        assert!(matches!(result, Err(Error::CrcMismatch { .. })));
    }

    #[test]
    fn test_profile1_invalid_magic() {
        // Build a 20-byte header with invalid magic
        let mut data = vec![0x00, 0x00, 0x00, 0x00]; // Invalid magic
        data.extend_from_slice(&[0x01, 0x00]); // Version: 0x0100
        data.extend_from_slice(&[0x00, 0x01]); // Type: HELLO
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Request ID
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Length: 0
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // CRC: 0

        let result = Profile1::decode(&data);
        assert!(matches!(result, Err(Error::InvalidMagic(_))));
    }

    #[test]
    fn test_profile1_invalid_version() {
        // Build a 20-byte header with invalid version (legacy 0x0000)
        let mut data = vec![0x44, 0x43, 0x50, 0x50]; // Valid magic "DCPP"
        data.extend_from_slice(&[0x00, 0x00]); // Version: 0x0000 (legacy - now rejected)
        data.extend_from_slice(&[0x00, 0x01]); // Type: HELLO
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Request ID
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Length: 0
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // CRC: 0 (empty payload CRC)

        let result = Profile1::decode(&data);
        assert!(matches!(result, Err(Error::Protocol(_))));
    }

    #[test]
    fn test_profile1_message_too_large() {
        let payload = vec![0u8; MAX_MESSAGE_SIZE + 1];
        let result = Profile1::encode(MessageType::Hello, &payload);
        assert!(matches!(result, Err(Error::MessageTooLarge(_))));
    }

    #[test]
    fn test_profile1_insufficient_data() {
        let result = Profile1::decode(&[0x44, 0x43, 0x50, 0x50]); // Only magic
        assert!(matches!(result, Err(Error::InsufficientData { .. })));
    }

    #[test]
    fn test_profile1_has_magic() {
        assert!(Profile1::has_magic(&[0x44, 0x43, 0x50, 0x50]));
        assert!(!Profile1::has_magic(&[0x00, 0x00, 0x00, 0x00]));
        assert!(!Profile1::has_magic(&[0x44, 0x43, 0x50])); // Too short
    }

    #[test]
    fn test_profile1_header_size() {
        // Header: Magic(4) + Version(2) + Type(2) + RequestID(4) + Length(4) + CRC32(4) = 20
        assert_eq!(PROFILE1_HEADER_SIZE, 20);
    }

    #[test]
    fn test_profile1_total_size() {
        assert_eq!(Profile1::total_size(0), 20);
        assert_eq!(Profile1::total_size(100), 120);
        assert_eq!(Profile1::total_size(1000), 1020);
    }

    #[test]
    fn test_profile1_request_id_correlation() {
        let payload = b"test payload";
        let request_id = 0x12345678u32;

        let encoded =
            Profile1::encode_with_request_id(MessageType::Hello, payload, request_id).unwrap();
        let frame = Profile1::decode_full(&encoded).unwrap();

        assert_eq!(frame.message_type, MessageType::Hello);
        assert_eq!(frame.request_id, request_id);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn test_frame_reader_profile1() {
        let mut reader = FrameReader::new(FramingProfile::Profile1);

        let payload1 = b"hello world";
        let encoded1 = Profile1::encode(MessageType::Hello, payload1).unwrap();

        let payload2 = b"goodbye";
        let encoded2 = Profile1::encode(MessageType::Goodbye, payload2).unwrap();

        // Feed data in chunks
        reader.extend(&encoded1[..10]).unwrap();
        assert!(reader.try_read_frame().unwrap().is_none());

        reader.extend(&encoded1[10..]).unwrap();
        let (msg_type, payload) = reader.try_read_frame().unwrap().unwrap();
        assert_eq!(msg_type, MessageType::Hello);
        assert_eq!(payload, payload1);

        // Feed second message
        reader.extend(&encoded2).unwrap();
        let (msg_type, payload) = reader.try_read_frame().unwrap().unwrap();
        assert_eq!(msg_type, MessageType::Goodbye);
        assert_eq!(payload, payload2);
    }

    #[test]
    fn test_frame_writer_profile1() {
        let writer = FrameWriter::new(FramingProfile::Profile1);
        let payload = b"test";
        let encoded = writer.encode(MessageType::Hello, payload).unwrap();

        let (msg_type, decoded) = Profile1::decode(&encoded).unwrap();
        assert_eq!(msg_type, MessageType::Hello);
        assert_eq!(decoded, payload);
    }

    #[test]
    fn test_crc32c_checksum() {
        // Test vectors for CRC-32C (Castagnoli)
        let data = b"123456789";
        let crc = crc32c::crc32c(data);
        // CRC-32C of "123456789" should be 0xE3069283
        assert_eq!(crc, 0xE3069283);
    }

    #[test]
    fn test_frame_reader_try_read_frame_full_profile1() {
        // Test that try_read_frame_full returns the request ID (RFC 5.1.2)
        let mut reader = FrameReader::new(FramingProfile::Profile1);

        let payload = b"test payload for correlation";
        let request_id = 0xDEADBEEFu32;
        let encoded =
            Profile1::encode_with_request_id(MessageType::Hello, payload, request_id).unwrap();

        reader.extend(&encoded).unwrap();

        let frame = reader.try_read_frame_full().unwrap().unwrap();
        assert_eq!(frame.message_type, MessageType::Hello);
        assert_eq!(frame.request_id, request_id);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn test_frame_writer_encode_with_request_id() {
        // Test that encode_with_request_id preserves the request ID (RFC 5.1.2)
        let writer = FrameWriter::new(FramingProfile::Profile1);
        let payload = b"response payload";
        let request_id = 0x12345678u32;

        let encoded = writer
            .encode_with_request_id(MessageType::Peers, payload, request_id)
            .unwrap();

        // Decode and verify request ID is preserved
        let frame = Profile1::decode_full(&encoded).unwrap();
        assert_eq!(frame.message_type, MessageType::Peers);
        assert_eq!(frame.request_id, request_id);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn test_request_response_correlation_flow() {
        // Full round-trip test simulating RFC 5.1.2 compliance:
        // Client sends request with ID X, server responds with same ID X
        let request_id = 0xCAFEBABEu32;

        // Client creates request
        let request_payload = b"GET_PEERS request";
        let request_frame =
            Profile1::encode_with_request_id(MessageType::GetPeers, request_payload, request_id)
                .unwrap();

        // Server receives request (using FrameReader)
        let mut server_reader = FrameReader::new(FramingProfile::Profile1);
        server_reader.extend(&request_frame).unwrap();
        let incoming = server_reader.try_read_frame_full().unwrap().unwrap();

        // Verify server got the right request ID
        assert_eq!(incoming.request_id, request_id);
        assert_eq!(incoming.message_type, MessageType::GetPeers);

        // Server creates response echoing the request ID (per RFC 5.1.2)
        let server_writer = FrameWriter::new(FramingProfile::Profile1);
        let response_payload = b"PEERS response";
        let response_frame = server_writer
            .encode_with_request_id(
                MessageType::Peers,
                response_payload,
                incoming.request_id, // Echo the request ID
            )
            .unwrap();

        // Client receives response (using FrameReader)
        let mut client_reader = FrameReader::new(FramingProfile::Profile1);
        client_reader.extend(&response_frame).unwrap();
        let response = client_reader.try_read_frame_full().unwrap().unwrap();

        // Verify client can correlate response to original request
        assert_eq!(response.request_id, request_id);
        assert_eq!(response.message_type, MessageType::Peers);
        assert_eq!(response.payload, response_payload);
    }
}
