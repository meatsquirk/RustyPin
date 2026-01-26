//! Message Validation Module
//!
//! This module provides validation utilities for DCPP messages including:
//! - Clock skew validation (Section 13.2 - Replay Protection)
//! - Forward compatibility for unknown capabilities (Section 6.2)
//! - Request ID correlation tracking
//!
//! Per RFC Section 13.2: Messages with timestamps deviating more than
//! 5 minutes from local time MUST be rejected.
//!
//! Per RFC Section 6.2: Unknown capabilities MUST be ignored (not rejected).

use std::collections::HashMap;

use crate::types::{
    registry, unix_timestamp_secs, Capability, ErrorCode, CLOCK_SKEW_TOLERANCE_SECONDS,
};

/// Result of message validation
#[derive(Debug, Clone)]
pub enum ValidationResult {
    /// Message is valid
    Valid,
    /// Message has invalid timestamp (too old or too new)
    InvalidTimestamp {
        /// Timestamp in message
        message_timestamp: u64,
        /// Local clock time
        local_timestamp: u64,
        /// Clock difference in seconds
        skew_seconds: i64,
    },
    /// Message has expired (for ANNOUNCE messages)
    Expired {
        /// Expiration timestamp
        expires_at: u64,
        /// Current time
        current_time: u64,
    },
    /// Message is a replay (duplicate announce_seq)
    ReplayDetected {
        /// Sequence number seen
        announce_seq: u64,
        /// Sender node ID
        node_id: Vec<u8>,
    },
}

impl ValidationResult {
    /// Convert to an error code if validation failed
    pub fn to_error_code(&self) -> Option<ErrorCode> {
        match self {
            ValidationResult::Valid => None,
            ValidationResult::InvalidTimestamp { .. } => Some(ErrorCode::ProtocolError),
            ValidationResult::Expired { .. } => Some(ErrorCode::InvalidRequest),
            ValidationResult::ReplayDetected { .. } => Some(ErrorCode::InvalidRequest),
        }
    }

    /// Check if validation passed
    pub fn is_valid(&self) -> bool {
        matches!(self, ValidationResult::Valid)
    }
}

/// Message validator for DCPP protocol
///
/// Handles:
/// - Timestamp validation (clock skew within 5 minutes)
/// - ANNOUNCE replay detection (tracking announce_seq per node)
/// - Request ID correlation
#[derive(Debug, Default)]
pub struct MessageValidator {
    /// Track last announce_seq per node_id to detect replays
    /// Key: node_id (hex), Value: last seen announce_seq
    announce_seq_tracker: HashMap<String, u64>,

    /// Track pending requests for correlation
    /// Key: request_id, Value: (message_type, timestamp)
    pending_requests: HashMap<u32, PendingRequest>,

    /// Next request ID to assign
    next_request_id: u32,
}

/// A pending request awaiting response
#[derive(Debug, Clone)]
pub struct PendingRequest {
    /// The message type that was sent
    pub message_type: u16,
    /// When the request was sent (Unix timestamp)
    pub sent_at: u64,
    /// Optional context data
    pub context: Option<String>,
}

impl MessageValidator {
    /// Create a new message validator
    pub fn new() -> Self {
        Self::default()
    }

    fn check_announce_timestamp(&self, timestamp: u64) -> Option<ValidationResult> {
        let result = self.validate_timestamp(timestamp);
        if result.is_valid() {
            None
        } else {
            Some(result)
        }
    }

    fn check_announce_expiry(&self, expires_at: u64) -> Option<ValidationResult> {
        let now = unix_timestamp_secs();
        if expires_at <= now {
            Some(ValidationResult::Expired {
                expires_at,
                current_time: now,
            })
        } else {
            None
        }
    }

    fn check_announce_replay(
        &mut self,
        node_id: &[u8],
        announce_seq: u64,
    ) -> Option<ValidationResult> {
        let node_id_hex = hex::encode(node_id);
        if let Some(&last_seq) = self.announce_seq_tracker.get(&node_id_hex) {
            if announce_seq <= last_seq {
                return Some(ValidationResult::ReplayDetected {
                    announce_seq,
                    node_id: node_id.to_vec(),
                });
            }
        }

        self.announce_seq_tracker.insert(node_id_hex, announce_seq);
        None
    }

    /// Validate a message timestamp against local time
    ///
    /// Per RFC Section 13.2: Messages with timestamps deviating more than
    /// 5 minutes from local time MUST be rejected.
    pub fn validate_timestamp(&self, message_timestamp: u64) -> ValidationResult {
        let local_timestamp = unix_timestamp_secs();
        let skew = if message_timestamp > local_timestamp {
            (message_timestamp - local_timestamp) as i64
        } else {
            -((local_timestamp - message_timestamp) as i64)
        };

        if skew.unsigned_abs() > CLOCK_SKEW_TOLERANCE_SECONDS {
            ValidationResult::InvalidTimestamp {
                message_timestamp,
                local_timestamp,
                skew_seconds: skew,
            }
        } else {
            ValidationResult::Valid
        }
    }

    /// Validate ANNOUNCE message for replay attacks
    ///
    /// Checks:
    /// 1. Timestamp is within clock skew tolerance
    /// 2. Message hasn't expired (expires_at > now)
    /// 3. announce_seq is greater than last seen for this node
    pub fn validate_announce(
        &mut self,
        node_id: &[u8],
        timestamp: u64,
        expires_at: u64,
        announce_seq: u64,
    ) -> ValidationResult {
        if let Some(result) = self.check_announce_timestamp(timestamp) {
            return result;
        }

        if let Some(result) = self.check_announce_expiry(expires_at) {
            return result;
        }

        self.check_announce_replay(node_id, announce_seq)
            .unwrap_or(ValidationResult::Valid)
    }

    /// Generate a new request ID for outgoing messages
    pub fn next_request_id(&mut self) -> u32 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        // Skip 0 as it's often used as "no request ID"
        if self.next_request_id == 0 {
            self.next_request_id = 1;
        }
        id
    }

    /// Register a pending request for correlation
    pub fn register_request(
        &mut self,
        request_id: u32,
        message_type: u16,
        context: Option<String>,
    ) {
        self.pending_requests.insert(
            request_id,
            PendingRequest {
                message_type,
                sent_at: unix_timestamp_secs(),
                context,
            },
        );
    }

    /// Correlate a response with its original request
    ///
    /// Returns the original request info if found, removing it from tracking.
    pub fn correlate_response(&mut self, request_id: u32) -> Option<PendingRequest> {
        self.pending_requests.remove(&request_id)
    }

    /// Clean up old pending requests (older than timeout_seconds)
    pub fn cleanup_stale_requests(&mut self, timeout_seconds: u64) {
        let now = unix_timestamp_secs();
        self.pending_requests
            .retain(|_, req| now.saturating_sub(req.sent_at) < timeout_seconds);
    }

    /// Get count of pending requests
    pub fn pending_request_count(&self) -> usize {
        self.pending_requests.len()
    }
}

/// Process capabilities with forward compatibility
///
/// Per RFC Section 6.2: Unknown capabilities MUST be ignored (not rejected).
/// This function filters out unknown capabilities and returns only known ones.
///
/// # Example
/// ```
/// use dcpp_wire_protocol::validation::filter_capabilities;
/// use dcpp_wire_protocol::Capability;
///
/// let caps = vec![
///     Capability::Guardian,
///     Capability::Unknown("future-cap".to_string()),
///     Capability::Seeder,
/// ];
/// let filtered = filter_capabilities(&caps);
/// assert_eq!(filtered.len(), 2);
/// ```
pub fn filter_capabilities(capabilities: &[Capability]) -> Vec<Capability> {
    registry::filter_capabilities(capabilities)
}

/// Check if a capability is known (not an Unknown variant)
pub fn is_known_capability(cap: &Capability) -> bool {
    registry::is_known_capability(cap)
}

/// Parse capabilities from strings with forward compatibility
///
/// Unknown capability strings are preserved as Unknown variants
/// but can be filtered out using filter_capabilities().
pub fn parse_capabilities(capability_strings: &[String]) -> Vec<Capability> {
    capability_strings
        .iter()
        .map(|s| match s.as_str() {
            "guardian" => Capability::Guardian,
            "seeder" => Capability::Seeder,
            "observer" => Capability::Observer,
            "light" => Capability::Light,
            "private" => Capability::Private,
            "gossip" => Capability::Gossip,
            _ => Capability::Unknown(s.clone()),
        })
        .collect()
}

// =============================================================================
// Enhanced ANNOUNCE Handling (RFC Section 7.4, 7.5)
// =============================================================================

use crate::manifest::Manifest;
use crate::manifest_verify::ManifestVerificationPipeline;
use crate::storage::GenesisStore;

/// Status of ANNOUNCE handling result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnounceHandleStatus {
    /// ANNOUNCE accepted, collections valid.
    Accepted,
    /// ANNOUNCE rejected (validation failed).
    Rejected,
    /// Some collections accepted, some rejected.
    PartiallyAccepted,
    /// Unknown manifests need fetching.
    FetchNeeded,
}

/// Verification result for a single collection in an ANNOUNCE.
#[derive(Debug, Clone)]
pub struct CollectionVerificationResult {
    /// Collection ID.
    pub collection_id: String,
    /// Manifest CID.
    pub manifest_cid: String,
    /// Whether this collection was accepted.
    pub accepted: bool,
    /// Whether manifest fetch is needed.
    pub needs_fetch: bool,
    /// Human-readable message.
    pub message: String,
    /// Whether this is a TOFU conflict.
    pub is_conflict: bool,
}

/// Result of handling an ANNOUNCE message.
#[derive(Debug, Clone)]
pub struct AnnounceHandleResult {
    /// Overall status.
    pub status: AnnounceHandleStatus,
    /// Basic validation result.
    pub validation_result: ValidationResult,
    /// Per-collection verification results.
    pub collection_results: Vec<CollectionVerificationResult>,
    /// Collection IDs that need manifest fetching.
    pub collections_to_fetch: Vec<String>,
}

impl AnnounceHandleResult {
    /// Check if ANNOUNCE was accepted.
    pub fn is_accepted(&self) -> bool {
        matches!(
            self.status,
            AnnounceHandleStatus::Accepted
                | AnnounceHandleStatus::PartiallyAccepted
                | AnnounceHandleStatus::FetchNeeded
        )
    }

    /// Get list of rejected collection IDs.
    pub fn rejected_collections(&self) -> Vec<String> {
        self.collection_results
            .iter()
            .filter(|r| !r.accepted && !r.needs_fetch)
            .map(|r| r.collection_id.clone())
            .collect()
    }

    /// Get list of collections with TOFU conflicts.
    pub fn conflicted_collections(&self) -> Vec<String> {
        self.collection_results
            .iter()
            .filter(|r| r.is_conflict)
            .map(|r| r.collection_id.clone())
            .collect()
    }
}

/// Collection announcement data for ANNOUNCE handling.
#[derive(Debug, Clone)]
pub struct CollectionAnnouncement {
    /// Collection ID.
    pub id: String,
    /// Manifest CID.
    pub manifest_cid: String,
    /// Coverage ratio (0.0-1.0).
    pub coverage: f32,
    /// Shard IDs (optional).
    pub shard_ids: Option<Vec<u32>>,
}

/// Enhanced ANNOUNCE handler with UCI-based verification.
///
/// Implements RFC Section 7.4: ANNOUNCE handling with manifest verification
/// using scheme-specific verifiers.
pub struct EnhancedAnnounceHandler<'a, G: GenesisStore> {
    validator: &'a mut MessageValidator,
    verification_pipeline: Option<ManifestVerificationPipeline<'a, G>>,
    manifest_cache: &'a HashMap<String, Manifest>,
}

impl<'a, G: GenesisStore> EnhancedAnnounceHandler<'a, G> {
    /// Create a new enhanced ANNOUNCE handler.
    pub fn new(
        validator: &'a mut MessageValidator,
        verification_pipeline: Option<ManifestVerificationPipeline<'a, G>>,
        manifest_cache: &'a HashMap<String, Manifest>,
    ) -> Self {
        Self {
            validator,
            verification_pipeline,
            manifest_cache,
        }
    }

    /// Handle an incoming ANNOUNCE message with verification.
    pub fn handle_announce(
        &mut self,
        node_id: &[u8],
        timestamp: u64,
        expires_at: u64,
        announce_seq: u64,
        collections: &[CollectionAnnouncement],
    ) -> AnnounceHandleResult {
        // Step 1: Basic validation (timestamp, expiry, replay)
        let validation_result =
            self.validator
                .validate_announce(node_id, timestamp, expires_at, announce_seq);

        if !validation_result.is_valid() {
            return AnnounceHandleResult {
                status: AnnounceHandleStatus::Rejected,
                validation_result,
                collection_results: Vec::new(),
                collections_to_fetch: Vec::new(),
            };
        }

        // Step 2: Process each collection
        let mut collection_results = Vec::new();
        let mut collections_to_fetch = Vec::new();
        let mut any_accepted = false;
        let mut any_rejected = false;

        for coll in collections {
            // Check if we have the manifest in cache
            let manifest = self.manifest_cache.get(&coll.manifest_cid);

            if manifest.is_none() {
                // Unknown manifest - need to fetch
                collection_results.push(CollectionVerificationResult {
                    collection_id: coll.id.clone(),
                    manifest_cid: coll.manifest_cid.clone(),
                    accepted: false,
                    needs_fetch: true,
                    message: "Manifest not in cache, fetch needed".to_string(),
                    is_conflict: false,
                });
                collections_to_fetch.push(coll.id.clone());
                continue;
            }

            let manifest = manifest.unwrap();

            // Verify against UCI scheme
            if let Some(ref pipeline) = self.verification_pipeline {
                let result = pipeline.verify(&coll.id, manifest, &coll.manifest_cid, None);

                if result.is_success() {
                    collection_results.push(CollectionVerificationResult {
                        collection_id: coll.id.clone(),
                        manifest_cid: coll.manifest_cid.clone(),
                        accepted: true,
                        needs_fetch: false,
                        message: result.message,
                        is_conflict: false,
                    });
                    any_accepted = true;
                } else if result.is_skipped() {
                    // Per RFC: skipped verification (unverifiable scheme) is non-fatal
                    // Accept with warning - chain/dns schemes may not have adapters configured
                    collection_results.push(CollectionVerificationResult {
                        collection_id: coll.id.clone(),
                        manifest_cid: coll.manifest_cid.clone(),
                        accepted: true,
                        needs_fetch: false,
                        message: format!("Verification skipped: {}", result.message),
                        is_conflict: false,
                    });
                    any_accepted = true;
                    log::warn!("Verification skipped for {}: {}", coll.id, result.message);
                } else if result.is_conflict() {
                    collection_results.push(CollectionVerificationResult {
                        collection_id: coll.id.clone(),
                        manifest_cid: coll.manifest_cid.clone(),
                        accepted: false,
                        needs_fetch: false,
                        message: result.message,
                        is_conflict: true,
                    });
                    any_rejected = true;
                    log::warn!(
                        "TOFU conflict for {} from {}",
                        coll.id,
                        hex::encode(&node_id[..8.min(node_id.len())])
                    );
                } else {
                    collection_results.push(CollectionVerificationResult {
                        collection_id: coll.id.clone(),
                        manifest_cid: coll.manifest_cid.clone(),
                        accepted: false,
                        needs_fetch: false,
                        message: result.message,
                        is_conflict: false,
                    });
                    any_rejected = true;
                }
            } else {
                // No verification pipeline - accept all with cached manifests
                collection_results.push(CollectionVerificationResult {
                    collection_id: coll.id.clone(),
                    manifest_cid: coll.manifest_cid.clone(),
                    accepted: true,
                    needs_fetch: false,
                    message: "Manifest in cache, verification skipped".to_string(),
                    is_conflict: false,
                });
                any_accepted = true;
            }
        }

        // Determine overall status
        let status = if !collections_to_fetch.is_empty() {
            AnnounceHandleStatus::FetchNeeded
        } else if any_accepted && any_rejected {
            AnnounceHandleStatus::PartiallyAccepted
        } else if any_accepted {
            AnnounceHandleStatus::Accepted
        } else {
            AnnounceHandleStatus::Rejected
        };

        AnnounceHandleResult {
            status,
            validation_result,
            collection_results,
            collections_to_fetch,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_timestamp_validation_valid() {
        let validator = MessageValidator::new();
        let now = unix_timestamp_secs();

        // Current time should be valid
        assert!(validator.validate_timestamp(now).is_valid());

        // Within 5 minutes should be valid
        assert!(validator.validate_timestamp(now + 60).is_valid());
        assert!(validator.validate_timestamp(now - 60).is_valid());
        assert!(validator.validate_timestamp(now + 299).is_valid());
        assert!(validator.validate_timestamp(now - 299).is_valid());
    }

    #[test]
    fn test_timestamp_validation_invalid() {
        let validator = MessageValidator::new();
        let now = unix_timestamp_secs();

        // Outside 5 minutes should be invalid
        let result = validator.validate_timestamp(now + 400);
        assert!(!result.is_valid());

        let result = validator.validate_timestamp(now - 400);
        assert!(!result.is_valid());
    }

    #[test]
    fn test_announce_replay_detection() {
        let mut validator = MessageValidator::new();
        let node_id = b"test_node_id";
        let now = unix_timestamp_secs();
        let expires = now + 3600;

        // First announce should be valid
        let result = validator.validate_announce(node_id, now, expires, 100);
        assert!(result.is_valid());

        // Higher seq should be valid
        let result = validator.validate_announce(node_id, now, expires, 101);
        assert!(result.is_valid());

        // Same seq should be replay
        let result = validator.validate_announce(node_id, now, expires, 101);
        assert!(!result.is_valid());
        assert!(matches!(result, ValidationResult::ReplayDetected { .. }));

        // Lower seq should be replay
        let result = validator.validate_announce(node_id, now, expires, 100);
        assert!(!result.is_valid());
    }

    #[test]
    fn test_announce_expiry() {
        let mut validator = MessageValidator::new();
        let node_id = b"test_node";
        let now = unix_timestamp_secs();

        // Expired message should be rejected
        let result = validator.validate_announce(node_id, now, now - 1, 1);
        assert!(!result.is_valid());
        assert!(matches!(result, ValidationResult::Expired { .. }));
    }

    #[test]
    fn test_request_id_correlation() {
        let mut validator = MessageValidator::new();

        // Generate request IDs
        let id1 = validator.next_request_id();
        let id2 = validator.next_request_id();
        assert_ne!(id1, id2);

        // Register requests
        validator.register_request(id1, 0x0003, Some("get_manifest".into()));
        validator.register_request(id2, 0x0005, None);

        assert_eq!(validator.pending_request_count(), 2);

        // Correlate response
        let req = validator.correlate_response(id1);
        assert!(req.is_some());
        assert_eq!(req.unwrap().message_type, 0x0003);

        assert_eq!(validator.pending_request_count(), 1);

        // Unknown request ID returns None
        assert!(validator.correlate_response(999).is_none());
    }

    #[test]
    fn test_capability_filtering() {
        let caps = vec![
            Capability::Guardian,
            Capability::Unknown("future-v2-cap".to_string()),
            Capability::Seeder,
            Capability::Unknown("another-unknown".to_string()),
            Capability::Private,
        ];

        let filtered = filter_capabilities(&caps);
        assert_eq!(filtered.len(), 3);
        assert!(filtered.contains(&Capability::Guardian));
        assert!(filtered.contains(&Capability::Seeder));
        assert!(filtered.contains(&Capability::Private));
    }

    #[test]
    fn test_parse_capabilities() {
        let strings = vec![
            "guardian".to_string(),
            "seeder".to_string(),
            "future-capability".to_string(),
            "private".to_string(),
        ];

        let parsed = parse_capabilities(&strings);
        assert_eq!(parsed.len(), 4);
        assert!(matches!(parsed[0], Capability::Guardian));
        assert!(matches!(parsed[1], Capability::Seeder));
        assert!(matches!(parsed[2], Capability::Unknown(_)));
        assert!(matches!(parsed[3], Capability::Private));

        // Filter should remove the unknown one
        let filtered = filter_capabilities(&parsed);
        assert_eq!(filtered.len(), 3);
    }

    #[test]
    fn test_validation_result_to_error_code() {
        assert!(ValidationResult::Valid.to_error_code().is_none());

        let invalid_ts = ValidationResult::InvalidTimestamp {
            message_timestamp: 100,
            local_timestamp: 1000,
            skew_seconds: -900,
        };
        assert_eq!(invalid_ts.to_error_code(), Some(ErrorCode::ProtocolError));

        let expired = ValidationResult::Expired {
            expires_at: 100,
            current_time: 200,
        };
        assert_eq!(expired.to_error_code(), Some(ErrorCode::InvalidRequest));
    }
}
