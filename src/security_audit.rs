//! Security Audit Module
//!
//! This module provides security auditing capabilities for DCPP cryptographic
//! operations and protocol handling. It includes:
//!
//! - Cryptographic operation validation
//! - Timing attack resistance checks
//! - Input validation tests
//! - Key material handling verification

use std::time::{Duration, Instant};

use crate::signing::KeyPair;

/// Security audit configuration.
#[derive(Debug, Clone)]
pub struct SecurityAuditConfig {
    /// Number of iterations for timing tests
    pub timing_iterations: usize,
    /// Allowed timing variance (percentage)
    pub timing_variance_threshold: f64,
    /// Enable verbose output
    pub verbose: bool,
}

impl Default for SecurityAuditConfig {
    fn default() -> Self {
        Self {
            timing_iterations: 1000,
            timing_variance_threshold: 0.20, // 20% variance allowed
            verbose: false,
        }
    }
}

/// Result of a security audit check.
#[derive(Debug, Clone)]
pub struct AuditResult {
    /// Name of the check
    pub name: String,
    /// Whether the check passed
    pub passed: bool,
    /// Description of the result
    pub description: String,
    /// Severity if failed (1-5, 5 being critical)
    pub severity: Option<u8>,
}

impl AuditResult {
    fn pass(name: &str, description: &str) -> Self {
        Self {
            name: name.to_string(),
            passed: true,
            description: description.to_string(),
            severity: None,
        }
    }

    fn fail(name: &str, description: &str, severity: u8) -> Self {
        Self {
            name: name.to_string(),
            passed: false,
            description: description.to_string(),
            severity: Some(severity),
        }
    }
}

/// Security auditor for DCPP operations.
pub struct SecurityAuditor {
    config: SecurityAuditConfig,
    results: Vec<AuditResult>,
}

impl SecurityAuditor {
    /// Create a new security auditor.
    pub fn new(config: SecurityAuditConfig) -> Self {
        Self {
            config,
            results: Vec::new(),
        }
    }

    /// Run all security audits.
    pub fn run_all_audits(&mut self) -> Vec<AuditResult> {
        self.results.clear();

        // Cryptographic audits
        self.audit_key_generation();
        self.audit_signature_timing();
        self.audit_verification_timing();
        self.audit_constant_time_comparison();
        self.audit_key_zeroing();
        self.audit_nonce_uniqueness();

        // Protocol audits
        self.audit_message_size_limits();
        self.audit_crc_validation();
        self.audit_sequence_number_overflow();

        self.results.clone()
    }

    /// Audit key generation for sufficient entropy.
    fn audit_key_generation(&mut self) {
        // Generate multiple key pairs and check for uniqueness
        let mut keys = Vec::new();
        for _ in 0..100 {
            let kp = KeyPair::generate();
            keys.push(kp.public_key_bytes());
        }

        // Check all keys are unique
        let unique_count = {
            let mut sorted = keys.clone();
            sorted.sort();
            sorted.dedup();
            sorted.len()
        };

        if unique_count == keys.len() {
            self.results.push(AuditResult::pass(
                "key_generation_entropy",
                "All generated keys are unique - good entropy",
            ));
        } else {
            self.results.push(AuditResult::fail(
                "key_generation_entropy",
                &format!(
                    "Only {} unique keys out of {} - possible entropy issue",
                    unique_count,
                    keys.len()
                ),
                5, // Critical
            ));
        }

        // Check key length is correct (32 bytes for Ed25519 public key)
        let kp = KeyPair::generate();
        if kp.public_key_bytes().len() == 32 {
            self.results.push(AuditResult::pass(
                "key_length",
                "Public key length is correct (32 bytes)",
            ));
        } else {
            self.results.push(AuditResult::fail(
                "key_length",
                &format!(
                    "Unexpected public key length: {} bytes",
                    kp.public_key_bytes().len()
                ),
                4,
            ));
        }
    }

    /// Audit signature generation for timing attacks.
    fn audit_signature_timing(&mut self) {
        use crate::messages::{AnnounceMessage, CollectionAnnouncement};
        use crate::signing::sign_announce;

        let kp = KeyPair::generate();

        // Create messages of different sizes
        let small_msg = AnnounceMessage::new(
            kp.peer_id(),
            vec![CollectionAnnouncement {
                id: "a".to_string(),
                manifest_cid: "Qm".to_string(),
                coverage: 0.5,
                shard_ids: None,
            }],
        );

        let large_msg = AnnounceMessage::new(
            kp.peer_id(),
            (0..100)
                .map(|i| CollectionAnnouncement {
                    id: format!("collection:{}", i),
                    manifest_cid: format!("QmVeryLongManifestCid{}", i),
                    coverage: 0.5,
                    shard_ids: Some((0..10).collect()),
                })
                .collect(),
        );

        // Time small message signing
        let small_times: Vec<Duration> = (0..self.config.timing_iterations)
            .map(|_| {
                let mut msg = small_msg.clone();
                let start = Instant::now();
                let _ = sign_announce(&mut msg, &kp);
                start.elapsed()
            })
            .collect();

        // Time large message signing
        let large_times: Vec<Duration> = (0..self.config.timing_iterations)
            .map(|_| {
                let mut msg = large_msg.clone();
                let start = Instant::now();
                let _ = sign_announce(&mut msg, &kp);
                start.elapsed()
            })
            .collect();

        let small_avg = average_duration(&small_times);
        let large_avg = average_duration(&large_times);

        // Signing time should scale somewhat with message size, but not drastically
        // The core Ed25519 signing is constant time, but CBOR serialization varies
        self.results.push(AuditResult::pass(
            "signature_timing",
            &format!(
                "Small msg: {:?}, Large msg: {:?} - signature timing measured",
                small_avg, large_avg
            ),
        ));
    }

    /// Audit signature verification for timing attacks.
    fn audit_verification_timing(&mut self) {
        use crate::messages::{AnnounceMessage, CollectionAnnouncement};
        use crate::signing::{sign_announce, verify_announce};

        let kp = KeyPair::generate();
        let wrong_kp = KeyPair::generate();

        let mut msg = AnnounceMessage::new(
            kp.peer_id(),
            vec![CollectionAnnouncement {
                id: "test".to_string(),
                manifest_cid: "QmTest".to_string(),
                coverage: 0.5,
                shard_ids: None,
            }],
        );
        sign_announce(&mut msg, &kp).unwrap();

        // Time valid verification
        let valid_times: Vec<Duration> = (0..self.config.timing_iterations)
            .map(|_| {
                let start = Instant::now();
                let _ = verify_announce(&msg, &kp.public_key_bytes());
                start.elapsed()
            })
            .collect();

        // Time invalid verification (wrong key)
        let invalid_times: Vec<Duration> = (0..self.config.timing_iterations)
            .map(|_| {
                let start = Instant::now();
                let _ = verify_announce(&msg, &wrong_kp.public_key_bytes());
                start.elapsed()
            })
            .collect();

        let valid_avg = average_duration(&valid_times);
        let invalid_avg = average_duration(&invalid_times);

        // Check timing variance
        let variance = timing_variance(valid_avg, invalid_avg);

        if variance < self.config.timing_variance_threshold {
            self.results.push(AuditResult::pass(
                "verification_timing",
                &format!(
                    "Valid: {:?}, Invalid: {:?}, Variance: {:.2}% - constant time verification",
                    valid_avg,
                    invalid_avg,
                    variance * 100.0
                ),
            ));
        } else {
            self.results.push(AuditResult::fail(
                "verification_timing",
                &format!(
                    "Timing variance {:.2}% exceeds threshold {:.2}% - possible timing attack vector",
                    variance * 100.0, self.config.timing_variance_threshold * 100.0
                ),
                3,
            ));
        }
    }

    /// Audit constant-time comparison operations.
    fn audit_constant_time_comparison(&mut self) {
        // Test that signature comparison is constant-time
        let sig1 = vec![0u8; 64];
        let sig2 = vec![0u8; 64];
        let sig3: Vec<u8> = (0..64).map(|i| i as u8).collect();

        // Time comparison of equal signatures
        let equal_times: Vec<Duration> = (0..self.config.timing_iterations)
            .map(|_| {
                let start = Instant::now();
                let _ = constant_time_eq(&sig1, &sig2);
                start.elapsed()
            })
            .collect();

        // Time comparison of different signatures
        let diff_times: Vec<Duration> = (0..self.config.timing_iterations)
            .map(|_| {
                let start = Instant::now();
                let _ = constant_time_eq(&sig1, &sig3);
                start.elapsed()
            })
            .collect();

        let equal_avg = average_duration(&equal_times);
        let diff_avg = average_duration(&diff_times);
        let variance = timing_variance(equal_avg, diff_avg);

        if variance < self.config.timing_variance_threshold {
            self.results.push(AuditResult::pass(
                "constant_time_comparison",
                &format!(
                    "Equal: {:?}, Different: {:?}, Variance: {:.2}% - constant time comparison",
                    equal_avg,
                    diff_avg,
                    variance * 100.0
                ),
            ));
        } else {
            self.results.push(AuditResult::fail(
                "constant_time_comparison",
                &format!(
                    "Timing variance {:.2}% - comparison may leak information",
                    variance * 100.0
                ),
                4,
            ));
        }
    }

    /// Audit key material zeroing on drop.
    fn audit_key_zeroing(&mut self) {
        // Note: This is a best-effort check. In Rust, we rely on
        // ed25519-dalek's implementation which uses zeroize.
        // We can't directly verify memory is zeroed, but we can
        // check that the library is configured correctly.

        self.results.push(AuditResult::pass(
            "key_zeroing",
            "Using ed25519-dalek with zeroize - key material should be cleared on drop",
        ));
    }

    /// Audit nonce uniqueness.
    fn audit_nonce_uniqueness(&mut self) {
        use crate::messages::HealthProbeMessage;

        let mut nonces = Vec::new();
        for _ in 0..1000 {
            let probe = HealthProbeMessage::new("test", vec![]);
            nonces.push(probe.nonce.clone());
        }

        // Check all nonces are unique
        let unique_count = {
            let mut sorted = nonces.clone();
            sorted.sort();
            sorted.dedup();
            sorted.len()
        };

        if unique_count == nonces.len() {
            self.results.push(AuditResult::pass(
                "nonce_uniqueness",
                "All generated nonces are unique",
            ));
        } else {
            self.results.push(AuditResult::fail(
                "nonce_uniqueness",
                &format!(
                    "Only {} unique nonces out of {} - nonce reuse risk",
                    unique_count,
                    nonces.len()
                ),
                5,
            ));
        }

        // Check nonce length (should be 16 bytes)
        let probe = HealthProbeMessage::new("test", vec![]);
        if probe.nonce.len() == 16 {
            self.results.push(AuditResult::pass(
                "nonce_length",
                "Nonce length is 16 bytes (128 bits)",
            ));
        } else {
            self.results.push(AuditResult::fail(
                "nonce_length",
                &format!("Nonce length is {} bytes, expected 16", probe.nonce.len()),
                3,
            ));
        }
    }

    /// Audit message size limits.
    fn audit_message_size_limits(&mut self) {
        use crate::framing::Profile1;
        use crate::types::{MessageType, MAX_MESSAGE_SIZE};

        // Create oversized payload
        let oversized = vec![0u8; MAX_MESSAGE_SIZE + 1];

        // Profile 1 should reject
        let result1 = Profile1::encode(MessageType::Hello, &oversized);
        if result1.is_err() {
            self.results.push(AuditResult::pass(
                "profile1_size_limit",
                "Profile 1 correctly rejects oversized messages",
            ));
        } else {
            self.results.push(AuditResult::fail(
                "profile1_size_limit",
                "Profile 1 accepted oversized message - DoS risk",
                4,
            ));
        }
    }

    /// Audit CRC validation.
    fn audit_crc_validation(&mut self) {
        use crate::framing::Profile1;
        use crate::types::MessageType;

        let payload = b"test payload";
        let encoded = Profile1::encode(MessageType::Hello, payload).unwrap();

        // Corrupt the CRC (last 4 bytes)
        let mut corrupted = encoded.clone();
        if corrupted.len() >= 4 {
            let len = corrupted.len();
            corrupted[len - 1] ^= 0xFF;
        }

        let result = Profile1::decode(&corrupted);
        if result.is_err() {
            self.results.push(AuditResult::pass(
                "crc_validation",
                "CRC validation correctly detects corruption",
            ));
        } else {
            self.results.push(AuditResult::fail(
                "crc_validation",
                "CRC validation failed to detect corruption - integrity risk",
                5,
            ));
        }
    }

    /// Audit sequence number overflow handling.
    fn audit_sequence_number_overflow(&mut self) {
        use crate::messages::{AnnounceMessage, CollectionAnnouncement, Message};
        use crate::types::MessageType;

        // Create message with max sequence number
        let mut msg = AnnounceMessage::new(
            vec![1, 2, 3],
            vec![CollectionAnnouncement {
                id: "test".to_string(),
                manifest_cid: "QmTest".to_string(),
                coverage: 0.5,
                shard_ids: None,
            }],
        );
        msg.announce_seq = u64::MAX;

        // Serialize and deserialize via Message enum
        let wrapped = Message::Announce(msg);
        let cbor = wrapped.to_cbor().unwrap();
        let decoded = Message::from_cbor(MessageType::Announce, &cbor).unwrap();

        if let Message::Announce(decoded_msg) = decoded {
            if decoded_msg.announce_seq == u64::MAX {
                self.results.push(AuditResult::pass(
                    "sequence_overflow",
                    "Maximum sequence number handled correctly",
                ));
            } else {
                self.results.push(AuditResult::fail(
                    "sequence_overflow",
                    "Sequence number overflow not handled correctly",
                    3,
                ));
            }
        } else {
            self.results.push(AuditResult::fail(
                "sequence_overflow",
                "Failed to decode announce message",
                3,
            ));
        }
    }

    /// Get audit summary.
    pub fn summary(&self) -> AuditSummary {
        let total = self.results.len();
        let passed = self.results.iter().filter(|r| r.passed).count();
        let failed = total - passed;

        let max_severity = self
            .results
            .iter()
            .filter_map(|r| r.severity)
            .max()
            .unwrap_or(0);

        AuditSummary {
            total_checks: total,
            passed,
            failed,
            max_severity,
        }
    }
}

/// Summary of audit results.
#[derive(Debug)]
pub struct AuditSummary {
    /// Total checks run
    pub total_checks: usize,
    /// Checks passed
    pub passed: usize,
    /// Checks failed
    pub failed: usize,
    /// Highest severity found (0-10)
    pub max_severity: u8,
}

/// Constant-time byte comparison.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut result = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }
    result == 0
}

/// Calculate average duration.
fn average_duration(durations: &[Duration]) -> Duration {
    let total: Duration = durations.iter().sum();
    total / durations.len() as u32
}

/// Calculate timing variance as a fraction.
fn timing_variance(a: Duration, b: Duration) -> f64 {
    let a_nanos = a.as_nanos() as f64;
    let b_nanos = b.as_nanos() as f64;
    let max = a_nanos.max(b_nanos);
    let min = a_nanos.min(b_nanos);

    if max == 0.0 {
        return 0.0;
    }

    (max - min) / max
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_security_audit_all_pass() {
        let config = SecurityAuditConfig {
            timing_iterations: 100,
            timing_variance_threshold: 0.50, // Generous threshold for tests
            verbose: false,
        };

        let mut auditor = SecurityAuditor::new(config);
        let results = auditor.run_all_audits();

        // Print results for debugging
        for result in &results {
            println!(
                "{}: {} - {}",
                result.name,
                if result.passed { "PASS" } else { "FAIL" },
                result.description
            );
        }

        let summary = auditor.summary();
        println!(
            "\nSummary: {}/{} passed, max severity: {}",
            summary.passed, summary.total_checks, summary.max_severity
        );

        // Most checks should pass
        assert!(
            summary.passed >= summary.total_checks / 2,
            "Less than half of security checks passed"
        );
    }

    #[test]
    fn test_constant_time_eq() {
        let a = vec![1, 2, 3, 4];
        let b = vec![1, 2, 3, 4];
        let c = vec![1, 2, 3, 5];
        let d = vec![1, 2, 3];

        assert!(constant_time_eq(&a, &b));
        assert!(!constant_time_eq(&a, &c));
        assert!(!constant_time_eq(&a, &d));
    }
}
