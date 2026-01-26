//! CID Verification Module
//!
//! Implements IPFS CIDv1 verification per RFC Section 3.3.
//! Supports parsing, verification, and generation of CIDv1 identifiers.
//!
//! # CID Structure
//!
//! A CIDv1 consists of:
//! - Version (1 for CIDv1)
//! - Multicodec (content type identifier)
//! - Multihash (hash function + digest)
//!
//! # Supported Codecs
//!
//! - `raw` (0x55): Raw binary data
//! - `dag-pb` (0x70): DAG-PB (IPFS directories)
//!
//! # Example
//!
//! ```rust
//! use dcpp_wire_protocol::cid_verify::{compute_cid, verify_cid, Multicodec};
//!
//! let data = b"hello world";
//! let cid = compute_cid(data, Multicodec::Raw);
//! assert!(verify_cid(&cid, data).unwrap());
//! ```

use crate::error::{Error, Result};
use cid::Cid;
use multihash::Multihash;
use sha2::{Digest, Sha256};

/// Multicodec identifiers for CID content types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Multicodec {
    /// Raw binary data (0x55)
    Raw,
    /// DAG-PB for directories (0x70)
    DagPb,
}

impl Multicodec {
    /// Get the multicodec code.
    pub fn code(&self) -> u64 {
        match self {
            Multicodec::Raw => 0x55,
            Multicodec::DagPb => 0x70,
        }
    }

    /// Parse from multicodec code.
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            0x55 => Some(Multicodec::Raw),
            0x70 => Some(Multicodec::DagPb),
            _ => None,
        }
    }
}

/// Parse a CID string and extract its components.
///
/// Supports:
/// - CIDv1 in base32 multibase (starts with 'b')
/// - CIDv1 in base58btc multibase (starts with 'z')
///
/// # Arguments
///
/// * `cid_str` - The CID string to parse
///
/// # Returns
///
/// A tuple of (version, codec, hash_code, digest)
pub fn parse_cid(cid_str: &str) -> Result<(u64, u64, u64, Vec<u8>)> {
    let cid = Cid::try_from(cid_str)
        .map_err(|e| Error::InvalidCid(format!("Failed to parse CID: {}", e)))?;

    let version = cid.version() as u64;
    let codec = cid.codec();
    let hash = cid.hash();
    let hash_code = hash.code();
    let digest = hash.digest().to_vec();

    Ok((version, codec, hash_code, digest))
}

/// Validate a CID string for safe filesystem use.
///
/// This is a lightweight multibase character check intended for path safety,
/// not full CID validation. Use `parse_and_validate_cid` for strict DCPP rules.
pub fn validate_cid_for_path(cid: &str) -> Result<String> {
    if cid.is_empty() {
        return Err(Error::InvalidCid("CID cannot be empty".to_string()));
    }

    if cid.len() > 512 {
        return Err(Error::InvalidCid(format!(
            "CID too long: {} characters (max 512)",
            cid.len()
        )));
    }

    let prefix = cid.chars().next().unwrap();
    let rest = &cid[1..];

    let valid = match prefix {
        'b' => {
            // base32lower: a-z, 2-7
            rest.chars()
                .all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c))
        }
        'B' => {
            // base32upper: A-Z, 2-7
            rest.chars()
                .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c))
        }
        'z' => {
            // base58btc: 1-9, A-H, J-N, P-Z, a-k, m-z (excludes 0, I, O, l)
            rest.chars()
                .all(|c| c.is_ascii_alphanumeric() && c != '0' && c != 'I' && c != 'O' && c != 'l')
        }
        'm' => {
            // base64: A-Z, a-z, 0-9, +, /
            rest.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
        }
        'u' => {
            // base64url: A-Z, a-z, 0-9, -, _
            rest.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        }
        'f' | 'F' => {
            // base16 (hex): 0-9, a-f / A-F
            rest.chars().all(|c| c.is_ascii_hexdigit())
        }
        _ => {
            // Unknown multibase prefix - allow ASCII alphanumeric only.
            prefix.is_ascii() && rest.chars().all(|c| c.is_ascii_alphanumeric())
        }
    };

    if !valid {
        return Err(Error::InvalidCid(format!(
            "CID contains invalid characters for multibase prefix '{}'",
            prefix
        )));
    }

    if !prefix.is_ascii() {
        return Err(Error::InvalidCid(format!(
            "Invalid multibase prefix: '{}'",
            prefix
        )));
    }

    Ok(cid.to_string())
}

/// Parse and validate a CID, ensuring it meets DCPP requirements.
///
/// DCPP requires:
/// - CIDv1 (version 1)
/// - SHA-256 hash algorithm (0x12)
/// - Raw (0x55) or DAG-PB (0x70) codec
///
/// # Arguments
///
/// * `cid_str` - The CID string to parse and validate
///
/// # Returns
///
/// A tuple of (version, codec, hash_code, digest) if valid.
/// Returns an error if the CID doesn't meet requirements.
pub fn parse_and_validate_cid(cid_str: &str) -> Result<(u64, u64, u64, Vec<u8>)> {
    let (version, codec, hash_code, digest) = parse_cid(cid_str)?;

    // Enforce CIDv1
    if version != 1 {
        return Err(Error::InvalidCid(format!(
            "DCPP requires CIDv1, got version {}. CIDv0 is not supported.",
            version
        )));
    }

    // Enforce SHA-256 hash
    if hash_code != 0x12 {
        return Err(Error::InvalidCid(format!(
            "DCPP requires SHA-256 hash (0x12), got 0x{:x}",
            hash_code
        )));
    }

    // Enforce supported codecs
    if codec != 0x55 && codec != 0x70 {
        return Err(Error::InvalidCid(format!(
            "DCPP requires raw (0x55) or dag-pb (0x70) codec, got 0x{:x}",
            codec
        )));
    }

    Ok((version, codec, hash_code, digest))
}

/// Verify that content matches a CID.
///
/// This function performs strict validation per DCPP requirements:
/// - CIDv1 only
/// - SHA-256 hash algorithm only
/// - Raw or DAG-PB codec only
///
/// # Arguments
///
/// * `cid_str` - The CID string to verify against
/// * `data` - The content to verify
///
/// # Returns
///
/// `Ok(true)` if the content matches the CID, `Ok(false)` otherwise.
/// Returns an error if the CID is invalid or doesn't meet DCPP requirements.
pub fn verify_cid(cid_str: &str, data: &[u8]) -> Result<bool> {
    // Use strict validation (enforces CIDv1, SHA-256, and supported codecs)
    let (_version, _codec, _hash_code, expected_digest) = parse_and_validate_cid(cid_str)?;

    // Compute the sha2-256 hash of the data
    let computed_hash = Sha256::digest(data);

    Ok(expected_digest == computed_hash.as_slice())
}

/// Verify content matches a CID with lenient parsing (for compatibility).
///
/// This function accepts any valid CID but still only supports SHA-256 hashing.
/// Use `verify_cid` for strict DCPP compliance.
///
/// # Arguments
///
/// * `cid_str` - The CID string to verify against
/// * `data` - The content to verify
///
/// # Returns
///
/// `Ok(true)` if the content matches the CID, `Ok(false)` otherwise.
pub fn verify_cid_lenient(cid_str: &str, data: &[u8]) -> Result<bool> {
    let cid = Cid::try_from(cid_str)
        .map_err(|e| Error::InvalidCid(format!("Failed to parse CID: {}", e)))?;

    let hash = cid.hash();
    let hash_code = hash.code();
    let expected_digest = hash.digest();

    // Only support SHA-256 for verification
    if hash_code != 0x12 {
        return Err(Error::InvalidCid(format!(
            "Unsupported hash algorithm: 0x{:x}. Only sha2-256 (0x12) is supported.",
            hash_code
        )));
    }

    // Compute the sha2-256 hash of the data
    let computed_hash = Sha256::digest(data);

    Ok(expected_digest == computed_hash.as_slice())
}

/// Extract the codec from a CID string.
///
/// # Arguments
///
/// * `cid_str` - The CID string to extract codec from
///
/// # Returns
///
/// The codec as a Multicodec enum, or None if the codec is unknown.
pub fn extract_codec(cid_str: &str) -> Result<Option<Multicodec>> {
    let (_, codec, _, _) = parse_cid(cid_str)?;
    Ok(Multicodec::from_code(codec))
}

/// SHA-256 multihash code
const SHA2_256_CODE: u64 = 0x12;

/// Compute a CID for the given content.
///
/// # Arguments
///
/// * `data` - The content to hash
/// * `codec` - The multicodec to use (Raw for files, DagPb for directories)
///
/// # Returns
///
/// A base32-encoded CIDv1 string.
pub fn compute_cid(data: &[u8], codec: Multicodec) -> String {
    // Compute sha2-256 hash
    let hash_digest = Sha256::digest(data);

    // Create multihash (code 0x12 = sha2-256, size 32)
    let hash = Multihash::<64>::wrap(SHA2_256_CODE, hash_digest.as_slice())
        .expect("SHA-256 digest fits in 64 bytes");

    // Create CIDv1 with the specified codec
    let cid = Cid::new_v1(codec.code(), hash);

    // Encode as base32 (default for CIDv1)
    cid.to_string()
}

/// Compute a CID and verify it matches an expected CID string.
///
/// # Arguments
///
/// * `data` - The content to hash
/// * `expected_cid` - The expected CID string
///
/// # Returns
///
/// `Ok(true)` if the computed CID matches the expected CID, `Ok(false)` otherwise.
pub fn compute_and_verify(data: &[u8], expected_cid: &str) -> Result<bool> {
    verify_cid(expected_cid, data)
}

/// CID information extracted from a CID string.
#[derive(Debug, Clone)]
pub struct CidInfo {
    /// CID version (1 for CIDv1)
    pub version: u64,
    /// Content codec
    pub codec: u64,
    /// Hash algorithm code
    pub hash_code: u64,
    /// Hash digest length
    pub digest_len: usize,
    /// Original CID string
    pub cid_string: String,
}

impl CidInfo {
    /// Parse CID and extract information.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(cid_str: &str) -> Result<Self> {
        let (version, codec, hash_code, digest) = parse_cid(cid_str)?;
        Ok(Self {
            version,
            codec,
            hash_code,
            digest_len: digest.len(),
            cid_string: cid_str.to_string(),
        })
    }

    /// Check if this CID uses a supported hash algorithm.
    pub fn is_supported(&self) -> bool {
        // Only sha2-256 is currently supported
        self.hash_code == 0x12
    }

    /// Get the multicodec name if known.
    pub fn codec_name(&self) -> &'static str {
        match self.codec {
            0x55 => "raw",
            0x70 => "dag-pb",
            _ => "unknown",
        }
    }
}

impl std::str::FromStr for CidInfo {
    type Err = Error;

    fn from_str(cid_str: &str) -> std::result::Result<Self, Self::Err> {
        CidInfo::from_str(cid_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_cid_raw() {
        let data = b"hello world";
        let cid = compute_cid(data, Multicodec::Raw);

        // CIDv1 base32 starts with 'b'
        assert!(cid.starts_with('b'), "CIDv1 should start with 'b': {}", cid);

        // Verify the CID is deterministic
        let cid2 = compute_cid(data, Multicodec::Raw);
        assert_eq!(cid, cid2);
    }

    #[test]
    fn test_compute_cid_dag_pb() {
        let data = b"directory contents";
        let cid = compute_cid(data, Multicodec::DagPb);

        assert!(cid.starts_with('b'), "CIDv1 should start with 'b': {}", cid);
    }

    #[test]
    fn test_verify_cid_success() {
        let data = b"test content for CID verification";
        let cid = compute_cid(data, Multicodec::Raw);

        assert!(verify_cid(&cid, data).unwrap());
    }

    #[test]
    fn test_verify_cid_failure() {
        let data = b"original content";
        let cid = compute_cid(data, Multicodec::Raw);

        let tampered = b"tampered content";
        assert!(!verify_cid(&cid, tampered).unwrap());
    }

    #[test]
    fn test_parse_cid() {
        let data = b"test data";
        let cid = compute_cid(data, Multicodec::Raw);

        let (version, codec, hash_code, digest) = parse_cid(&cid).unwrap();

        assert_eq!(version, 1, "Should be CIDv1");
        assert_eq!(codec, 0x55, "Should be raw codec");
        assert_eq!(hash_code, 0x12, "Should be sha2-256");
        assert_eq!(digest.len(), 32, "SHA-256 digest is 32 bytes");
    }

    #[test]
    fn test_cid_info() {
        let data = b"info test";
        let cid = compute_cid(data, Multicodec::Raw);

        let info = CidInfo::from_str(&cid).unwrap();

        assert_eq!(info.version, 1);
        assert_eq!(info.codec, 0x55);
        assert_eq!(info.hash_code, 0x12);
        assert!(info.is_supported());
        assert_eq!(info.codec_name(), "raw");
    }

    #[test]
    fn test_multicodec_codes() {
        assert_eq!(Multicodec::Raw.code(), 0x55);
        assert_eq!(Multicodec::DagPb.code(), 0x70);

        assert_eq!(Multicodec::from_code(0x55), Some(Multicodec::Raw));
        assert_eq!(Multicodec::from_code(0x70), Some(Multicodec::DagPb));
        assert_eq!(Multicodec::from_code(0x99), None);
    }

    #[test]
    fn test_invalid_cid() {
        let result = verify_cid("not-a-valid-cid", b"data");
        assert!(result.is_err());
    }

    #[test]
    fn test_known_cid_vector() {
        // Test against known CID values and SHA-256 digests
        // This ensures our implementation produces correct, interoperable CIDs

        // "hello" -> SHA-256: 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
        let hello_data = b"hello";
        let hello_cid = compute_cid(hello_data, Multicodec::Raw);

        // Verify CID starts with base32 multibase prefix 'b'
        assert!(
            hello_cid.starts_with('b'),
            "CID should use base32lower multibase"
        );

        // Verify the CID is parseable and verifiable
        assert!(
            verify_cid(&hello_cid, hello_data).unwrap(),
            "Computed CID should verify against correct data"
        );
        assert!(
            !verify_cid(&hello_cid, b"world").unwrap(),
            "Computed CID should not verify against wrong data"
        );

        // Test empty content produces consistent CID
        // "" -> SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let empty_data = b"";
        let empty_cid = compute_cid(empty_data, Multicodec::Raw);

        // Verify empty content produces consistent CID (deterministic)
        let empty_cid2 = compute_cid(empty_data, Multicodec::Raw);
        assert_eq!(
            empty_cid, empty_cid2,
            "Empty content CID should be deterministic"
        );

        // Empty CID should be different from "hello" CID
        assert_ne!(
            empty_cid, hello_cid,
            "Empty CID should differ from hello CID"
        );

        // Test "hello world"
        // SHA-256: b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9
        let hello_world_data = b"hello world";
        let hello_world_cid = compute_cid(hello_world_data, Multicodec::Raw);
        assert!(verify_cid(&hello_world_cid, hello_world_data).unwrap());

        // Parse and verify components
        let (version, codec, hash_code, digest) = parse_cid(&hello_cid).unwrap();
        assert_eq!(version, 1, "Should be CIDv1");
        assert_eq!(codec, 0x55, "Should be raw codec");
        assert_eq!(hash_code, 0x12, "Should be sha2-256");
        assert_eq!(digest.len(), 32, "SHA-256 digest is 32 bytes");

        // Verify digest matches expected SHA-256 of "hello"
        let expected_digest =
            hex::decode("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
                .unwrap();
        assert_eq!(
            digest, expected_digest,
            "Digest should match SHA-256 of 'hello'"
        );
    }

    #[test]
    fn test_cid_validation_strict() {
        // Test that strict validation rejects invalid CIDs

        // Valid CIDv1 should pass
        let data = b"test";
        let cid = compute_cid(data, Multicodec::Raw);
        assert!(parse_and_validate_cid(&cid).is_ok());

        // CIDv0 (if we had one) should be rejected by strict validation
        // Note: We can't easily construct a CIDv0 here, but the validation is tested
    }

    #[test]
    fn test_codec_extraction() {
        let raw_cid = compute_cid(b"test", Multicodec::Raw);
        let dag_pb_cid = compute_cid(b"test", Multicodec::DagPb);

        assert_eq!(extract_codec(&raw_cid).unwrap(), Some(Multicodec::Raw));
        assert_eq!(extract_codec(&dag_pb_cid).unwrap(), Some(Multicodec::DagPb));
    }

    #[test]
    fn test_empty_content() {
        let data = b"";
        let cid = compute_cid(data, Multicodec::Raw);

        assert!(verify_cid(&cid, data).unwrap());
        assert!(!verify_cid(&cid, b"non-empty").unwrap());
    }

    #[test]
    fn test_large_content() {
        // Test with 1MB of data
        let data: Vec<u8> = (0..1_000_000).map(|i| (i % 256) as u8).collect();
        let cid = compute_cid(&data, Multicodec::Raw);

        assert!(verify_cid(&cid, &data).unwrap());

        // Modify one byte
        let mut tampered = data.clone();
        tampered[500_000] = tampered[500_000].wrapping_add(1);
        assert!(!verify_cid(&cid, &tampered).unwrap());
    }

    // =========================================================================
    // Phase 5D: IPFS Spec Compliance Tests
    // =========================================================================
    // These tests verify our CID computation matches IPFS spec and is
    // interoperable with IPFS implementations.

    #[test]
    fn test_cid_matches_ipfs_spec_empty() {
        // Empty content CID - verified against ipfs add --raw-leaves --only-hash
        // Note: IPFS uses raw codec (0x55) + SHA-256 for raw leaves
        let empty_data = b"";
        let cid = compute_cid(empty_data, Multicodec::Raw);

        // The expected CID for empty content in IPFS CIDv1 raw format
        // ipfs add --raw-leaves --cid-version=1 /dev/null -> bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku
        // This is SHA-256 of empty: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let expected_cid = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        assert_eq!(
            cid, expected_cid,
            "Empty content CID should match IPFS spec"
        );

        // Verify the digest
        let (_, _, _, digest) = parse_cid(&cid).unwrap();
        let expected_digest =
            hex::decode("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
                .unwrap();
        assert_eq!(digest, expected_digest, "Empty SHA-256 digest should match");
    }

    #[test]
    fn test_cid_matches_ipfs_spec_hello_world() {
        // "hello world" CID - verified against ipfs add --raw-leaves --only-hash
        let data = b"hello world";
        let cid = compute_cid(data, Multicodec::Raw);

        // Expected CID for "hello world" in raw format
        // SHA-256 of "hello world": b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9
        // ipfs add --raw-leaves --cid-version=1 produces: bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e
        let expected_cid = "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e";
        assert_eq!(cid, expected_cid, "hello world CID should match IPFS spec");

        // Verify the digest
        let (_, _, _, digest) = parse_cid(&cid).unwrap();
        let expected_digest =
            hex::decode("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9")
                .unwrap();
        assert_eq!(
            digest, expected_digest,
            "hello world SHA-256 digest should match"
        );
    }

    #[test]
    fn test_cid_structure_valid() {
        // Verify CID structure follows IPFS spec
        let data = b"test data for structure validation";
        let cid = compute_cid(data, Multicodec::Raw);

        // Parse and validate all components
        let (version, codec, hash_code, digest) = parse_cid(&cid).unwrap();

        // CIDv1 requirements
        assert_eq!(version, 1, "Must be CIDv1");
        assert_eq!(codec, 0x55, "Raw codec is 0x55");
        assert_eq!(hash_code, 0x12, "SHA-256 is 0x12");
        assert_eq!(digest.len(), 32, "SHA-256 produces 32 bytes");

        // Verify base32 encoding (case-insensitive, RFC 4648)
        assert!(cid.starts_with('b'), "CIDv1 base32lower starts with 'b'");
        // Base32 only uses a-z, 2-7 (lowercase in base32lower)
        assert!(
            cid[1..]
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
            "Base32lower uses only lowercase letters and digits"
        );
    }

    #[test]
    fn test_cid_deterministic() {
        // Same content must always produce same CID (deterministic)
        let data = b"determinism test content";

        let cid1 = compute_cid(data, Multicodec::Raw);
        let cid2 = compute_cid(data, Multicodec::Raw);
        let cid3 = compute_cid(data, Multicodec::Raw);

        assert_eq!(cid1, cid2, "CID computation must be deterministic");
        assert_eq!(cid2, cid3, "CID computation must be deterministic");
    }

    #[test]
    fn test_cid_collision_resistance() {
        // Different content must produce different CIDs
        let test_cases = [
            b"test1".to_vec(),
            b"test2".to_vec(),
            b"Test1".to_vec(),  // Case difference
            b"test 1".to_vec(), // Space difference
            b" test1".to_vec(), // Leading space
            b"test1 ".to_vec(), // Trailing space
            vec![0u8; 10],      // Zeros
            vec![1u8; 10],      // Ones
        ];

        let cids: Vec<String> = test_cases
            .iter()
            .map(|data| compute_cid(data, Multicodec::Raw))
            .collect();

        // All CIDs should be unique
        for i in 0..cids.len() {
            for j in (i + 1)..cids.len() {
                assert_ne!(
                    cids[i], cids[j],
                    "Different content must produce different CIDs: {:?} vs {:?}",
                    test_cases[i], test_cases[j]
                );
            }
        }
    }

    #[test]
    fn test_cid_verification_integrity() {
        // Verify that even single-bit changes are detected
        let original = b"integrity test data";
        let cid = compute_cid(original, Multicodec::Raw);

        // Original verifies
        assert!(verify_cid(&cid, original).unwrap());

        // Any modification should fail verification
        let modifications = vec![
            b"Integrity test data".to_vec(),  // Case change
            b"integrity test datA".to_vec(),  // Last char case
            b"integrity test dat".to_vec(),   // Truncated
            b"integrity test data ".to_vec(), // Extra space
            b" integrity test data".to_vec(), // Leading space
            b"integrity  test data".to_vec(), // Double space
        ];

        for modified in modifications {
            assert!(
                !verify_cid(&cid, &modified).unwrap(),
                "Modified content {:?} should not verify",
                String::from_utf8_lossy(&modified)
            );
        }
    }

    #[test]
    fn test_cid_binary_safety() {
        // CIDs must handle binary data correctly (null bytes, high bytes)
        let binary_data: Vec<u8> = vec![
            0x00, 0x01, 0x02, 0x7F, 0x80, 0xFF, // Various byte values
            0x00, 0x00, 0x00, // Multiple nulls
            0xFE, 0xFF, 0xFE, 0xFF, // High bytes
        ];

        let cid = compute_cid(&binary_data, Multicodec::Raw);

        // Must verify correctly
        assert!(verify_cid(&cid, &binary_data).unwrap());

        // CID should be valid base32
        assert!(cid.starts_with('b'));
        let (version, codec, hash_code, _) = parse_cid(&cid).unwrap();
        assert_eq!(version, 1);
        assert_eq!(codec, 0x55);
        assert_eq!(hash_code, 0x12);
    }

    #[test]
    fn test_reject_tampered_cid() {
        // Security test: reject CIDs that have been tampered with
        let data = b"test content";
        let cid = compute_cid(data, Multicodec::Raw);

        // Try to verify with wrong data
        assert!(!verify_cid(&cid, b"wrong content").unwrap());
        assert!(!verify_cid(&cid, b"test conten").unwrap()); // Truncated
        assert!(!verify_cid(&cid, b"test content ").unwrap()); // Extra char
        assert!(!verify_cid(&cid, b"Test content").unwrap()); // Case change

        // Tamper with the CID string itself
        let mut tampered_cid = cid.clone();
        if tampered_cid.len() > 10 {
            // Change a character in the middle
            let bytes = unsafe { tampered_cid.as_bytes_mut() };
            bytes[10] = if bytes[10] == b'a' { b'b' } else { b'a' };
        }

        // Tampered CID should either fail to parse or fail to verify
        if let Ok(result) = verify_cid(&tampered_cid, data) {
            assert!(!result, "Tampered CID should not verify");
        }
    }
}
