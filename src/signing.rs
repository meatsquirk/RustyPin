//! DCPP Message Signing and Verification
//!
//! This module implements canonical CBOR serialization and Ed25519 signatures
//! as specified in Sections 5.4.1 and 5.4.2 of the DCPP/1.0 Wire Protocol.
//!
//! Canonical CBOR (RFC 8949 Section 4.2.1) requirements:
//! - Map keys sorted by encoded key bytes (length-first, then lexicographic)
//! - Integers use smallest valid encoding
//! - No duplicate keys
//! - No indefinite lengths

use crate::error::{Error, Result};
use crate::messages::{AnnounceMessage, CollectionAnnouncement, RevokeMessage};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Ed25519 signature size in bytes
pub const SIGNATURE_SIZE: usize = 64;

/// Ed25519 public key size in bytes
pub const PUBLIC_KEY_SIZE: usize = 32;

/// Ed25519 private key size in bytes
pub const PRIVATE_KEY_SIZE: usize = 32;

/// libp2p PeerId size for Ed25519 keys (38 bytes)
/// Format: identity-multihash(protobuf-encoded-pubkey)
pub const PEER_ID_SIZE: usize = 38;

/// Key pair for signing messages
#[derive(Clone)]
pub struct KeyPair {
    signing_key: SigningKey,
}

impl KeyPair {
    /// Generate a new random key pair
    pub fn generate() -> Self {
        let mut csprng = rand_core06::OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        Self { signing_key }
    }

    /// Create from private key bytes
    pub fn from_bytes(bytes: &[u8; PRIVATE_KEY_SIZE]) -> Result<Self> {
        let signing_key = SigningKey::from_bytes(bytes);
        Ok(Self { signing_key })
    }

    /// Get the public key bytes
    pub fn public_key_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Get the verifying (public) key
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Get the private key bytes
    pub fn private_key_bytes(&self) -> &[u8; PRIVATE_KEY_SIZE] {
        self.signing_key.as_bytes()
    }

    /// Derive libp2p PeerId from Ed25519 public key
    ///
    /// libp2p PeerId format for Ed25519 (38 bytes total):
    /// - Identity multihash prefix: 0x00 (identity hash) + 0x24 (length 36)
    /// - Protobuf-encoded public key (36 bytes):
    ///   - 0x08 0x01 (field 1: key type = Ed25519)
    ///   - 0x12 0x20 (field 2: data, 32 bytes)
    ///   - <32 bytes of Ed25519 public key>
    pub fn peer_id(&self) -> Vec<u8> {
        ed25519_pubkey_to_peer_id(&self.public_key_bytes())
    }

    /// Sign data with this key pair
    pub fn sign(&self, data: &[u8]) -> [u8; SIGNATURE_SIZE] {
        let signature = self.signing_key.sign(data);
        signature.to_bytes()
    }

    /// Verify a signature
    pub fn verify(&self, data: &[u8], signature: &[u8; SIGNATURE_SIZE]) -> bool {
        let sig = Signature::from_bytes(signature);
        self.signing_key.verifying_key().verify(data, &sig).is_ok()
    }
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public_key", &hex::encode(self.public_key_bytes()))
            .finish()
    }
}

/// Verify a signature with a public key
pub fn verify_signature(
    public_key: &[u8; PUBLIC_KEY_SIZE],
    data: &[u8],
    signature: &[u8; SIGNATURE_SIZE],
) -> Result<bool> {
    let verifying_key =
        VerifyingKey::from_bytes(public_key).map_err(|e| Error::InvalidSignature(e.to_string()))?;
    let sig = Signature::from_bytes(signature);
    Ok(verifying_key.verify(data, &sig).is_ok())
}

/// Convert Ed25519 public key to libp2p PeerId format
///
/// libp2p PeerId for Ed25519 keys uses identity multihash over protobuf-encoded key:
/// - Multihash: 0x00 (identity) + 0x24 (length 36)
/// - Protobuf: 0x08 0x01 (type=Ed25519) + 0x12 0x20 (data field, 32 bytes) + pubkey
pub fn ed25519_pubkey_to_peer_id(public_key: &[u8; PUBLIC_KEY_SIZE]) -> Vec<u8> {
    let mut peer_id = Vec::with_capacity(PEER_ID_SIZE);

    // Identity multihash prefix
    peer_id.push(0x00); // identity hash function code
    peer_id.push(0x24); // length: 36 bytes (protobuf-encoded key)

    // Protobuf-encoded public key
    peer_id.push(0x08); // field 1, wire type 0 (varint)
    peer_id.push(0x01); // value: 1 (Ed25519 key type)
    peer_id.push(0x12); // field 2, wire type 2 (length-delimited)
    peer_id.push(0x20); // length: 32 bytes
    peer_id.extend_from_slice(public_key);

    peer_id
}

/// Derive libp2p PeerId from public key bytes
///
/// For Ed25519 keys (32 bytes), returns proper libp2p PeerId format.
/// For other key sizes, falls back to SHA-256 hash (non-standard).
pub fn peer_id_from_public_key(public_key: &[u8]) -> Vec<u8> {
    if public_key.len() == PUBLIC_KEY_SIZE {
        let key_array: [u8; PUBLIC_KEY_SIZE] = public_key.try_into().unwrap();
        ed25519_pubkey_to_peer_id(&key_array)
    } else {
        // Fallback for non-Ed25519 keys (should not happen in DCPP)
        let mut hasher = Sha256::new();
        hasher.update(public_key);
        hasher.finalize().to_vec()
    }
}

/// Extract Ed25519 public key from libp2p PeerId
///
/// Returns the 32-byte Ed25519 public key if the PeerId is valid,
/// or None if the format is invalid.
pub fn pubkey_from_peer_id(peer_id: &[u8]) -> Option<[u8; PUBLIC_KEY_SIZE]> {
    // Validate length and format
    if peer_id.len() != PEER_ID_SIZE {
        return None;
    }

    // Check identity multihash prefix
    if peer_id[0] != 0x00 || peer_id[1] != 0x24 {
        return None;
    }

    // Check protobuf header for Ed25519
    if peer_id[2] != 0x08 || peer_id[3] != 0x01 || peer_id[4] != 0x12 || peer_id[5] != 0x20 {
        return None;
    }

    // Extract public key bytes
    let mut pubkey = [0u8; PUBLIC_KEY_SIZE];
    pubkey.copy_from_slice(&peer_id[6..38]);
    Some(pubkey)
}

/// ANNOUNCE message for signing (without signature field)
///
/// Uses `serde_bytes` to serialize node_id as CBOR bytes (not array)
/// for cross-language compatibility with Python's cbor2.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AnnounceForSigning {
    #[serde(with = "serde_bytes")]
    node_id: Vec<u8>,
    announce_seq: u64,
    collections: Vec<CollectionAnnouncement>,
    timestamp: u64,
    expires_at: u64,
}

impl From<&AnnounceMessage> for AnnounceForSigning {
    fn from(msg: &AnnounceMessage) -> Self {
        Self {
            node_id: msg.node_id.clone(),
            announce_seq: msg.announce_seq,
            collections: msg.collections.clone(),
            timestamp: msg.timestamp,
            expires_at: msg.expires_at,
        }
    }
}

/// Sign an ANNOUNCE message
///
/// Creates canonical CBOR excluding the signature field, signs it,
/// and returns the message with signature attached.
pub fn sign_announce(msg: &mut AnnounceMessage, key_pair: &KeyPair) -> Result<()> {
    let for_signing = AnnounceForSigning::from(&*msg);
    let cbor = canonical_cbor(&for_signing)?;
    let signature = key_pair.sign(&cbor);
    msg.signature = Some(signature.to_vec());
    Ok(())
}

/// Verify an ANNOUNCE message signature
pub fn verify_announce(msg: &AnnounceMessage, public_key: &[u8; PUBLIC_KEY_SIZE]) -> Result<bool> {
    let signature = msg
        .signature
        .as_ref()
        .ok_or_else(|| Error::InvalidSignature("No signature present".to_string()))?;

    if signature.len() != SIGNATURE_SIZE {
        return Err(Error::InvalidSignature(format!(
            "Invalid signature length: {} (expected {})",
            signature.len(),
            SIGNATURE_SIZE
        )));
    }

    let for_signing = AnnounceForSigning::from(msg);
    let cbor = canonical_cbor(&for_signing)?;

    let sig_array: [u8; SIGNATURE_SIZE] = signature
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidSignature("Invalid signature length".to_string()))?;

    verify_signature(public_key, &cbor, &sig_array)
}

/// REVOKE message for signing (without signature field)
///
/// Uses `serde_bytes` for binary fields for cross-language compatibility.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RevokeForSigning {
    collection_id: String,
    #[serde(with = "serde_bytes")]
    revoked_node_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    admin_id: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    timestamp: u64,
}

impl From<&RevokeMessage> for RevokeForSigning {
    fn from(msg: &RevokeMessage) -> Self {
        Self {
            collection_id: msg.collection_id.clone(),
            revoked_node_id: msg.revoked_node_id.clone(),
            admin_id: msg.admin_id.clone(),
            reason: msg.reason.clone(),
            timestamp: msg.timestamp,
        }
    }
}

/// Sign a REVOKE message
pub fn sign_revoke(msg: &mut RevokeMessage, key_pair: &KeyPair) -> Result<()> {
    let for_signing = RevokeForSigning::from(&*msg);
    let cbor = canonical_cbor(&for_signing)?;
    let signature = key_pair.sign(&cbor);
    msg.signature = Some(signature.to_vec());
    Ok(())
}

/// Verify a REVOKE message signature
pub fn verify_revoke(msg: &RevokeMessage, public_key: &[u8; PUBLIC_KEY_SIZE]) -> Result<bool> {
    let signature = msg
        .signature
        .as_ref()
        .ok_or_else(|| Error::InvalidSignature("No signature present".to_string()))?;

    if signature.len() != SIGNATURE_SIZE {
        return Err(Error::InvalidSignature(format!(
            "Invalid signature length: {} (expected {})",
            signature.len(),
            SIGNATURE_SIZE
        )));
    }

    let for_signing = RevokeForSigning::from(msg);
    let cbor = canonical_cbor(&for_signing)?;

    let sig_array: [u8; SIGNATURE_SIZE] = signature
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidSignature("Invalid signature length".to_string()))?;

    verify_signature(public_key, &cbor, &sig_array)
}

/// Serialize to canonical CBOR (RFC 8949 Section 4.2.1)
///
/// Canonical CBOR requirements:
/// - Map keys sorted by encoded key bytes (length-first, then lexicographic)
/// - Integers use smallest valid encoding
/// - No duplicate keys
/// - No indefinite lengths
pub fn canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    // First serialize to get CBOR Value
    let cbor_value: ciborium::Value =
        ciborium::Value::serialized(value).map_err(|e| Error::CborSerialize(e.to_string()))?;

    // Recursively canonicalize the value (sort maps)
    let canonical_value = canonicalize_value(cbor_value);

    // Serialize the canonical value
    let mut buf = Vec::new();
    ciborium::into_writer(&canonical_value, &mut buf)
        .map_err(|e| Error::CborSerialize(e.to_string()))?;
    Ok(buf)
}

/// Recursively canonicalize a CBOR value by sorting map keys
fn canonicalize_value(value: ciborium::Value) -> ciborium::Value {
    use ciborium::Value;

    match value {
        Value::Map(entries) => {
            // Recursively canonicalize values
            let mut canonical_entries: Vec<(Value, Value)> = entries
                .into_iter()
                .map(|(k, v)| (canonicalize_value(k), canonicalize_value(v)))
                .collect();

            // Sort by encoded key bytes (RFC 8949 Section 4.2.1)
            // Length-first ordering: shorter keys come first, then lexicographic
            canonical_entries.sort_by(|(k1, _), (k2, _)| {
                let mut buf1 = Vec::new();
                let mut buf2 = Vec::new();
                let _ = ciborium::into_writer(k1, &mut buf1);
                let _ = ciborium::into_writer(k2, &mut buf2);

                // Length-first, then lexicographic
                match buf1.len().cmp(&buf2.len()) {
                    std::cmp::Ordering::Equal => buf1.cmp(&buf2),
                    ord => ord,
                }
            });

            Value::Map(canonical_entries)
        }
        Value::Array(items) => {
            // Recursively canonicalize array elements
            Value::Array(items.into_iter().map(canonicalize_value).collect())
        }
        // Other values pass through unchanged
        other => other,
    }
}

/// Generate a private collection ID from a collection key - Section 3.4.4
///
/// ```text
/// collection_id = "private:" + base32(sha256(collection_key)[0:16])
/// ```
pub fn derive_private_collection_id(collection_key: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(collection_key);
    let hash = hasher.finalize();

    // Take first 16 bytes
    let truncated = &hash[0..16];

    // Encode as base32 lowercase
    let encoded = data_encoding::BASE32_NOPAD.encode(truncated).to_lowercase();

    format!("private:{}", encoded)
}

/// Derive DHT key for private collection discovery - Section 9.2.2
///
/// ```text
/// dht_key = sha256("dcpp/1.0/private:" + collection_key)
/// ```
pub fn derive_private_dht_key(collection_key: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"dcpp/1.0/private:");
    hasher.update(collection_key);
    hasher.finalize().to_vec()
}

/// Derive DHT key for public collection discovery - Section 9.1.1
///
/// ```text
/// dht_key = sha256("dcpp/1.0:" + collection_id)
/// ```
pub fn derive_public_dht_key(collection_id: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"dcpp/1.0:");
    hasher.update(collection_id.as_bytes());
    hasher.finalize().to_vec()
}

/// Derive pub/sub topic for collection announcements - Section 9.2
///
/// ```text
/// topic = "/dcpp/1.0/collection/" + collection_id
/// ```
pub fn derive_pubsub_topic(collection_id: &str) -> String {
    format!("/dcpp/1.0/collection/{}", collection_id)
}

/// Derive private pub/sub topic - Section 9.2.3
///
/// ```text
/// topic = "/dcpp/1.0/private/" + sha256("dcpp/1.0/private:" + collection_key).hex()
/// ```
/// Returns full topic path for consistency with `derive_pubsub_topic`.
pub fn derive_private_pubsub_topic(collection_key: &[u8]) -> String {
    let key = derive_private_dht_key(collection_key);
    format!("/dcpp/1.0/private/{}", hex::encode(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_pair_generation() {
        let kp1 = KeyPair::generate();
        let kp2 = KeyPair::generate();

        // Different key pairs should have different public keys
        assert_ne!(kp1.public_key_bytes(), kp2.public_key_bytes());
    }

    #[test]
    fn test_key_pair_from_bytes() {
        let kp1 = KeyPair::generate();
        let private_bytes = *kp1.private_key_bytes();

        let kp2 = KeyPair::from_bytes(&private_bytes).unwrap();

        // Same private key should produce same public key
        assert_eq!(kp1.public_key_bytes(), kp2.public_key_bytes());
    }

    #[test]
    fn test_sign_and_verify() {
        let kp = KeyPair::generate();
        let data = b"test data to sign";

        let signature = kp.sign(data);
        assert!(kp.verify(data, &signature));

        // Modified data should not verify
        let modified = b"modified data";
        assert!(!kp.verify(modified, &signature));
    }

    #[test]
    fn test_verify_with_wrong_key() {
        let kp1 = KeyPair::generate();
        let kp2 = KeyPair::generate();
        let data = b"test data";

        let signature = kp1.sign(data);

        // Should verify with correct key
        assert!(kp1.verify(data, &signature));

        // Should not verify with wrong key
        assert!(!kp2.verify(data, &signature));
    }

    #[test]
    fn test_peer_id_derivation() {
        let kp = KeyPair::generate();
        let peer_id = kp.peer_id();

        // libp2p PeerId for Ed25519 should be 38 bytes
        assert_eq!(peer_id.len(), PEER_ID_SIZE);

        // Verify format: identity multihash + protobuf-encoded key
        assert_eq!(peer_id[0], 0x00); // identity hash function code
        assert_eq!(peer_id[1], 0x24); // length 36 (protobuf-encoded key)
        assert_eq!(peer_id[2], 0x08); // field 1, wire type 0
        assert_eq!(peer_id[3], 0x01); // Ed25519 key type
        assert_eq!(peer_id[4], 0x12); // field 2, wire type 2
        assert_eq!(peer_id[5], 0x20); // length 32

        // Last 32 bytes should be the public key
        assert_eq!(&peer_id[6..], &kp.public_key_bytes());

        // Same key should produce same peer ID
        let peer_id2 = peer_id_from_public_key(&kp.public_key_bytes());
        assert_eq!(peer_id, peer_id2);
    }

    #[test]
    fn test_pubkey_from_peer_id() {
        let kp = KeyPair::generate();
        let peer_id = kp.peer_id();

        // Should extract public key from valid PeerId
        let extracted = pubkey_from_peer_id(&peer_id).unwrap();
        assert_eq!(extracted, kp.public_key_bytes());

        // Invalid length should return None
        assert!(pubkey_from_peer_id(&[0u8; 32]).is_none());
        assert!(pubkey_from_peer_id(&[0u8; 40]).is_none());

        // Invalid multihash prefix should return None
        let mut invalid = peer_id.clone();
        invalid[0] = 0x12; // wrong hash function
        assert!(pubkey_from_peer_id(&invalid).is_none());

        // Invalid protobuf header should return None
        let mut invalid2 = peer_id.clone();
        invalid2[3] = 0x02; // wrong key type
        assert!(pubkey_from_peer_id(&invalid2).is_none());
    }

    #[test]
    fn test_sign_announce() {
        let kp = KeyPair::generate();
        let mut msg = AnnounceMessage::new(
            kp.peer_id(),
            vec![CollectionAnnouncement {
                id: "eth:0xBC4CA0".to_string(),
                manifest_cid: "Qm...".to_string(),
                coverage: 1.0,
                shard_ids: None,
            }],
        );

        assert!(msg.signature.is_none());

        sign_announce(&mut msg, &kp).unwrap();

        assert!(msg.signature.is_some());
        assert_eq!(msg.signature.as_ref().unwrap().len(), SIGNATURE_SIZE);
    }

    #[test]
    fn test_verify_announce() {
        let kp = KeyPair::generate();
        let mut msg = AnnounceMessage::new(
            kp.peer_id(),
            vec![CollectionAnnouncement {
                id: "eth:0xBC4CA0".to_string(),
                manifest_cid: "Qm...".to_string(),
                coverage: 1.0,
                shard_ids: None,
            }],
        );

        sign_announce(&mut msg, &kp).unwrap();

        // Should verify with correct key
        let public_key = kp.public_key_bytes();
        assert!(verify_announce(&msg, &public_key).unwrap());

        // Should not verify with wrong key
        let wrong_kp = KeyPair::generate();
        assert!(!verify_announce(&msg, &wrong_kp.public_key_bytes()).unwrap());
    }

    #[test]
    fn test_verify_announce_tampered() {
        let kp = KeyPair::generate();
        let mut msg = AnnounceMessage::new(
            kp.peer_id(),
            vec![CollectionAnnouncement {
                id: "eth:0xBC4CA0".to_string(),
                manifest_cid: "Qm...".to_string(),
                coverage: 1.0,
                shard_ids: None,
            }],
        );

        sign_announce(&mut msg, &kp).unwrap();

        // Tamper with the message
        msg.timestamp += 1;

        // Should not verify
        assert!(!verify_announce(&msg, &kp.public_key_bytes()).unwrap());
    }

    #[test]
    fn test_sign_revoke() {
        let kp = KeyPair::generate();
        let mut msg = RevokeMessage::new(
            "private:abc123",
            vec![1, 2, 3, 4], // revoked node
            kp.peer_id(),     // admin
        );

        sign_revoke(&mut msg, &kp).unwrap();

        assert!(msg.signature.is_some());
        assert!(verify_revoke(&msg, &kp.public_key_bytes()).unwrap());
    }

    #[test]
    fn test_derive_private_collection_id() {
        let key = b"my-secret-collection-key";
        let id = derive_private_collection_id(key);

        assert!(id.starts_with("private:"));
        // Base32 of 16 bytes = 26 characters (without padding)
        let encoded_part = &id["private:".len()..];
        assert_eq!(encoded_part.len(), 26);

        // Same key should produce same ID
        let id2 = derive_private_collection_id(key);
        assert_eq!(id, id2);

        // Different key should produce different ID
        let id3 = derive_private_collection_id(b"different-key");
        assert_ne!(id, id3);
    }

    #[test]
    fn test_derive_dht_keys() {
        let collection_id = "eth:0xBC4CA0";
        let public_key = derive_public_dht_key(collection_id);

        // SHA-256 produces 32 bytes
        assert_eq!(public_key.len(), 32);

        // Same collection should produce same key
        let public_key2 = derive_public_dht_key(collection_id);
        assert_eq!(public_key, public_key2);

        // Different collection should produce different key
        let public_key3 = derive_public_dht_key("eth:0xOTHER");
        assert_ne!(public_key, public_key3);
    }

    #[test]
    fn test_derive_private_dht_key() {
        let collection_key = b"secret-key";
        let dht_key = derive_private_dht_key(collection_key);

        assert_eq!(dht_key.len(), 32);

        // Same key should produce same DHT key
        let dht_key2 = derive_private_dht_key(collection_key);
        assert_eq!(dht_key, dht_key2);
    }

    #[test]
    fn test_derive_pubsub_topic() {
        let topic = derive_pubsub_topic("eth:0xBC4CA0");
        assert_eq!(topic, "/dcpp/1.0/collection/eth:0xBC4CA0");
    }

    #[test]
    fn test_derive_private_pubsub_topic() {
        let collection_key = b"secret-key";
        let topic = derive_private_pubsub_topic(collection_key);

        // Should be full topic path: /dcpp/1.0/private/{hex}
        assert!(topic.starts_with("/dcpp/1.0/private/"));

        // Extract hex portion and validate
        let hex_part = topic.strip_prefix("/dcpp/1.0/private/").unwrap();
        assert_eq!(hex_part.len(), 64); // SHA-256 hex = 64 chars
        assert!(hex::decode(hex_part).is_ok());
    }

    #[test]
    fn test_signature_constants() {
        assert_eq!(SIGNATURE_SIZE, 64);
        assert_eq!(PUBLIC_KEY_SIZE, 32);
        assert_eq!(PRIVATE_KEY_SIZE, 32);
        assert_eq!(PEER_ID_SIZE, 38); // libp2p Ed25519 PeerId
    }

    #[test]
    fn test_verify_signature_standalone() {
        let kp = KeyPair::generate();
        let data = b"standalone verification test";

        let signature = kp.sign(data);
        let public_key = kp.public_key_bytes();

        assert!(verify_signature(&public_key, data, &signature).unwrap());
    }

    #[test]
    fn test_announce_without_signature() {
        let kp = KeyPair::generate();
        let msg = AnnounceMessage::new(kp.peer_id(), vec![]);

        // Verify should fail for unsigned message
        let result = verify_announce(&msg, &kp.public_key_bytes());
        assert!(result.is_err());
    }

    #[test]
    fn test_key_pair_debug() {
        let kp = KeyPair::generate();
        let debug_str = format!("{:?}", kp);

        // Should not leak private key
        assert!(debug_str.contains("KeyPair"));
        assert!(debug_str.contains("public_key"));
    }

    #[test]
    fn test_canonical_cbor_deterministic() {
        // Same input should always produce identical output
        let kp = KeyPair::generate();
        let msg1 = AnnounceForSigning {
            node_id: kp.peer_id(),
            announce_seq: 1,
            collections: vec![CollectionAnnouncement {
                id: "eth:0xBC4CA0".to_string(),
                manifest_cid: "Qm...".to_string(),
                coverage: 1.0,
                shard_ids: None,
            }],
            timestamp: 1234567890,
            expires_at: 1234657890,
        };

        let cbor1 = canonical_cbor(&msg1).unwrap();
        let cbor2 = canonical_cbor(&msg1).unwrap();

        // Must be byte-for-byte identical
        assert_eq!(cbor1, cbor2);
    }

    #[test]
    fn test_canonical_cbor_key_ordering() {
        use std::collections::BTreeMap;

        // Create a map with keys of varying lengths
        let mut map = BTreeMap::new();
        map.insert("zz".to_string(), 1i32); // short key, lexicographically later
        map.insert("aaa".to_string(), 2i32); // longer key, lexicographically earlier
        map.insert("b".to_string(), 3i32); // shortest key

        let cbor = canonical_cbor(&map).unwrap();

        // Parse back to verify ordering
        let parsed: ciborium::Value = ciborium::from_reader(&cbor[..]).unwrap();

        if let ciborium::Value::Map(entries) = parsed {
            // RFC 8949 Section 4.2.1: length-first ordering
            // Expected order: "b" (1 byte), "zz" (2 bytes), "aaa" (3 bytes)
            let keys: Vec<_> = entries
                .iter()
                .filter_map(|(k, _)| {
                    if let ciborium::Value::Text(s) = k {
                        Some(s.as_str())
                    } else {
                        None
                    }
                })
                .collect();

            assert_eq!(keys, vec!["b", "zz", "aaa"]);
        } else {
            panic!("Expected map");
        }
    }
}
