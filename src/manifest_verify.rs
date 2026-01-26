//! Manifest Verification Pipeline
//!
//! Implements RFC Sections 7.4, 7.5, 7.5.1: UCI-based manifest verification with
//! scheme-specific verifiers for key, hash, uuid, dns, and chain schemes.

use crate::error::{Error, Result};
use crate::manifest::Manifest;
use crate::storage::GenesisStore;
use crate::uci::{parse_uci, UCIConfig, UCIScheme, UCI};

/// Verification result status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationStatus {
    /// Successfully verified.
    Verified,
    /// Verification failed.
    Failed,
    /// First-seen, trust established (TOFU).
    TofuAccepted,
    /// Conflicts with previous genesis (TOFU).
    TofuConflict,
    /// Verification skipped (unknown scheme, etc.).
    Skipped,
}

impl VerificationStatus {
    /// Check if verification was successful.
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Verified | Self::TofuAccepted)
    }

    /// Check if this is a TOFU conflict.
    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::TofuConflict)
    }

    /// Check if verification was skipped (unverifiable scheme).
    pub fn is_skipped(&self) -> bool {
        matches!(self, Self::Skipped)
    }
}

/// Result of manifest verification.
#[derive(Debug, Clone)]
pub struct VerificationResult {
    /// Verification status.
    pub status: VerificationStatus,
    /// The UCI scheme used.
    pub scheme: UCIScheme,
    /// Human-readable message.
    pub message: String,
    /// Genesis CID for TOFU results.
    pub genesis_cid: Option<String>,
}

impl VerificationResult {
    /// Create a successful verification result.
    pub fn verified(scheme: UCIScheme, message: impl Into<String>) -> Self {
        Self {
            status: VerificationStatus::Verified,
            scheme,
            message: message.into(),
            genesis_cid: None,
        }
    }

    /// Create a failed verification result.
    pub fn failed(scheme: UCIScheme, message: impl Into<String>) -> Self {
        Self {
            status: VerificationStatus::Failed,
            scheme,
            message: message.into(),
            genesis_cid: None,
        }
    }

    /// Create a TOFU acceptance result.
    pub fn tofu_accepted(
        scheme: UCIScheme,
        genesis_cid: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status: VerificationStatus::TofuAccepted,
            scheme,
            message: message.into(),
            genesis_cid: Some(genesis_cid.into()),
        }
    }

    /// Create a TOFU conflict result.
    pub fn tofu_conflict(
        scheme: UCIScheme,
        genesis_cid: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status: VerificationStatus::TofuConflict,
            scheme,
            message: message.into(),
            genesis_cid: Some(genesis_cid.into()),
        }
    }

    /// Create a skipped verification result.
    pub fn skipped(scheme: UCIScheme, message: impl Into<String>) -> Self {
        Self {
            status: VerificationStatus::Skipped,
            scheme,
            message: message.into(),
            genesis_cid: None,
        }
    }

    /// Check if verification was successful.
    pub fn is_success(&self) -> bool {
        self.status.is_success()
    }

    /// Check if this is a TOFU conflict.
    pub fn is_conflict(&self) -> bool {
        self.status.is_conflict()
    }

    /// Check if verification was skipped (unverifiable scheme).
    pub fn is_skipped(&self) -> bool {
        self.status.is_skipped()
    }
}

/// Verifier for key: scheme.
///
/// Manifest MUST be signed by the public key specified in the UCI.
pub struct KeyVerifier;

impl KeyVerifier {
    /// Verify that a manifest is signed by the key in UCI.
    pub fn verify(
        &self,
        uci: &UCI,
        manifest: &Manifest,
        _manifest_cid: &str,
        signature: Option<&[u8]>,
    ) -> VerificationResult {
        let signature = match signature {
            Some(sig) => sig,
            None => {
                return VerificationResult::failed(
                    UCIScheme::Key,
                    "Signature required for key: scheme verification",
                )
            }
        };

        let pubkey_bytes = match &uci.pubkey_bytes {
            Some(bytes) => bytes,
            None => {
                return VerificationResult::failed(UCIScheme::Key, "Public key not parsed from UCI")
            }
        };

        let algorithm = uci.algorithm.as_deref().unwrap_or("ed25519");

        if algorithm != "ed25519" {
            return VerificationResult::failed(
                UCIScheme::Key,
                format!("Unsupported key algorithm: {}", algorithm),
            );
        }

        // Verify Ed25519 signature
        match verify_ed25519_signature(manifest, signature, pubkey_bytes) {
            Ok(true) => VerificationResult::verified(
                UCIScheme::Key,
                format!("Manifest signed by {} key", algorithm),
            ),
            Ok(false) => {
                VerificationResult::failed(UCIScheme::Key, "Signature verification failed")
            }
            Err(e) => {
                VerificationResult::failed(UCIScheme::Key, format!("Verification error: {}", e))
            }
        }
    }
}

/// Verify an Ed25519 signature on a manifest.
fn verify_ed25519_signature(
    manifest: &Manifest,
    signature: &[u8],
    pubkey_bytes: &[u8],
) -> Result<bool> {
    use crate::signing::canonical_cbor;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    // Serialize manifest to canonical CBOR
    let manifest_bytes = canonical_cbor(manifest)?;

    // Parse public key
    let pubkey: [u8; 32] = pubkey_bytes.try_into().map_err(|_| {
        Error::Protocol(format!(
            "Invalid public key length: expected 32, got {}",
            pubkey_bytes.len()
        ))
    })?;
    let verifying_key = VerifyingKey::from_bytes(&pubkey)
        .map_err(|e| Error::Protocol(format!("Invalid public key: {}", e)))?;

    // Parse signature
    let sig: [u8; 64] = signature.try_into().map_err(|_| {
        Error::Protocol(format!(
            "Invalid signature length: expected 64, got {}",
            signature.len()
        ))
    })?;
    let signature = Signature::from_bytes(&sig);

    // Verify
    Ok(verifying_key.verify(&manifest_bytes, &signature).is_ok())
}

/// Verifier for hash: scheme.
///
/// Manifest merkle_root MUST equal the hash value in the UCI.
pub struct HashVerifier;

impl HashVerifier {
    /// Verify that manifest merkle_root matches the hash in UCI.
    pub fn verify(
        &self,
        uci: &UCI,
        manifest: &Manifest,
        _manifest_cid: &str,
        _signature: Option<&[u8]>,
    ) -> VerificationResult {
        let hash_bytes = match &uci.hash_bytes {
            Some(bytes) => bytes,
            None => {
                return VerificationResult::failed(
                    UCIScheme::Hash,
                    "Hash value not parsed from UCI",
                )
            }
        };

        let merkle_root = &manifest.merkle_root;

        // Handle CID format hashes (stored as UTF-8 bytes)
        if let Ok(hash_str) = std::str::from_utf8(hash_bytes) {
            if hash_str.starts_with("bafy") || hash_str.starts_with("bafk") {
                // CID format - compare directly
                if merkle_root == hash_str {
                    return VerificationResult::verified(
                        UCIScheme::Hash,
                        "Merkle root matches UCI hash (CID)",
                    );
                } else {
                    return VerificationResult::failed(
                        UCIScheme::Hash,
                        format!(
                            "Merkle root mismatch: expected {}, got {}",
                            hash_str, merkle_root
                        ),
                    );
                }
            }
        }

        // Try to parse merkle_root as CID and compare digest
        // parse_cid returns (version, codec, multihash_code, digest)
        if let Ok(cid_info) = crate::cid_verify::parse_cid(merkle_root) {
            if cid_info.3 == hash_bytes.as_slice() {
                return VerificationResult::verified(
                    UCIScheme::Hash,
                    "Merkle root digest matches UCI hash",
                );
            }
        }

        // Try hex comparison
        let hash_hex = hex::encode(hash_bytes);
        if merkle_root == &hash_hex {
            return VerificationResult::verified(
                UCIScheme::Hash,
                "Merkle root matches UCI hash (hex)",
            );
        }

        VerificationResult::failed(
            UCIScheme::Hash,
            format!("Merkle root mismatch: {} != UCI hash", merkle_root),
        )
    }
}

/// Verifier for uuid: scheme.
///
/// Trust-On-First-Use (TOFU): Accept the first manifest seen for a UUID,
/// reject any subsequent manifests with different CIDs.
pub struct UuidVerifier<'a, G: GenesisStore> {
    genesis_store: &'a G,
}

impl<'a, G: GenesisStore> UuidVerifier<'a, G> {
    /// Create a new UUID verifier.
    pub fn new(genesis_store: &'a G) -> Self {
        Self { genesis_store }
    }

    /// Verify using TOFU (Trust-On-First-Use).
    pub fn verify(
        &self,
        uci: &UCI,
        manifest: &Manifest,
        manifest_cid: &str,
        _signature: Option<&[u8]>,
    ) -> VerificationResult {
        let collection_id = &uci.raw;

        // Check for existing genesis record
        let genesis = match self.genesis_store.get_genesis(collection_id) {
            Ok(g) => g,
            Err(e) => {
                return VerificationResult::failed(
                    UCIScheme::Uuid,
                    format!("Failed to query genesis store: {}", e),
                )
            }
        };

        match genesis {
            None => {
                // First time seeing this collection - record genesis
                match self.genesis_store.record_genesis(
                    collection_id,
                    manifest_cid,
                    manifest.version,
                    None,
                ) {
                    Ok(_) => VerificationResult::tofu_accepted(
                        UCIScheme::Uuid,
                        manifest_cid,
                        "First-seen manifest recorded as genesis",
                    ),
                    Err(e) => VerificationResult::failed(
                        UCIScheme::Uuid,
                        format!("Failed to record genesis: {}", e),
                    ),
                }
            }
            Some(genesis) => {
                // Check if this is the same manifest
                if genesis.manifest_cid == manifest_cid {
                    return VerificationResult::verified(
                        UCIScheme::Uuid,
                        "Manifest matches genesis record",
                    );
                }

                // Check if this is a known conflict
                if genesis.conflict_cids.contains(&manifest_cid.to_string()) {
                    return VerificationResult::tofu_conflict(
                        UCIScheme::Uuid,
                        &genesis.manifest_cid,
                        "Known conflict with genesis manifest",
                    );
                }

                // New conflict detected - record it
                if let Err(e) = self
                    .genesis_store
                    .record_conflict(collection_id, manifest_cid)
                {
                    log::error!("Failed to record conflict: {}", e);
                }

                VerificationResult::tofu_conflict(
                    UCIScheme::Uuid,
                    &genesis.manifest_cid,
                    format!(
                        "Conflict: different manifest than genesis ({})",
                        genesis.manifest_cid
                    ),
                )
            }
        }
    }
}

/// Verifier for dns: scheme.
///
/// Fetch manifest from https://{domain}/dcpp-manifest.json and compare.
/// Note: Actual HTTP fetching requires async runtime and is stubbed here.
pub struct DnsVerifier;

impl DnsVerifier {
    /// Verify by checking DNS manifest URL.
    ///
    /// Note: This is a stub - actual HTTP fetching requires async runtime.
    pub fn verify(
        &self,
        uci: &UCI,
        _manifest: &Manifest,
        _manifest_cid: &str,
        _signature: Option<&[u8]>,
    ) -> VerificationResult {
        let url = match uci.dns_manifest_url() {
            Some(u) => u,
            None => {
                return VerificationResult::failed(UCIScheme::Dns, "DNS domain not parsed from UCI")
            }
        };

        // Stub: actual implementation requires async HTTP client
        VerificationResult::skipped(
            UCIScheme::Dns,
            format!("DNS verification requires async HTTP fetch from {}", url),
        )
    }
}

/// Verifier for chain: scheme.
///
/// Stub implementation - actual blockchain verification requires external adapters.
pub struct ChainVerifier;

impl ChainVerifier {
    /// Verify against blockchain state (stub).
    pub fn verify(
        &self,
        uci: &UCI,
        _manifest: &Manifest,
        _manifest_cid: &str,
        _signature: Option<&[u8]>,
    ) -> VerificationResult {
        let chain_id = uci.chain_id.as_deref().unwrap_or("unknown");
        let network = uci.network.as_deref().unwrap_or("unknown");

        VerificationResult::skipped(
            UCIScheme::Chain,
            format!(
                "Chain verification not implemented for {}:{}",
                chain_id, network
            ),
        )
    }
}

/// Main verification pipeline that routes to scheme-specific verifiers.
pub struct ManifestVerificationPipeline<'a, G: GenesisStore> {
    genesis_store: Option<&'a G>,
    uci_config: UCIConfig,
    key_verifier: KeyVerifier,
    hash_verifier: HashVerifier,
    dns_verifier: DnsVerifier,
    chain_verifier: ChainVerifier,
}

impl<'a, G: GenesisStore> ManifestVerificationPipeline<'a, G> {
    /// Create a new verification pipeline.
    pub fn new(genesis_store: Option<&'a G>) -> Self {
        Self {
            genesis_store,
            uci_config: UCIConfig::new(),
            key_verifier: KeyVerifier,
            hash_verifier: HashVerifier,
            dns_verifier: DnsVerifier,
            chain_verifier: ChainVerifier,
        }
    }

    /// Create a new verification pipeline with custom UCI config.
    pub fn with_config(genesis_store: Option<&'a G>, uci_config: UCIConfig) -> Self {
        Self {
            genesis_store,
            uci_config,
            key_verifier: KeyVerifier,
            hash_verifier: HashVerifier,
            dns_verifier: DnsVerifier,
            chain_verifier: ChainVerifier,
        }
    }

    /// Verify a manifest against its collection ID's UCI scheme.
    pub fn verify(
        &self,
        collection_id: &str,
        manifest: &Manifest,
        manifest_cid: &str,
        signature: Option<&[u8]>,
    ) -> VerificationResult {
        // Parse UCI
        let uci = match parse_uci(collection_id, Some(&self.uci_config)) {
            Ok(u) => u,
            Err(e) => {
                return VerificationResult::failed(
                    UCIScheme::Unknown,
                    format!("Failed to parse UCI: {}", e),
                )
            }
        };

        // Route to appropriate verifier
        match uci.scheme {
            UCIScheme::Key => self
                .key_verifier
                .verify(&uci, manifest, manifest_cid, signature),
            UCIScheme::Hash => self
                .hash_verifier
                .verify(&uci, manifest, manifest_cid, signature),
            UCIScheme::Uuid => {
                if let Some(store) = self.genesis_store {
                    let verifier = UuidVerifier::new(store);
                    verifier.verify(&uci, manifest, manifest_cid, signature)
                } else {
                    VerificationResult::failed(
                        UCIScheme::Uuid,
                        "Genesis store required for UUID verification",
                    )
                }
            }
            UCIScheme::Dns => self
                .dns_verifier
                .verify(&uci, manifest, manifest_cid, signature),
            UCIScheme::Chain => self
                .chain_verifier
                .verify(&uci, manifest, manifest_cid, signature),
            UCIScheme::Unknown => VerificationResult::skipped(
                UCIScheme::Unknown,
                "No verifier available for unknown scheme".to_string(),
            ),
        }
    }

    /// Verify only the signature for a key: scheme UCI.
    pub fn verify_signature_only(
        &self,
        collection_id: &str,
        data: &[u8],
        signature: &[u8],
    ) -> VerificationResult {
        let uci = match parse_uci(collection_id, Some(&self.uci_config)) {
            Ok(u) => u,
            Err(e) => {
                return VerificationResult::failed(
                    UCIScheme::Unknown,
                    format!("Failed to parse UCI: {}", e),
                )
            }
        };

        if uci.scheme != UCIScheme::Key {
            return VerificationResult::failed(
                uci.scheme,
                "Signature verification only supported for key: scheme",
            );
        }

        let pubkey_bytes = match &uci.pubkey_bytes {
            Some(bytes) => bytes,
            None => {
                return VerificationResult::failed(UCIScheme::Key, "Public key not parsed from UCI")
            }
        };

        let algorithm = uci.algorithm.as_deref().unwrap_or("ed25519");
        if algorithm != "ed25519" {
            return VerificationResult::failed(
                UCIScheme::Key,
                format!("Unsupported algorithm: {}", algorithm),
            );
        }

        // Verify Ed25519 signature directly on data
        match verify_ed25519_raw(data, signature, pubkey_bytes) {
            Ok(true) => VerificationResult::verified(UCIScheme::Key, "Signature verified"),
            Ok(false) => {
                VerificationResult::failed(UCIScheme::Key, "Signature verification failed")
            }
            Err(e) => {
                VerificationResult::failed(UCIScheme::Key, format!("Verification error: {}", e))
            }
        }
    }
}

/// Verify an Ed25519 signature on raw data.
fn verify_ed25519_raw(data: &[u8], signature: &[u8], pubkey_bytes: &[u8]) -> Result<bool> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let pubkey: [u8; 32] = pubkey_bytes.try_into().map_err(|_| {
        Error::Protocol(format!(
            "Invalid public key length: expected 32, got {}",
            pubkey_bytes.len()
        ))
    })?;
    let verifying_key = VerifyingKey::from_bytes(&pubkey)
        .map_err(|e| Error::Protocol(format!("Invalid public key: {}", e)))?;

    let sig: [u8; 64] = signature.try_into().map_err(|_| {
        Error::Protocol(format!(
            "Invalid signature length: expected 64, got {}",
            signature.len()
        ))
    })?;
    let signature = Signature::from_bytes(&sig);

    Ok(verifying_key.verify(data, &signature).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::TorrentInfo;
    use crate::storage::MemoryGenesisStore;
    use crate::types::CollectionType;

    fn test_manifest() -> Manifest {
        let torrent = TorrentInfo::new("abc123", "magnet:?xt=urn:btih:abc123", 262144);
        Manifest::new_public(
            "test:collection",
            "Test Collection",
            CollectionType::NftCollection,
            torrent,
        )
    }

    #[test]
    fn test_hash_verifier_cid_match() {
        let verifier = HashVerifier;
        let mut manifest = test_manifest();
        manifest.merkle_root =
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".to_string();

        // UCI with matching CID hash
        let uci = parse_uci(
            "hash:sha256:bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            None,
        )
        .unwrap();

        let result = verifier.verify(&uci, &manifest, "QmManifest", None);
        assert!(result.is_success());
    }

    #[test]
    fn test_hash_verifier_mismatch() {
        let verifier = HashVerifier;
        let mut manifest = test_manifest();
        manifest.merkle_root =
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".to_string();

        // UCI with different hash
        let uci = parse_uci(
            "hash:sha256:bafybeic5gf7h6m5hhvq7w7oazwfbf7fqpwrxgc7hzlhgqj5vqgqtga2mtu",
            None,
        )
        .unwrap();

        let result = verifier.verify(&uci, &manifest, "QmManifest", None);
        assert!(!result.is_success());
        assert_eq!(result.status, VerificationStatus::Failed);
    }

    #[test]
    fn test_uuid_verifier_tofu_accept() {
        let store = MemoryGenesisStore::new();
        let verifier = UuidVerifier::new(&store);
        let manifest = test_manifest();

        let uci = parse_uci("uuid:123e4567-e89b-12d3-a456-426614174000", None).unwrap();

        // First verification - should be accepted
        let result = verifier.verify(&uci, &manifest, "QmManifest1", None);
        assert_eq!(result.status, VerificationStatus::TofuAccepted);
        assert_eq!(result.genesis_cid, Some("QmManifest1".to_string()));
    }

    #[test]
    fn test_uuid_verifier_same_manifest() {
        let store = MemoryGenesisStore::new();
        let verifier = UuidVerifier::new(&store);
        let manifest = test_manifest();

        let uci = parse_uci("uuid:123e4567-e89b-12d3-a456-426614174000", None).unwrap();

        // First verification
        verifier.verify(&uci, &manifest, "QmManifest1", None);

        // Same manifest again - should be verified
        let result = verifier.verify(&uci, &manifest, "QmManifest1", None);
        assert_eq!(result.status, VerificationStatus::Verified);
    }

    #[test]
    fn test_uuid_verifier_conflict() {
        let store = MemoryGenesisStore::new();
        let verifier = UuidVerifier::new(&store);
        let manifest = test_manifest();

        let uci = parse_uci("uuid:123e4567-e89b-12d3-a456-426614174000", None).unwrap();

        // First verification
        verifier.verify(&uci, &manifest, "QmManifest1", None);

        // Different manifest - should be conflict
        let result = verifier.verify(&uci, &manifest, "QmManifest2", None);
        assert_eq!(result.status, VerificationStatus::TofuConflict);
        assert_eq!(result.genesis_cid, Some("QmManifest1".to_string()));
    }

    #[test]
    fn test_chain_verifier_skipped() {
        let verifier = ChainVerifier;
        let manifest = test_manifest();

        // BAYC contract address (exactly 40 hex chars after 0x)
        let uci = parse_uci(
            "chain:eth:mainnet:0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
            None,
        )
        .unwrap();

        let result = verifier.verify(&uci, &manifest, "QmManifest", None);
        assert_eq!(result.status, VerificationStatus::Skipped);
    }

    #[test]
    fn test_dns_verifier_skipped() {
        let verifier = DnsVerifier;
        let manifest = test_manifest();

        let uci = parse_uci("dns:archive.org", None).unwrap();

        let result = verifier.verify(&uci, &manifest, "QmManifest", None);
        assert_eq!(result.status, VerificationStatus::Skipped);
    }

    #[test]
    fn test_key_verifier_no_signature() {
        let verifier = KeyVerifier;
        let manifest = test_manifest();

        // Use hex-encoded 32-byte Ed25519 public key
        let uci = parse_uci(
            "key:ed25519:0xd43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d",
            None,
        )
        .unwrap();

        let result = verifier.verify(&uci, &manifest, "QmManifest", None);
        assert_eq!(result.status, VerificationStatus::Failed);
        assert!(result.message.contains("Signature required"));
    }

    #[test]
    fn test_pipeline_routes_correctly() {
        let store = MemoryGenesisStore::new();
        let pipeline: ManifestVerificationPipeline<MemoryGenesisStore> =
            ManifestVerificationPipeline::new(Some(&store));
        let manifest = test_manifest();

        // UUID should go to UUID verifier
        let result = pipeline.verify(
            "uuid:123e4567-e89b-12d3-a456-426614174000",
            &manifest,
            "QmManifest",
            None,
        );
        assert_eq!(result.scheme, UCIScheme::Uuid);

        // Chain should go to chain verifier (BAYC contract address)
        let result = pipeline.verify(
            "chain:eth:mainnet:0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
            &manifest,
            "QmManifest",
            None,
        );
        assert_eq!(result.scheme, UCIScheme::Chain);

        // Key should go to key verifier (hex-encoded pubkey)
        let result = pipeline.verify(
            "key:ed25519:0xd43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d",
            &manifest,
            "QmManifest",
            None,
        );
        assert_eq!(result.scheme, UCIScheme::Key);
    }
}
