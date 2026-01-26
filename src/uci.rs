//! UCI (Universal Collection Identifier) parsing and validation.
//!
//! Implements RFC Section 4.3: Collection Identifier Format.
//! UCIs follow the format: `{scheme}:{value}`
//!
//! # Supported Schemes
//!
//! - `chain:{chain_id}:{network}:{contract}` - Verify against blockchain state
//! - `key:{algorithm}:{pubkey}` - Manifest MUST be signed by the specified key
//! - `hash:{algorithm}:{hash}` - Manifest merkle_root MUST equal the hash
//! - `uuid:{uuid}` - Trust-on-first-use (TOFU)
//! - `dns:{domain}` - Fetch from `https://{domain}/dcpp-manifest.json`
//!
//! # Example
//!
//! ```rust
//! use dcpp_wire_protocol::uci::{parse_uci, UCIScheme, UCIConfig};
//!
//! // Use hex-encoded 32-byte Ed25519 public key
//! let uci = parse_uci("key:ed25519:0xd43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d", None).unwrap();
//! assert_eq!(uci.scheme, UCIScheme::Key);
//! assert_eq!(uci.algorithm, Some("ed25519".to_string()));
//! ```

use std::collections::HashSet;

use crate::error::{Error, Result};

/// Error code for malformed UCI string (0x0100).
pub const ERROR_INVALID_UCI: u16 = 0x0100;

/// Error code for unrecognized UCI scheme (0x0101).
pub const ERROR_UNKNOWN_UCI_SCHEME: u16 = 0x0101;

/// UCI scheme types per RFC Section 4.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UCIScheme {
    /// Verify against blockchain state.
    Chain,
    /// Manifest MUST be signed by the specified key.
    Key,
    /// Manifest merkle_root MUST equal the hash.
    Hash,
    /// Trust-on-first-use (TOFU).
    Uuid,
    /// Fetch from `https://{domain}/dcpp-manifest.json`.
    Dns,
    /// Unrecognized scheme.
    Unknown,
}

impl UCIScheme {
    /// Convert scheme to string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            UCIScheme::Chain => "chain",
            UCIScheme::Key => "key",
            UCIScheme::Hash => "hash",
            UCIScheme::Uuid => "uuid",
            UCIScheme::Dns => "dns",
            UCIScheme::Unknown => "unknown",
        }
    }

    /// Parse scheme from string.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "chain" => UCIScheme::Chain,
            "key" => UCIScheme::Key,
            "hash" => UCIScheme::Hash,
            "uuid" => UCIScheme::Uuid,
            "dns" => UCIScheme::Dns,
            _ => UCIScheme::Unknown,
        }
    }
}

impl std::str::FromStr for UCIScheme {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Ok(UCIScheme::from_str(s))
    }
}

/// Parsed Universal Collection Identifier.
#[derive(Debug, Clone)]
pub struct UCI {
    /// The UCI scheme (chain, key, hash, uuid, dns, unknown).
    pub scheme: UCIScheme,
    /// The scheme-specific value (everything after scheme:).
    pub value: String,
    /// The original unparsed UCI string.
    pub raw: String,

    // Chain scheme components
    /// For chain: scheme - the blockchain identifier.
    pub chain_id: Option<String>,
    /// For chain: scheme - mainnet, testnet, etc.
    pub network: Option<String>,
    /// For chain: scheme - the contract address.
    pub contract: Option<String>,

    // Key/Hash scheme components
    /// For key/hash: scheme - the algorithm name.
    pub algorithm: Option<String>,
    /// For key: scheme - decoded public key bytes.
    pub pubkey_bytes: Option<Vec<u8>>,
    /// For hash: scheme - decoded hash bytes or CID string.
    pub hash_bytes: Option<Vec<u8>>,

    // DNS scheme components
    /// For dns: scheme - the domain name.
    pub domain: Option<String>,

    // UUID scheme components
    /// For uuid: scheme - the normalized UUID string.
    pub uuid_value: Option<String>,
}

impl UCI {
    /// Create a new UCI with the given scheme and value.
    pub fn new(scheme: UCIScheme, value: String, raw: String) -> Self {
        UCI {
            scheme,
            value,
            raw,
            chain_id: None,
            network: None,
            contract: None,
            algorithm: None,
            pubkey_bytes: None,
            hash_bytes: None,
            domain: None,
            uuid_value: None,
        }
    }

    /// Return true if this UCI scheme can be verified.
    pub fn is_verifiable(&self) -> bool {
        matches!(
            self.scheme,
            UCIScheme::Key | UCIScheme::Hash | UCIScheme::Uuid | UCIScheme::Dns
        )
    }

    /// Return true if this UCI scheme requires a signature.
    pub fn requires_signature(&self) -> bool {
        self.scheme == UCIScheme::Key
    }

    /// Return true if this UCI uses trust-on-first-use.
    pub fn is_tofu(&self) -> bool {
        self.scheme == UCIScheme::Uuid
    }

    /// Return the manifest URL for DNS scheme, None for others.
    pub fn dns_manifest_url(&self) -> Option<String> {
        if self.scheme == UCIScheme::Dns {
            self.domain
                .as_ref()
                .map(|d| format!("https://{}/dcpp-manifest.json", d))
        } else {
            None
        }
    }
}

/// Configuration for UCI parsing and validation.
#[derive(Debug, Clone, Default)]
pub struct UCIConfig {
    /// Allowed schemes (empty = all schemes allowed).
    pub allowed_schemes: HashSet<UCIScheme>,
    /// Whether to reject unknown schemes (vs. parsing as Unknown).
    pub strict_scheme: bool,
    /// Supported key algorithms.
    pub key_algorithms: HashSet<String>,
    /// Supported hash algorithms.
    pub hash_algorithms: HashSet<String>,
    /// Supported chain IDs.
    pub chain_ids: HashSet<String>,
}

impl UCIConfig {
    /// Create a new UCIConfig with default settings.
    pub fn new() -> Self {
        let mut config = UCIConfig::default();
        // Default supported algorithms
        config
            .key_algorithms
            .extend(["ed25519".to_string(), "secp256k1".to_string()]);
        config.hash_algorithms.extend([
            "sha256".to_string(),
            "sha3-256".to_string(),
            "blake3".to_string(),
        ]);
        config.chain_ids.extend([
            "eth".to_string(),
            "polygon".to_string(),
            "arbitrum".to_string(),
            "optimism".to_string(),
            "base".to_string(),
            "solana".to_string(),
        ]);
        config
    }
}

/// Base58 alphabet for key decoding.
const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Decode a Base58 encoded string to bytes.
fn base58_decode(encoded: &str) -> Result<Vec<u8>> {
    let mut num = vec![0u8];

    for c in encoded.chars() {
        let idx = BASE58_ALPHABET
            .iter()
            .position(|&x| x == c as u8)
            .ok_or_else(|| Error::Protocol(format!("Invalid Base58 character: {}", c)))?;

        // Multiply by 58 and add index
        let mut carry = idx;
        for digit in num.iter_mut().rev() {
            let product = (*digit as usize) * 58 + carry;
            *digit = (product % 256) as u8;
            carry = product / 256;
        }

        while carry > 0 {
            num.insert(0, (carry % 256) as u8);
            carry /= 256;
        }
    }

    // Handle leading zeros
    let leading_zeros = encoded.chars().take_while(|&c| c == '1').count();
    let mut result = vec![0u8; leading_zeros];
    result.extend(num.into_iter().skip_while(|&x| x == 0));

    Ok(result)
}

/// Decode a hex encoded string to bytes.
fn hex_decode(encoded: &str) -> Result<Vec<u8>> {
    let encoded = if encoded.starts_with("0x") || encoded.starts_with("0X") {
        &encoded[2..]
    } else {
        encoded
    };

    hex::decode(encoded).map_err(|e| Error::Protocol(format!("Invalid hex encoding: {}", e)))
}

/// Parse a chain: scheme value.
/// Format: `{chain_id}:{network}:{contract}`
fn parse_chain_value(value: &str, config: &UCIConfig) -> Result<(String, String, String)> {
    let parts: Vec<&str> = value.splitn(3, ':').collect();
    if parts.len() < 3 {
        return Err(Error::Protocol(format!(
            "chain: scheme requires format chain_id:network:contract, got: {}",
            value
        )));
    }

    let chain_id = parts[0].to_lowercase();
    let network = parts[1].to_lowercase();
    let contract = parts[2].to_string();

    // Validate chain ID
    if !config.chain_ids.is_empty() && !config.chain_ids.contains(&chain_id) {
        return Err(Error::Protocol(format!(
            "Unsupported chain ID: {}",
            chain_id
        )));
    }

    // Validate contract address format based on chain
    match chain_id.as_str() {
        "eth" | "polygon" | "arbitrum" | "optimism" | "base" => {
            // Ethereum-style address: 0x followed by 40 hex chars
            if !contract.starts_with("0x")
                || contract.len() != 42
                || !contract[2..].chars().all(|c| c.is_ascii_hexdigit())
            {
                return Err(Error::Protocol(format!(
                    "Invalid Ethereum-style address: {}",
                    contract
                )));
            }
        }
        "solana" => {
            // Solana address: Base58 string, typically 32-44 characters
            if contract.len() < 32
                || contract.len() > 44
                || !contract
                    .chars()
                    .all(|c| BASE58_ALPHABET.contains(&(c as u8)))
            {
                return Err(Error::Protocol(format!(
                    "Invalid Solana address: {}",
                    contract
                )));
            }
        }
        _ => {}
    }

    Ok((chain_id, network, contract))
}

/// Parse a key: scheme value.
/// Format: `{algorithm}:{pubkey}`
fn parse_key_value(value: &str, config: &UCIConfig) -> Result<(String, Vec<u8>)> {
    let parts: Vec<&str> = value.splitn(2, ':').collect();
    if parts.len() < 2 {
        return Err(Error::Protocol(format!(
            "key: scheme requires format algorithm:pubkey, got: {}",
            value
        )));
    }

    let algorithm = parts[0].to_lowercase();
    let pubkey_encoded = parts[1];

    // Validate algorithm
    if !config.key_algorithms.is_empty() && !config.key_algorithms.contains(&algorithm) {
        return Err(Error::Protocol(format!(
            "Unsupported key algorithm: {}",
            algorithm
        )));
    }

    // Decode public key
    let pubkey_bytes = if pubkey_encoded.starts_with("0x") {
        hex_decode(pubkey_encoded)?
    } else {
        base58_decode(pubkey_encoded)?
    };

    // Validate key length
    match algorithm.as_str() {
        "ed25519" => {
            if pubkey_bytes.len() != 32 {
                return Err(Error::Protocol(format!(
                    "ed25519 public key must be 32 bytes, got {}",
                    pubkey_bytes.len()
                )));
            }
        }
        "secp256k1" => {
            if pubkey_bytes.len() != 33 && pubkey_bytes.len() != 65 {
                return Err(Error::Protocol(format!(
                    "secp256k1 public key must be 33 or 65 bytes, got {}",
                    pubkey_bytes.len()
                )));
            }
        }
        _ => {}
    }

    Ok((algorithm, pubkey_bytes))
}

/// Parse a hash: scheme value.
/// Format: `{algorithm}:{hash}`
fn parse_hash_value(value: &str, config: &UCIConfig) -> Result<(String, Vec<u8>)> {
    let parts: Vec<&str> = value.splitn(2, ':').collect();
    if parts.len() < 2 {
        return Err(Error::Protocol(format!(
            "hash: scheme requires format algorithm:hash, got: {}",
            value
        )));
    }

    let algorithm = parts[0].to_lowercase();
    let hash_encoded = parts[1];

    // Validate algorithm
    if !config.hash_algorithms.is_empty() && !config.hash_algorithms.contains(&algorithm) {
        return Err(Error::Protocol(format!(
            "Unsupported hash algorithm: {}",
            algorithm
        )));
    }

    // Decode hash
    let hash_bytes = if hash_encoded.starts_with("0x") {
        hex_decode(hash_encoded)?
    } else if hash_encoded.starts_with("bafy") || hash_encoded.starts_with("bafk") {
        // CID format - store as UTF-8 bytes for now
        hash_encoded.as_bytes().to_vec()
    } else if hash_encoded.chars().all(|c| c.is_ascii_hexdigit()) {
        // Plain hex
        hex_decode(hash_encoded)?
    } else {
        // Assume base32 lowercase
        data_encoding::BASE32_NOPAD
            .decode(hash_encoded.to_uppercase().as_bytes())
            .map_err(|e| Error::Protocol(format!("Invalid base32 encoding: {}", e)))?
    };

    Ok((algorithm, hash_bytes))
}

/// Parse a uuid: scheme value.
/// Format: `{uuid}`
fn parse_uuid_value(value: &str) -> Result<String> {
    // Normalize: remove any existing dashes, convert to lowercase
    let normalized: String = value.to_lowercase().chars().filter(|c| *c != '-').collect();

    if normalized.len() != 32 {
        return Err(Error::Protocol(format!(
            "UUID must be 32 hex characters, got: {}",
            value
        )));
    }

    if !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Protocol(format!(
            "UUID must contain only hex characters: {}",
            value
        )));
    }

    // Format as standard UUID with dashes
    let formatted = format!(
        "{}-{}-{}-{}-{}",
        &normalized[0..8],
        &normalized[8..12],
        &normalized[12..16],
        &normalized[16..20],
        &normalized[20..32]
    );

    Ok(formatted)
}

/// Parse a dns: scheme value.
/// Format: `{domain}`
fn parse_dns_value(value: &str) -> Result<String> {
    let domain = value.to_lowercase().trim().to_string();

    if domain.is_empty() {
        return Err(Error::Protocol("DNS domain cannot be empty".to_string()));
    }

    // Basic domain validation
    // Must contain at least one dot and valid characters
    if !domain.contains('.') {
        return Err(Error::Protocol(format!(
            "Invalid DNS domain (no TLD): {}",
            domain
        )));
    }

    // Check for valid domain characters
    let valid = domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    });

    if !valid {
        return Err(Error::Protocol(format!("Invalid DNS domain: {}", domain)));
    }

    Ok(domain)
}

/// Validate and convert a scheme string to UCIScheme enum.
pub fn validate_uci_scheme(scheme: &str, config: &UCIConfig) -> Result<UCIScheme> {
    let uci_scheme = UCIScheme::from_str(scheme);

    // Check if unknown scheme
    if uci_scheme == UCIScheme::Unknown && config.strict_scheme {
        return Err(Error::Protocol(format!("Unknown UCI scheme: {}", scheme)));
    }

    // Check if scheme is allowed
    if !config.allowed_schemes.is_empty()
        && !config.allowed_schemes.contains(&uci_scheme)
        && uci_scheme != UCIScheme::Unknown
    {
        return Err(Error::Protocol(format!(
            "UCI scheme {} is not in allowed list",
            scheme
        )));
    }

    Ok(uci_scheme)
}

/// Parse a Universal Collection Identifier string.
///
/// # Arguments
///
/// * `collection_id` - The UCI string to parse (format: scheme:value)
/// * `config` - Optional configuration for parsing
///
/// # Returns
///
/// Parsed UCI object
///
/// # Errors
///
/// * `Error::Protocol` - If the UCI format is invalid (0x0100) or scheme is unknown (0x0101)
pub fn parse_uci(collection_id: &str, config: Option<&UCIConfig>) -> Result<UCI> {
    let default_config = UCIConfig::new();
    let config = config.unwrap_or(&default_config);

    if collection_id.is_empty() {
        return Err(Error::Protocol("Collection ID cannot be empty".to_string()));
    }

    // Split scheme and value
    let parts: Vec<&str> = collection_id.splitn(2, ':').collect();
    if parts.len() < 2 {
        return Err(Error::Protocol(format!(
            "UCI must contain scheme:value format, got: {}",
            collection_id
        )));
    }

    let scheme_str = parts[0];
    let value = parts[1];

    if scheme_str.is_empty() {
        return Err(Error::Protocol("UCI scheme cannot be empty".to_string()));
    }

    if value.is_empty() {
        return Err(Error::Protocol("UCI value cannot be empty".to_string()));
    }

    // Validate and get scheme
    let scheme = validate_uci_scheme(scheme_str, config)?;

    // Create base UCI
    let mut uci = UCI::new(scheme, value.to_string(), collection_id.to_string());

    // Parse scheme-specific components
    match scheme {
        UCIScheme::Chain => {
            let (chain_id, network, contract) = parse_chain_value(value, config)?;
            uci.chain_id = Some(chain_id);
            uci.network = Some(network);
            uci.contract = Some(contract);
        }
        UCIScheme::Key => {
            let (algorithm, pubkey_bytes) = parse_key_value(value, config)?;
            uci.algorithm = Some(algorithm);
            uci.pubkey_bytes = Some(pubkey_bytes);
        }
        UCIScheme::Hash => {
            let (algorithm, hash_bytes) = parse_hash_value(value, config)?;
            uci.algorithm = Some(algorithm);
            uci.hash_bytes = Some(hash_bytes);
        }
        UCIScheme::Uuid => {
            let uuid_value = parse_uuid_value(value)?;
            uci.uuid_value = Some(uuid_value);
        }
        UCIScheme::Dns => {
            let domain = parse_dns_value(value)?;
            uci.domain = Some(domain);
        }
        UCIScheme::Unknown => {
            // No additional parsing for unknown schemes
        }
    }

    Ok(uci)
}

/// Derive a filesystem-safe storage path from a UCI.
///
/// Replaces colons and slashes with underscores, similar to
/// existing storage.py behavior.
pub fn derive_storage_path(uci: &UCI) -> String {
    uci.raw.replace([':', '/'], "_")
}

/// Format a UCI string from components.
pub fn format_uci(scheme: UCIScheme, components: &[(&str, &str)]) -> Result<String> {
    match scheme {
        UCIScheme::Chain => {
            let mut chain_id = "";
            let mut network = "";
            let mut contract = "";
            for (key, value) in components {
                match *key {
                    "chain_id" => chain_id = value,
                    "network" => network = value,
                    "contract" => contract = value,
                    _ => {}
                }
            }
            Ok(format!("chain:{}:{}:{}", chain_id, network, contract))
        }
        UCIScheme::Key => {
            let mut algorithm = "ed25519";
            let mut pubkey = "";
            for (key, value) in components {
                match *key {
                    "algorithm" => algorithm = value,
                    "pubkey" => pubkey = value,
                    _ => {}
                }
            }
            Ok(format!("key:{}:{}", algorithm, pubkey))
        }
        UCIScheme::Hash => {
            let mut algorithm = "sha256";
            let mut hash = "";
            for (key, value) in components {
                match *key {
                    "algorithm" => algorithm = value,
                    "hash" => hash = value,
                    _ => {}
                }
            }
            Ok(format!("hash:{}:{}", algorithm, hash))
        }
        UCIScheme::Uuid => {
            let uuid = components
                .iter()
                .find(|(k, _)| *k == "uuid")
                .map(|(_, v)| *v)
                .unwrap_or("");
            Ok(format!("uuid:{}", uuid))
        }
        UCIScheme::Dns => {
            let domain = components
                .iter()
                .find(|(k, _)| *k == "domain")
                .map(|(_, v)| *v)
                .unwrap_or("");
            Ok(format!("dns:{}", domain))
        }
        UCIScheme::Unknown => Err(Error::Protocol("Cannot format unknown scheme".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_key_scheme_ed25519() {
        // Use hex-encoded 32-byte Ed25519 public key
        let uci = parse_uci(
            "key:ed25519:0xd43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d",
            None,
        )
        .unwrap();
        assert_eq!(uci.scheme, UCIScheme::Key);
        assert_eq!(uci.algorithm, Some("ed25519".to_string()));
        assert!(uci.pubkey_bytes.is_some());
        assert_eq!(uci.pubkey_bytes.as_ref().unwrap().len(), 32);
        assert!(uci.requires_signature());
    }

    #[test]
    fn test_parse_key_scheme_hex() {
        let uci = parse_uci(
            "key:ed25519:0xd43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d",
            None,
        )
        .unwrap();
        assert_eq!(uci.scheme, UCIScheme::Key);
        assert_eq!(uci.algorithm, Some("ed25519".to_string()));
        assert!(uci.pubkey_bytes.is_some());
        assert_eq!(uci.pubkey_bytes.as_ref().unwrap().len(), 32);
    }

    #[test]
    fn test_parse_hash_scheme() {
        let uci = parse_uci(
            "hash:sha256:0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
            None,
        )
        .unwrap();
        assert_eq!(uci.scheme, UCIScheme::Hash);
        assert_eq!(uci.algorithm, Some("sha256".to_string()));
        assert!(uci.hash_bytes.is_some());
        assert_eq!(uci.hash_bytes.as_ref().unwrap().len(), 32);
    }

    #[test]
    fn test_parse_hash_scheme_cid() {
        let uci = parse_uci(
            "hash:sha256:bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            None,
        )
        .unwrap();
        assert_eq!(uci.scheme, UCIScheme::Hash);
        assert_eq!(uci.algorithm, Some("sha256".to_string()));
        assert!(uci.hash_bytes.is_some());
        // CID is stored as UTF-8 bytes
        assert!(String::from_utf8(uci.hash_bytes.clone().unwrap())
            .unwrap()
            .starts_with("bafy"));
    }

    #[test]
    fn test_parse_uuid_scheme() {
        let uci = parse_uci("uuid:123e4567-e89b-12d3-a456-426614174000", None).unwrap();
        assert_eq!(uci.scheme, UCIScheme::Uuid);
        assert_eq!(
            uci.uuid_value,
            Some("123e4567-e89b-12d3-a456-426614174000".to_string())
        );
        assert!(uci.is_tofu());
    }

    #[test]
    fn test_parse_uuid_scheme_no_dashes() {
        let uci = parse_uci("uuid:123e4567e89b12d3a456426614174000", None).unwrap();
        assert_eq!(uci.scheme, UCIScheme::Uuid);
        assert_eq!(
            uci.uuid_value,
            Some("123e4567-e89b-12d3-a456-426614174000".to_string())
        );
    }

    #[test]
    fn test_parse_dns_scheme() {
        let uci = parse_uci("dns:archive.org", None).unwrap();
        assert_eq!(uci.scheme, UCIScheme::Dns);
        assert_eq!(uci.domain, Some("archive.org".to_string()));
        assert_eq!(
            uci.dns_manifest_url(),
            Some("https://archive.org/dcpp-manifest.json".to_string())
        );
    }

    #[test]
    fn test_parse_chain_scheme_eth() {
        // BAYC contract address (exactly 40 hex chars after 0x)
        let uci = parse_uci(
            "chain:eth:mainnet:0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
            None,
        )
        .unwrap();
        assert_eq!(uci.scheme, UCIScheme::Chain);
        assert_eq!(uci.chain_id, Some("eth".to_string()));
        assert_eq!(uci.network, Some("mainnet".to_string()));
        assert_eq!(
            uci.contract,
            Some("0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D".to_string())
        );
    }

    #[test]
    fn test_invalid_uci_no_colon() {
        let result = parse_uci("invalid", None);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_uci_empty_value() {
        let result = parse_uci("key:", None);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_uci_empty_scheme() {
        let result = parse_uci(":value", None);
        assert!(result.is_err());
    }

    #[test]
    fn test_unknown_scheme_lenient() {
        let uci = parse_uci("custom:somevalue", None).unwrap();
        assert_eq!(uci.scheme, UCIScheme::Unknown);
        assert_eq!(uci.value, "somevalue");
    }

    #[test]
    fn test_unknown_scheme_strict() {
        let mut config = UCIConfig::new();
        config.strict_scheme = true;
        let result = parse_uci("custom:somevalue", Some(&config));
        assert!(result.is_err());
    }

    #[test]
    fn test_derive_storage_path() {
        let uci = parse_uci("dns:archive.org", None).unwrap();
        let path = derive_storage_path(&uci);
        assert_eq!(path, "dns_archive.org");
    }

    #[test]
    fn test_format_uci_key() {
        let formatted = format_uci(
            UCIScheme::Key,
            &[("algorithm", "ed25519"), ("pubkey", "abc123")],
        )
        .unwrap();
        assert_eq!(formatted, "key:ed25519:abc123");
    }

    #[test]
    fn test_format_uci_dns() {
        let formatted = format_uci(UCIScheme::Dns, &[("domain", "example.com")]).unwrap();
        assert_eq!(formatted, "dns:example.com");
    }

    #[test]
    fn test_is_verifiable() {
        // Use hex-encoded 32-byte Ed25519 public key
        let key_uci = parse_uci(
            "key:ed25519:0xd43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d",
            None,
        )
        .unwrap();
        assert!(key_uci.is_verifiable());

        let unknown_uci = parse_uci("custom:value", None).unwrap();
        assert!(!unknown_uci.is_verifiable());
    }

    #[test]
    fn test_invalid_ed25519_key_length() {
        let result = parse_uci("key:ed25519:0xabcd", None);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_eth_address() {
        let result = parse_uci("chain:eth:mainnet:invalid", None);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_uuid() {
        let result = parse_uci("uuid:not-a-valid-uuid", None);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_dns_no_tld() {
        let result = parse_uci("dns:localhost", None);
        assert!(result.is_err());
    }
}
