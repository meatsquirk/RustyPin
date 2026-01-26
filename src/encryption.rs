//! Encryption utilities for DCPP (Phase 4).
//!
//! Provides AES-GCM helpers and configurable key loading for different scopes.

use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rand_core::OsRng;
use rand_core::RngCore;

use crate::error::{Error, Result};

const NONCE_SIZE: usize = 12;
const KEY_SIZE: usize = 32;

/// Encryption scope for collection data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionScope {
    /// Encrypt data at rest (storage backend).
    AtRest,
    /// Encrypt during ingest before CID/manifest operations.
    Ingest,
    /// Encrypt wire payloads when sending/receiving protocol messages.
    Wire,
}

impl std::str::FromStr for EncryptionScope {
    type Err = ();

    /// Parse scope from CLI/config strings.
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.to_lowercase().as_str() {
            "at-rest" | "at_rest" | "rest" => Ok(Self::AtRest),
            "ingest" => Ok(Self::Ingest),
            "wire" => Ok(Self::Wire),
            _ => Err(()),
        }
    }
}

/// Encryption key source options.
#[derive(Debug, Clone)]
pub enum KeySource {
    /// Read a base64-encoded key from an environment variable.
    Env {
        /// Name of the environment variable containing the base64-encoded key.
        var: String,
    },
    /// Read a base64-encoded key from env var or fallback to file path env var.
    EnvOrFile {
        /// Primary environment variable containing the base64-encoded key.
        env_var: String,
        /// Fallback environment variable containing the path to a key file.
        file_var: String,
    },
    /// Read a base64-encoded key from a file.
    File {
        /// Path to the file containing the base64-encoded key.
        path: PathBuf,
    },
    /// Decrypt a data key with AWS KMS.
    AwsKms {
        /// AWS region (optional).
        region: Option<String>,
        /// Base64 ciphertext blob produced by KMS.
        encrypted_key_b64: String,
    },
}

impl KeySource {
    /// Create a default environment-or-file key source.
    pub fn env_default() -> Self {
        Self::EnvOrFile {
            env_var: "DCPP_ENCRYPTION_KEY_B64".to_string(),
            file_var: "DCPP_ENCRYPTION_KEY_FILE".to_string(),
        }
    }
}

/// Encryption configuration.
#[derive(Debug, Clone)]
pub struct EncryptionConfig {
    /// Whether encryption is enabled.
    pub enabled: bool,
    /// Encryption scope.
    pub scope: EncryptionScope,
    /// Keep data encrypted at rest (storage).
    pub at_rest: bool,
    /// Key source configuration.
    pub key_source: KeySource,
}

impl Default for EncryptionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            scope: EncryptionScope::Ingest,
            at_rest: true,
            key_source: KeySource::env_default(),
        }
    }
}

impl EncryptionConfig {
    /// Load the encryption key.
    pub fn load_key(&self) -> Result<[u8; KEY_SIZE]> {
        match &self.key_source {
            KeySource::Env { var } => {
                let value = std::env::var(var).map_err(|_| {
                    Error::Encryption(format!("encryption: missing env var {}", var))
                })?;
                decode_key_b64(&value)
            }
            KeySource::EnvOrFile { env_var, file_var } => {
                if let Ok(value) = std::env::var(env_var) {
                    return decode_key_b64(&value);
                }
                let path = std::env::var(file_var).map_err(|_| {
                    Error::Encryption(format!(
                        "encryption: missing env var {} or {}",
                        env_var, file_var
                    ))
                })?;
                let content = std::fs::read_to_string(&path).map_err(|e| {
                    Error::Encryption(format!(
                        "encryption: failed to read key file {}: {}",
                        path, e
                    ))
                })?;
                decode_key_b64(content.trim())
            }
            KeySource::File { path } => {
                let content = std::fs::read_to_string(path).map_err(|e| {
                    Error::Encryption(format!(
                        "encryption: failed to read key file {}: {}",
                        path.display(),
                        e
                    ))
                })?;
                decode_key_b64(content.trim())
            }
            KeySource::AwsKms {
                region,
                encrypted_key_b64,
            } => decrypt_kms_key(region.as_deref(), encrypted_key_b64),
        }
    }

    /// Switch key source to environment variable.
    pub fn with_env_key(mut self, var: impl Into<String>) -> Self {
        self.key_source = KeySource::Env { var: var.into() };
        self
    }

    /// Switch key source to file path.
    pub fn with_file_key(mut self, path: impl AsRef<Path>) -> Self {
        self.key_source = KeySource::File {
            path: path.as_ref().to_path_buf(),
        };
        self
    }

    /// Switch key source to AWS KMS ciphertext blob.
    pub fn with_kms_key(mut self, region: Option<String>, encrypted_key_b64: String) -> Self {
        self.key_source = KeySource::AwsKms {
            region,
            encrypted_key_b64,
        };
        self
    }
}

fn decode_key_b64(value: &str) -> Result<[u8; KEY_SIZE]> {
    let bytes = STANDARD
        .decode(value.as_bytes())
        .map_err(|e| Error::Encryption(format!("encryption: invalid base64 key: {}", e)))?;
    if bytes.len() != KEY_SIZE {
        return Err(Error::Encryption(format!(
            "encryption: key must be {} bytes, got {}",
            KEY_SIZE,
            bytes.len()
        )));
    }
    let mut key = [0u8; KEY_SIZE];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn decrypt_kms_key(region: Option<&str>, encrypted_key_b64: &str) -> Result<[u8; KEY_SIZE]> {
    #[cfg(feature = "aws-kms")]
    {
        use aws_sdk_kms::primitives::Blob;

        let encrypted = STANDARD
            .decode(encrypted_key_b64.as_bytes())
            .map_err(|e| Error::Encryption(format!("encryption: invalid KMS key blob: {}", e)))?;

        let fut = async move {
            let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
            if let Some(region) = region {
                loader = loader.region(aws_types::region::Region::new(region.to_string()));
            }
            let config = loader.load().await;
            let client = aws_sdk_kms::Client::new(&config);
            let response = client
                .decrypt()
                .ciphertext_blob(Blob::new(encrypted))
                .send()
                .await
                .map_err(|e| Error::Encryption(format!("encryption: KMS decrypt failed: {}", e)))?;
            let plaintext = response.plaintext().ok_or_else(|| {
                Error::Encryption("encryption: KMS returned empty key".to_string())
            })?;
            Ok::<_, Error>(plaintext.as_ref().to_vec())
        };

        let bytes = if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.block_on(fut)?
        } else {
            let runtime = tokio::runtime::Runtime::new().map_err(|e| {
                Error::Encryption(format!("encryption: runtime init failed: {}", e))
            })?;
            runtime.block_on(fut)?
        };

        if bytes.len() != KEY_SIZE {
            return Err(Error::Encryption(format!(
                "encryption: KMS key must be {} bytes, got {}",
                KEY_SIZE,
                bytes.len()
            )));
        }
        let mut key = [0u8; KEY_SIZE];
        key.copy_from_slice(&bytes);
        Ok(key)
    }
    #[cfg(not(feature = "aws-kms"))]
    {
        let _ = region;
        let _ = encrypted_key_b64;
        Err(Error::Encryption(
            "encryption: AWS KMS support not enabled (feature aws-kms)".to_string(),
        ))
    }
}

/// AES-256-GCM encryptor.
pub struct AesGcmEncryptor {
    cipher: Aes256Gcm,
}

impl AesGcmEncryptor {
    /// Create a new encryptor from a 256-bit key.
    pub fn new(key: &[u8; KEY_SIZE]) -> Self {
        let cipher = Aes256Gcm::new_from_slice(key).expect("key length");
        Self { cipher }
    }

    /// Encrypt data with optional AAD. Returns nonce + ciphertext.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; NONCE_SIZE];
        let mut rng = OsRng;
        rng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let ciphertext = self
            .cipher
            .encrypt(nonce, payload)
            .map_err(|e| Error::Encryption(format!("encryption: {}", e)))?;
        let mut output = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
        output.extend_from_slice(&nonce_bytes);
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }

    /// Decrypt data with optional AAD. Expects nonce + ciphertext.
    pub fn decrypt(&self, data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if data.len() < NONCE_SIZE {
            return Err(Error::Decryption(
                "encryption: ciphertext too short".to_string(),
            ));
        }
        let (nonce_bytes, ciphertext) = data.split_at(NONCE_SIZE);
        let nonce = Nonce::from_slice(nonce_bytes);
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        self.cipher
            .decrypt(nonce, payload)
            .map_err(|e| Error::Decryption(format!("encryption: {}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = [7u8; KEY_SIZE];
        let encryptor = AesGcmEncryptor::new(&key);
        let aad = b"collection:cid";
        let plaintext = b"hello encryption";
        let encrypted = encryptor.encrypt(plaintext, aad).unwrap();
        let decrypted = encryptor.decrypt(&encrypted, aad).unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
