//! S3-backed storage backend (feature-gated).
//!
//! This module provides a placeholder S3 storage implementation behind the `s3` feature.
//! It is a scaffold for a full implementation and currently returns errors for operations.

use crate::error::{Error, Result};
use crate::storage::{StorageBackend, StorageStats};

/// Configuration for S3 storage.
#[derive(Debug, Clone)]
pub struct S3StorageConfig {
    /// S3 bucket name.
    pub bucket: String,
    /// Optional key prefix for stored objects.
    pub prefix: Option<String>,
    /// AWS region (e.g. "us-east-1").
    pub region: String,
    /// Optional custom endpoint (for MinIO or local testing).
    pub endpoint: Option<String>,
    /// Optional access key ID.
    pub access_key_id: Option<String>,
    /// Optional secret access key.
    pub secret_access_key: Option<String>,
    /// Optional session token.
    pub session_token: Option<String>,
}

impl S3StorageConfig {
    /// Create a new configuration with required fields.
    pub fn new(bucket: impl Into<String>, region: impl Into<String>) -> Self {
        Self {
            bucket: bucket.into(),
            prefix: None,
            region: region.into(),
            endpoint: None,
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
        }
    }
}

/// S3-backed storage implementation.
#[allow(dead_code)]
pub struct S3Storage {
    config: S3StorageConfig,
}

impl S3Storage {
    /// Create a new S3 storage backend.
    pub fn new(config: S3StorageConfig) -> Result<Self> {
        if config.bucket.trim().is_empty() {
            return Err(Error::Protocol("s3: bucket cannot be empty".to_string()));
        }
        if config.region.trim().is_empty() {
            return Err(Error::Protocol("s3: region cannot be empty".to_string()));
        }
        Ok(Self { config })
    }

    fn not_implemented<T>(&self) -> Result<T> {
        Err(Error::Protocol(
            "s3: backend not implemented yet (feature scaffold)".to_string(),
        ))
    }

    #[allow(dead_code)]
    fn object_key(&self, collection_id: &str, cid: &str) -> String {
        match &self.config.prefix {
            Some(prefix) => format!("{}/{}/{}", prefix.trim_end_matches('/'), collection_id, cid),
            None => format!("{}/{}", collection_id, cid),
        }
    }
}

impl StorageBackend for S3Storage {
    fn store(&self, _collection_id: &str, _cid: &str, _data: &[u8]) -> Result<bool> {
        self.not_implemented()
    }

    fn retrieve(&self, _collection_id: &str, _cid: &str) -> Result<Option<Vec<u8>>> {
        self.not_implemented()
    }

    fn exists(&self, _collection_id: &str, _cid: &str) -> bool {
        false
    }

    fn delete(&self, _collection_id: &str, _cid: &str) -> Result<bool> {
        self.not_implemented()
    }

    fn list_items(&self, _collection_id: &str) -> Result<Vec<String>> {
        self.not_implemented()
    }

    fn get_stats(&self) -> StorageStats {
        StorageStats::default()
    }

    fn retrieve_range(
        &self,
        _collection_id: &str,
        _cid: &str,
        _offset: u64,
        _length: u32,
    ) -> Result<Option<Vec<u8>>> {
        self.not_implemented()
    }
}
