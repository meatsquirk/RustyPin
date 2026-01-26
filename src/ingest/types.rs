//! Ingest API Types
//!
//! Core types for the dynamic content ingestion API (Phase 3).
//! Defines job structures, status enums, API request/response types.

use serde::{Deserialize, Serialize};

use crate::types::unix_timestamp_secs;

/// Unique identifier for an ingest job.
pub type JobId = String;

/// Status of an ingest job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum JobStatus {
    /// Job is queued but not yet started.
    #[default]
    Pending,
    /// Job is currently being processed.
    InProgress,
    /// Job completed successfully.
    Completed,
    /// Job failed with an error.
    Failed,
}

/// An ingest job representing content to be added to a collection.
#[derive(Debug, Clone)]
pub struct IngestJob {
    /// Unique job identifier (UUID v4).
    pub job_id: JobId,
    /// Target collection ID.
    pub collection_id: String,
    /// Optional item ID (auto-generated from CID if not provided).
    pub item_id: Option<String>,
    /// Original file name.
    pub file_name: String,
    /// MIME type of the content.
    pub mime_type: String,
    /// Raw content bytes.
    pub content: Vec<u8>,
    /// Optional metadata JSON.
    pub metadata: Option<serde_json::Value>,
    /// Timestamp when job was created.
    pub created_at: u64,
    /// Current job status.
    pub status: JobStatus,
    /// Result (populated on completion).
    pub result: Option<IngestResult>,
    /// Error message (populated on failure).
    pub error: Option<String>,
}

impl IngestJob {
    /// Create a new ingest job.
    pub fn new(
        collection_id: String,
        file_name: String,
        mime_type: String,
        content: Vec<u8>,
    ) -> Self {
        let job_id = uuid::Uuid::new_v4().to_string();
        let created_at = unix_timestamp_secs();

        Self {
            job_id,
            collection_id,
            item_id: None,
            file_name,
            mime_type,
            content,
            metadata: None,
            created_at,
            status: JobStatus::Pending,
            result: None,
            error: None,
        }
    }

    /// Set optional item ID.
    pub fn with_item_id(mut self, item_id: String) -> Self {
        self.item_id = Some(item_id);
        self
    }

    /// Set optional metadata.
    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = Some(metadata);
        self
    }

    /// Mark job as in progress.
    pub fn mark_in_progress(&mut self) {
        self.status = JobStatus::InProgress;
    }

    /// Mark job as completed with result.
    pub fn mark_completed(&mut self, result: IngestResult) {
        self.status = JobStatus::Completed;
        self.result = Some(result);
    }

    /// Mark job as failed with error.
    pub fn mark_failed(&mut self, error: String) {
        self.status = JobStatus::Failed;
        self.error = Some(error);
    }

    /// Get content size in bytes.
    pub fn size_bytes(&self) -> u64 {
        self.content.len() as u64
    }

    /// Clear content bytes to release memory.
    ///
    /// Call this after the job is completed or failed to free the memory
    /// held by the content. The content size is preserved in the result.
    pub fn clear_content(&mut self) {
        self.content = Vec::new();
        self.content.shrink_to_fit();
    }
}

/// Result of a successful ingest operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestResult {
    /// Computed CID of the content.
    pub cid: String,
    /// Size of the content in bytes.
    pub size_bytes: u64,
    /// Item ID used in the manifest.
    pub item_id: String,
    /// Manifest version after the update.
    pub manifest_version: u32,
}

/// API response for job creation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestResponse {
    /// Job ID for tracking.
    pub job_id: JobId,
    /// Current job status.
    pub status: JobStatus,
}

/// API response for job status query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobStatusResponse {
    /// Job ID.
    pub job_id: JobId,
    /// Current status.
    pub status: JobStatus,
    /// Timestamp when job was created.
    pub created_at: u64,
    /// Result if completed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<IngestResult>,
    /// Error message if failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl From<&IngestJob> for JobStatusResponse {
    fn from(job: &IngestJob) -> Self {
        Self {
            job_id: job.job_id.clone(),
            status: job.status,
            created_at: job.created_at,
            result: job.result.clone(),
            error: job.error.clone(),
        }
    }
}

/// Request body for manifest modification endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestUpdateRequest {
    /// Items to add to the manifest.
    #[serde(default)]
    pub add_items: Vec<ManifestItemAdd>,
    /// Item IDs to remove from the manifest.
    #[serde(default)]
    pub remove_items: Vec<String>,
    /// Metadata updates for existing items.
    #[serde(default)]
    pub update_metadata: Vec<MetadataUpdate>,
}

/// Item to add in a manifest update.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestItemAdd {
    /// Item ID.
    pub item_id: String,
    /// Display name.
    pub name: String,
    /// Content CID.
    pub cid: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// MIME type.
    pub mime_type: String,
}

/// Metadata update for an existing item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetadataUpdate {
    /// Item ID to update.
    pub item_id: String,
    /// New metadata (merged with existing).
    pub metadata: serde_json::Value,
}

/// Response for manifest modification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestUpdateResponse {
    /// New manifest version.
    pub version: u32,
    /// Whether torrent regeneration is pending.
    pub torrent_regen_pending: bool,
    /// Number of items added.
    pub items_added: usize,
    /// Number of items removed.
    pub items_removed: usize,
}

/// API error response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiError {
    /// Error code.
    pub code: String,
    /// Human-readable error message.
    pub message: String,
}

impl ApiError {
    /// Create a new API error.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Create a bad request error.
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new("bad_request", message)
    }

    /// Create a not found error.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("not_found", message)
    }

    /// Create an internal error.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal_error", message)
    }

    /// Create a rate limit error.
    pub fn rate_limited(message: impl Into<String>) -> Self {
        Self::new("rate_limited", message)
    }

    /// Create a payload too large error.
    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new("payload_too_large", message)
    }

    /// Serialize to JSON bytes.
    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_else(|_| {
            br#"{"code":"internal_error","message":"Failed to serialize error"}"#.to_vec()
        })
    }
}

/// Configuration for the ingest API.
#[derive(Debug, Clone)]
pub struct IngestApiConfig {
    /// Listen address (default: 127.0.0.1:8080).
    pub listen_addr: String,
    /// Maximum file size in bytes (default: 100 MB).
    pub max_file_size: u64,
    /// Rate limit: max requests per minute per IP (default: 100).
    pub rate_limit_rpm: u32,
    /// Optional API key for authentication.
    pub api_key: Option<String>,
    /// Torrent regeneration debounce time in seconds (default: 30).
    pub regen_debounce_secs: u64,
}

impl Default for IngestApiConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:8080".to_string(),
            max_file_size: 100 * 1024 * 1024, // 100 MB
            rate_limit_rpm: 100,
            api_key: None,
            regen_debounce_secs: 30,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ingest_job_creation() {
        let job = IngestJob::new(
            "test:collection".to_string(),
            "test.png".to_string(),
            "image/png".to_string(),
            vec![1, 2, 3, 4],
        );

        assert_eq!(job.collection_id, "test:collection");
        assert_eq!(job.file_name, "test.png");
        assert_eq!(job.mime_type, "image/png");
        assert_eq!(job.status, JobStatus::Pending);
        assert_eq!(job.size_bytes(), 4);
        assert!(job.result.is_none());
        assert!(job.error.is_none());
    }

    #[test]
    fn test_job_status_transitions() {
        let mut job = IngestJob::new(
            "test:collection".to_string(),
            "test.txt".to_string(),
            "text/plain".to_string(),
            b"hello".to_vec(),
        );

        assert_eq!(job.status, JobStatus::Pending);

        job.mark_in_progress();
        assert_eq!(job.status, JobStatus::InProgress);

        let result = IngestResult {
            cid: "bafytest".to_string(),
            size_bytes: 5,
            item_id: "item-1".to_string(),
            manifest_version: 2,
        };
        job.mark_completed(result);
        assert_eq!(job.status, JobStatus::Completed);
        assert!(job.result.is_some());
    }

    #[test]
    fn test_job_failure() {
        let mut job = IngestJob::new(
            "test:collection".to_string(),
            "test.txt".to_string(),
            "text/plain".to_string(),
            vec![],
        );

        job.mark_in_progress();
        job.mark_failed("Content is empty".to_string());

        assert_eq!(job.status, JobStatus::Failed);
        assert_eq!(job.error, Some("Content is empty".to_string()));
    }

    #[test]
    fn test_api_error_serialization() {
        let err = ApiError::bad_request("Invalid file format");
        let json = err.to_json();
        let parsed: ApiError = serde_json::from_slice(&json).unwrap();

        assert_eq!(parsed.code, "bad_request");
        assert_eq!(parsed.message, "Invalid file format");
    }

    #[test]
    fn test_job_status_response() {
        let mut job = IngestJob::new(
            "test:collection".to_string(),
            "test.txt".to_string(),
            "text/plain".to_string(),
            b"content".to_vec(),
        );
        job.mark_completed(IngestResult {
            cid: "bafytest".to_string(),
            size_bytes: 7,
            item_id: "item-1".to_string(),
            manifest_version: 1,
        });

        let response = JobStatusResponse::from(&job);
        assert_eq!(response.job_id, job.job_id);
        assert_eq!(response.status, JobStatus::Completed);
        assert!(response.result.is_some());
    }

    #[test]
    fn test_ingest_api_config_defaults() {
        let config = IngestApiConfig::default();
        assert_eq!(config.listen_addr, "127.0.0.1:8080");
        assert_eq!(config.max_file_size, 100 * 1024 * 1024);
        assert_eq!(config.rate_limit_rpm, 100);
        assert!(config.api_key.is_none());
        assert_eq!(config.regen_debounce_secs, 30);
    }
}
