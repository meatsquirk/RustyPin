//! Dynamic Content Ingestion API (Phase 3)
//!
//! This module provides an HTTP API for adding new content to a running DCPP daemon
//! without requiring a restart. Features include:
//!
//! - HTTP API for content ingestion via multipart form upload
//! - Job tracking and status queries
//! - Manifest modification endpoint
//! - Debounced torrent regeneration for batching multiple ingests
//! - Optional filesystem watching for auto-ingest (requires `watch` feature)
//!
//! # Architecture
//!
//! ```text
//! HTTP Server Thread ──► mpsc::channel ──► Ingest Worker Thread
//!        │                                        │
//!        ▼                                        ▼
//! Arc<Mutex<JobRegistry>>              Arc<Mutex<PendingRegenState>>
//!                                                 │
//!                                         (debounce 30s)
//!                                                 │
//!                                                 ▼
//!                                     Torrent Regen Thread
//! ```
//!
//! # API Endpoints
//!
//! - `POST /api/v1/collections/:id/ingest` - Upload content via multipart form
//! - `GET /api/v1/collections/:id/ingest/status/:job_id` - Check job status
//! - `GET /api/v1/collections/:id/ingest/jobs` - List jobs for collection
//! - `POST /api/v1/collections/:id/manifest` - Modify manifest directly
//! - `GET /api/v1/collections/:id/manifest` - Get current manifest
//! - `GET /health` - Health check
//!
//! # Example Usage
//!
//! ```bash
//! # Start daemon with ingest API enabled
//! cargo run --features ingest-api --bin dcpp_daemon -- \
//!   -c test:collection --ingest-api 127.0.0.1:8080
//!
//! # Ingest content
//! curl -X POST -F "file=@test.png" \
//!   http://127.0.0.1:8080/api/v1/collections/test:collection/ingest
//!
//! # Check job status
//! curl http://127.0.0.1:8080/api/v1/collections/test:collection/ingest/status/{job_id}
//! ```
//!
//! # Features
//!
//! - `ingest-api`: Enables the HTTP ingest API (requires `tiny_http` and `uuid`)
//! - `watch`: Enables filesystem watching for auto-ingest (requires `notify`)

pub mod http_server;
pub mod ingest_worker;
pub mod job_registry;
pub mod torrent_regen;
pub mod types;

#[cfg(feature = "watch")]
pub mod fs_watcher;

// Re-exports for convenience
pub use http_server::IngestHttpServer;
pub use ingest_worker::{IngestWorker, WorkerMessage};
pub use job_registry::JobRegistry;
pub use torrent_regen::{PendingRegenState, TorrentRegenWorker};
pub use types::{
    ApiError, IngestApiConfig, IngestJob, IngestResponse, IngestResult, JobStatus,
    JobStatusResponse, ManifestUpdateRequest, ManifestUpdateResponse,
};

#[cfg(feature = "watch")]
pub use fs_watcher::{FsWatcher, WatchConfig};

use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use crate::storage::FileSystemStorage;

/// Start the ingest API without torrent regeneration.
///
/// This simplified version starts:
/// - Job registry
/// - Ingest worker
/// - HTTP server
///
/// Torrent regeneration must be handled externally if needed.
/// Returns handles that can be used to shutdown the components.
pub fn start_ingest_api_simple(
    config: IngestApiConfig,
    storage: Arc<FileSystemStorage>,
) -> Result<IngestApiHandleSimple, String> {
    // Create shared state
    let registry = JobRegistry::new();
    let pending_regen = Arc::new(Mutex::new(PendingRegenState::with_debounce(
        config.regen_debounce_secs,
    )));

    // Start ingest worker
    let worker = IngestWorker::spawn(registry.clone(), storage.clone(), pending_regen.clone());

    let worker_sender = worker.sender();

    // Start HTTP server
    let http_server = IngestHttpServer::start(
        config,
        registry.clone(),
        worker_sender.clone(),
        storage,
        pending_regen.clone(),
    )?;

    Ok(IngestApiHandleSimple {
        registry,
        worker,
        http_server,
        worker_sender,
        pending_regen,
    })
}

/// Handle for managing ingest API components (simple version without torrent regen).
pub struct IngestApiHandleSimple {
    /// Job registry for status queries.
    pub registry: JobRegistry,
    /// Ingest worker handle.
    worker: IngestWorker,
    /// HTTP server handle.
    http_server: IngestHttpServer,
    /// Sender for submitting jobs directly.
    pub worker_sender: Sender<WorkerMessage>,
    /// Pending regeneration state.
    pub pending_regen: Arc<Mutex<PendingRegenState>>,
}

impl IngestApiHandleSimple {
    /// Shutdown all components gracefully.
    pub fn shutdown(self) {
        log::info!("[INGEST] Shutting down ingest API...");
        self.http_server.shutdown();
        self.worker.shutdown();
        log::info!("[INGEST] Ingest API shutdown complete");
    }

    /// Get a reference to the job registry.
    pub fn registry(&self) -> &JobRegistry {
        &self.registry
    }

    /// Submit a job directly (bypasses HTTP).
    pub fn submit_job(&self, job: IngestJob) -> Result<String, String> {
        let job_id = job.job_id.clone();
        self.registry.register(job);
        self.worker_sender
            .send(WorkerMessage::ProcessJob(job_id.clone()))
            .map_err(|e| format!("Failed to submit job: {}", e))?;
        Ok(job_id)
    }
}

/// Handle for managing ingest API components.
pub struct IngestApiHandle {
    /// Job registry for status queries.
    pub registry: JobRegistry,
    /// Ingest worker handle.
    worker: IngestWorker,
    /// Torrent regeneration worker handle.
    regen_worker: TorrentRegenWorker,
    /// HTTP server handle.
    http_server: IngestHttpServer,
    /// Sender for submitting jobs directly.
    pub worker_sender: Sender<WorkerMessage>,
}

impl IngestApiHandle {
    /// Shutdown all components gracefully.
    pub fn shutdown(self) {
        log::info!("[INGEST] Shutting down ingest API...");

        // Shutdown in reverse order of startup
        self.http_server.shutdown();
        self.regen_worker.shutdown();
        self.worker.shutdown();

        log::info!("[INGEST] Ingest API shutdown complete");
    }

    /// Get a reference to the job registry.
    pub fn registry(&self) -> &JobRegistry {
        &self.registry
    }

    /// Submit a job directly (bypasses HTTP).
    pub fn submit_job(&self, job: IngestJob) -> Result<String, String> {
        let job_id = job.job_id.clone();
        self.registry.register(job);
        self.worker_sender
            .send(WorkerMessage::ProcessJob(job_id.clone()))
            .map_err(|e| format!("Failed to submit job: {}", e))?;
        Ok(job_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ingest_api_config_default() {
        let config = IngestApiConfig::default();
        assert_eq!(config.listen_addr, "127.0.0.1:8080");
        assert_eq!(config.max_file_size, 100 * 1024 * 1024);
        assert_eq!(config.rate_limit_rpm, 100);
        assert_eq!(config.regen_debounce_secs, 30);
    }

    #[test]
    fn test_job_registry_basic() {
        let registry = JobRegistry::new();

        let job = IngestJob::new(
            "test:collection".to_string(),
            "test.txt".to_string(),
            "text/plain".to_string(),
            b"test content".to_vec(),
        );

        let job_id = registry.register(job);

        let status = registry.get_status(&job_id).unwrap();
        assert_eq!(status.status, JobStatus::Pending);
    }

    #[test]
    fn test_pending_regen_state() {
        let mut state = PendingRegenState::new();

        state.mark_collection_for_regen("collection:1");
        state.mark_collection_for_regen("collection:2");

        assert!(state.has_pending_collections());
        assert_eq!(state.pending_count(), 2);
    }
}
