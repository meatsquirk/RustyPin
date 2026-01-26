//! HTTP Server for Ingest API
//!
//! Provides HTTP endpoints for content ingestion using tiny_http.
//! Handles multipart form uploads, job status queries, and manifest updates.

use std::collections::HashMap;
use std::io::Read;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

use super::ingest_worker::WorkerMessage;
use super::job_registry::JobRegistry;
use super::torrent_regen::PendingRegenState;
use super::types::{
    ApiError, IngestApiConfig, IngestJob, IngestResponse, ManifestUpdateRequest,
    ManifestUpdateResponse,
};
use crate::manifest::Item;
use crate::storage::{FileSystemStorage, StorageBackend};
use crate::types::unix_timestamp_secs;

/// Handle to the HTTP server thread.
pub struct IngestHttpServer {
    /// Shutdown signal.
    shutdown: Arc<Mutex<bool>>,
    /// Thread handle.
    handle: Option<JoinHandle<()>>,
}

impl IngestHttpServer {
    /// Start the HTTP server.
    pub fn start(
        config: IngestApiConfig,
        registry: JobRegistry,
        worker_sender: Sender<WorkerMessage>,
        storage: Arc<FileSystemStorage>,
        pending_regen: Arc<Mutex<PendingRegenState>>,
    ) -> Result<Self, String> {
        let server = Server::http(&config.listen_addr)
            .map_err(|e| format!("Failed to start HTTP server: {}", e))?;

        log::info!("[HTTP] Ingest API listening on {}", config.listen_addr);

        let shutdown = Arc::new(Mutex::new(false));
        let shutdown_clone = shutdown.clone();

        let handle = thread::spawn(move || {
            run_server(
                server,
                config,
                registry,
                worker_sender,
                storage,
                pending_regen,
                shutdown_clone,
            );
        });

        Ok(Self {
            shutdown,
            handle: Some(handle),
        })
    }

    /// Shutdown the server gracefully.
    pub fn shutdown(mut self) {
        {
            let mut shutdown = self.shutdown.lock().unwrap();
            *shutdown = true;
        }
        if let Some(handle) = self.handle.take() {
            // The server will stop on the next request or timeout
            let _ = handle.join();
        }
    }
}

impl Drop for IngestHttpServer {
    fn drop(&mut self) {
        {
            let mut shutdown = self.shutdown.lock().unwrap();
            *shutdown = true;
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Rate limiter for IP addresses.
struct RateLimiter {
    /// Map of IP -> (request count, window start).
    requests: HashMap<String, (u32, Instant)>,
    /// Max requests per minute.
    limit: u32,
}

impl RateLimiter {
    fn new(limit: u32) -> Self {
        Self {
            requests: HashMap::new(),
            limit,
        }
    }

    fn check(&mut self, ip: &str) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(60);

        match self.requests.get_mut(ip) {
            Some((count, start)) => {
                if now.duration_since(*start) > window {
                    // Reset window
                    *count = 1;
                    *start = now;
                    true
                } else if *count < self.limit {
                    *count += 1;
                    true
                } else {
                    false
                }
            }
            None => {
                self.requests.insert(ip.to_string(), (1, now));
                true
            }
        }
    }

    fn cleanup(&mut self) {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        self.requests
            .retain(|_, (_, start)| now.duration_since(*start) <= window);
    }
}

/// Main server loop.
fn run_server(
    server: Server,
    config: IngestApiConfig,
    registry: JobRegistry,
    worker_sender: Sender<WorkerMessage>,
    storage: Arc<FileSystemStorage>,
    pending_regen: Arc<Mutex<PendingRegenState>>,
    shutdown: Arc<Mutex<bool>>,
) {
    let mut rate_limiter = RateLimiter::new(config.rate_limit_rpm);
    let mut cleanup_counter = 0u32;

    for request in server.incoming_requests() {
        // Check shutdown
        if *shutdown.lock().unwrap() {
            break;
        }

        // Periodic cleanup
        cleanup_counter += 1;
        if cleanup_counter.is_multiple_of(100) {
            rate_limiter.cleanup();
        }

        // Get client IP
        let client_ip = request
            .remote_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "unknown".to_string());

        // Rate limiting
        if !rate_limiter.check(&client_ip) {
            let _ = send_error(
                request,
                StatusCode(429),
                ApiError::rate_limited("Rate limit exceeded. Try again later."),
            );
            continue;
        }

        // API key authentication (if configured)
        if let Some(ref expected_key) = config.api_key {
            let provided_key = request
                .headers()
                .iter()
                .find(|h| h.field.as_str().to_string().to_lowercase() == "x-api-key")
                .map(|h| h.value.as_str());

            if provided_key != Some(expected_key.as_str()) {
                let _ = send_error(
                    request,
                    StatusCode(401),
                    ApiError::new("unauthorized", "Invalid or missing API key"),
                );
                continue;
            }
        }

        // Route request
        handle_request(
            request,
            &config,
            &registry,
            &worker_sender,
            &storage,
            &pending_regen,
        );
    }

    log::info!("[HTTP] Server stopped");
}

/// Route and handle a single request.
fn handle_request(
    request: Request,
    config: &IngestApiConfig,
    registry: &JobRegistry,
    worker_sender: &Sender<WorkerMessage>,
    storage: &FileSystemStorage,
    pending_regen: &Arc<Mutex<PendingRegenState>>,
) {
    let method = request.method().clone();
    let url = request.url().to_string();

    log::debug!("[HTTP] {} {}", method, url);

    // Parse route
    let path_parts: Vec<&str> = url.trim_start_matches('/').split('/').collect();

    match (method, path_parts.as_slice()) {
        // POST /api/v1/collections/:id/ingest
        (Method::Post, ["api", "v1", "collections", collection_id, "ingest"]) => {
            let collection_id = urldecode(collection_id);
            handle_ingest(request, &collection_id, config, registry, worker_sender);
        }

        // GET /api/v1/collections/:id/ingest/status/:job_id
        (Method::Get, ["api", "v1", "collections", _collection_id, "ingest", "status", job_id]) => {
            let job_id = urldecode(job_id);
            handle_job_status(request, &job_id, registry);
        }

        // GET /api/v1/collections/:id/ingest/jobs
        (Method::Get, ["api", "v1", "collections", collection_id, "ingest", "jobs"]) => {
            let collection_id = urldecode(collection_id);
            handle_list_jobs(request, &collection_id, registry);
        }

        // POST /api/v1/collections/:id/manifest
        (Method::Post, ["api", "v1", "collections", collection_id, "manifest"]) => {
            let collection_id = urldecode(collection_id);
            handle_manifest_update(request, &collection_id, storage, pending_regen);
        }

        // GET /api/v1/collections/:id/manifest
        (Method::Get, ["api", "v1", "collections", collection_id, "manifest"]) => {
            let collection_id = urldecode(collection_id);
            handle_get_manifest(request, &collection_id, storage);
        }

        // Health check - basic (just returns ok for Docker healthcheck)
        (Method::Get, ["health"]) => {
            handle_health(request, storage);
        }

        // Health check - detailed (includes collection info)
        (Method::Get, ["health", "detailed"]) => {
            handle_health_detailed(request, storage);
        }

        // Prometheus metrics endpoint (Phase 5A)
        #[cfg(feature = "metrics")]
        (Method::Get, ["metrics"]) => {
            handle_metrics(request);
        }

        // Get collection status (for CLI status command)
        (Method::Get, ["api", "v1", "collections", collection_id, "status"]) => {
            let collection_id = urldecode(collection_id);
            handle_collection_status(request, &collection_id, storage);
        }

        // POST /api/v1/collections/:id/verify - Verify collection content integrity
        (Method::Post, ["api", "v1", "collections", collection_id, "verify"])
        | (Method::Get, ["api", "v1", "collections", collection_id, "verify"]) => {
            let collection_id = urldecode(collection_id);
            handle_verify_collection(request, &collection_id, storage);
        }

        // GET /api/v1/collections/:id/items/:cid - Get item content
        (Method::Get, ["api", "v1", "collections", collection_id, "items", cid]) => {
            let collection_id = urldecode(collection_id);
            let cid = urldecode(cid);
            handle_get_item(request, &collection_id, &cid, storage);
        }

        // 404 for everything else
        _ => {
            let _ = send_error(
                request,
                StatusCode(404),
                ApiError::not_found(format!("Endpoint not found: {}", url)),
            );
        }
    }
}

/// Handle POST /api/v1/collections/:id/ingest
fn handle_ingest(
    mut request: Request,
    collection_id: &str,
    config: &IngestApiConfig,
    registry: &JobRegistry,
    worker_sender: &Sender<WorkerMessage>,
) {
    // Check content type
    let content_type = request
        .headers()
        .iter()
        .find(|h| h.field.as_str().to_string().to_lowercase() == "content-type")
        .map(|h| h.value.as_str().to_string())
        .unwrap_or_default();

    // Parse multipart form data
    if !content_type.starts_with("multipart/form-data") {
        let _ = send_error(
            request,
            StatusCode(400),
            ApiError::bad_request("Content-Type must be multipart/form-data"),
        );
        return;
    }

    // Extract boundary
    let boundary = match extract_boundary(&content_type) {
        Some(b) => b,
        None => {
            let _ = send_error(
                request,
                StatusCode(400),
                ApiError::bad_request("Missing boundary in Content-Type"),
            );
            return;
        }
    };

    // Read body (with size limit)
    let content_length = request
        .headers()
        .iter()
        .find(|h| h.field.as_str().to_string().to_lowercase() == "content-length")
        .and_then(|h| h.value.as_str().parse::<u64>().ok());

    // Check Content-Length if provided
    if let Some(len) = content_length {
        if len > config.max_file_size {
            let _ = send_error(
                request,
                StatusCode(413),
                ApiError::payload_too_large(format!(
                    "File size {} exceeds maximum {}",
                    len, config.max_file_size
                )),
            );
            return;
        }
    }

    // Read body with bounded reader to enforce size limit regardless of Content-Length
    let max_size = config.max_file_size as usize;
    let mut body = Vec::new();
    let mut reader = request.as_reader().take((max_size + 1) as u64);

    match reader.read_to_end(&mut body) {
        Ok(_) => {
            if body.len() > max_size {
                let _ = send_error(
                    request,
                    StatusCode(413),
                    ApiError::payload_too_large(format!(
                        "Request body exceeds maximum size of {} bytes",
                        config.max_file_size
                    )),
                );
                return;
            }
        }
        Err(e) => {
            let _ = send_error(
                request,
                StatusCode(400),
                ApiError::bad_request(format!("Failed to read request body: {}", e)),
            );
            return;
        }
    }

    // Parse multipart
    let parts = match parse_multipart(&body, &boundary) {
        Ok(p) => p,
        Err(e) => {
            let _ = send_error(
                request,
                StatusCode(400),
                ApiError::bad_request(format!("Failed to parse multipart: {}", e)),
            );
            return;
        }
    };

    // Extract file and optional fields
    let file_part = match parts.iter().find(|p| p.name == "file") {
        Some(p) => p,
        None => {
            let _ = send_error(
                request,
                StatusCode(400),
                ApiError::bad_request("Missing 'file' field in multipart form"),
            );
            return;
        }
    };

    let item_id = parts
        .iter()
        .find(|p| p.name == "item_id")
        .map(|p| String::from_utf8_lossy(&p.data).to_string());

    let mime_type = file_part
        .content_type
        .clone()
        .unwrap_or_else(|| "application/octet-stream".to_string());

    let file_name = file_part
        .filename
        .clone()
        .unwrap_or_else(|| "unnamed".to_string());

    let metadata: Option<serde_json::Value> = parts
        .iter()
        .find(|p| p.name == "metadata")
        .and_then(|p| serde_json::from_slice(&p.data).ok());

    // Create job
    let mut job = IngestJob::new(
        collection_id.to_string(),
        file_name,
        mime_type,
        file_part.data.clone(),
    );

    if let Some(id) = item_id {
        job = job.with_item_id(id);
    }

    if let Some(meta) = metadata {
        job = job.with_metadata(meta);
    }

    let job_id = job.job_id.clone();
    let job_size = job.content.len() as u64;

    // Register job
    registry.register(job);

    // Record queued metric (Phase 5A)
    #[cfg(feature = "metrics")]
    crate::metrics::record_ingest_job("queued");

    // Submit to worker
    if let Err(e) = worker_sender.send(WorkerMessage::ProcessJob(job_id.clone())) {
        log::error!("[HTTP] Failed to submit job to worker: {}", e);
        registry.mark_failed(&job_id, format!("Failed to submit job: {}", e));

        // Record error metric (Phase 5A) - use spec category
        #[cfg(feature = "metrics")]
        crate::metrics::record_error("storage");
    }

    let _ = job_size; // Silence unused warning when metrics feature is disabled

    // Send response
    let response = IngestResponse {
        job_id,
        status: super::types::JobStatus::Pending,
    };

    let _ = send_json(request, StatusCode(201), &response);
}

/// Handle GET /api/v1/collections/:id/ingest/status/:job_id
fn handle_job_status(request: Request, job_id: &str, registry: &JobRegistry) {
    match registry.get_status(job_id) {
        Some(status) => {
            let _ = send_json(request, StatusCode(200), &status);
        }
        None => {
            let _ = send_error(
                request,
                StatusCode(404),
                ApiError::not_found(format!("Job not found: {}", job_id)),
            );
        }
    }
}

/// Handle GET /api/v1/collections/:id/ingest/jobs
fn handle_list_jobs(request: Request, collection_id: &str, registry: &JobRegistry) {
    let jobs = registry.list_jobs(collection_id);
    let _ = send_json(request, StatusCode(200), &jobs);
}

/// Handle POST /api/v1/collections/:id/manifest
fn handle_manifest_update(
    mut request: Request,
    collection_id: &str,
    storage: &FileSystemStorage,
    pending_regen: &Arc<Mutex<PendingRegenState>>,
) {
    // Read JSON body
    let mut body = Vec::new();
    if let Err(e) = request.as_reader().read_to_end(&mut body) {
        let _ = send_error(
            request,
            StatusCode(400),
            ApiError::bad_request(format!("Failed to read request body: {}", e)),
        );
        return;
    }

    // Parse request
    let update_req: ManifestUpdateRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            let _ = send_error(
                request,
                StatusCode(400),
                ApiError::bad_request(format!("Invalid JSON: {}", e)),
            );
            return;
        }
    };

    // Get existing manifest
    let mut manifest = match storage.get_manifest(collection_id) {
        Ok(Some(m)) => m,
        Ok(None) => {
            let _ = send_error(
                request,
                StatusCode(404),
                ApiError::not_found(format!("Manifest not found for: {}", collection_id)),
            );
            return;
        }
        Err(e) => {
            let _ = send_error(
                request,
                StatusCode(500),
                ApiError::internal(format!("Failed to get manifest: {}", e)),
            );
            return;
        }
    };

    // Check if manifest uses external items index (large collections)
    if manifest.items_index_cid.is_some() {
        let _ = send_error(
            request,
            StatusCode(400),
            ApiError::bad_request(
                "Cannot modify manifest with external items_index_cid. \
                 Large collections require updating the external items index directly.",
            ),
        );
        return;
    }

    // Ensure items exists (for manifests that have neither items nor items_index_cid)
    if manifest.items.is_none() {
        manifest.items = Some(Vec::new());
    }

    let items = manifest.items.as_mut().unwrap();
    let mut items_added = 0;
    let mut items_removed = 0;

    // Remove items
    for item_id in &update_req.remove_items {
        let before = items.len();
        items.retain(|i| i.item_id != *item_id);
        if items.len() < before {
            items_removed += 1;
        }
    }

    // Add items
    for add in &update_req.add_items {
        // Remove existing with same ID
        items.retain(|i| i.item_id != add.item_id);

        let item = Item::new(
            &add.item_id,
            &add.name,
            &add.cid,
            add.size_bytes,
            &add.mime_type,
        );
        items.push(item);
        items_added += 1;
    }

    // Update metadata
    let metadata_result = apply_metadata_updates(&update_req.update_metadata, items);
    if !metadata_result.errors.is_empty() {
        let _ = send_error(
            request,
            StatusCode(400),
            ApiError::bad_request(format!(
                "Metadata update errors: {}",
                metadata_result.errors.join(", ")
            )),
        );
        return;
    }

    // Store metadata JSON bytes so the CIDs can be resolved (per RFC 8.2)
    for (cid, json_data) in &metadata_result.metadata_to_store {
        if let Err(e) = storage.store(collection_id, cid, json_data) {
            let _ = send_error(
                request,
                StatusCode(500),
                ApiError::internal(format!("Failed to store metadata {}: {}", cid, e)),
            );
            return;
        }
    }

    // Update totals
    manifest.total_items = items.len() as u32;
    manifest.total_size_bytes = items.iter().map(|i| i.size_bytes).sum();

    // Sort items and recompute merkle_root per RFC Section 8.2.3
    manifest.sort_items();
    manifest.recompute_merkle_root();

    manifest.increment_version();

    // Store updated manifest
    if let Err(e) = storage.store_manifest(collection_id, &manifest) {
        let _ = send_error(
            request,
            StatusCode(500),
            ApiError::internal(format!("Failed to store manifest: {}", e)),
        );
        return;
    }

    // Mark for torrent regeneration if items changed
    let torrent_regen_pending = items_added > 0 || items_removed > 0;
    if torrent_regen_pending {
        let mut regen = pending_regen.lock().unwrap();
        regen.mark_collection_for_regen(collection_id);
    }

    let response = ManifestUpdateResponse {
        version: manifest.version,
        torrent_regen_pending,
        items_added,
        items_removed,
    };

    let _ = send_json(request, StatusCode(200), &response);
}

/// Handle GET /api/v1/collections/:id/manifest
fn handle_get_manifest(request: Request, collection_id: &str, storage: &FileSystemStorage) {
    match storage.get_manifest(collection_id) {
        Ok(Some(manifest)) => {
            let _ = send_json(request, StatusCode(200), &manifest);
        }
        Ok(None) => {
            let _ = send_error(
                request,
                StatusCode(404),
                ApiError::not_found(format!("Manifest not found for: {}", collection_id)),
            );
        }
        Err(e) => {
            let _ = send_error(
                request,
                StatusCode(500),
                ApiError::internal(format!("Failed to get manifest: {}", e)),
            );
        }
    }
}

/// Handle GET /health - basic health check for Docker healthcheck
fn handle_health(request: Request, _storage: &FileSystemStorage) {
    let _ = send_json(
        request,
        StatusCode(200),
        &serde_json::json!({
            "status": "ok",
            "timestamp": unix_timestamp_secs()
        }),
    );
}

/// Handle GET /metrics - Prometheus metrics endpoint (Phase 5A)
#[cfg(feature = "metrics")]
fn handle_metrics(request: Request) {
    let metrics_output = crate::metrics::render_metrics();
    let response = Response::from_data(metrics_output.into_bytes())
        .with_status_code(200)
        .with_header(
            Header::from_bytes("Content-Type", "text/plain; version=0.0.4; charset=utf-8").unwrap(),
        );
    let _ = request.respond(response);
}

/// Handle GET /health/detailed - detailed health with collection info
fn handle_health_detailed(request: Request, storage: &FileSystemStorage) {
    // List all collections by scanning the storage directory
    let mut collections = Vec::new();

    if let Ok(entries) = std::fs::read_dir(storage.base_path()) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                if let Some(collection_id) = entry.file_name().to_str() {
                    // Skip hidden directories
                    if collection_id.starts_with('.') {
                        continue;
                    }

                    let mut collection_info = serde_json::json!({
                        "collection_id": collection_id,
                        "has_manifest": storage.has_manifest(collection_id),
                    });

                    // Add manifest info if available
                    if let Ok(Some(manifest)) = storage.get_manifest(collection_id) {
                        let coverage = storage
                            .calculate_coverage(collection_id, manifest.total_items as u64)
                            .unwrap_or(0.0);

                        collection_info["total_items"] = serde_json::json!(manifest.total_items);
                        collection_info["total_size_bytes"] =
                            serde_json::json!(manifest.total_size_bytes);
                        collection_info["version"] = serde_json::json!(manifest.version);
                        collection_info["coverage_percent"] =
                            serde_json::json!((coverage * 100.0).round());
                    }

                    collections.push(collection_info);
                }
            }
        }
    }

    let _ = send_json(
        request,
        StatusCode(200),
        &serde_json::json!({
            "status": "ok",
            "timestamp": unix_timestamp_secs(),
            "collections": collections
        }),
    );
}

/// Handle GET /api/v1/collections/:id/status - collection status for CLI
fn handle_collection_status(request: Request, collection_id: &str, storage: &FileSystemStorage) {
    // Check if collection exists
    if !storage.collection_exists(collection_id) {
        let _ = send_error(
            request,
            StatusCode(404),
            ApiError::not_found(format!("Collection not found: {}", collection_id)),
        );
        return;
    }

    // Get manifest
    let manifest = match storage.get_manifest(collection_id) {
        Ok(Some(m)) => m,
        Ok(None) => {
            let _ = send_json(
                request,
                StatusCode(200),
                &serde_json::json!({
                    "collection_id": collection_id,
                    "state": "no_manifest",
                    "coverage": 0,
                    "total_items": 0,
                    "total_size_bytes": 0,
                }),
            );
            return;
        }
        Err(e) => {
            let _ = send_error(
                request,
                StatusCode(500),
                ApiError::internal(format!("Failed to get manifest: {}", e)),
            );
            return;
        }
    };

    // Calculate coverage
    let coverage = storage
        .calculate_coverage(collection_id, manifest.total_items as u64)
        .unwrap_or(0.0);

    // Determine state based on coverage
    let state = if coverage >= 1.0 {
        "seeding"
    } else if coverage > 0.0 {
        "downloading"
    } else {
        "waiting"
    };

    // Check for torrent file
    let has_torrent = storage
        .base_path()
        .join(collection_id)
        .join("content.torrent")
        .exists();

    let info_hash = if has_torrent {
        // Try to read info hash from torrent
        // For now just indicate it exists
        Some("present".to_string())
    } else {
        None
    };

    let _ = send_json(
        request,
        StatusCode(200),
        &serde_json::json!({
            "collection_id": collection_id,
            "state": state,
            "coverage": (coverage * 100.0).round(),
            "total_items": manifest.total_items,
            "total_size_bytes": manifest.total_size_bytes,
            "version": manifest.version,
            "has_torrent": has_torrent,
            "info_hash": info_hash,
        }),
    );
}

/// Handle GET/POST /api/v1/collections/:id/verify
///
/// Verifies content integrity by reading each item and checking its CID.
fn handle_verify_collection(request: Request, collection_id: &str, storage: &FileSystemStorage) {
    use crate::cid_verify::verify_cid;
    use crate::storage::StorageBackend;

    // Check if collection exists
    if !storage.collection_exists(collection_id) {
        let _ = send_error(
            request,
            StatusCode(404),
            ApiError::not_found(format!("Collection not found: {}", collection_id)),
        );
        return;
    }

    // Get manifest
    let manifest = match storage.get_manifest(collection_id) {
        Ok(Some(m)) => m,
        Ok(None) => {
            let _ = send_json(
                request,
                StatusCode(200),
                &serde_json::json!({
                    "collection_id": collection_id,
                    "total_items": 0,
                    "verified_count": 0,
                    "missing_count": 0,
                    "corrupted_count": 0,
                    "all_verified": true,
                    "failed_items": [],
                }),
            );
            return;
        }
        Err(e) => {
            let _ = send_error(
                request,
                StatusCode(500),
                ApiError::internal(format!("Failed to get manifest: {}", e)),
            );
            return;
        }
    };

    let mut verified_count = 0;
    let mut missing_count = 0;
    let mut corrupted_count = 0;
    let mut failed_items = Vec::new();

    // Get items from manifest (may be None for collections using external index)
    let items = manifest.items.as_deref().unwrap_or(&[]);

    // Verify each item in the manifest
    for item in items {
        let cid = &item.cid;
        let item_id = &item.item_id;

        // Try to retrieve the content
        match storage.retrieve(collection_id, cid) {
            Ok(Some(data)) => {
                // Verify CID matches content
                match verify_cid(cid, &data) {
                    Ok(true) => {
                        verified_count += 1;
                    }
                    Ok(false) => {
                        corrupted_count += 1;
                        failed_items.push(serde_json::json!({
                            "item_id": item_id,
                            "cid": cid,
                            "error": "Content hash mismatch",
                            "expected_size": item.size_bytes,
                            "actual_size": data.len(),
                        }));
                    }
                    Err(e) => {
                        corrupted_count += 1;
                        failed_items.push(serde_json::json!({
                            "item_id": item_id,
                            "cid": cid,
                            "error": format!("CID verification error: {}", e),
                        }));
                    }
                }
            }
            Ok(None) => {
                missing_count += 1;
                failed_items.push(serde_json::json!({
                    "item_id": item_id,
                    "cid": cid,
                    "error": "Content not found in storage",
                }));
            }
            Err(e) => {
                corrupted_count += 1;
                failed_items.push(serde_json::json!({
                    "item_id": item_id,
                    "cid": cid,
                    "error": format!("Storage error: {}", e),
                }));
            }
        }
    }

    let all_verified = failed_items.is_empty();
    let total_items = items.len();

    let _ = send_json(
        request,
        StatusCode(200),
        &serde_json::json!({
            "collection_id": collection_id,
            "total_items": total_items,
            "verified_count": verified_count,
            "missing_count": missing_count,
            "corrupted_count": corrupted_count,
            "all_verified": all_verified,
            "failed_items": failed_items,
        }),
    );
}

/// Handle GET /api/v1/collections/:id/items/:cid
///
/// Retrieves item content by CID.
fn handle_get_item(request: Request, collection_id: &str, cid: &str, storage: &FileSystemStorage) {
    use crate::storage::StorageBackend;

    // Check if collection exists
    if !storage.collection_exists(collection_id) {
        let _ = send_error(
            request,
            StatusCode(404),
            ApiError::not_found(format!("Collection not found: {}", collection_id)),
        );
        return;
    }

    // Retrieve content
    match storage.retrieve(collection_id, cid) {
        Ok(Some(data)) => {
            // Send raw content
            let response = tiny_http::Response::from_data(data)
                .with_status_code(200)
                .with_header(
                    tiny_http::Header::from_bytes(
                        &b"Content-Type"[..],
                        &b"application/octet-stream"[..],
                    )
                    .unwrap(),
                );
            let _ = request.respond(response);
        }
        Ok(None) => {
            let _ = send_error(
                request,
                StatusCode(404),
                ApiError::not_found(format!("Item not found: {}", cid)),
            );
        }
        Err(e) => {
            let _ = send_error(
                request,
                StatusCode(500),
                ApiError::internal(format!("Failed to retrieve item: {}", e)),
            );
        }
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Send a JSON response.
fn send_json<T: serde::Serialize>(
    request: Request,
    status: StatusCode,
    body: &T,
) -> Result<(), std::io::Error> {
    let json = serde_json::to_vec(body).unwrap_or_default();
    let response = Response::from_data(json)
        .with_status_code(status)
        .with_header(Header::from_bytes("Content-Type", "application/json").unwrap());
    request.respond(response)
}

/// Send an error response.
fn send_error(request: Request, status: StatusCode, error: ApiError) -> Result<(), std::io::Error> {
    let json = error.to_json();
    let response = Response::from_data(json)
        .with_status_code(status)
        .with_header(Header::from_bytes("Content-Type", "application/json").unwrap());
    request.respond(response)
}

/// Result of applying metadata updates, including generated CIDs and data for storage.
pub struct MetadataUpdateResult {
    /// Items that could not be found
    pub errors: Vec<String>,
    /// Metadata entries to be stored: (cid, json_bytes)
    pub metadata_to_store: Vec<(String, Vec<u8>)>,
}

/// Apply metadata updates to items.
///
/// Returns a result containing error messages for items that could not be found,
/// and a list of (cid, json_bytes) pairs that need to be stored by the caller.
/// Per RFC 8.2, metadata_cid should be the CID of the metadata JSON (not CBOR).
fn apply_metadata_updates(
    updates: &[super::types::MetadataUpdate],
    items: &mut [Item],
) -> MetadataUpdateResult {
    let mut errors = Vec::new();
    let mut metadata_to_store = Vec::new();

    for update in updates {
        let item = items.iter_mut().find(|i| i.item_id == update.item_id);
        match item {
            Some(_item) => {
                // Per RFC 8.2, metadata_cid should be "CID of metadata JSON"
                // Serialize to JSON (not CBOR) for spec compliance
                match serde_json::to_vec(&update.metadata) {
                    Ok(json_data) => {
                        // Compute CID using Raw codec for the JSON bytes
                        let metadata_cid = crate::cid_verify::compute_cid(
                            &json_data,
                            crate::cid_verify::Multicodec::Raw,
                        );
                        _item.metadata_cid = Some(metadata_cid.clone());
                        // Store the JSON bytes so the CID can be resolved
                        metadata_to_store.push((metadata_cid, json_data));
                    }
                    Err(e) => {
                        errors.push(format!(
                            "Failed to serialize metadata for {}: {}",
                            update.item_id, e
                        ));
                    }
                }
            }
            None => {
                errors.push(format!("Item not found: {}", update.item_id));
            }
        }
    }

    MetadataUpdateResult {
        errors,
        metadata_to_store,
    }
}

/// Extract boundary from Content-Type header.
fn extract_boundary(content_type: &str) -> Option<String> {
    content_type.split(';').find_map(|part| {
        let part = part.trim();
        part.strip_prefix("boundary=")
            .map(|stripped| stripped.trim_matches('"').to_string())
    })
}

/// Parsed multipart form part.
#[derive(Debug)]
struct MultipartPart {
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    data: Vec<u8>,
}

/// Parse multipart form data (binary-safe).
///
/// This implementation parses multipart data directly as bytes to avoid
/// corrupting binary payloads (images, etc.) through UTF-8 conversion.
///
/// Per RFC 2046, multipart boundaries are only valid at the start of a line,
/// meaning they must be preceded by CRLF (or be at position 0 for the first boundary).
/// This prevents file content containing the boundary string from causing incorrect splits.
/// We also accept LF-only line endings for compatibility with non-compliant clients.
fn parse_multipart(body: &[u8], boundary: &str) -> Result<Vec<MultipartPart>, String> {
    let mut parts = Vec::new();
    let delimiter = format!("--{}", boundary);
    let delimiter_bytes = delimiter.as_bytes();
    // Per RFC 2046, boundaries must be preceded by CRLF (except possibly the first)
    let crlf_delimiter = format!("\r\n--{}", boundary);
    let crlf_delimiter_bytes = crlf_delimiter.as_bytes();
    // Also accept LF-only for compatibility
    let lf_delimiter = format!("\n--{}", boundary);
    let lf_delimiter_bytes = lf_delimiter.as_bytes();

    // Find all delimiter positions (only at line starts per RFC 2046)
    let mut delimiter_positions = Vec::new();

    // Check if body starts with the delimiter (no CRLF prefix needed for first)
    if body.starts_with(delimiter_bytes) {
        delimiter_positions.push(0);
    }

    // Find all CRLF-prefixed delimiters (the only valid boundaries after the first)
    let mut search_pos = 0;
    while let Some(pos) = find_bytes(&body[search_pos..], crlf_delimiter_bytes) {
        let absolute_pos = search_pos + pos;
        // Store position of "--boundary" (skip the CRLF prefix for consistency)
        delimiter_positions.push(absolute_pos + 2);
        search_pos = absolute_pos + crlf_delimiter_bytes.len();
    }

    // Also find LF-only prefixed delimiters for compatibility
    // (but only if not already found as part of CRLF)
    search_pos = 0;
    while let Some(pos) = find_bytes(&body[search_pos..], lf_delimiter_bytes) {
        let absolute_pos = search_pos + pos;
        // Check this isn't actually a CRLF delimiter (LF preceded by CR)
        if absolute_pos == 0 || body.get(absolute_pos - 1) != Some(&b'\r') {
            let delim_pos = absolute_pos + 1; // Skip the LF prefix
            if !delimiter_positions.contains(&delim_pos) {
                delimiter_positions.push(delim_pos);
            }
        }
        search_pos = absolute_pos + lf_delimiter_bytes.len();
    }

    // Sort positions to ensure correct order
    delimiter_positions.sort_unstable();

    // Process each part between delimiters
    for i in 0..delimiter_positions.len() {
        let part_start = delimiter_positions[i] + delimiter_bytes.len();

        // Skip the delimiter line ending (\r\n or \n)
        let part_start = if body.get(part_start) == Some(&b'\r')
            && body.get(part_start + 1) == Some(&b'\n')
        {
            part_start + 2
        } else if body.get(part_start) == Some(&b'\n') {
            part_start + 1
        } else if body.get(part_start) == Some(&b'-') && body.get(part_start + 1) == Some(&b'-') {
            // This is the end delimiter (--boundary--)
            continue;
        } else {
            part_start
        };

        // Find the end of this part (next delimiter or end of body)
        let part_end = if i + 1 < delimiter_positions.len() {
            delimiter_positions[i + 1]
        } else {
            body.len()
        };

        if part_start >= part_end {
            continue;
        }

        let part_bytes = &body[part_start..part_end];

        // Find header/body separator (\r\n\r\n or \n\n)
        let (headers_end, body_offset) = if let Some(pos) = find_bytes(part_bytes, b"\r\n\r\n") {
            (pos, pos + 4)
        } else if let Some(pos) = find_bytes(part_bytes, b"\n\n") {
            (pos, pos + 2)
        } else {
            continue;
        };

        // Parse headers as UTF-8 (headers are always ASCII)
        let headers_bytes = &part_bytes[..headers_end];
        let headers_str = String::from_utf8_lossy(headers_bytes);

        let mut name = None;
        let mut filename = None;
        let mut content_type = None;

        for line in headers_str.lines() {
            let line = line.trim();
            let line_lower = line.to_lowercase();
            if line_lower.starts_with("content-disposition:") {
                // Parse Content-Disposition
                for param in line.split(';').skip(1) {
                    let param = param.trim();
                    if param.to_lowercase().starts_with("name=") {
                        name = Some(param[5..].trim_matches('"').to_string());
                    } else if param.to_lowercase().starts_with("filename=") {
                        filename = Some(param[9..].trim_matches('"').to_string());
                    }
                }
            } else if line_lower.starts_with("content-type:") {
                content_type = Some(line[13..].trim().to_string());
            }
        }

        // Extract body data as raw bytes (no UTF-8 conversion!)
        let mut body_data = &part_bytes[body_offset..];

        // Trim trailing \r\n before next delimiter
        if body_data.ends_with(b"\r\n") {
            body_data = &body_data[..body_data.len() - 2];
        } else if body_data.ends_with(b"\n") {
            body_data = &body_data[..body_data.len() - 1];
        }

        if let Some(name) = name {
            parts.push(MultipartPart {
                name,
                filename,
                content_type,
                data: body_data.to_vec(),
            });
        }
    }

    Ok(parts)
}

/// Find a byte sequence within a slice.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// URL-decode a percent-encoded string.
///
/// Decodes %XX sequences to their byte values (e.g., %3A → ':').
fn urldecode(input: &str) -> String {
    let mut result = Vec::with_capacity(input.len());
    let mut chars = input.bytes().peekable();

    while let Some(c) = chars.next() {
        if c == b'%' {
            // Try to read two hex digits
            let hex1 = chars.next();
            let hex2 = chars.next();
            if let (Some(h1), Some(h2)) = (hex1, hex2) {
                if let (Some(d1), Some(d2)) = (hex_digit(h1), hex_digit(h2)) {
                    result.push(d1 * 16 + d2);
                    continue;
                }
                // Invalid hex sequence, output as-is
                result.push(b'%');
                result.push(h1);
                result.push(h2);
            } else {
                // Incomplete sequence
                result.push(b'%');
                if let Some(h1) = hex1 {
                    result.push(h1);
                }
            }
        } else if c == b'+' {
            // '+' decodes to space in application/x-www-form-urlencoded
            result.push(b' ');
        } else {
            result.push(c);
        }
    }

    String::from_utf8_lossy(&result).into_owned()
}

/// Convert a hex digit character to its numeric value.
fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_boundary() {
        let ct = "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW";
        let boundary = extract_boundary(ct).unwrap();
        assert_eq!(boundary, "----WebKitFormBoundary7MA4YWxkTrZu0gW");

        let ct2 = "multipart/form-data; boundary=\"my-boundary\"";
        let boundary2 = extract_boundary(ct2).unwrap();
        assert_eq!(boundary2, "my-boundary");

        let ct3 = "text/plain";
        assert!(extract_boundary(ct3).is_none());
    }

    #[test]
    fn test_parse_multipart() {
        let boundary = "----boundary";
        let body = "------boundary\r\n\
             Content-Disposition: form-data; name=\"file\"; filename=\"test.txt\"\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             Hello, World!\r\n\
             ------boundary\r\n\
             Content-Disposition: form-data; name=\"item_id\"\r\n\
             \r\n\
             my-item-id\r\n\
             ------boundary--"
            .to_string();

        let parts = parse_multipart(body.as_bytes(), boundary).unwrap();

        assert_eq!(parts.len(), 2);

        let file_part = &parts[0];
        assert_eq!(file_part.name, "file");
        assert_eq!(file_part.filename, Some("test.txt".to_string()));
        assert_eq!(file_part.content_type, Some("text/plain".to_string()));
        assert_eq!(file_part.data, b"Hello, World!");

        let item_id_part = &parts[1];
        assert_eq!(item_id_part.name, "item_id");
        assert_eq!(item_id_part.data, b"my-item-id");
    }

    #[test]
    fn test_rate_limiter() {
        let mut limiter = RateLimiter::new(3);

        assert!(limiter.check("192.168.1.1"));
        assert!(limiter.check("192.168.1.1"));
        assert!(limiter.check("192.168.1.1"));
        assert!(!limiter.check("192.168.1.1")); // 4th request blocked

        // Different IP should work
        assert!(limiter.check("192.168.1.2"));
    }

    #[test]
    fn test_api_error_json() {
        let error = ApiError::bad_request("Test error");
        let json = error.to_json();
        let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();

        assert_eq!(parsed["code"], "bad_request");
        assert_eq!(parsed["message"], "Test error");
    }
}
