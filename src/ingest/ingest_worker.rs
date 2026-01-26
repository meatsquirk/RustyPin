//! Ingest Worker
//!
//! Background worker thread that processes ingest jobs from the registry.
//! Handles CID computation, storage, and manifest updates.

use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::cid_verify::{compute_cid, Multicodec};
use crate::manifest::Item;
use crate::storage::{FileSystemStorage, StorageBackend};

use super::job_registry::JobRegistry;
use super::torrent_regen::PendingRegenState;
use super::types::{IngestJob, IngestResult, JobId};

/// Message sent to the ingest worker.
#[derive(Debug)]
pub enum WorkerMessage {
    /// Process a new job.
    ProcessJob(JobId),
    /// Shutdown the worker.
    Shutdown,
}

/// Handle to the ingest worker thread.
pub struct IngestWorker {
    /// Sender for sending messages to the worker.
    sender: Sender<WorkerMessage>,
    /// Thread handle.
    handle: Option<JoinHandle<()>>,
}

impl IngestWorker {
    /// Spawn a new ingest worker thread.
    pub fn spawn(
        registry: JobRegistry,
        storage: Arc<FileSystemStorage>,
        pending_regen: Arc<Mutex<PendingRegenState>>,
    ) -> Self {
        let (sender, receiver) = mpsc::channel();

        let handle = thread::spawn(move || {
            run_worker(receiver, registry, storage, pending_regen);
        });

        Self {
            sender,
            handle: Some(handle),
        }
    }

    /// Send a job to be processed.
    pub fn submit(&self, job_id: JobId) -> Result<(), String> {
        self.sender
            .send(WorkerMessage::ProcessJob(job_id))
            .map_err(|e| format!("Failed to submit job: {}", e))
    }

    /// Shutdown the worker gracefully.
    pub fn shutdown(mut self) {
        let _ = self.sender.send(WorkerMessage::Shutdown);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    /// Get a clone of the sender for submitting jobs.
    pub fn sender(&self) -> Sender<WorkerMessage> {
        self.sender.clone()
    }
}

impl Drop for IngestWorker {
    fn drop(&mut self) {
        let _ = self.sender.send(WorkerMessage::Shutdown);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Main worker loop.
fn run_worker(
    receiver: Receiver<WorkerMessage>,
    registry: JobRegistry,
    storage: Arc<FileSystemStorage>,
    pending_regen: Arc<Mutex<PendingRegenState>>,
) {
    log::info!("[INGEST] Worker started");

    loop {
        match receiver.recv_timeout(Duration::from_secs(1)) {
            Ok(WorkerMessage::ProcessJob(job_id)) => {
                process_job(&job_id, &registry, &storage, &pending_regen);
            }
            Ok(WorkerMessage::Shutdown) => {
                log::info!("[INGEST] Worker shutting down");
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Check for any pending jobs that might have been missed
                let pending = registry.pending_jobs();
                for job_id in pending {
                    process_job(&job_id, &registry, &storage, &pending_regen);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                log::warn!("[INGEST] Worker channel disconnected");
                break;
            }
        }
    }

    log::info!("[INGEST] Worker stopped");
}

/// Process a single ingest job.
fn process_job(
    job_id: &str,
    registry: &JobRegistry,
    storage: &FileSystemStorage,
    pending_regen: &Arc<Mutex<PendingRegenState>>,
) {
    // Get the job
    let job = match registry.get_job(job_id) {
        Some(j) => j,
        None => {
            log::warn!("[INGEST] Job {} not found", job_id);
            return;
        }
    };

    // Skip if not pending
    if job.status != super::types::JobStatus::Pending {
        return;
    }

    log::info!(
        "[INGEST] Processing job {} for collection {}",
        job_id,
        job.collection_id
    );

    // Mark as in progress
    registry.mark_in_progress(job_id);

    // Record processing metric (Phase 5A)
    #[cfg(feature = "metrics")]
    crate::metrics::record_ingest_job("processing");

    // Process the job
    match do_ingest(&job, storage, pending_regen) {
        Ok(result) => {
            log::info!(
                "[INGEST] Job {} completed: CID={}, size={}",
                job_id,
                result.cid,
                result.size_bytes
            );

            // Record metrics (Phase 5A)
            #[cfg(feature = "metrics")]
            {
                crate::metrics::record_ingest_job("complete");
                crate::metrics::record_ingest_bytes(result.size_bytes);
            }

            registry.mark_completed(job_id, result);
        }
        Err(e) => {
            log::error!("[INGEST] Job {} failed: {}", job_id, e);

            // Record error metric (Phase 5A) - use spec category
            #[cfg(feature = "metrics")]
            {
                crate::metrics::record_ingest_job("failed");
                crate::metrics::record_error("storage");
            }

            registry.mark_failed(job_id, e);
        }
    }
}

/// Perform the actual ingest operation.
fn do_ingest(
    job: &IngestJob,
    storage: &FileSystemStorage,
    pending_regen: &Arc<Mutex<PendingRegenState>>,
) -> Result<IngestResult, String> {
    // 1. Compute CID
    let cid = compute_cid(&job.content, Multicodec::Raw);
    log::debug!("[INGEST] Computed CID: {}", cid);

    // 2. Store content
    storage
        .store_verified(&job.collection_id, Some(&cid), &job.content)
        .map_err(|e| format!("Failed to store content: {}", e))?;
    log::debug!("[INGEST] Stored content at CID: {}", cid);

    // 3. Update manifest
    let manifest_version = update_manifest(job, &cid, storage)?;

    // 4. Mark for torrent regeneration
    {
        let mut regen = pending_regen.lock().unwrap();
        regen.mark_collection_for_regen(&job.collection_id);
    }

    // Determine item_id (use provided or default to CID)
    let item_id = job.item_id.clone().unwrap_or_else(|| cid.clone());

    Ok(IngestResult {
        cid,
        size_bytes: job.content.len() as u64,
        item_id,
        manifest_version,
    })
}

/// Update the manifest with the new item.
fn update_manifest(job: &IngestJob, cid: &str, storage: &FileSystemStorage) -> Result<u32, String> {
    // Get existing manifest or create new one
    let mut manifest = storage
        .get_manifest(&job.collection_id)
        .map_err(|e| format!("Failed to get manifest: {}", e))?
        .ok_or_else(|| format!("Manifest not found for collection: {}", job.collection_id))?;

    // Determine item_id
    let item_id = job.item_id.clone().unwrap_or_else(|| cid.to_string());

    // Check if manifest uses external items index (large collections)
    if manifest.items_index_cid.is_some() {
        return Err("Cannot ingest to manifest with external items_index_cid. \
             Large collections require updating the external items index directly."
            .to_string());
    }

    // Ensure items exists
    if manifest.items.is_none() {
        manifest.items = Some(Vec::new());
    }

    // Check if item already exists (update) or is new (add)
    let items = manifest.items.as_mut().unwrap();

    // Remove existing item with same ID if present
    items.retain(|item| item.item_id != item_id);

    // Create new item
    let new_item = Item::new(
        &item_id,
        &job.file_name,
        cid,
        job.content.len() as u64,
        &job.mime_type,
    );

    items.push(new_item);

    // Update manifest totals
    manifest.total_items = items.len() as u32;
    manifest.total_size_bytes = items.iter().map(|i| i.size_bytes).sum();

    // Sort items and recompute merkle_root per RFC Section 8.2.3
    manifest.sort_items();
    manifest.recompute_merkle_root();

    // Increment version
    manifest.increment_version();
    let new_version = manifest.version;

    // Store updated manifest
    storage
        .store_manifest(&job.collection_id, &manifest)
        .map_err(|e| format!("Failed to store manifest: {}", e))?;

    log::debug!(
        "[INGEST] Updated manifest for {} to version {}",
        job.collection_id,
        new_version
    );

    Ok(new_version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{Manifest, TorrentInfo};
    use crate::types::CollectionType;
    use tempfile::TempDir;

    fn setup_test_env() -> (
        TempDir,
        Arc<FileSystemStorage>,
        Arc<Mutex<PendingRegenState>>,
    ) {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(FileSystemStorage::new(temp_dir.path()).unwrap());
        let pending_regen = Arc::new(Mutex::new(PendingRegenState::new()));
        (temp_dir, storage, pending_regen)
    }

    fn create_test_manifest(collection_id: &str) -> Manifest {
        let torrent = TorrentInfo::new("abc123", "magnet:?xt=...", 262144);
        Manifest::new_public(
            collection_id,
            "Test Collection",
            CollectionType::Custom,
            torrent,
        )
    }

    #[test]
    fn test_do_ingest_success() {
        let (_temp_dir, storage, pending_regen) = setup_test_env();

        let collection_id = "test:ingest";

        // Create and store initial manifest
        let manifest = create_test_manifest(collection_id);
        storage.store_manifest(collection_id, &manifest).unwrap();

        // Create ingest job
        let job = IngestJob::new(
            collection_id.to_string(),
            "test.txt".to_string(),
            "text/plain".to_string(),
            b"Hello, World!".to_vec(),
        );

        // Perform ingest
        let result = do_ingest(&job, &storage, &pending_regen).unwrap();

        // Verify result
        assert!(!result.cid.is_empty());
        assert_eq!(result.size_bytes, 13);
        assert_eq!(result.manifest_version, 2);

        // Verify content was stored
        assert!(storage.exists(collection_id, &result.cid));

        // Verify manifest was updated
        let updated_manifest = storage.get_manifest(collection_id).unwrap().unwrap();
        assert_eq!(updated_manifest.version, 2);
        assert_eq!(updated_manifest.total_items, 1);

        // Verify pending regen
        let regen = pending_regen.lock().unwrap();
        assert!(regen.has_pending_collections());
    }

    #[test]
    fn test_do_ingest_with_custom_item_id() {
        let (_temp_dir, storage, pending_regen) = setup_test_env();

        let collection_id = "test:custom_id";
        let manifest = create_test_manifest(collection_id);
        storage.store_manifest(collection_id, &manifest).unwrap();

        let job = IngestJob::new(
            collection_id.to_string(),
            "photo.jpg".to_string(),
            "image/jpeg".to_string(),
            vec![0xFF, 0xD8, 0xFF, 0xE0], // JPEG magic bytes
        )
        .with_item_id("my-custom-item-id".to_string());

        let result = do_ingest(&job, &storage, &pending_regen).unwrap();

        assert_eq!(result.item_id, "my-custom-item-id");

        // Verify manifest has the custom item_id
        let manifest = storage.get_manifest(collection_id).unwrap().unwrap();
        let items = manifest.items.unwrap();
        assert_eq!(items[0].item_id, "my-custom-item-id");
    }

    #[test]
    fn test_do_ingest_updates_existing_item() {
        let (_temp_dir, storage, pending_regen) = setup_test_env();

        let collection_id = "test:update";
        let manifest = create_test_manifest(collection_id);
        storage.store_manifest(collection_id, &manifest).unwrap();

        // Ingest first version
        let job1 = IngestJob::new(
            collection_id.to_string(),
            "file.txt".to_string(),
            "text/plain".to_string(),
            b"Version 1".to_vec(),
        )
        .with_item_id("item-1".to_string());

        do_ingest(&job1, &storage, &pending_regen).unwrap();

        // Ingest updated version with same item_id
        let job2 = IngestJob::new(
            collection_id.to_string(),
            "file.txt".to_string(),
            "text/plain".to_string(),
            b"Version 2 - Updated!".to_vec(),
        )
        .with_item_id("item-1".to_string());

        let result = do_ingest(&job2, &storage, &pending_regen).unwrap();

        // Verify manifest has only one item (replaced, not added)
        let manifest = storage.get_manifest(collection_id).unwrap().unwrap();
        let items = manifest.items.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].item_id, "item-1");
        assert_eq!(items[0].size_bytes, 20); // "Version 2 - Updated!".len()
        assert_eq!(result.manifest_version, 3); // Initial + 2 updates
    }

    #[test]
    fn test_do_ingest_no_manifest() {
        let (_temp_dir, storage, pending_regen) = setup_test_env();

        let job = IngestJob::new(
            "nonexistent:collection".to_string(),
            "test.txt".to_string(),
            "text/plain".to_string(),
            b"test".to_vec(),
        );

        let result = do_ingest(&job, &storage, &pending_regen);

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Manifest not found"));
    }

    #[test]
    fn test_worker_lifecycle() {
        let (_temp_dir, storage, pending_regen) = setup_test_env();
        let registry = JobRegistry::new();

        // Create manifest
        let collection_id = "test:worker";
        let manifest = create_test_manifest(collection_id);
        storage.store_manifest(collection_id, &manifest).unwrap();

        // Spawn worker
        let worker = IngestWorker::spawn(registry.clone(), storage.clone(), pending_regen);

        // Create and register a job
        let job = IngestJob::new(
            collection_id.to_string(),
            "worker_test.txt".to_string(),
            "text/plain".to_string(),
            b"Worker test content".to_vec(),
        );
        let job_id = job.job_id.clone();
        registry.register(job);

        // Submit job
        worker.submit(job_id.clone()).unwrap();

        // Wait for processing
        std::thread::sleep(Duration::from_millis(100));

        // Check status
        let status = registry.get_status(&job_id).unwrap();
        assert_eq!(status.status, super::super::types::JobStatus::Completed);

        // Shutdown
        worker.shutdown();
    }
}
