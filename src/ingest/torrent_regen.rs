//! Torrent Regeneration
//!
//! Debounced torrent regeneration for batching multiple ingests.
//! Waits for a configurable period after the last ingest before regenerating.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::bittorrent::{BitTorrentBackend, DCPPTorrentManager, TorrentMetadata};
use crate::manifest::TorrentInfo;
use crate::storage::FileSystemStorage;

/// Default debounce period in seconds.
pub const DEFAULT_DEBOUNCE_SECS: u64 = 30;

/// Check interval for the regen thread.
const CHECK_INTERVAL_SECS: u64 = 5;

/// State for tracking pending torrent regenerations.
#[derive(Debug)]
pub struct PendingRegenState {
    /// Collections that need torrent regeneration.
    pub collections: HashSet<String>,
    /// Timestamp of the last ingest operation.
    pub last_ingest_at: Option<Instant>,
    /// Debounce period.
    pub debounce_secs: u64,
}

impl PendingRegenState {
    /// Create new pending regen state with default debounce.
    pub fn new() -> Self {
        Self {
            collections: HashSet::new(),
            last_ingest_at: None,
            debounce_secs: DEFAULT_DEBOUNCE_SECS,
        }
    }

    /// Create with custom debounce period.
    pub fn with_debounce(debounce_secs: u64) -> Self {
        Self {
            collections: HashSet::new(),
            last_ingest_at: None,
            debounce_secs,
        }
    }

    /// Mark a collection for torrent regeneration.
    pub fn mark_collection_for_regen(&mut self, collection_id: &str) {
        self.collections.insert(collection_id.to_string());
        self.last_ingest_at = Some(Instant::now());
        log::debug!(
            "[REGEN] Marked {} for regeneration ({} total pending)",
            collection_id,
            self.collections.len()
        );
    }

    /// Check if regeneration should happen now.
    pub fn should_regenerate(&self) -> bool {
        if self.collections.is_empty() {
            return false;
        }

        match self.last_ingest_at {
            Some(last) => last.elapsed().as_secs() >= self.debounce_secs,
            None => false,
        }
    }

    /// Get and clear pending collections for regeneration.
    pub fn drain_pending(&mut self) -> Vec<String> {
        let collections: Vec<String> = self.collections.drain().collect();
        self.last_ingest_at = None;
        collections
    }

    /// Check if there are any pending collections.
    pub fn has_pending_collections(&self) -> bool {
        !self.collections.is_empty()
    }

    /// Get the number of pending collections.
    pub fn pending_count(&self) -> usize {
        self.collections.len()
    }

    /// Get time remaining until regeneration (in seconds).
    pub fn time_until_regen(&self) -> Option<u64> {
        if self.collections.is_empty() {
            return None;
        }

        self.last_ingest_at.map(|last| {
            let elapsed = last.elapsed().as_secs();
            self.debounce_secs.saturating_sub(elapsed)
        })
    }
}

impl Default for PendingRegenState {
    fn default() -> Self {
        Self::new()
    }
}

/// Handle to the torrent regeneration thread.
pub struct TorrentRegenWorker {
    /// Shutdown signal.
    shutdown: Arc<Mutex<bool>>,
    /// Thread handle.
    handle: Option<JoinHandle<()>>,
}

impl TorrentRegenWorker {
    /// Spawn a new torrent regeneration worker thread.
    ///
    /// The worker periodically checks if regeneration is needed and
    /// processes pending collections after the debounce period.
    pub fn spawn<B: BitTorrentBackend + Send + 'static>(
        pending_regen: Arc<Mutex<PendingRegenState>>,
        storage: Arc<FileSystemStorage>,
        torrent_manager: Arc<Mutex<DCPPTorrentManager<B>>>,
        content_base_dir: Arc<Path>,
    ) -> Self {
        let shutdown = Arc::new(Mutex::new(false));
        let shutdown_clone = shutdown.clone();

        let handle = thread::spawn(move || {
            run_regen_loop(
                pending_regen,
                storage,
                torrent_manager,
                content_base_dir,
                shutdown_clone,
            );
        });

        Self {
            shutdown,
            handle: Some(handle),
        }
    }

    /// Shutdown the worker gracefully.
    pub fn shutdown(mut self) {
        {
            let mut shutdown = self.shutdown.lock().unwrap();
            *shutdown = true;
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    /// Check if the worker should shutdown.
    pub fn is_shutdown(&self) -> bool {
        *self.shutdown.lock().unwrap()
    }
}

impl Drop for TorrentRegenWorker {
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

/// Main regeneration loop.
fn run_regen_loop<B: BitTorrentBackend>(
    pending_regen: Arc<Mutex<PendingRegenState>>,
    storage: Arc<FileSystemStorage>,
    torrent_manager: Arc<Mutex<DCPPTorrentManager<B>>>,
    content_base_dir: Arc<Path>,
    shutdown: Arc<Mutex<bool>>,
) {
    log::info!("[REGEN] Torrent regeneration worker started");

    loop {
        // Check for shutdown
        if *shutdown.lock().unwrap() {
            break;
        }

        thread::sleep(Duration::from_secs(CHECK_INTERVAL_SECS));

        // Check if we should regenerate
        let collections_to_regen = {
            let mut pending = pending_regen.lock().unwrap();

            if pending.should_regenerate() {
                log::info!(
                    "[REGEN] Debounce period elapsed, regenerating {} collection(s)",
                    pending.pending_count()
                );
                pending.drain_pending()
            } else if pending.has_pending_collections() {
                if let Some(remaining) = pending.time_until_regen() {
                    log::debug!(
                        "[REGEN] {} collection(s) pending, {}s until regeneration",
                        pending.pending_count(),
                        remaining
                    );
                }
                vec![]
            } else {
                vec![]
            }
        };

        // Process regenerations
        for collection_id in collections_to_regen {
            regenerate_torrent(
                &collection_id,
                &storage,
                &torrent_manager,
                &content_base_dir,
            );
        }
    }

    log::info!("[REGEN] Torrent regeneration worker stopped");
}

/// Regenerate torrent for a single collection.
fn regenerate_torrent<B: BitTorrentBackend>(
    collection_id: &str,
    storage: &FileSystemStorage,
    torrent_manager: &Arc<Mutex<DCPPTorrentManager<B>>>,
    content_base_dir: &Path,
) {
    log::info!("[REGEN] Regenerating torrent for {}", collection_id);

    // Get manifest to determine content
    let manifest = match storage.get_manifest(collection_id) {
        Ok(Some(m)) => m,
        Ok(None) => {
            log::warn!("[REGEN] No manifest found for {}", collection_id);
            return;
        }
        Err(e) => {
            log::error!(
                "[REGEN] Failed to get manifest for {}: {}",
                collection_id,
                e
            );
            return;
        }
    };

    // Determine content directory
    // Sanitize collection_id for filesystem
    let safe_id = collection_id.replace([':', '/'], "_");
    let content_dir = content_base_dir.join(&safe_id).join("items");

    if !content_dir.exists() {
        log::warn!(
            "[REGEN] Content directory not found for {}: {:?}",
            collection_id,
            content_dir
        );
        return;
    }

    // Calculate piece length based on total size
    let piece_length = crate::bittorrent::recommended_piece_length(manifest.total_size_bytes);

    // Create new torrent
    let metadata = {
        let manager = torrent_manager.lock().unwrap();
        match manager.create_torrent(&content_dir, piece_length, collection_id) {
            Ok(m) => m,
            Err(e) => {
                log::error!(
                    "[REGEN] Failed to create torrent for {}: {}",
                    collection_id,
                    e
                );
                return;
            }
        }
    };

    log::info!(
        "[REGEN] Created torrent for {}: infohash={}",
        collection_id,
        hex::encode(metadata.info_hash)
    );

    // Update manifest with new torrent info
    let mut updated_manifest = manifest;
    updated_manifest.torrent = TorrentInfo::new(
        hex::encode(metadata.info_hash),
        &metadata.magnet_uri,
        piece_length as u32,
    );
    updated_manifest.increment_version();

    if let Err(e) = storage.store_manifest(collection_id, &updated_manifest) {
        log::error!(
            "[REGEN] Failed to update manifest for {}: {}",
            collection_id,
            e
        );
        return;
    }

    log::info!(
        "[REGEN] Successfully regenerated torrent for {} (version {})",
        collection_id,
        updated_manifest.version
    );
}

/// Force immediate regeneration for a collection (bypasses debounce).
pub fn force_regenerate<B: BitTorrentBackend>(
    collection_id: &str,
    storage: &FileSystemStorage,
    torrent_manager: &Arc<Mutex<DCPPTorrentManager<B>>>,
    content_base_dir: &Path,
) -> Result<TorrentMetadata, String> {
    log::info!("[REGEN] Force regenerating torrent for {}", collection_id);

    let manifest = storage
        .get_manifest(collection_id)
        .map_err(|e| format!("Failed to get manifest: {}", e))?
        .ok_or_else(|| format!("Manifest not found for {}", collection_id))?;

    let safe_id = collection_id.replace([':', '/'], "_");
    let content_dir = content_base_dir.join(&safe_id).join("items");

    if !content_dir.exists() {
        return Err(format!("Content directory not found: {:?}", content_dir));
    }

    let piece_length = crate::bittorrent::recommended_piece_length(manifest.total_size_bytes);

    let metadata = {
        let manager = torrent_manager.lock().unwrap();
        manager
            .create_torrent(&content_dir, piece_length, collection_id)
            .map_err(|e| format!("Failed to create torrent: {}", e))?
    };

    // Update manifest
    let mut updated_manifest = manifest;
    updated_manifest.torrent = TorrentInfo::new(
        hex::encode(metadata.info_hash),
        &metadata.magnet_uri,
        piece_length as u32,
    );
    updated_manifest.increment_version();

    storage
        .store_manifest(collection_id, &updated_manifest)
        .map_err(|e| format!("Failed to update manifest: {}", e))?;

    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pending_regen_state_new() {
        let state = PendingRegenState::new();
        assert!(state.collections.is_empty());
        assert!(state.last_ingest_at.is_none());
        assert_eq!(state.debounce_secs, DEFAULT_DEBOUNCE_SECS);
    }

    #[test]
    fn test_mark_collection_for_regen() {
        let mut state = PendingRegenState::new();

        state.mark_collection_for_regen("collection:1");

        assert!(state.collections.contains("collection:1"));
        assert!(state.last_ingest_at.is_some());
        assert_eq!(state.pending_count(), 1);
    }

    #[test]
    fn test_multiple_collections() {
        let mut state = PendingRegenState::new();

        state.mark_collection_for_regen("collection:1");
        state.mark_collection_for_regen("collection:2");
        state.mark_collection_for_regen("collection:1"); // Duplicate

        assert_eq!(state.pending_count(), 2);
    }

    #[test]
    fn test_should_regenerate_no_pending() {
        let state = PendingRegenState::new();
        assert!(!state.should_regenerate());
    }

    #[test]
    fn test_should_regenerate_before_debounce() {
        let mut state = PendingRegenState::with_debounce(60); // 60 second debounce

        state.mark_collection_for_regen("collection:1");

        // Should not regenerate immediately
        assert!(!state.should_regenerate());
    }

    #[test]
    fn test_should_regenerate_after_debounce() {
        let mut state = PendingRegenState::with_debounce(0); // 0 second debounce

        state.mark_collection_for_regen("collection:1");

        // Should regenerate immediately with 0 debounce
        assert!(state.should_regenerate());
    }

    #[test]
    fn test_drain_pending() {
        let mut state = PendingRegenState::new();

        state.mark_collection_for_regen("collection:1");
        state.mark_collection_for_regen("collection:2");

        let drained = state.drain_pending();

        assert_eq!(drained.len(), 2);
        assert!(state.collections.is_empty());
        assert!(state.last_ingest_at.is_none());
    }

    #[test]
    fn test_time_until_regen() {
        let mut state = PendingRegenState::with_debounce(60);

        // No pending collections
        assert!(state.time_until_regen().is_none());

        // Add a collection
        state.mark_collection_for_regen("collection:1");

        // Should have time remaining
        let remaining = state.time_until_regen().unwrap();
        assert!(remaining <= 60);
        assert!(remaining > 0);
    }

    #[test]
    fn test_has_pending_collections() {
        let mut state = PendingRegenState::new();

        assert!(!state.has_pending_collections());

        state.mark_collection_for_regen("collection:1");

        assert!(state.has_pending_collections());
    }

    #[test]
    fn test_debounce_resets_on_new_ingest() {
        let mut state = PendingRegenState::with_debounce(60);

        state.mark_collection_for_regen("collection:1");
        let first_time = state.last_ingest_at.unwrap();

        // Simulate some time passing
        std::thread::sleep(Duration::from_millis(10));

        // Add another collection - should reset the timer
        state.mark_collection_for_regen("collection:2");
        let second_time = state.last_ingest_at.unwrap();

        assert!(second_time > first_time);
    }
}
