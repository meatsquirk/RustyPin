//! DCPP BitTorrent Integration
//!
//! Implements the data plane for DCPP using BitTorrent v2 (BEP 52).
//! This module provides interfaces for:
//! - Torrent creation from manifests
//! - Seeding content
//! - Downloading content
//! - Piece verification

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(not(debug_assertions))]
use log::warn;

use crate::error::Result;
use crate::manifest::Manifest;

/// Minimum piece size per BEP 52 (16 KiB).
pub const MIN_PIECE_SIZE: u64 = 16 * 1024;
/// Maximum piece size per BEP 52 (16 MiB).
pub const MAX_PIECE_SIZE: u64 = 16 * 1024 * 1024;

/// Status of a torrent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorrentStatus {
    /// Torrent metadata being fetched
    Metadata,
    /// Downloading pieces
    Downloading,
    /// Seeding (all pieces available)
    Seeding,
    /// Paused
    Paused,
    /// Error state
    Error,
}

/// Statistics for a torrent.
#[derive(Debug, Clone, Default)]
pub struct TorrentStats {
    /// Total size in bytes
    pub total_size: u64,
    /// Downloaded bytes
    pub downloaded: u64,
    /// Uploaded bytes
    pub uploaded: u64,
    /// Number of pieces
    pub total_pieces: u64,
    /// Pieces we have
    pub have_pieces: u64,
    /// Connected peers
    pub connected_peers: usize,
    /// Download rate (bytes/sec)
    pub download_rate: u64,
    /// Upload rate (bytes/sec)
    pub upload_rate: u64,
}

impl TorrentStats {
    /// Calculate completion percentage.
    pub fn completion(&self) -> f64 {
        if self.total_pieces == 0 {
            return 0.0;
        }
        self.have_pieces as f64 / self.total_pieces as f64
    }
}

/// A piece of a torrent.
#[derive(Debug, Clone)]
pub struct Piece {
    /// Piece index
    pub index: u64,
    /// Piece size
    pub size: u64,
    /// SHA-256 hash (for v2)
    pub hash: [u8; 32],
    /// Whether we have this piece
    pub have: bool,
}

/// Torrent metadata (hybrid v1+v2 format for BEP 52 compatibility).
#[derive(Debug, Clone)]
pub struct TorrentMetadata {
    /// Info hash (v2 - 32 bytes SHA-256)
    pub info_hash: [u8; 32],
    /// Info hash (v1 - 20 bytes SHA-1)
    pub info_hash_v1: Option<[u8; 20]>,
    /// Piece length
    pub piece_length: u64,
    /// Files in the torrent
    pub files: Vec<TorrentFile>,
    /// Total size
    pub total_size: u64,
    /// Magnet URI
    pub magnet_uri: String,
    /// Concatenated SHA-1 piece hashes for v1 (20 bytes each)
    pub piece_hashes_v1: Vec<[u8; 20]>,
    /// Whether v1 piece hashes are fully computed (not placeholders).
    ///
    /// When `false`, `piece_hashes_v1` contains placeholder zeros and v1
    /// piece verification will return an error. Set to `true` after
    /// `compute_piece_hashes()` successfully populates the hashes.
    pub v1_hashes_complete: bool,
}

/// A file in a torrent.
#[derive(Debug, Clone)]
pub struct TorrentFile {
    /// File path (relative)
    pub path: PathBuf,
    /// File size
    pub size: u64,
    /// Piece hashes for this file (v2)
    pub piece_hashes: Vec<[u8; 32]>,
}

/// BitTorrent backend trait.
pub trait BitTorrentBackend: Send + Sync {
    /// Create a torrent from a directory of files.
    fn create_torrent(
        &self,
        source_dir: &Path,
        piece_length: u64,
        name: &str,
    ) -> Result<TorrentMetadata>;

    /// Add a torrent by magnet URI.
    fn add_magnet(&mut self, magnet_uri: &str, download_dir: &Path) -> Result<[u8; 32]>;

    /// Add a torrent from metadata.
    fn add_torrent(&mut self, metadata: TorrentMetadata, download_dir: &Path) -> Result<[u8; 32]>;

    /// Remove a torrent.
    fn remove_torrent(&mut self, info_hash: &[u8; 32]) -> Result<bool>;

    /// Get torrent status.
    fn get_status(&self, info_hash: &[u8; 32]) -> Option<TorrentStatus>;

    /// Get torrent stats.
    fn get_stats(&self, info_hash: &[u8; 32]) -> Option<TorrentStats>;

    /// Pause a torrent.
    fn pause(&mut self, info_hash: &[u8; 32]) -> Result<()>;

    /// Resume a torrent.
    fn resume(&mut self, info_hash: &[u8; 32]) -> Result<()>;

    /// Get piece data.
    fn get_piece(&self, info_hash: &[u8; 32], piece_index: u64) -> Result<Option<Vec<u8>>>;

    /// Verify a piece.
    fn verify_piece(&self, info_hash: &[u8; 32], piece_index: u64, data: &[u8]) -> Result<bool>;

    /// Compute and cache piece hashes if needed.
    fn compute_piece_hashes(&self, info_hash: &[u8; 32]) -> Result<bool>;

    /// Refresh torrent metadata from the backend if available.
    fn refresh_metadata(&self, info_hash: &[u8; 32]) -> Result<bool>;
}

/// DCPP-specific BitTorrent manager.
///
/// Integrates BitTorrent with DCPP collections.
pub struct DCPPTorrentManager<B: BitTorrentBackend> {
    backend: B,
    /// Map collection ID to info hash
    collection_torrents: HashMap<String, [u8; 32]>,
    /// Download directory
    download_dir: PathBuf,
}

impl<B: BitTorrentBackend> DCPPTorrentManager<B> {
    /// Create a new torrent manager.
    pub fn new(backend: B, download_dir: PathBuf) -> Self {
        Self {
            backend,
            collection_torrents: HashMap::new(),
            download_dir,
        }
    }

    /// Add a collection's torrent from its manifest.
    pub fn add_collection(&mut self, manifest: &Manifest) -> Result<[u8; 32]> {
        let collection_dir = self.download_dir.join(&manifest.collection_id);
        std::fs::create_dir_all(&collection_dir)?;

        let info_hash = self
            .backend
            .add_magnet(&manifest.torrent.magnet, &collection_dir)?;
        self.collection_torrents
            .insert(manifest.collection_id.clone(), info_hash);

        Ok(info_hash)
    }

    /// Get status for a collection.
    pub fn get_collection_status(&self, collection_id: &str) -> Option<TorrentStatus> {
        self.collection_torrents
            .get(collection_id)
            .and_then(|hash| self.backend.get_status(hash))
    }

    /// Get stats for a collection.
    pub fn get_collection_stats(&self, collection_id: &str) -> Option<TorrentStats> {
        self.collection_torrents
            .get(collection_id)
            .and_then(|hash| self.backend.get_stats(hash))
    }

    /// Get coverage for a collection.
    pub fn get_collection_coverage(&self, collection_id: &str) -> f64 {
        self.get_collection_stats(collection_id)
            .map(|stats| stats.completion())
            .unwrap_or(0.0)
    }

    /// Verify piece data for health probe.
    pub fn verify_piece_for_probe(
        &self,
        collection_id: &str,
        piece_index: u64,
        data: &[u8],
    ) -> Result<bool> {
        if let Some(info_hash) = self.collection_torrents.get(collection_id) {
            self.backend.verify_piece(info_hash, piece_index, data)
        } else {
            Ok(false)
        }
    }

    /// Get piece data for health probe response.
    pub fn get_piece_for_probe(
        &self,
        collection_id: &str,
        piece_index: u64,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(info_hash) = self.collection_torrents.get(collection_id) {
            self.backend.get_piece(info_hash, piece_index)
        } else {
            Ok(None)
        }
    }

    /// Compute and cache piece hashes for a collection if available.
    pub fn compute_piece_hashes(&self, collection_id: &str) -> Result<bool> {
        if let Some(info_hash) = self.collection_torrents.get(collection_id) {
            self.backend.compute_piece_hashes(info_hash)
        } else {
            Ok(false)
        }
    }

    /// Refresh torrent metadata for a collection if available.
    pub fn refresh_metadata(&self, collection_id: &str) -> Result<bool> {
        if let Some(info_hash) = self.collection_torrents.get(collection_id) {
            self.backend.refresh_metadata(info_hash)
        } else {
            Ok(false)
        }
    }

    /// Create a torrent from a directory (Phase 2.3)
    ///
    /// This is used when becoming the initial guardian for a collection.
    pub fn create_torrent(
        &self,
        source_dir: &Path,
        piece_length: u64,
        name: &str,
    ) -> Result<TorrentMetadata> {
        self.backend.create_torrent(source_dir, piece_length, name)
    }

    /// Add a torrent for seeding (Phase 2.3)
    ///
    /// This is used when becoming the initial guardian after creating a torrent.
    pub fn add_torrent_for_seeding(
        &mut self,
        collection_id: &str,
        metadata: TorrentMetadata,
        download_dir: &Path,
    ) -> Result<[u8; 32]> {
        let info_hash = self.backend.add_torrent(metadata, download_dir)?;
        self.collection_torrents
            .insert(collection_id.to_string(), info_hash);
        Ok(info_hash)
    }

    /// Get the info hash (v2, 32 bytes) for a collection.
    ///
    /// Returns None if the collection is not being tracked.
    pub fn get_collection_info_hash(&self, collection_id: &str) -> Option<[u8; 32]> {
        self.collection_torrents.get(collection_id).copied()
    }

    /// Remove a collection's torrent and stop tracking it.
    pub fn remove_collection(&mut self, collection_id: &str) -> Result<bool> {
        if let Some(info_hash) = self.collection_torrents.remove(collection_id) {
            return self.backend.remove_torrent(&info_hash);
        }
        Ok(false)
    }

    /// Get the download directory for a collection.
    pub fn collection_download_dir(&self, collection_id: &str) -> PathBuf {
        self.download_dir.join(collection_id)
    }
}

/// Mock BitTorrent backend for testing.
///
/// **TEST-ONLY**: This backend is for unit tests and development only.
/// It does NOT provide:
/// - Real BitTorrent protocol support
/// - Peer networking
/// - Piece persistence (in-memory only)
/// - BEP 52 compliant info hashes (RFC 3.2 violation)
///
/// For production use, enable `--features bittorrent` to use `RealBitTorrentBackend`.
/// A warning is logged when this backend is instantiated in release builds.
#[derive(Default)]
pub struct MockBitTorrentBackend {
    torrents: HashMap<[u8; 32], MockTorrent>,
}

struct MockTorrent {
    status: TorrentStatus,
    stats: TorrentStats,
    pieces: HashMap<u64, Vec<u8>>,
}

impl MockBitTorrentBackend {
    /// Create a new mock backend.
    ///
    /// In release builds (not running tests), logs a warning about RFC noncompliance.
    pub fn new() -> Self {
        // Warn in release builds when not running tests
        #[cfg(not(debug_assertions))]
        {
            if !cfg!(test) {
                warn!(
                    "MockBitTorrentBackend instantiated in release build. \
                    This backend does NOT comply with RFC 3.2 (BEP 52 info hashes). \
                    For production, use --features bittorrent to enable RealBitTorrentBackend."
                );
            }
        }
        Self::default()
    }

    /// Add mock piece data (for testing).
    pub fn add_mock_piece(&mut self, info_hash: &[u8; 32], piece_index: u64, data: Vec<u8>) {
        if let Some(torrent) = self.torrents.get_mut(info_hash) {
            torrent.pieces.insert(piece_index, data);
            torrent.stats.have_pieces += 1;
        }
    }
}

impl BitTorrentBackend for MockBitTorrentBackend {
    fn create_torrent(
        &self,
        _source_dir: &Path,
        piece_length: u64,
        name: &str,
    ) -> Result<TorrentMetadata> {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(name.as_bytes());
        let hash = hasher.finalize();

        let mut info_hash = [0u8; 32];
        info_hash.copy_from_slice(&hash);

        Ok(TorrentMetadata {
            info_hash,
            info_hash_v1: None,
            piece_length,
            files: vec![],
            total_size: 0,
            magnet_uri: format!("magnet:?xt=urn:btmh:1220{}", hex::encode(info_hash)),
            piece_hashes_v1: vec![],
            v1_hashes_complete: false, // Mock backend never computes real hashes
        })
    }

    fn add_magnet(&mut self, magnet_uri: &str, _download_dir: &Path) -> Result<[u8; 32]> {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(magnet_uri.as_bytes());
        let hash = hasher.finalize();

        let mut info_hash = [0u8; 32];
        info_hash.copy_from_slice(&hash);

        self.torrents.insert(
            info_hash,
            MockTorrent {
                status: TorrentStatus::Metadata,
                stats: TorrentStats::default(),
                pieces: HashMap::new(),
            },
        );

        Ok(info_hash)
    }

    fn add_torrent(&mut self, metadata: TorrentMetadata, _download_dir: &Path) -> Result<[u8; 32]> {
        let info_hash = metadata.info_hash;
        self.torrents.insert(
            info_hash,
            MockTorrent {
                status: TorrentStatus::Downloading,
                stats: TorrentStats::default(),
                pieces: HashMap::new(),
            },
        );
        Ok(info_hash)
    }

    fn remove_torrent(&mut self, info_hash: &[u8; 32]) -> Result<bool> {
        Ok(self.torrents.remove(info_hash).is_some())
    }

    fn get_status(&self, info_hash: &[u8; 32]) -> Option<TorrentStatus> {
        self.torrents.get(info_hash).map(|t| t.status)
    }

    fn get_stats(&self, info_hash: &[u8; 32]) -> Option<TorrentStats> {
        self.torrents.get(info_hash).map(|t| t.stats.clone())
    }

    fn pause(&mut self, info_hash: &[u8; 32]) -> Result<()> {
        if let Some(torrent) = self.torrents.get_mut(info_hash) {
            torrent.status = TorrentStatus::Paused;
        }
        Ok(())
    }

    fn resume(&mut self, info_hash: &[u8; 32]) -> Result<()> {
        if let Some(torrent) = self.torrents.get_mut(info_hash) {
            if torrent.status == TorrentStatus::Paused {
                torrent.status = TorrentStatus::Downloading;
            }
        }
        Ok(())
    }

    fn get_piece(&self, info_hash: &[u8; 32], piece_index: u64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .torrents
            .get(info_hash)
            .and_then(|t| t.pieces.get(&piece_index).cloned()))
    }

    fn verify_piece(&self, info_hash: &[u8; 32], piece_index: u64, data: &[u8]) -> Result<bool> {
        use sha2::{Digest, Sha256};

        // Simplified verification - in real impl would check against piece hashes
        if let Some(torrent) = self.torrents.get(info_hash) {
            if let Some(stored) = torrent.pieces.get(&piece_index) {
                let stored_hash = Sha256::digest(stored);
                let data_hash = Sha256::digest(data);
                return Ok(stored_hash == data_hash);
            }
        }
        Ok(false)
    }

    fn compute_piece_hashes(&self, _info_hash: &[u8; 32]) -> Result<bool> {
        Ok(false)
    }

    fn refresh_metadata(&self, _info_hash: &[u8; 32]) -> Result<bool> {
        Ok(false)
    }
}

/// Calculate optimal piece length for a collection.
///
/// Targets ~1000-2000 pieces for optimal swarm behavior.
pub fn recommended_piece_length(total_size: u64) -> u64 {
    // Target ~1000-2000 pieces
    let target_pieces = 1500u64;
    let raw = total_size / target_pieces;

    // Round to power of 2 within bounds
    let mut piece_length = MIN_PIECE_SIZE;
    while piece_length < raw && piece_length < MAX_PIECE_SIZE {
        piece_length *= 2;
    }

    piece_length.clamp(MIN_PIECE_SIZE, MAX_PIECE_SIZE)
}

// =============================================================================
// Phase 5C: Retry Logic and Error Recovery
// =============================================================================

// Re-export RetryConfig from types module for consistency with spec (Section 13.2.6)
pub use crate::types::RetryConfig;

/// Result of a retry operation.
#[derive(Debug)]
pub struct RetryResult<T, E> {
    /// The final result (success or last error).
    pub result: std::result::Result<T, E>,
    /// Number of attempts made (1 = succeeded first try).
    pub attempts: u32,
    /// Total time spent (including delays).
    pub total_duration: Duration,
}

impl<T, E> RetryResult<T, E> {
    /// Check if the operation succeeded.
    pub fn is_success(&self) -> bool {
        self.result.is_ok()
    }

    /// Unwrap the result, panicking if it's an error.
    pub fn unwrap(self) -> T
    where
        E: std::fmt::Debug,
    {
        self.result.unwrap()
    }
}

/// Execute an operation with retry logic (blocking).
///
/// # Arguments
///
/// * `operation` - The operation to retry. Should return `Ok(T)` on success or `Err(E)` on failure.
/// * `config` - Retry configuration.
///
/// # Returns
///
/// A `RetryResult` containing the final result and retry statistics.
///
/// # Example
///
/// ```ignore
/// use dcpp_wire_protocol::bittorrent::{retry_sync, RetryConfig};
///
/// let result = retry_sync(
///     || {
///         // Attempt to connect to peer
///         connect_to_peer(addr)
///     },
///     &RetryConfig::default(),
/// );
///
/// if result.is_success() {
///     println!("Connected after {} attempts", result.attempts);
/// }
/// ```
pub fn retry_sync<F, T, E>(mut operation: F, config: &RetryConfig) -> RetryResult<T, E>
where
    F: FnMut() -> std::result::Result<T, E>,
    E: std::fmt::Display,
{
    let start = std::time::Instant::now();
    let mut attempts = 0u32;

    loop {
        attempts += 1;

        match operation() {
            Ok(result) => {
                return RetryResult {
                    result: Ok(result),
                    attempts,
                    total_duration: start.elapsed(),
                };
            }
            Err(e) => {
                if attempts >= config.max_attempts {
                    // Exceeded max attempts, return last error
                    return RetryResult {
                        result: Err(e),
                        attempts,
                        total_duration: start.elapsed(),
                    };
                }

                // Log retry attempt
                let delay = config.delay_duration(attempts - 1);
                log::warn!(
                    "Operation failed (attempt {}/{}), retrying in {:?}: {}",
                    attempts,
                    config.max_attempts,
                    delay,
                    e
                );

                // Sleep before retry
                std::thread::sleep(delay);
            }
        }
    }
}

/// Execute an async operation with retry logic.
///
/// # Arguments
///
/// * `operation` - The async operation to retry.
/// * `config` - Retry configuration.
///
/// # Returns
///
/// A `RetryResult` containing the final result and retry statistics.
#[cfg(feature = "bittorrent")]
pub async fn retry_async<F, Fut, T, E>(mut operation: F, config: &RetryConfig) -> RetryResult<T, E>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, E>>,
    E: std::fmt::Display,
{
    let start = std::time::Instant::now();
    let mut attempts = 0u32;

    loop {
        attempts += 1;

        match operation().await {
            Ok(result) => {
                return RetryResult {
                    result: Ok(result),
                    attempts,
                    total_duration: start.elapsed(),
                };
            }
            Err(e) => {
                if attempts >= config.max_attempts {
                    return RetryResult {
                        result: Err(e),
                        attempts,
                        total_duration: start.elapsed(),
                    };
                }

                let delay = config.delay_duration(attempts - 1);
                log::warn!(
                    "Async operation failed (attempt {}/{}), retrying in {:?}: {}",
                    attempts,
                    config.max_attempts,
                    delay,
                    e
                );

                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// Check if an error is retryable.
///
/// Network errors and timeouts are typically retryable.
/// Validation errors and auth failures are not.
pub fn is_retryable_error(error: &str) -> bool {
    let retryable_patterns = [
        "connection refused",
        "connection reset",
        "timed out",
        "timeout",
        "temporarily unavailable",
        "try again",
        "network unreachable",
        "no route to host",
        "broken pipe",
        "connection closed",
        "eof",
        "would block",
    ];

    let error_lower = error.to_lowercase();
    retryable_patterns
        .iter()
        .any(|pattern| error_lower.contains(pattern))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_recommended_piece_length() {
        // Small file -> min piece size
        assert_eq!(recommended_piece_length(1_000_000), MIN_PIECE_SIZE);

        // 1GB -> ~1MB pieces
        let piece_len = recommended_piece_length(1_000_000_000);
        assert!(piece_len >= 512 * 1024); // At least 512KB
        assert!(piece_len <= 2 * 1024 * 1024); // At most 2MB

        // 100GB -> larger pieces
        let piece_len = recommended_piece_length(100_000_000_000);
        assert!(piece_len >= 4 * 1024 * 1024); // At least 4MB
    }

    #[test]
    fn test_mock_backend() {
        let mut backend = MockBitTorrentBackend::new();

        // Add torrent
        let info_hash = backend
            .add_magnet("magnet:?xt=test", Path::new("/tmp"))
            .unwrap();

        // Check status
        assert_eq!(
            backend.get_status(&info_hash),
            Some(TorrentStatus::Metadata)
        );

        // Add piece
        backend.add_mock_piece(&info_hash, 0, b"test data".to_vec());

        // Get piece
        let piece = backend.get_piece(&info_hash, 0).unwrap();
        assert_eq!(piece, Some(b"test data".to_vec()));

        // Verify piece
        assert!(backend.verify_piece(&info_hash, 0, b"test data").unwrap());
        assert!(!backend.verify_piece(&info_hash, 0, b"wrong data").unwrap());

        // Pause/resume
        backend.pause(&info_hash).unwrap();
        assert_eq!(backend.get_status(&info_hash), Some(TorrentStatus::Paused));

        backend.resume(&info_hash).unwrap();
        assert_eq!(
            backend.get_status(&info_hash),
            Some(TorrentStatus::Downloading)
        );

        // Remove
        assert!(backend.remove_torrent(&info_hash).unwrap());
        assert_eq!(backend.get_status(&info_hash), None);
    }

    #[test]
    fn test_torrent_stats_completion() {
        let stats = TorrentStats {
            total_pieces: 100,
            have_pieces: 50,
            ..Default::default()
        };

        assert!((stats.completion() - 0.5).abs() < 0.001);
    }

    #[test]
    fn test_dcpp_torrent_manager() {
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let download_dir = temp_dir.path().join("downloads");
        std::fs::create_dir_all(&download_dir).unwrap();

        let backend = MockBitTorrentBackend::new();
        let mut manager = DCPPTorrentManager::new(backend, download_dir.clone());

        // Test create_torrent
        let source_dir = temp_dir.path().join("source");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::write(source_dir.join("test.txt"), b"hello world").unwrap();

        let metadata = manager
            .create_torrent(&source_dir, MIN_PIECE_SIZE, "test-collection")
            .unwrap();
        // Note: MockBitTorrentBackend creates empty files list - actual file scanning
        // is done by RealBitTorrentBackend. Here we just verify the metadata is created.
        assert_eq!(metadata.piece_length, MIN_PIECE_SIZE);
        assert!(!metadata.magnet_uri.is_empty());

        // Test add_torrent_for_seeding
        let info_hash = manager
            .add_torrent_for_seeding("test-collection", metadata.clone(), &source_dir)
            .unwrap();
        assert_eq!(info_hash, metadata.info_hash);

        // Verify collection tracking
        assert!(manager.get_collection_status("test-collection").is_some());
        assert!(manager.get_collection_stats("test-collection").is_some());
    }

    #[test]
    fn test_dcpp_torrent_manager_coverage() {
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let download_dir = temp_dir.path().join("downloads");
        std::fs::create_dir_all(&download_dir).unwrap();

        let backend = MockBitTorrentBackend::new();
        let manager = DCPPTorrentManager::new(backend, download_dir);

        // No collection yet - coverage should be 0
        assert_eq!(manager.get_collection_coverage("nonexistent"), 0.0);
    }

    // =========================================================================
    // Phase 5C: Retry Logic Tests
    // =========================================================================

    #[test]
    fn test_retry_config_default() {
        let config = RetryConfig::default();
        // Default from types.rs: Section 13.2.6 spec-compliant values
        assert_eq!(config.max_attempts, 5);
        assert_eq!(config.initial_delay_ms, 100);
        assert_eq!(config.max_delay_ms, 30_000);
        assert_eq!(config.multiplier, 2.0);
        assert!(config.add_jitter);
    }

    #[test]
    fn test_retry_config_quick() {
        let config = RetryConfig::quick();
        assert_eq!(config.max_attempts, 3);
        assert_eq!(config.initial_delay_ms, 100);
        assert_eq!(config.max_delay_ms, 1000);
    }

    #[test]
    fn test_retry_config_persistent() {
        let config = RetryConfig::persistent();
        assert_eq!(config.max_attempts, 10);
        assert_eq!(config.initial_delay_ms, 5000);
        assert_eq!(config.max_delay_ms, 300_000);
    }

    #[test]
    fn test_retry_config_delay_calculation() {
        let config = RetryConfig {
            max_attempts: 5,
            initial_delay_ms: 1000,
            max_delay_ms: 10000,
            multiplier: 2.0,
            add_jitter: false, // Disable jitter for predictable testing
        };

        // First attempt: 1000ms
        let delay0 = config.delay_duration(0);
        assert_eq!(delay0.as_millis(), 1000);

        // Second attempt: 2000ms
        let delay1 = config.delay_duration(1);
        assert_eq!(delay1.as_millis(), 2000);

        // Third attempt: 4000ms
        let delay2 = config.delay_duration(2);
        assert_eq!(delay2.as_millis(), 4000);

        // Fourth attempt: 8000ms
        let delay3 = config.delay_duration(3);
        assert_eq!(delay3.as_millis(), 8000);

        // Fifth attempt: capped at 10000ms
        let delay4 = config.delay_duration(4);
        assert_eq!(delay4.as_millis(), 10000);
    }

    #[test]
    fn test_retry_sync_immediate_success() {
        let config = RetryConfig::quick();
        let mut call_count = 0;

        let result = retry_sync(
            || {
                call_count += 1;
                Ok::<_, &str>(42)
            },
            &config,
        );

        assert!(result.is_success());
        assert_eq!(result.attempts, 1);
        assert_eq!(result.unwrap(), 42);
        assert_eq!(call_count, 1);
    }

    #[test]
    fn test_retry_sync_eventual_success() {
        let config = RetryConfig {
            max_attempts: 4,     // Allow up to 4 attempts (succeed on 3rd)
            initial_delay_ms: 1, // Very short for testing
            max_delay_ms: 10,
            multiplier: 2.0,
            add_jitter: false,
        };
        let mut call_count = 0;

        let result = retry_sync(
            || {
                call_count += 1;
                if call_count < 3 {
                    Err("temporary failure")
                } else {
                    Ok(42)
                }
            },
            &config,
        );

        assert!(result.is_success());
        assert_eq!(result.attempts, 3);
        assert_eq!(result.unwrap(), 42);
    }

    #[test]
    fn test_retry_sync_all_failures() {
        let config = RetryConfig {
            max_attempts: 3, // Total of 3 attempts
            initial_delay_ms: 1,
            max_delay_ms: 10,
            multiplier: 2.0,
            add_jitter: false,
        };
        let mut call_count = 0;

        let result: RetryResult<i32, &str> = retry_sync(
            || {
                call_count += 1;
                Err("persistent failure")
            },
            &config,
        );

        assert!(!result.is_success());
        assert_eq!(result.attempts, 3); // All 3 attempts
        assert_eq!(call_count, 3);
    }

    #[test]
    fn test_is_retryable_error() {
        // Retryable errors
        assert!(is_retryable_error("Connection refused"));
        assert!(is_retryable_error("connection reset by peer"));
        assert!(is_retryable_error("Operation timed out"));
        assert!(is_retryable_error("network unreachable"));
        assert!(is_retryable_error("BROKEN PIPE"));
        assert!(is_retryable_error("Resource temporarily unavailable"));

        // Non-retryable errors
        assert!(!is_retryable_error("Permission denied"));
        assert!(!is_retryable_error("Invalid argument"));
        assert!(!is_retryable_error("File not found"));
        assert!(!is_retryable_error("Authentication failed"));
    }
}
