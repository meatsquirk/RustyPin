//! DCPP Storage Backend
//!
//! Implements content storage for DCPP nodes (RFC Section 4 - Data Plane).
//! Provides a file-system based storage backend with CID verification and shard management.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::cid_verify::{compute_cid, validate_cid_for_path, verify_cid, Multicodec};
#[cfg(feature = "encryption")]
use crate::encryption::AesGcmEncryptor;
use crate::error::Result;
use crate::types::unix_timestamp_secs;

/// Statistics for storage usage.
#[derive(Debug, Clone, Default)]
pub struct StorageStats {
    /// Total number of items stored
    pub total_items: u64,
    /// Total size in bytes
    pub total_size_bytes: u64,
    /// Number of collections
    pub collections: u64,
    /// Items per shard
    pub shards: HashMap<u32, u64>,
}

/// Storage backend trait
pub trait StorageBackend: Send + Sync {
    /// Store content
    fn store(&self, collection_id: &str, cid: &str, data: &[u8]) -> Result<bool>;

    /// Retrieve content
    fn retrieve(&self, collection_id: &str, cid: &str) -> Result<Option<Vec<u8>>>;

    /// Check if content exists
    fn exists(&self, collection_id: &str, cid: &str) -> bool;

    /// Delete content
    fn delete(&self, collection_id: &str, cid: &str) -> Result<bool>;

    /// List all CIDs in a collection
    fn list_items(&self, collection_id: &str) -> Result<Vec<String>>;

    /// Get storage statistics
    fn get_stats(&self) -> StorageStats;

    /// Retrieve a range of content (for health probes)
    fn retrieve_range(
        &self,
        collection_id: &str,
        cid: &str,
        offset: u64,
        length: u32,
    ) -> Result<Option<Vec<u8>>>;

    /// Verify that stored content matches its CID.
    ///
    /// # Arguments
    ///
    /// * `cid` - The CID to verify against
    /// * `data` - The content to verify
    ///
    /// # Returns
    ///
    /// `Ok(true)` if the content matches the CID, `Ok(false)` otherwise.
    fn verify_content(&self, cid: &str, data: &[u8]) -> Result<bool> {
        verify_cid(cid, data)
    }

    /// Store content with CID verification.
    ///
    /// Computes the CID from the data and optionally verifies it matches the provided CID.
    /// If an expected CID is provided, the codec is derived from that CID.
    /// Otherwise, defaults to Raw codec.
    ///
    /// # Arguments
    ///
    /// * `collection_id` - The collection to store in
    /// * `expected_cid` - The expected CID (if None, will compute with Raw codec)
    /// * `data` - The content to store
    ///
    /// # Returns
    ///
    /// The CID string used for storage. If a CID was provided and doesn't match, returns an error.
    fn store_verified(
        &self,
        collection_id: &str,
        expected_cid: Option<&str>,
        data: &[u8],
    ) -> Result<String> {
        // If an expected CID was provided, derive codec from it and verify
        if let Some(expected) = expected_cid {
            // Extract codec from expected CID to compute matching CID
            let codec = crate::cid_verify::extract_codec(expected)?.unwrap_or(Multicodec::Raw);

            // Compute CID with the same codec as expected
            let computed_cid = compute_cid(data, codec);

            // Verify the content matches the expected CID
            if !verify_cid(expected, data)? {
                return Err(crate::error::Error::InvalidCid(format!(
                    "Content does not match expected CID: expected {}, computed {}",
                    expected, computed_cid
                )));
            }
            // Store with the expected CID (which may be in a different base encoding)
            self.store(collection_id, expected, data)?;
            return Ok(expected.to_string());
        }

        // No expected CID - compute with Raw codec (default)
        let computed_cid = compute_cid(data, Multicodec::Raw);

        // Store with the computed CID
        self.store(collection_id, &computed_cid, data)?;
        Ok(computed_cid)
    }

    /// Retrieve and verify content.
    ///
    /// Retrieves content and verifies it matches the CID.
    ///
    /// # Arguments
    ///
    /// * `collection_id` - The collection to retrieve from
    /// * `cid` - The CID of the content
    ///
    /// # Returns
    ///
    /// The verified content, or None if not found.
    /// Returns an error if the content exists but doesn't match the CID.
    fn retrieve_verified(&self, collection_id: &str, cid: &str) -> Result<Option<Vec<u8>>> {
        let data = self.retrieve(collection_id, cid)?;

        if let Some(ref content) = data {
            if !verify_cid(cid, content)? {
                return Err(crate::error::Error::InvalidCid(format!(
                    "Stored content does not match CID: {}",
                    cid
                )));
            }
        }

        Ok(data)
    }
}

/// Error type for storage-specific security violations
#[derive(Debug, Clone, PartialEq)]
pub enum StorageSecurityError {
    /// Path traversal attempt detected
    PathTraversal(String),
    /// Invalid collection ID
    InvalidCollectionId(String),
    /// Invalid CID format
    InvalidCid(String),
}

impl std::fmt::Display for StorageSecurityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PathTraversal(path) => write!(f, "Path traversal attempt detected: {}", path),
            Self::InvalidCollectionId(id) => write!(f, "Invalid collection ID: {}", id),
            Self::InvalidCid(cid) => write!(f, "Invalid CID format: {}", cid),
        }
    }
}

impl std::error::Error for StorageSecurityError {}

/// File-system based storage backend.
///
/// Directory structure:
/// ```text
/// {base_path}/
///     {collection_id}/
///         items/
///             {cid_prefix}/{cid}
///         metadata.json
///         shards/
///             {shard_id}/
///                 items.json
/// ```
pub struct FileSystemStorage {
    base_path: PathBuf,
    #[cfg(feature = "encryption")]
    encryptor: Option<AesGcmEncryptor>,
}

impl FileSystemStorage {
    /// Create a new file-system storage backend.
    pub fn new<P: AsRef<Path>>(base_path: P) -> Result<Self> {
        let base_path = base_path.as_ref().to_path_buf();
        fs::create_dir_all(&base_path)?;
        Ok(Self {
            base_path,
            #[cfg(feature = "encryption")]
            encryptor: None,
        })
    }

    /// Enable at-rest encryption for stored content.
    #[cfg(feature = "encryption")]
    pub fn with_encryptor(mut self, encryptor: AesGcmEncryptor) -> Self {
        self.encryptor = Some(encryptor);
        self
    }

    /// Get the base path.
    pub fn base_path(&self) -> &Path {
        &self.base_path
    }

    /// Validate a collection ID for safe filesystem use.
    ///
    /// Only allows ASCII alphanumeric characters, dash, underscore, and colon.
    /// Colons are converted to underscores for filesystem compatibility.
    /// Length is limited to 256 characters.
    ///
    /// # Security
    ///
    /// This function **rejects** invalid collection IDs rather than sanitizing them.
    /// This prevents:
    /// - Path traversal attacks (/, \, ..)
    /// - Identifier collisions from sanitization
    /// - Unicode homograph attacks
    ///
    /// # Errors
    ///
    /// Returns `InvalidCollectionId` if:
    /// - The ID is empty
    /// - The ID is too long (> 256 characters)
    /// - The ID contains invalid characters (non-ASCII, path separators, etc.)
    pub fn validate_collection_id(
        collection_id: &str,
    ) -> std::result::Result<String, crate::error::Error> {
        // Reject empty IDs
        if collection_id.is_empty() {
            return Err(crate::error::Error::InvalidCollectionId(
                "Collection ID cannot be empty".to_string(),
            ));
        }

        // Reject overly long IDs
        if collection_id.len() > 256 {
            return Err(crate::error::Error::InvalidCollectionId(format!(
                "Collection ID too long: {} characters (max 256)",
                collection_id.len()
            )));
        }

        // Validate all characters are in the allowed set (ASCII only)
        for c in collection_id.chars() {
            if !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != ':' {
                return Err(crate::error::Error::InvalidCollectionId(format!(
                    "Invalid character '{}' in collection ID (only ASCII alphanumeric, dash, underscore, colon allowed)",
                    c
                )));
            }
        }

        // Convert colons to underscores for filesystem compatibility
        Ok(collection_id.replace(':', "_"))
    }

    /// Validate that a path doesn't escape the base directory.
    ///
    /// # Security
    ///
    /// This function canonicalizes both the base path and the requested path,
    /// then verifies that the requested path is within the base directory.
    /// This prevents path traversal attacks using symlinks or .. sequences.
    pub fn validate_path(
        &self,
        requested_path: &Path,
    ) -> std::result::Result<PathBuf, StorageSecurityError> {
        // Canonicalize base path (resolve symlinks and ..)
        let canonical_base = self.base_path.canonicalize().map_err(|_| {
            StorageSecurityError::PathTraversal(format!(
                "Cannot canonicalize base path: {}",
                self.base_path.display()
            ))
        })?;

        // For the requested path, we need to canonicalize to handle symlinks (e.g., /var -> /private/var on macOS)
        let canonical_requested = if requested_path.exists() {
            requested_path.canonicalize().map_err(|_| {
                StorageSecurityError::PathTraversal(requested_path.display().to_string())
            })?
        } else {
            // For non-existent paths, find the nearest existing ancestor and canonicalize from there
            let mut ancestor = requested_path.to_path_buf();
            let mut suffix_components = Vec::new();

            // Walk up the path until we find an existing directory
            while !ancestor.exists() {
                if let Some(file_name) = ancestor.file_name() {
                    suffix_components.push(file_name.to_os_string());
                }
                if let Some(parent) = ancestor.parent() {
                    ancestor = parent.to_path_buf();
                } else {
                    // Reached the root without finding an existing path
                    return Err(StorageSecurityError::PathTraversal(
                        requested_path.display().to_string(),
                    ));
                }
            }

            // Canonicalize the existing ancestor
            let mut canonical = ancestor.canonicalize().map_err(|_| {
                StorageSecurityError::PathTraversal(requested_path.display().to_string())
            })?;

            // Append the non-existent suffix components in reverse order
            for component in suffix_components.into_iter().rev() {
                canonical.push(component);
            }

            canonical
        };

        // Verify the path is within the base directory
        if !canonical_requested.starts_with(&canonical_base) {
            return Err(StorageSecurityError::PathTraversal(
                requested_path.display().to_string(),
            ));
        }

        Ok(canonical_requested)
    }

    /// Get the collection path with validation.
    ///
    /// Validates the collection ID and returns the path within the base directory.
    fn collection_path_validated(&self, collection_id: &str) -> Result<PathBuf> {
        let safe_id = Self::validate_collection_id(collection_id)?;
        let path = self.base_path.join(&safe_id);

        // Validate the path doesn't escape the base directory
        self.validate_path(&path)
            .map_err(|e| crate::error::Error::PathTraversal(e.to_string()))?;

        Ok(path)
    }

    /// Get the item path with validation.
    ///
    /// Validates both collection ID and CID, then verifies the resulting path
    /// is within the base directory.
    fn item_path_validated(&self, collection_id: &str, cid: &str) -> Result<PathBuf> {
        let collection_path = self.collection_path_validated(collection_id)?;
        let validated_cid = validate_cid_for_path(cid)?;

        // Use first 2 chars of validated CID as prefix for sharding
        let prefix = if validated_cid.len() >= 2 {
            &validated_cid[..2]
        } else {
            "00"
        };
        let path = collection_path
            .join("items")
            .join(prefix)
            .join(&validated_cid);

        // Validate the final path doesn't escape (defense in depth)
        self.validate_path(&path)
            .map_err(|e| crate::error::Error::PathTraversal(e.to_string()))?;

        Ok(path)
    }

    /// Check if a collection exists.
    ///
    /// Returns false if the collection ID is invalid (security: deny by default).
    pub fn collection_exists(&self, collection_id: &str) -> bool {
        match self.collection_path_validated(collection_id) {
            Ok(path) => path.exists(),
            Err(_) => false,
        }
    }

    /// Create a new collection directory structure.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The collection ID is invalid
    /// - The collection ID would cause path traversal
    /// - Filesystem operations fail
    pub fn create_collection(
        &self,
        collection_id: &str,
        metadata: Option<&serde_json::Value>,
    ) -> Result<bool> {
        // Validate collection ID and get secure path
        let collection_path = self.collection_path_validated(collection_id)?;

        if collection_path.exists() {
            return Ok(false);
        }

        fs::create_dir_all(collection_path.join("items"))?;
        fs::create_dir_all(collection_path.join("shards"))?;

        if let Some(meta) = metadata {
            let metadata_path = collection_path.join("metadata.json");
            let json = serde_json::to_string_pretty(meta)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            fs::write(metadata_path, json)?;
        }

        Ok(true)
    }

    /// Delete an entire collection.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The collection ID is invalid
    /// - The collection ID would cause path traversal
    /// - Filesystem operations fail
    pub fn delete_collection(&self, collection_id: &str) -> Result<bool> {
        // Validate collection ID and get secure path
        let collection_path = self.collection_path_validated(collection_id)?;

        if !collection_path.exists() {
            return Ok(false);
        }

        fs::remove_dir_all(collection_path)?;
        Ok(true)
    }

    /// Get collection metadata.
    /// Calculate coverage ratio for a collection.
    pub fn calculate_coverage(&self, collection_id: &str, total_items: u64) -> Result<f64> {
        if total_items == 0 {
            return Ok(0.0);
        }

        let stored = self.list_items(collection_id)?.len() as u64;
        Ok((stored as f64 / total_items as f64).min(1.0))
    }

    // =========================================================================
    // Manifest Storage Methods (Phase 1 - Storage Backend Integration)
    // =========================================================================

    /// Store a manifest for a collection.
    ///
    /// Uses atomic write (write to temp file, then rename) to prevent corruption.
    /// Cross-platform: removes destination before rename (required on Windows).
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The collection ID is invalid
    /// - Path validation fails
    /// - Filesystem operations fail
    pub fn store_manifest(
        &self,
        collection_id: &str,
        manifest: &crate::manifest::Manifest,
    ) -> Result<()> {
        // Validate collection ID and get secure path
        let collection_path = self.collection_path_validated(collection_id)?;

        // Create collection directory if needed
        fs::create_dir_all(&collection_path)?;

        let manifest_path = collection_path.join("manifest.cbor");
        let temp_path = collection_path.join("manifest.cbor.tmp");

        // Serialize manifest to CBOR
        let cbor_data = manifest.to_cbor()?;

        // Write to temp file first
        fs::write(&temp_path, &cbor_data)?;

        // Cross-platform atomic replacement:
        // On Unix, rename() overwrites atomically.
        // On Windows, we must remove the destination first.
        #[cfg(windows)]
        if manifest_path.exists() {
            fs::remove_file(&manifest_path)?;
        }

        fs::rename(&temp_path, &manifest_path)?;

        Ok(())
    }

    /// Retrieve a manifest by collection ID.
    ///
    /// Returns None if the manifest doesn't exist.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The collection ID is invalid
    /// - Path validation fails
    /// - Filesystem operations fail
    pub fn get_manifest(&self, collection_id: &str) -> Result<Option<crate::manifest::Manifest>> {
        // Validate collection ID and get secure path
        let collection_path = self.collection_path_validated(collection_id)?;
        let manifest_path = collection_path.join("manifest.cbor");

        if !manifest_path.exists() {
            return Ok(None);
        }

        let cbor_data = fs::read(&manifest_path)?;
        let manifest = crate::manifest::Manifest::from_cbor(&cbor_data)?;
        Ok(Some(manifest))
    }

    /// Check if we have a manifest for a collection.
    ///
    /// Returns false if the collection ID is invalid (security: deny by default).
    pub fn has_manifest(&self, collection_id: &str) -> bool {
        match self.collection_path_validated(collection_id) {
            Ok(path) => path.join("manifest.cbor").exists(),
            Err(_) => false,
        }
    }

    /// Get a chunk of content for health probe response.
    ///
    /// This is a convenience wrapper around retrieve_range for HEALTH_PROBE handling.
    pub fn get_content_chunk(
        &self,
        collection_id: &str,
        cid: &str,
        offset: u64,
        length: u32,
    ) -> Result<Option<Vec<u8>>> {
        self.retrieve_range(collection_id, cid, offset, length)
    }

    // =========================================================================
    // Phase 5C: Download State Persistence
    // =========================================================================

    /// Save download progress state for a collection.
    ///
    /// This allows resuming interrupted downloads after a restart.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The collection ID is invalid
    /// - Path validation fails
    /// - Filesystem operations fail
    pub fn save_download_state(&self, state: &DownloadState) -> Result<()> {
        // Validate collection ID and get secure path
        let collection_path = self.collection_path_validated(&state.collection_id)?;
        let path = collection_path.join(".download_state.json");

        // Ensure parent directory exists
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let json = serde_json::to_string_pretty(state)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

        // Atomic write: write to temp file then rename
        let temp_path = path.with_extension("json.tmp");
        fs::write(&temp_path, &json)?;
        fs::rename(&temp_path, &path)?;

        Ok(())
    }

    /// Load download progress state for a collection.
    ///
    /// Returns `None` if no download state exists (fresh download or completed).
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The collection ID is invalid
    /// - Path validation fails
    /// - Filesystem operations fail
    pub fn load_download_state(&self, collection_id: &str) -> Result<Option<DownloadState>> {
        // Validate collection ID and get secure path
        let collection_path = self.collection_path_validated(collection_id)?;
        let path = collection_path.join(".download_state.json");

        if !path.exists() {
            return Ok(None);
        }

        let json = fs::read_to_string(&path)?;
        let state: DownloadState = serde_json::from_str(&json)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(Some(state))
    }

    /// Clear download state for a collection.
    ///
    /// Call this when a download completes successfully.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The collection ID is invalid
    /// - Path validation fails
    /// - Filesystem operations fail
    pub fn clear_download_state(&self, collection_id: &str) -> Result<()> {
        // Validate collection ID and get secure path
        let collection_path = self.collection_path_validated(collection_id)?;
        let path = collection_path.join(".download_state.json");

        if path.exists() {
            fs::remove_file(&path)?;
        }
        Ok(())
    }

    /// Update download state with new pieces.
    ///
    /// Convenience method that loads, updates, and saves in one call.
    pub fn update_download_progress(&self, collection_id: &str, new_pieces: &[u64]) -> Result<()> {
        if let Some(mut state) = self.load_download_state(collection_id)? {
            // Add new pieces (deduplicating)
            for &piece in new_pieces {
                if !state.have_pieces.contains(&piece) {
                    state.have_pieces.push(piece);
                }
            }
            state.have_pieces.sort_unstable();

            // Update timestamp
            state.last_updated = unix_timestamp_secs();

            self.save_download_state(&state)?;
        }
        Ok(())
    }

    /// Create a new download state when starting a download.
    ///
    /// This initializes the state file so that `update_download_progress()` works.
    /// If an existing state with matching info_hash exists, returns it for resume.
    /// Otherwise creates a fresh state.
    pub fn create_or_resume_download(
        &self,
        collection_id: &str,
        info_hash: [u8; 32],
        total_pieces: u64,
        magnet_uri: Option<String>,
    ) -> Result<DownloadState> {
        // Check for existing resumable state
        if let Some(existing) = self.load_download_state(collection_id)? {
            if existing.info_hash == info_hash {
                log::info!(
                    "Resuming download for {} ({:.1}% complete, {} pieces)",
                    collection_id,
                    existing.completion() * 100.0,
                    existing.have_pieces.len()
                );
                return Ok(existing);
            }
            // Info hash mismatch - clear old state
            log::warn!(
                "Download state for {} has different info_hash, starting fresh",
                collection_id
            );
            self.clear_download_state(collection_id)?;
        }

        // Create fresh state
        let mut state = DownloadState::new(collection_id, info_hash, total_pieces);
        state.magnet_uri = magnet_uri;
        self.save_download_state(&state)?;

        log::info!(
            "Created download state for {} ({} pieces)",
            collection_id,
            total_pieces
        );

        Ok(state)
    }

    /// Check if a download can be resumed.
    ///
    /// Returns the existing state if resumable, or None if should start fresh.
    pub fn can_resume_download(
        &self,
        collection_id: &str,
        info_hash: &[u8; 32],
    ) -> Result<Option<DownloadState>> {
        if let Some(state) = self.load_download_state(collection_id)? {
            // Verify info_hash matches (torrent hasn't changed)
            if state.info_hash == *info_hash {
                return Ok(Some(state));
            }
            // Info hash mismatch - torrent changed, clear old state
            self.clear_download_state(collection_id)?;
        }
        Ok(None)
    }

    // =========================================================================
    // Phase 5C: Disk Space Monitoring
    // =========================================================================

    /// Check if there's enough disk space for an operation.
    ///
    /// Returns `Ok(true)` if enough space, `Ok(false)` if not.
    /// Returns `Err` if unable to check (e.g., path doesn't exist).
    pub fn check_disk_space(&self, required_bytes: u64) -> Result<bool> {
        check_available_disk_space(&self.base_path, required_bytes)
    }

    /// Get available disk space in bytes.
    pub fn available_disk_space(&self) -> Result<u64> {
        get_available_disk_space(&self.base_path)
    }
}

/// Download progress state for resume support (Phase 5C).
///
/// Persisted to disk to allow resuming interrupted downloads.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DownloadState {
    /// Collection ID being downloaded.
    pub collection_id: String,
    /// BitTorrent info hash (v2, 32 bytes SHA-256) to verify torrent hasn't changed.
    /// Uses v2 format for compatibility with BEP 52 hybrid torrents.
    pub info_hash: [u8; 32],
    /// Total number of pieces in the torrent.
    pub total_pieces: u64,
    /// Piece indices we have downloaded (sorted).
    pub have_pieces: Vec<u64>,
    /// Unix timestamp when download started.
    pub started_at: u64,
    /// Unix timestamp of last update.
    pub last_updated: u64,
    /// Optional: magnet URI for re-adding torrent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub magnet_uri: Option<String>,
}

impl DownloadState {
    /// Create a new download state for a fresh download.
    pub fn new(collection_id: &str, info_hash: [u8; 32], total_pieces: u64) -> Self {
        let now = unix_timestamp_secs();

        Self {
            collection_id: collection_id.to_string(),
            info_hash,
            total_pieces,
            have_pieces: Vec::new(),
            started_at: now,
            last_updated: now,
            magnet_uri: None,
        }
    }

    /// Calculate download completion percentage (0.0 - 1.0).
    pub fn completion(&self) -> f64 {
        if self.total_pieces == 0 {
            return 0.0;
        }
        self.have_pieces.len() as f64 / self.total_pieces as f64
    }

    /// Check if download is complete.
    pub fn is_complete(&self) -> bool {
        self.have_pieces.len() as u64 >= self.total_pieces
    }

    /// Get missing piece indices.
    pub fn missing_pieces(&self) -> Vec<u64> {
        (0..self.total_pieces)
            .filter(|i| !self.have_pieces.contains(i))
            .collect()
    }
}

/// Check available disk space at a path (Phase 5C).
///
/// Cross-platform implementation using std::fs metadata where possible.
pub fn check_available_disk_space(path: &Path, required_bytes: u64) -> Result<bool> {
    let available = get_available_disk_space(path)?;
    Ok(available >= required_bytes)
}

/// Get available disk space in bytes at a path.
///
/// Uses platform-appropriate system calls:
/// - On Unix/macOS: uses libc::statvfs
/// - On Windows: uses wmic command (winapi support requires additional dependency)
///
/// Returns an error if the disk space cannot be determined.
pub fn get_available_disk_space(path: &Path) -> Result<u64> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::mem::MaybeUninit;

        // Convert path to CString for libc
        let path_str = path
            .to_str()
            .ok_or_else(|| std::io::Error::other(format!("Invalid path: {:?}", path)))?;
        let c_path = CString::new(path_str)
            .map_err(|e| std::io::Error::other(format!("Invalid path string: {}", e)))?;

        // Call statvfs
        let mut stat: MaybeUninit<libc::statvfs> = MaybeUninit::uninit();
        let result = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };

        if result == 0 {
            let stat = unsafe { stat.assume_init() };
            // f_bavail = blocks available to non-privileged users
            // f_frsize = fragment size (fundamental block size)
            let available = stat.f_bavail as u64 * stat.f_frsize;
            return Ok(available);
        }

        // statvfs failed, return error with errno
        let errno = std::io::Error::last_os_error();
        Err(std::io::Error::other(format!(
            "Failed to get disk space for {:?}: {}",
            path, errno
        ))
        .into())
    }

    #[cfg(windows)]
    {
        use std::process::Command;

        // Use wmic to get disk space on Windows
        // Get the drive letter from the path
        let path_str = path.to_str().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("Invalid path: {:?}", path),
            )
        })?;

        // Extract drive letter (e.g., "C:" from "C:\path\to\dir")
        let drive = if path_str.len() >= 2 && path_str.chars().nth(1) == Some(':') {
            &path_str[0..2]
        } else {
            "C:" // Default to C: drive
        };

        let output = Command::new("wmic")
            .args([
                "logicaldisk",
                "where",
                &format!("DeviceID='{}'", drive),
                "get",
                "FreeSpace",
            ])
            .output();

        if let Ok(output) = output {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                // Parse wmic output: second line contains the free space in bytes
                for line in stdout.lines().skip(1) {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        if let Ok(bytes) = trimmed.parse::<u64>() {
                            return Ok(bytes);
                        }
                    }
                }
            }
        }

        Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("Failed to get disk space for {:?} using wmic", path),
        )
        .into())
    }

    #[cfg(not(any(unix, windows)))]
    {
        // For other platforms, return an error rather than silently assuming success
        Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "Disk space check not implemented for this platform",
        )
        .into())
    }
}

impl StorageBackend for FileSystemStorage {
    fn store(&self, collection_id: &str, cid: &str, data: &[u8]) -> Result<bool> {
        // Validate inputs and get path with security checks
        let item_path = self.item_path_validated(collection_id, cid)?;

        // RFC: MUST verify content against CID before accepting
        if !verify_cid(cid, data)? {
            return Err(crate::error::Error::InvalidCid(format!(
                "Content does not match CID: {}",
                cid
            )));
        }

        if let Some(parent) = item_path.parent() {
            fs::create_dir_all(parent)?;
        }

        #[cfg(feature = "encryption")]
        if let Some(encryptor) = &self.encryptor {
            let aad = format!("{}:{}", collection_id, cid);
            let encrypted = encryptor.encrypt(data, aad.as_bytes())?;
            fs::write(&item_path, encrypted)?;
            return Ok(true);
        }

        fs::write(&item_path, data)?;
        Ok(true)
    }

    fn retrieve(&self, collection_id: &str, cid: &str) -> Result<Option<Vec<u8>>> {
        // Validate inputs and get path with security checks
        let item_path = self.item_path_validated(collection_id, cid)?;

        if !item_path.exists() {
            return Ok(None);
        }

        let data = fs::read(&item_path)?;

        #[cfg(feature = "encryption")]
        if let Some(encryptor) = &self.encryptor {
            let aad = format!("{}:{}", collection_id, cid);
            let decrypted = encryptor.decrypt(&data, aad.as_bytes())?;
            return Ok(Some(decrypted));
        }

        Ok(Some(data))
    }

    fn retrieve_range(
        &self,
        collection_id: &str,
        cid: &str,
        offset: u64,
        length: u32,
    ) -> Result<Option<Vec<u8>>> {
        // Validate inputs and get path with security checks
        let item_path = self.item_path_validated(collection_id, cid)?;

        if !item_path.exists() {
            return Ok(None);
        }

        #[cfg(feature = "encryption")]
        if self.encryptor.is_some() {
            let data = self.retrieve(collection_id, cid)?;
            if let Some(data) = data {
                let start = offset as usize;
                let end = (start + length as usize).min(data.len());
                if start >= data.len() {
                    return Ok(Some(vec![]));
                }
                return Ok(Some(data[start..end].to_vec()));
            }
            return Ok(None);
        }

        let mut file = fs::File::open(&item_path)?;
        file.seek(SeekFrom::Start(offset))?;

        let mut buffer = vec![0u8; length as usize];
        let bytes_read = file.read(&mut buffer)?;
        buffer.truncate(bytes_read);

        Ok(Some(buffer))
    }

    fn exists(&self, collection_id: &str, cid: &str) -> bool {
        // Use validated path; return false on validation error (security: deny by default)
        match self.item_path_validated(collection_id, cid) {
            Ok(path) => path.exists(),
            Err(_) => false,
        }
    }

    fn delete(&self, collection_id: &str, cid: &str) -> Result<bool> {
        // Validate inputs and get path with security checks
        let item_path = self.item_path_validated(collection_id, cid)?;

        if !item_path.exists() {
            return Ok(false);
        }

        fs::remove_file(item_path)?;
        Ok(true)
    }

    fn list_items(&self, collection_id: &str) -> Result<Vec<String>> {
        // Validate collection ID and get path with security checks
        let collection_path = self.collection_path_validated(collection_id)?;
        let items_path = collection_path.join("items");

        if !items_path.exists() {
            return Ok(vec![]);
        }

        let mut cids = Vec::new();

        for prefix_entry in fs::read_dir(&items_path)? {
            let prefix_entry = prefix_entry?;
            if prefix_entry.path().is_dir() {
                for item_entry in fs::read_dir(prefix_entry.path())? {
                    let item_entry = item_entry?;
                    if item_entry.path().is_file() {
                        if let Some(name) = item_entry.file_name().to_str() {
                            cids.push(name.to_string());
                        }
                    }
                }
            }
        }

        Ok(cids)
    }

    fn get_stats(&self) -> StorageStats {
        let mut stats = StorageStats::default();

        if !self.base_path.exists() {
            return stats;
        }

        if let Ok(entries) = fs::read_dir(&self.base_path) {
            for entry in entries.filter_map(|e| e.ok()) {
                if entry.path().is_dir() {
                    stats.collections += 1;

                    let items_path = entry.path().join("items");
                    if items_path.exists() {
                        if let Ok(prefix_entries) = fs::read_dir(&items_path) {
                            for prefix_entry in prefix_entries.filter_map(|e| e.ok()) {
                                if prefix_entry.path().is_dir() {
                                    if let Ok(item_entries) = fs::read_dir(prefix_entry.path()) {
                                        for item_entry in item_entries.filter_map(|e| e.ok()) {
                                            if item_entry.path().is_file() {
                                                stats.total_items += 1;
                                                if let Ok(metadata) = item_entry.metadata() {
                                                    stats.total_size_bytes += metadata.len();
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        stats
    }
}

/// In-memory storage backend for testing.
#[derive(Default)]
pub struct MemoryStorage {
    data: std::sync::RwLock<HashMap<String, HashMap<String, Vec<u8>>>>,
}

impl MemoryStorage {
    /// Create a new in-memory storage backend.
    pub fn new() -> Self {
        Self::default()
    }
}

impl StorageBackend for MemoryStorage {
    fn store(&self, collection_id: &str, cid: &str, data: &[u8]) -> Result<bool> {
        // RFC: MUST verify content against CID before accepting
        if !verify_cid(cid, data)? {
            return Err(crate::error::Error::InvalidCid(format!(
                "Content does not match CID: {}",
                cid
            )));
        }

        let mut storage = self.data.write().unwrap();
        let collection = storage.entry(collection_id.to_string()).or_default();
        collection.insert(cid.to_string(), data.to_vec());
        Ok(true)
    }

    fn retrieve(&self, collection_id: &str, cid: &str) -> Result<Option<Vec<u8>>> {
        let storage = self.data.read().unwrap();
        Ok(storage.get(collection_id).and_then(|c| c.get(cid)).cloned())
    }

    fn retrieve_range(
        &self,
        collection_id: &str,
        cid: &str,
        offset: u64,
        length: u32,
    ) -> Result<Option<Vec<u8>>> {
        let storage = self.data.read().unwrap();
        Ok(storage
            .get(collection_id)
            .and_then(|c| c.get(cid))
            .map(|data| {
                let start = offset as usize;
                let end = (start + length as usize).min(data.len());
                if start < data.len() {
                    data[start..end].to_vec()
                } else {
                    vec![]
                }
            }))
    }

    fn exists(&self, collection_id: &str, cid: &str) -> bool {
        let storage = self.data.read().unwrap();
        storage
            .get(collection_id)
            .map(|c| c.contains_key(cid))
            .unwrap_or(false)
    }

    fn delete(&self, collection_id: &str, cid: &str) -> Result<bool> {
        let mut storage = self.data.write().unwrap();
        if let Some(collection) = storage.get_mut(collection_id) {
            return Ok(collection.remove(cid).is_some());
        }
        Ok(false)
    }

    fn list_items(&self, collection_id: &str) -> Result<Vec<String>> {
        let storage = self.data.read().unwrap();
        Ok(storage
            .get(collection_id)
            .map(|c| c.keys().cloned().collect())
            .unwrap_or_default())
    }

    fn get_stats(&self) -> StorageStats {
        let storage = self.data.read().unwrap();
        let mut stats = StorageStats {
            collections: storage.len() as u64,
            ..Default::default()
        };
        for collection in storage.values() {
            stats.total_items += collection.len() as u64;
            stats.total_size_bytes += collection.values().map(|v| v.len() as u64).sum::<u64>();
        }
        stats
    }
}

// =============================================================================
// Genesis Storage (RFC Section 7.5)
// =============================================================================

use serde::{Deserialize, Serialize};

/// State of a genesis record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum GenesisState {
    /// Single authoritative source.
    #[default]
    Trusted,
    /// Multiple conflicting manifests.
    Conflicted,
    /// Conflict resolved by admin/merge.
    Resolved,
}

/// Genesis record for TOFU (Trust On First Use) verification.
///
/// Tracks the first-seen manifest for UUID-scheme collections and
/// handles conflict detection/resolution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisRecord {
    /// Collection ID
    pub collection_id: String,
    /// First-seen manifest CID
    pub manifest_cid: String,
    /// Manifest version number
    pub manifest_version: u32,
    /// Unix timestamp when first seen
    pub first_seen_at: u64,
    /// Node ID that announced this manifest (hex encoded)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announcing_node_id: Option<String>,
    /// List of conflicting manifest CIDs
    #[serde(default)]
    pub conflict_cids: Vec<String>,
    /// Current state
    #[serde(default)]
    pub state: GenesisState,
    /// Resolution notes
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution_notes: Option<String>,
    /// Unix timestamp when resolved
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<u64>,
    /// Node ID of resolver (hex encoded)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
}

impl GenesisRecord {
    /// Create a new genesis record.
    pub fn new(
        collection_id: String,
        manifest_cid: String,
        manifest_version: u32,
        announcing_node_id: Option<&[u8]>,
    ) -> Self {
        let now = unix_timestamp_secs();

        Self {
            collection_id,
            manifest_cid,
            manifest_version,
            first_seen_at: now,
            announcing_node_id: announcing_node_id.map(hex::encode),
            conflict_cids: Vec::new(),
            state: GenesisState::Trusted,
            resolution_notes: None,
            resolved_at: None,
            resolved_by: None,
        }
    }

    /// Check if this record is in conflict state.
    pub fn is_conflicted(&self) -> bool {
        self.state == GenesisState::Conflicted
    }

    /// Check if this record has been resolved.
    pub fn is_resolved(&self) -> bool {
        self.state == GenesisState::Resolved
    }

    /// Get announcing node ID as bytes.
    pub fn announcing_node_id_bytes(&self) -> Option<Vec<u8>> {
        self.announcing_node_id
            .as_ref()
            .and_then(|s| hex::decode(s).ok())
    }

    /// Get resolved_by node ID as bytes.
    pub fn resolved_by_bytes(&self) -> Option<Vec<u8>> {
        self.resolved_by.as_ref().and_then(|s| hex::decode(s).ok())
    }
}

/// Genesis store trait for TOFU verification.
pub trait GenesisStore: Send + Sync {
    /// Get genesis record for a collection.
    fn get_genesis(&self, collection_id: &str) -> Result<Option<GenesisRecord>>;

    /// Record the first-seen manifest for a collection.
    fn record_genesis(
        &self,
        collection_id: &str,
        manifest_cid: &str,
        version: u32,
        node_id: Option<&[u8]>,
    ) -> Result<GenesisRecord>;

    /// Record a conflicting manifest for a collection.
    fn record_conflict(&self, collection_id: &str, conflicting_cid: &str) -> Result<GenesisRecord>;

    /// Resolve a conflict by accepting a specific manifest.
    fn resolve_conflict(
        &self,
        collection_id: &str,
        accepted_cid: &str,
        resolution_notes: Option<&str>,
        resolved_by: Option<&[u8]>,
    ) -> Result<GenesisRecord>;

    /// List all collections with unresolved conflicts.
    fn list_conflicts(&self) -> Result<Vec<GenesisRecord>>;

    /// Delete genesis record for a collection.
    fn delete_genesis(&self, collection_id: &str) -> Result<bool>;
}

/// File-system based genesis record storage.
pub struct FileSystemGenesisStore {
    genesis_path: PathBuf,
}

impl FileSystemGenesisStore {
    /// Create a new file-system genesis store.
    pub fn new<P: AsRef<Path>>(base_path: P) -> Result<Self> {
        let genesis_path = base_path.as_ref().join("genesis");
        fs::create_dir_all(&genesis_path)?;
        Ok(Self { genesis_path })
    }

    fn genesis_file(&self, collection_id: &str) -> PathBuf {
        let safe_id = collection_id.replace([':', '/'], "_");
        self.genesis_path.join(format!("{}.json", safe_id))
    }

    fn save_genesis(&self, record: &GenesisRecord) -> Result<()> {
        let file_path = self.genesis_file(&record.collection_id);
        let json = serde_json::to_string_pretty(record)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        fs::write(file_path, json)?;
        Ok(())
    }
}

impl GenesisStore for FileSystemGenesisStore {
    fn get_genesis(&self, collection_id: &str) -> Result<Option<GenesisRecord>> {
        let file_path = self.genesis_file(collection_id);
        if !file_path.exists() {
            return Ok(None);
        }

        let content = fs::read_to_string(file_path)?;
        let record: GenesisRecord = serde_json::from_str(&content)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(Some(record))
    }

    fn record_genesis(
        &self,
        collection_id: &str,
        manifest_cid: &str,
        version: u32,
        node_id: Option<&[u8]>,
    ) -> Result<GenesisRecord> {
        if self.get_genesis(collection_id)?.is_some() {
            return Err(crate::error::Error::Protocol(format!(
                "Genesis record already exists for {}. Use record_conflict() if this is a conflicting manifest.",
                collection_id
            )));
        }

        let record = GenesisRecord::new(
            collection_id.to_string(),
            manifest_cid.to_string(),
            version,
            node_id,
        );
        self.save_genesis(&record)?;
        log::info!("Recorded genesis for {}: {}", collection_id, manifest_cid);
        Ok(record)
    }

    fn record_conflict(&self, collection_id: &str, conflicting_cid: &str) -> Result<GenesisRecord> {
        let mut record = self.get_genesis(collection_id)?.ok_or_else(|| {
            crate::error::Error::Protocol(format!(
                "No genesis record for {}. Use record_genesis() first.",
                collection_id
            ))
        })?;

        // Skip if this CID is already known
        if conflicting_cid == record.manifest_cid {
            return Ok(record);
        }
        if record.conflict_cids.contains(&conflicting_cid.to_string()) {
            return Ok(record);
        }

        record.conflict_cids.push(conflicting_cid.to_string());
        record.state = GenesisState::Conflicted;
        self.save_genesis(&record)?;
        log::warn!(
            "Conflict detected for {}: {} vs {}",
            collection_id,
            conflicting_cid,
            record.manifest_cid
        );
        Ok(record)
    }

    fn resolve_conflict(
        &self,
        collection_id: &str,
        accepted_cid: &str,
        resolution_notes: Option<&str>,
        resolved_by: Option<&[u8]>,
    ) -> Result<GenesisRecord> {
        let mut record = self.get_genesis(collection_id)?.ok_or_else(|| {
            crate::error::Error::Protocol(format!("No genesis record for {}", collection_id))
        })?;

        if record.state != GenesisState::Conflicted {
            return Err(crate::error::Error::Protocol(format!(
                "Collection {} is not in conflict state",
                collection_id
            )));
        }

        // Verify the accepted CID is either the original or a conflict
        let mut valid_cids = vec![record.manifest_cid.clone()];
        valid_cids.extend(record.conflict_cids.clone());
        if !valid_cids.contains(&accepted_cid.to_string()) {
            return Err(crate::error::Error::Protocol(format!(
                "CID {} is not a known manifest for {}",
                accepted_cid, collection_id
            )));
        }

        let now = unix_timestamp_secs();

        record.manifest_cid = accepted_cid.to_string();
        record.state = GenesisState::Resolved;
        record.resolution_notes = resolution_notes.map(String::from);
        record.resolved_at = Some(now);
        record.resolved_by = resolved_by.map(hex::encode);

        self.save_genesis(&record)?;
        log::info!(
            "Conflict resolved for {}: accepted {}",
            collection_id,
            accepted_cid
        );
        Ok(record)
    }

    fn list_conflicts(&self) -> Result<Vec<GenesisRecord>> {
        let mut conflicts = Vec::new();

        if !self.genesis_path.exists() {
            return Ok(conflicts);
        }

        for entry in fs::read_dir(&self.genesis_path)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().map(|e| e == "json").unwrap_or(false) {
                let content = fs::read_to_string(&path)?;
                if let Ok(record) = serde_json::from_str::<GenesisRecord>(&content) {
                    if record.state == GenesisState::Conflicted {
                        conflicts.push(record);
                    }
                }
            }
        }

        Ok(conflicts)
    }

    fn delete_genesis(&self, collection_id: &str) -> Result<bool> {
        let file_path = self.genesis_file(collection_id);
        if !file_path.exists() {
            return Ok(false);
        }

        fs::remove_file(file_path)?;
        log::info!("Deleted genesis record for {}", collection_id);
        Ok(true)
    }
}

/// In-memory genesis store for testing.
#[derive(Default)]
pub struct MemoryGenesisStore {
    records: std::sync::RwLock<HashMap<String, GenesisRecord>>,
}

impl MemoryGenesisStore {
    /// Create a new in-memory genesis store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl GenesisStore for MemoryGenesisStore {
    fn get_genesis(&self, collection_id: &str) -> Result<Option<GenesisRecord>> {
        let records = self.records.read().unwrap();
        Ok(records.get(collection_id).cloned())
    }

    fn record_genesis(
        &self,
        collection_id: &str,
        manifest_cid: &str,
        version: u32,
        node_id: Option<&[u8]>,
    ) -> Result<GenesisRecord> {
        let mut records = self.records.write().unwrap();
        if records.contains_key(collection_id) {
            return Err(crate::error::Error::Protocol(format!(
                "Genesis record already exists for {}",
                collection_id
            )));
        }

        let record = GenesisRecord::new(
            collection_id.to_string(),
            manifest_cid.to_string(),
            version,
            node_id,
        );
        records.insert(collection_id.to_string(), record.clone());
        Ok(record)
    }

    fn record_conflict(&self, collection_id: &str, conflicting_cid: &str) -> Result<GenesisRecord> {
        let mut records = self.records.write().unwrap();
        let record = records.get_mut(collection_id).ok_or_else(|| {
            crate::error::Error::Protocol(format!("No genesis record for {}", collection_id))
        })?;

        if conflicting_cid == record.manifest_cid {
            return Ok(record.clone());
        }
        if record.conflict_cids.contains(&conflicting_cid.to_string()) {
            return Ok(record.clone());
        }

        record.conflict_cids.push(conflicting_cid.to_string());
        record.state = GenesisState::Conflicted;
        Ok(record.clone())
    }

    fn resolve_conflict(
        &self,
        collection_id: &str,
        accepted_cid: &str,
        resolution_notes: Option<&str>,
        resolved_by: Option<&[u8]>,
    ) -> Result<GenesisRecord> {
        let mut records = self.records.write().unwrap();
        let record = records.get_mut(collection_id).ok_or_else(|| {
            crate::error::Error::Protocol(format!("No genesis record for {}", collection_id))
        })?;

        if record.state != GenesisState::Conflicted {
            return Err(crate::error::Error::Protocol(format!(
                "Collection {} is not in conflict state",
                collection_id
            )));
        }

        let mut valid_cids = vec![record.manifest_cid.clone()];
        valid_cids.extend(record.conflict_cids.clone());
        if !valid_cids.contains(&accepted_cid.to_string()) {
            return Err(crate::error::Error::Protocol(format!(
                "CID {} is not a known manifest",
                accepted_cid
            )));
        }

        let now = unix_timestamp_secs();

        record.manifest_cid = accepted_cid.to_string();
        record.state = GenesisState::Resolved;
        record.resolution_notes = resolution_notes.map(String::from);
        record.resolved_at = Some(now);
        record.resolved_by = resolved_by.map(hex::encode);
        Ok(record.clone())
    }

    fn list_conflicts(&self) -> Result<Vec<GenesisRecord>> {
        let records = self.records.read().unwrap();
        Ok(records
            .values()
            .filter(|r| r.state == GenesisState::Conflicted)
            .cloned()
            .collect())
    }

    fn delete_genesis(&self, collection_id: &str) -> Result<bool> {
        let mut records = self.records.write().unwrap();
        Ok(records.remove(collection_id).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_memory_storage_basic() {
        let storage = MemoryStorage::new();
        let collection_id = "test:collection";
        let data = b"hello world";

        // Compute valid CID for the data
        let cid = compute_cid(data, Multicodec::Raw);

        // Store (now requires CID verification)
        assert!(storage.store(collection_id, &cid, data).unwrap());

        // Retrieve
        let retrieved = storage.retrieve(collection_id, &cid).unwrap();
        assert_eq!(retrieved, Some(data.to_vec()));

        // Exists
        assert!(storage.exists(collection_id, &cid));

        // List
        let items = storage.list_items(collection_id).unwrap();
        assert_eq!(items, vec![cid.to_string()]);

        // Delete
        assert!(storage.delete(collection_id, &cid).unwrap());
        assert!(!storage.exists(collection_id, &cid));
    }

    #[test]
    fn test_memory_storage_cid_verification() {
        let storage = MemoryStorage::new();
        let collection_id = "test:collection";
        let data = b"hello world";

        // Compute CID for different data
        let wrong_cid = compute_cid(b"different content", Multicodec::Raw);

        // Store with wrong CID should fail
        let result = storage.store(collection_id, &wrong_cid, data);
        assert!(result.is_err());
    }

    #[test]
    fn test_memory_storage_range_retrieve() {
        let storage = MemoryStorage::new();
        let collection_id = "test:collection";
        let data = b"hello world, this is a test";

        // Compute valid CID
        let cid = compute_cid(data, Multicodec::Raw);
        storage.store(collection_id, &cid, data).unwrap();

        // Retrieve range
        let range = storage.retrieve_range(collection_id, &cid, 6, 5).unwrap();
        assert_eq!(range, Some(b"world".to_vec()));

        // Retrieve past end
        let range = storage
            .retrieve_range(collection_id, &cid, 100, 10)
            .unwrap();
        assert_eq!(range, Some(vec![]));
    }

    #[test]
    fn test_filesystem_storage_basic() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        let collection_id = "eth:0xBC4CA0";
        let data = b"hello world";

        // Compute valid CID for the data
        let cid = compute_cid(data, Multicodec::Raw);

        // Store (now requires CID verification)
        assert!(storage.store(collection_id, &cid, data).unwrap());

        // Retrieve
        let retrieved = storage.retrieve(collection_id, &cid).unwrap();
        assert_eq!(retrieved, Some(data.to_vec()));

        // Exists
        assert!(storage.exists(collection_id, &cid));

        // List
        let items = storage.list_items(collection_id).unwrap();
        assert_eq!(items, vec![cid.to_string()]);

        // Stats
        let stats = storage.get_stats();
        assert_eq!(stats.total_items, 1);
        assert_eq!(stats.total_size_bytes, data.len() as u64);

        // Delete
        assert!(storage.delete(collection_id, &cid).unwrap());
        assert!(!storage.exists(collection_id, &cid));
    }

    #[test]
    fn test_filesystem_storage_cid_verification() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        let collection_id = "eth:0xBC4CA0";
        let data = b"hello world";

        // Compute CID for different data
        let wrong_cid = compute_cid(b"different content", Multicodec::Raw);

        // Store with wrong CID should fail
        let result = storage.store(collection_id, &wrong_cid, data);
        assert!(result.is_err());
    }

    #[test]
    fn test_filesystem_storage_collection_management() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        let collection_id = "eth:0xBC4CA0";

        // Create collection
        assert!(storage.create_collection(collection_id, None).unwrap());
        assert!(storage.collection_exists(collection_id));

        // Delete collection
        assert!(storage.delete_collection(collection_id).unwrap());
        assert!(!storage.collection_exists(collection_id));
    }

    #[test]
    fn test_filesystem_manifest_storage() {
        use crate::manifest::{Manifest, TorrentInfo};
        use crate::types::{AccessMode, CollectionType};

        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        let collection_id = "eth:0xBC4CA0EdBa7f45";

        // Initially no manifest
        assert!(!storage.has_manifest(collection_id));
        assert!(storage.get_manifest(collection_id).unwrap().is_none());

        // Create a test manifest
        let torrent = TorrentInfo::new("abc123def456", "magnet:?xt=urn:btih:abc123def456", 262144);
        let manifest = Manifest::new_public(
            collection_id.to_string(),
            "Test Collection".to_string(),
            CollectionType::NftCollection,
            torrent,
        );

        // Store manifest
        storage.store_manifest(collection_id, &manifest).unwrap();

        // Verify manifest exists
        assert!(storage.has_manifest(collection_id));

        // Retrieve manifest
        let retrieved = storage.get_manifest(collection_id).unwrap().unwrap();
        assert_eq!(retrieved.collection_id, collection_id);
        assert_eq!(retrieved.name, "Test Collection");
        assert_eq!(retrieved.collection_type, CollectionType::NftCollection);
        assert_eq!(retrieved.access_mode, AccessMode::Public);

        // Update manifest (new version)
        let mut updated_manifest = manifest.clone();
        updated_manifest.version = 2;
        updated_manifest.name = "Updated Test Collection".to_string();
        storage
            .store_manifest(collection_id, &updated_manifest)
            .unwrap();

        // Verify updated manifest
        let retrieved_updated = storage.get_manifest(collection_id).unwrap().unwrap();
        assert_eq!(retrieved_updated.version, 2);
        assert_eq!(retrieved_updated.name, "Updated Test Collection");
    }

    #[test]
    fn test_filesystem_get_content_chunk() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        let collection_id = "test:chunked";
        let data = b"Hello, World! This is content for chunk testing.";

        // Compute CID and store
        let cid = compute_cid(data, Multicodec::Raw);
        storage.store(collection_id, &cid, data).unwrap();

        // Get full chunk
        let chunk = storage
            .get_content_chunk(collection_id, &cid, 0, data.len() as u32)
            .unwrap();
        assert_eq!(chunk, Some(data.to_vec()));

        // Get partial chunk from middle
        let chunk = storage
            .get_content_chunk(collection_id, &cid, 7, 5)
            .unwrap();
        assert_eq!(chunk, Some(b"World".to_vec()));

        // Get chunk beyond content returns empty vec (offset past EOF)
        // NOTE: The daemon HEALTH_PROBE handler rejects empty responses as invalid challenges
        let chunk = storage
            .get_content_chunk(collection_id, &cid, 100, 10)
            .unwrap();
        assert_eq!(
            chunk,
            Some(vec![]),
            "Storage returns empty for offset past EOF; daemon layer must reject"
        );

        // Non-existent CID
        let chunk = storage
            .get_content_chunk(collection_id, "nonexistent", 0, 10)
            .unwrap();
        assert!(chunk.is_none());
    }

    #[test]
    fn test_content_chunk_security_edge_cases() {
        // Tests for HEALTH_PROBE security edge cases
        // See: dcpp_daemon.rs HEALTH_PROBE handler for daemon-level validation
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        let collection_id = "test:security";
        let data = b"Test content for security edge cases";

        let cid = compute_cid(data, Multicodec::Raw);
        storage.store(collection_id, &cid, data).unwrap();

        // Case 1: Offset exactly at EOF - should return empty
        let chunk = storage
            .get_content_chunk(collection_id, &cid, data.len() as u64, 10)
            .unwrap();
        assert_eq!(chunk, Some(vec![]), "Offset at EOF should return empty");

        // Case 2: Offset + length exceeds content - should return partial
        let chunk = storage
            .get_content_chunk(collection_id, &cid, 30, 100)
            .unwrap();
        assert!(chunk.is_some());
        let partial = chunk.unwrap();
        assert!(
            partial.len() < 100,
            "Should return partial data when length exceeds remaining"
        );
        assert_eq!(
            partial,
            &data[30..],
            "Should return correct partial content"
        );

        // Case 3: Large offset beyond file size - should return empty (not panic)
        // Note: u64::MAX causes I/O error on seek, so we test with a reasonable large offset
        let chunk = storage
            .get_content_chunk(collection_id, &cid, 1_000_000, 10)
            .unwrap();
        assert_eq!(
            chunk,
            Some(vec![]),
            "Large offset beyond file should return empty"
        );

        // Case 4: Zero offset, zero length (edge case)
        let chunk = storage
            .get_content_chunk(collection_id, &cid, 0, 0)
            .unwrap();
        assert_eq!(chunk, Some(vec![]), "Zero length should return empty");

        // NOTE: The daemon layer (dcpp_daemon.rs) adds additional validation:
        // - Rejects length > MAX_CHALLENGE_LENGTH (1 MiB) to prevent DoS
        // - Rejects length == 0 as invalid challenge
        // - Rejects empty responses (offset past EOF) as invalid challenge
    }

    #[test]
    fn test_verify_content() {
        let storage = MemoryStorage::new();
        let data = b"test content for CID verification";

        // Compute a valid CID
        let cid = compute_cid(data, Multicodec::Raw);

        // Verify correct content
        assert!(storage.verify_content(&cid, data).unwrap());

        // Verify incorrect content
        let tampered = b"tampered content";
        assert!(!storage.verify_content(&cid, tampered).unwrap());
    }

    #[test]
    fn test_store_verified() {
        let storage = MemoryStorage::new();
        let collection_id = "test:verified";
        let data = b"content to store with verification";

        // Store without expected CID - should compute and return CID
        let computed_cid = storage.store_verified(collection_id, None, data).unwrap();
        assert!(computed_cid.starts_with('b'), "Should be base32 CIDv1");

        // Verify content is stored
        assert!(storage.exists(collection_id, &computed_cid));

        // Retrieve and verify
        let retrieved = storage.retrieve(collection_id, &computed_cid).unwrap();
        assert_eq!(retrieved, Some(data.to_vec()));
    }

    #[test]
    fn test_store_verified_with_expected_cid() {
        let storage = MemoryStorage::new();
        let collection_id = "test:verified_expected";
        let data = b"content with expected CID";

        // Compute the expected CID
        let expected_cid = compute_cid(data, Multicodec::Raw);

        // Store with expected CID - should succeed
        let result = storage.store_verified(collection_id, Some(&expected_cid), data);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), expected_cid);
    }

    #[test]
    fn test_store_verified_cid_mismatch() {
        let storage = MemoryStorage::new();
        let collection_id = "test:mismatch";
        let data = b"original content";

        // Compute CID for different content
        let wrong_cid = compute_cid(b"different content", Multicodec::Raw);

        // Store with wrong CID should fail
        let result = storage.store_verified(collection_id, Some(&wrong_cid), data);
        assert!(result.is_err());
    }

    #[test]
    fn test_retrieve_verified() {
        let storage = MemoryStorage::new();
        let collection_id = "test:retrieve_verified";
        let data = b"content for verified retrieval";

        // Store with computed CID
        let cid = storage.store_verified(collection_id, None, data).unwrap();

        // Retrieve verified - should succeed
        let retrieved = storage.retrieve_verified(collection_id, &cid).unwrap();
        assert_eq!(retrieved, Some(data.to_vec()));
    }

    #[test]
    fn test_retrieve_verified_not_found() {
        let storage = MemoryStorage::new();
        let collection_id = "test:not_found";
        let fake_cid = compute_cid(b"nonexistent", Multicodec::Raw);

        // Retrieve nonexistent content
        let result = storage.retrieve_verified(collection_id, &fake_cid).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_filesystem_store_verified() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        let collection_id = "eth:0xBC4CA0";
        let data = b"filesystem verified content";

        // Store with computed CID
        let cid = storage.store_verified(collection_id, None, data).unwrap();

        // Verify retrieval works
        let retrieved = storage.retrieve_verified(collection_id, &cid).unwrap();
        assert_eq!(retrieved, Some(data.to_vec()));
    }

    // Genesis Storage Tests

    #[test]
    fn test_memory_genesis_basic() {
        let store = MemoryGenesisStore::new();
        let collection_id = "uuid:123e4567-e89b-12d3-a456-426614174000";
        let manifest_cid = "QmManifest1";

        // Record genesis
        let record = store
            .record_genesis(collection_id, manifest_cid, 1, Some(&[1, 2, 3]))
            .unwrap();
        assert_eq!(record.collection_id, collection_id);
        assert_eq!(record.manifest_cid, manifest_cid);
        assert_eq!(record.manifest_version, 1);
        assert_eq!(record.state, GenesisState::Trusted);

        // Get genesis
        let retrieved = store.get_genesis(collection_id).unwrap().unwrap();
        assert_eq!(retrieved.manifest_cid, manifest_cid);

        // Duplicate should fail
        assert!(store
            .record_genesis(collection_id, "QmOther", 1, None)
            .is_err());

        // Delete
        assert!(store.delete_genesis(collection_id).unwrap());
        assert!(store.get_genesis(collection_id).unwrap().is_none());
    }

    #[test]
    fn test_memory_genesis_conflict() {
        let store = MemoryGenesisStore::new();
        let collection_id = "uuid:123e4567-e89b-12d3-a456-426614174000";

        // Record initial genesis
        store
            .record_genesis(collection_id, "QmOriginal", 1, None)
            .unwrap();

        // Record same CID - no conflict
        let record = store.record_conflict(collection_id, "QmOriginal").unwrap();
        assert_eq!(record.state, GenesisState::Trusted);

        // Record different CID - conflict!
        let record = store.record_conflict(collection_id, "QmConflict1").unwrap();
        assert_eq!(record.state, GenesisState::Conflicted);
        assert!(record.conflict_cids.contains(&"QmConflict1".to_string()));

        // List conflicts
        let conflicts = store.list_conflicts().unwrap();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].collection_id, collection_id);
    }

    #[test]
    fn test_memory_genesis_resolve() {
        let store = MemoryGenesisStore::new();
        let collection_id = "uuid:123e4567-e89b-12d3-a456-426614174000";

        // Setup conflict
        store
            .record_genesis(collection_id, "QmOriginal", 1, None)
            .unwrap();
        store.record_conflict(collection_id, "QmConflict1").unwrap();

        // Cannot resolve non-conflicted collection
        let other = "uuid:other";
        store.record_genesis(other, "QmOther", 1, None).unwrap();
        assert!(store
            .resolve_conflict(other, "QmOther", None, None)
            .is_err());

        // Resolve with conflict CID
        let record = store
            .resolve_conflict(
                collection_id,
                "QmConflict1",
                Some("Newer manifest"),
                Some(&[9, 9, 9]),
            )
            .unwrap();
        assert_eq!(record.state, GenesisState::Resolved);
        assert_eq!(record.manifest_cid, "QmConflict1");
        assert!(record.resolved_at.is_some());

        // No more conflicts
        assert!(store.list_conflicts().unwrap().is_empty());
    }

    #[test]
    fn test_filesystem_genesis_basic() {
        let temp_dir = TempDir::new().unwrap();
        let store = FileSystemGenesisStore::new(temp_dir.path()).unwrap();
        let collection_id = "uuid:123e4567-e89b-12d3-a456-426614174000";

        // Record genesis
        let record = store
            .record_genesis(collection_id, "QmManifest", 1, None)
            .unwrap();
        assert_eq!(record.state, GenesisState::Trusted);

        // Get genesis
        let retrieved = store.get_genesis(collection_id).unwrap().unwrap();
        assert_eq!(retrieved.manifest_cid, "QmManifest");

        // Record conflict
        let record = store.record_conflict(collection_id, "QmConflict").unwrap();
        assert_eq!(record.state, GenesisState::Conflicted);

        // Resolve
        let record = store
            .resolve_conflict(collection_id, "QmConflict", Some("Test"), None)
            .unwrap();
        assert_eq!(record.state, GenesisState::Resolved);

        // Delete
        assert!(store.delete_genesis(collection_id).unwrap());
        assert!(store.get_genesis(collection_id).unwrap().is_none());
    }

    // =========================================================================
    // Phase 5C: Download State Persistence Tests
    // =========================================================================

    #[test]
    fn test_download_state_new() {
        let state = DownloadState::new("test:collection", [1u8; 32], 100);

        assert_eq!(state.collection_id, "test:collection");
        assert_eq!(state.info_hash, [1u8; 32]);
        assert_eq!(state.total_pieces, 100);
        assert!(state.have_pieces.is_empty());
        assert!(!state.is_complete());
        assert_eq!(state.completion(), 0.0);
    }

    #[test]
    fn test_download_state_completion() {
        let mut state = DownloadState::new("test:collection", [1u8; 32], 10);

        // Add some pieces
        state.have_pieces = vec![0, 2, 4, 6, 8];
        assert_eq!(state.completion(), 0.5);
        assert!(!state.is_complete());

        // Add remaining pieces
        state.have_pieces = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(state.completion(), 1.0);
        assert!(state.is_complete());
    }

    #[test]
    fn test_download_state_missing_pieces() {
        let mut state = DownloadState::new("test:collection", [1u8; 32], 5);
        state.have_pieces = vec![0, 2, 4];

        let missing = state.missing_pieces();
        assert_eq!(missing, vec![1, 3]);
    }

    #[test]
    fn test_filesystem_download_state_persistence() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();
        let collection_id = "test:download_state";

        // Create collection directory
        let collection_path = storage.collection_path_validated(collection_id).unwrap();
        std::fs::create_dir_all(&collection_path).unwrap();

        // Create and save download state
        let mut state = DownloadState::new(collection_id, [42u8; 32], 100);
        state.have_pieces = vec![0, 5, 10, 15, 20];
        state.magnet_uri = Some("magnet:?xt=test".to_string());

        storage.save_download_state(&state).unwrap();

        // Load and verify
        let loaded = storage.load_download_state(collection_id).unwrap().unwrap();
        assert_eq!(loaded.collection_id, collection_id);
        assert_eq!(loaded.info_hash, [42u8; 32]);
        assert_eq!(loaded.total_pieces, 100);
        assert_eq!(loaded.have_pieces, vec![0, 5, 10, 15, 20]);
        assert_eq!(loaded.magnet_uri, Some("magnet:?xt=test".to_string()));

        // Clear download state
        storage.clear_download_state(collection_id).unwrap();

        // Should be gone
        assert!(storage
            .load_download_state(collection_id)
            .unwrap()
            .is_none());
    }

    #[test]
    fn test_filesystem_update_download_progress() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();
        let collection_id = "test:progress";

        // Create collection directory
        let collection_path = storage.collection_path_validated(collection_id).unwrap();
        std::fs::create_dir_all(&collection_path).unwrap();

        // Create initial state
        let state = DownloadState::new(collection_id, [1u8; 32], 50);
        storage.save_download_state(&state).unwrap();

        // Update progress
        storage
            .update_download_progress(collection_id, &[5, 10, 15])
            .unwrap();

        let loaded = storage.load_download_state(collection_id).unwrap().unwrap();
        assert_eq!(loaded.have_pieces, vec![5, 10, 15]);

        // Update again (with duplicates)
        storage
            .update_download_progress(collection_id, &[10, 20, 25])
            .unwrap();

        let loaded = storage.load_download_state(collection_id).unwrap().unwrap();
        assert_eq!(loaded.have_pieces, vec![5, 10, 15, 20, 25]); // Sorted, no duplicates
    }

    #[test]
    fn test_filesystem_can_resume_download() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();
        let collection_id = "test:resume";
        let info_hash = [123u8; 32];

        // Create collection directory
        let collection_path = storage.collection_path_validated(collection_id).unwrap();
        std::fs::create_dir_all(&collection_path).unwrap();

        // No state yet
        assert!(storage
            .can_resume_download(collection_id, &info_hash)
            .unwrap()
            .is_none());

        // Save state
        let state = DownloadState::new(collection_id, info_hash, 100);
        storage.save_download_state(&state).unwrap();

        // Can resume with same info_hash
        assert!(storage
            .can_resume_download(collection_id, &info_hash)
            .unwrap()
            .is_some());

        // Cannot resume with different info_hash (torrent changed)
        let different_hash = [99u8; 32];
        assert!(storage
            .can_resume_download(collection_id, &different_hash)
            .unwrap()
            .is_none());

        // Old state should be cleared
        assert!(storage
            .load_download_state(collection_id)
            .unwrap()
            .is_none());
    }

    #[test]
    fn test_disk_space_check() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        // Should have some space available
        let available = storage.available_disk_space();
        assert!(available.is_ok());

        // Check for small amount should pass
        assert!(storage.check_disk_space(1024).unwrap());

        // Check for unreasonably large amount might fail
        // (but on systems with >1EB free it would pass, so we just test the function works)
        let _ = storage.check_disk_space(u64::MAX);
    }

    // =========================================================================
    // Phase 5D: Security Hardening Tests
    // =========================================================================

    #[test]
    fn test_validate_path_within_base() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        // Valid path within base
        let valid_path = temp_dir.path().join("test_collection").join("items");
        std::fs::create_dir_all(&valid_path).unwrap();

        let result = storage.validate_path(&valid_path);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_path_traversal_blocked() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        // Create base directory
        std::fs::create_dir_all(temp_dir.path()).unwrap();

        // Path traversal attempt
        let evil_path = temp_dir.path().join("..").join("etc").join("passwd");
        let result = storage.validate_path(&evil_path);

        // Should fail - path escapes base directory
        assert!(result.is_err());
        if let Err(e) = result {
            assert!(matches!(e, StorageSecurityError::PathTraversal(_)));
        }
    }

    #[test]
    fn test_storage_operations_reject_invalid_ids() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        // Attempt to use malicious collection ID
        let evil_id = "../../../tmp/evil";
        let data = b"test content";
        let cid = compute_cid(data, Multicodec::Raw);

        // Store should REJECT the invalid collection ID (not sanitize it)
        let result = storage.store(evil_id, &cid, data);
        assert!(
            result.is_err(),
            "Store should reject path traversal attempt"
        );

        // Verify error is the right type
        if let Err(e) = result {
            let error_string = e.to_string();
            assert!(
                error_string.contains("Invalid") || error_string.contains("character"),
                "Error should indicate invalid input: {}",
                error_string
            );
        }

        // The file should NOT be stored anywhere
        let evil_path = temp_dir
            .path()
            .join("..")
            .join("..")
            .join("..")
            .join("tmp")
            .join("evil");
        assert!(
            !evil_path.exists(),
            "Path traversal should not create files outside base"
        );
    }

    #[test]
    fn test_cid_validation_rejects_traversal() {
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        // Evil CID with path traversal - should be rejected
        let evil_cid = "../../../etc/passwd";
        let result = validate_cid_for_path(evil_cid);

        // Validation should fail
        assert!(
            result.is_err(),
            "CID validation should reject path traversal"
        );

        // Also test via storage operation
        let data = b"test content";
        let store_result = storage.store("valid-collection", evil_cid, data);
        assert!(store_result.is_err(), "Store should reject invalid CID");
    }

    #[test]
    fn test_manifest_path_traversal_in_items() {
        // Test that manifest items with path traversal are handled safely
        let temp_dir = TempDir::new().unwrap();
        let storage = FileSystemStorage::new(temp_dir.path()).unwrap();

        // Create collection
        let collection_id = "test:secure";
        let collection_path = storage.collection_path_validated(collection_id).unwrap();
        std::fs::create_dir_all(&collection_path).unwrap();

        // Try to store content with evil CID
        let evil_cids = vec![
            "../../../etc/passwd",
            "..\\..\\..\\Windows\\System32\\config\\SAM",
            "bafk../../escape",
            "\0null\0byte",
            "valid_but_/../hidden",
        ];

        for evil_cid in evil_cids {
            let data = b"test data";
            // Storage should reject invalid CIDs rather than sanitize them.
            let store_result = storage.store(collection_id, evil_cid, data);
            assert!(
                store_result.is_err(),
                "Store should reject invalid CID input"
            );

            // Direct path building should also fail validation.
            let item_path_result = storage.item_path_validated(collection_id, evil_cid);
            assert!(
                item_path_result.is_err(),
                "Item path should reject invalid CID input"
            );
        }
    }

    #[test]
    fn test_empty_collection_id_validation() {
        // New validation rejects empty IDs
        assert!(FileSystemStorage::validate_collection_id("").is_err());
        assert!(FileSystemStorage::validate_collection_id("   ").is_err());
    }

    #[test]
    fn test_unicode_collection_id_validation() {
        // New validation rejects unicode characters for security
        assert!(FileSystemStorage::validate_collection_id("test-中文-тест").is_err());
        assert!(FileSystemStorage::validate_collection_id("emoji-🎉-test").is_err());
        // ASCII is accepted
        assert!(FileSystemStorage::validate_collection_id("test-123").is_ok());
    }

    #[test]
    fn test_validate_cid_multibase() {
        // Valid base32lower CID (b prefix)
        assert!(validate_cid_for_path(
            "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e"
        )
        .is_ok());

        // Valid base58btc CID (z prefix)
        assert!(validate_cid_for_path("zQmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG").is_ok());

        // Valid hex CID (f prefix)
        assert!(validate_cid_for_path("f01551220deadbeef").is_ok());

        // Invalid: empty CID
        assert!(validate_cid_for_path("").is_err());

        // Invalid: unicode in CID
        assert!(validate_cid_for_path("bafкреи12345").is_err());

        // Invalid: path traversal characters
        assert!(validate_cid_for_path("b../etc/passwd").is_err());
    }
}
