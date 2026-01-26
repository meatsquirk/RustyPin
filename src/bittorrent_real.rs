//! Real BitTorrent Implementation using librqbit
//!
//! This module provides a production-ready BitTorrent backend for DCPP
//! using librqbit, which supports BitTorrent v2 (BEP 52).
//!
//! Enable with: `cargo build --features bittorrent`

#[cfg(feature = "bittorrent")]
/// Real BitTorrent backend implementation using librqbit.
pub mod real_backend {
    use std::collections::HashMap;
    use std::fs;
    use std::io::{Read, Seek};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, RwLock};

    use librqbit::{AddTorrent, AddTorrentOptions, ManagedTorrent, Session, SessionOptions};
    use sha1::Sha1;
    use sha2::{Digest, Sha256};
    use tokio::runtime::Runtime;

    use crate::bittorrent::{
        BitTorrentBackend, TorrentFile, TorrentMetadata, TorrentStats, TorrentStatus,
    };
    use crate::error::{Error, Result};

    /// BEP52 block size for merkle tree leaf nodes (16 KiB).
    const BEP52_BLOCK_SIZE: usize = 16 * 1024;

    /// Configuration for the real BitTorrent backend.
    #[derive(Debug, Clone)]
    pub struct RealBackendConfig {
        /// Directory for downloaded content
        pub download_dir: PathBuf,
        /// Listen port for BitTorrent (0 = auto)
        pub listen_port: u16,
        /// Enable DHT
        pub enable_dht: bool,
        /// Enable peer exchange
        pub enable_pex: bool,
        /// Maximum concurrent downloads
        pub max_concurrent_downloads: usize,
        /// Maximum upload rate (bytes/sec, 0 = unlimited)
        pub max_upload_rate: u64,
        /// Maximum download rate (bytes/sec, 0 = unlimited)
        pub max_download_rate: u64,
    }

    impl Default for RealBackendConfig {
        fn default() -> Self {
            Self {
                download_dir: PathBuf::from("./downloads"),
                listen_port: 0,
                enable_dht: true,
                enable_pex: true,
                max_concurrent_downloads: 10,
                max_upload_rate: 0,
                max_download_rate: 0,
            }
        }
    }

    /// Real BitTorrent backend using librqbit.
    pub struct RealBitTorrentBackend {
        config: RealBackendConfig,
        session: Option<Arc<Session>>,
        runtime: Runtime,
        torrents: RwLock<HashMap<[u8; 32], TorrentHandle>>,
    }

    struct TorrentHandle {
        managed: Arc<ManagedTorrent>,
        metadata: TorrentMetadata,
        download_dir: PathBuf,
    }

    impl RealBitTorrentBackend {
        /// Create a new real BitTorrent backend.
        pub fn new(config: RealBackendConfig) -> Result<Self> {
            let runtime = Runtime::new().map_err(|e| Error::Io(std::io::Error::other(e)))?;

            Ok(Self {
                config,
                session: None,
                runtime,
                torrents: RwLock::new(HashMap::new()),
            })
        }

        /// Start the BitTorrent session.
        pub fn start(&mut self) -> Result<()> {
            if self.session.is_some() {
                return Ok(());
            }

            let config = self.config.clone();
            let session = self.runtime.block_on(async {
                let opts = SessionOptions {
                    disable_dht: !config.enable_dht,
                    listen_port_range: if config.listen_port == 0 {
                        None
                    } else {
                        Some(config.listen_port..config.listen_port + 1)
                    },
                    ..Default::default()
                };

                Session::new_with_opts(config.download_dir.clone(), opts)
                    .await
                    .map_err(|e| Error::Io(std::io::Error::other(e.to_string())))
            })?;

            self.session = Some(session);
            Ok(())
        }

        /// Stop the BitTorrent session.
        pub fn stop(&mut self) -> Result<()> {
            if let Some(session) = self.session.take() {
                self.runtime.block_on(async {
                    // Session cleanup is handled by Drop
                    drop(session);
                });
            }
            Ok(())
        }

        fn get_session(&self) -> Result<Arc<Session>> {
            self.session.clone().ok_or_else(|| {
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "BitTorrent session not started",
                ))
            })
        }

        /// Refresh metadata for a torrent from librqbit.
        /// This should be called after metadata has been downloaded from peers.
        pub fn refresh_metadata(&self, info_hash: &[u8; 32]) -> Result<bool> {
            let mut torrents = self.torrents.write().unwrap();
            let handle = match torrents.get_mut(info_hash) {
                Some(h) => h,
                None => return Ok(false),
            };

            // Check if metadata is already populated
            if !handle.metadata.files.is_empty() && handle.metadata.total_size > 0 {
                return Ok(true); // Already have metadata
            }

            // Try to get metadata from librqbit
            let stats = handle.managed.stats();
            if stats.total_bytes == 0 {
                // Metadata not yet available
                return Ok(false);
            }

            // Update metadata from stats
            handle.metadata.total_size = stats.total_bytes;

            // Get file info from the handle if available
            // librqbit provides file info through the torrent info
            let info_result = handle.managed.with_metadata(|info| {
                let files = info.info.iter_file_details()?;
                let mut torrent_files = Vec::new();
                let piece_length = handle.metadata.piece_length;

                for file_details in files {
                    let path = file_details.filename.to_string()?;
                    let size = file_details.len;

                    // For magnet links, we don't have piece hashes until fully downloaded
                    // Store empty hashes and compute them lazily when files are available
                    let num_pieces = size.div_ceil(piece_length);
                    let piece_hashes = vec![[0u8; 32]; num_pieces as usize];

                    torrent_files.push(TorrentFile {
                        path: PathBuf::from(path),
                        size,
                        piece_hashes,
                    });
                }

                Ok::<_, anyhow::Error>(torrent_files)
            });

            if let Ok(Ok(files)) = info_result {
                handle.metadata.files = files;
            }

            // Calculate total pieces from stats
            let piece_length = handle.metadata.piece_length;
            let total_pieces = if piece_length > 0 {
                stats.total_bytes.div_ceil(piece_length)
            } else {
                0
            };

            // Initialize v1 piece hashes placeholder (will be filled as pieces download)
            if handle.metadata.piece_hashes_v1.is_empty() && total_pieces > 0 {
                handle.metadata.piece_hashes_v1 = vec![[0u8; 20]; total_pieces as usize];
            }

            Ok(true)
        }

        /// Compute and cache piece hashes for downloaded files.
        /// This should be called when files are downloaded to enable verification.
        ///
        /// Returns `Ok(true)` if all files were processed and hashes computed,
        /// `Ok(false)` if the torrent was not found or files are incomplete.
        pub fn compute_piece_hashes(&self, info_hash: &[u8; 32]) -> Result<bool> {
            let mut torrents = self.torrents.write().unwrap();
            let handle = match torrents.get_mut(info_hash) {
                Some(h) => h,
                None => return Ok(false),
            };

            let piece_length = handle.metadata.piece_length;
            let download_dir = handle.download_dir.clone();

            // Track whether all files exist - we only mark hashes as complete
            // if we computed hashes over the complete data set
            let mut all_files_exist = true;
            let mut any_file_exists = false;

            // Compute hashes for each file
            for file in &mut handle.metadata.files {
                let file_path = download_dir.join(&file.path);
                if !file_path.exists() {
                    all_files_exist = false;
                    continue; // File not yet downloaded
                }

                any_file_exists = true;
                // Read file and compute piece roots
                let file_data = fs::read(&file_path)?;
                file.piece_hashes = compute_file_piece_roots(&file_data, piece_length);
            }

            // Also compute v1 piece hashes (SHA-1 of concatenated data) without
            // loading the full data set into memory.
            // Only mark as complete if ALL files were included in the hash computation.
            // Computing hashes over partial data would make subsequent v1 verification
            // produce incorrect results.
            let (piece_hashes_v1, any_data) = compute_v1_piece_hashes_from_files(
                &download_dir,
                &handle.metadata.files,
                piece_length,
            )?;

            if any_data {
                handle.metadata.piece_hashes_v1 = piece_hashes_v1;
                // CRITICAL: Only mark v1 hashes as complete if ALL files were processed.
                // If some files are missing, the computed hashes are over partial data
                // and cannot be used for correct v1 piece verification.
                handle.metadata.v1_hashes_complete = all_files_exist;

                if !all_files_exist {
                    log::warn!(
                        "compute_piece_hashes: Some files missing for torrent {:?}. \
                         v1 hashes computed over partial data (v1_hashes_complete=false).",
                        hex::encode(&info_hash[..8])
                    );
                }
            }

            // Return true only if all files were successfully processed
            Ok(all_files_exist && any_file_exists)
        }
    }

    /// Walk a directory and collect all files with their relative paths and sizes.
    fn collect_files(dir: &Path, base: &Path) -> Result<Vec<(PathBuf, u64)>> {
        let mut files = Vec::new();

        if dir.is_file() {
            let size = fs::metadata(dir)?.len();
            let rel_path = dir.strip_prefix(base).unwrap_or(dir).to_path_buf();
            files.push((rel_path, size));
            return Ok(files);
        }

        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                files.extend(collect_files(&path, base)?);
            } else if path.is_file() {
                let size = entry.metadata()?.len();
                let rel_path = path.strip_prefix(base).unwrap_or(&path).to_path_buf();
                files.push((rel_path, size));
            }
        }

        // Sort files by path for deterministic output
        files.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(files)
    }

    /// Read all file contents concatenated for piece hashing.
    fn read_files_concat(source_dir: &Path, files: &[(PathBuf, u64)]) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        for (rel_path, _size) in files {
            let full_path = source_dir.join(rel_path);
            let mut file = fs::File::open(&full_path)?;
            file.read_to_end(&mut data)?;
        }
        Ok(data)
    }

    /// Compute SHA-1 piece hashes for BitTorrent v1.
    fn compute_v1_piece_hashes(data: &[u8], piece_length: u64) -> Vec<[u8; 20]> {
        let mut hashes = Vec::new();
        let piece_len = piece_length as usize;

        if piece_len == 0 {
            return hashes;
        }

        for chunk in data.chunks(piece_len) {
            let mut hasher = Sha1::new();
            hasher.update(chunk);
            let hash = hasher.finalize();
            let mut piece_hash = [0u8; 20];
            piece_hash.copy_from_slice(&hash);
            hashes.push(piece_hash);
        }

        hashes
    }

    /// Compute SHA-1 piece hashes for BitTorrent v1 from on-disk files.
    fn compute_v1_piece_hashes_from_files(
        download_dir: &Path,
        files: &[TorrentFile],
        piece_length: u64,
    ) -> Result<(Vec<[u8; 20]>, bool)> {
        let piece_len = piece_length as usize;
        if piece_len == 0 {
            return Ok((Vec::new(), false));
        }

        let mut hashes = Vec::new();
        let mut hasher = Sha1::new();
        let mut current_len = 0usize;
        let mut any_data = false;
        let mut buffer = vec![0u8; 64 * 1024];

        for file in files {
            let file_path = download_dir.join(&file.path);
            if !file_path.exists() {
                continue;
            }

            let mut file_handle = fs::File::open(&file_path)?;
            loop {
                let bytes_read = file_handle.read(&mut buffer)?;
                if bytes_read == 0 {
                    break;
                }
                any_data = true;
                let mut offset = 0usize;
                while offset < bytes_read {
                    let remaining = piece_len - current_len;
                    let take = remaining.min(bytes_read - offset);
                    hasher.update(&buffer[offset..offset + take]);
                    current_len += take;
                    offset += take;
                    if current_len == piece_len {
                        let digest = hasher.finalize_reset();
                        let mut piece_hash = [0u8; 20];
                        piece_hash.copy_from_slice(&digest);
                        hashes.push(piece_hash);
                        current_len = 0;
                    }
                }
            }
        }

        if current_len > 0 {
            let digest = hasher.finalize();
            let mut piece_hash = [0u8; 20];
            piece_hash.copy_from_slice(&digest);
            hashes.push(piece_hash);
        }

        Ok((hashes, any_data))
    }

    /// Compute SHA-256 block hashes for BEP52 merkle tree leaf nodes.
    /// Each block is 16 KiB as per BEP52 specification.
    fn compute_block_hashes(data: &[u8]) -> Vec<[u8; 32]> {
        let mut hashes = Vec::new();

        for chunk in data.chunks(BEP52_BLOCK_SIZE) {
            let mut hasher = Sha256::new();
            hasher.update(chunk);
            let hash = hasher.finalize();
            let mut block_hash = [0u8; 32];
            block_hash.copy_from_slice(&hash);
            hashes.push(block_hash);
        }

        hashes
    }

    /// Compute the BEP52 padding hash for a given merkle tree layer.
    /// Layer 0 is the leaf layer, where the padding hash is SHA-256 of 16 KiB of zeros.
    /// Higher layers use SHA-256(child_padding || child_padding).
    fn compute_padding_hash(layer: usize) -> [u8; 32] {
        use std::sync::OnceLock;

        // Cache the leaf layer padding hash (SHA-256 of 16 KiB zeros)
        static LEAF_PADDING: OnceLock<[u8; 32]> = OnceLock::new();
        let leaf_padding = LEAF_PADDING.get_or_init(|| {
            let zeros = vec![0u8; BEP52_BLOCK_SIZE];
            let hash = Sha256::digest(&zeros);
            let mut result = [0u8; 32];
            result.copy_from_slice(&hash);
            result
        });

        if layer == 0 {
            return *leaf_padding;
        }

        // For higher layers, recursively compute padding hash
        let child_padding = compute_padding_hash(layer - 1);
        let mut hasher = Sha256::new();
        hasher.update(child_padding);
        hasher.update(child_padding);
        let hash = hasher.finalize();
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        result
    }

    /// Build a merkle tree from leaf hashes and return the root.
    /// Uses SHA-256 to hash pairs of nodes per BEP52.
    /// Padding uses the hash of imaginary zero blocks, not literal zero bytes.
    fn compute_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.is_empty() {
            // Empty file has hash of empty string per BEP52
            let hash = Sha256::digest(b"");
            let mut root = [0u8; 32];
            root.copy_from_slice(&hash);
            return root;
        }

        if leaves.len() == 1 {
            return leaves[0];
        }

        // Build tree level by level
        let mut current_level: Vec<[u8; 32]> = leaves.to_vec();
        let layer: usize = 0;

        // Pad to power of 2 for balanced tree using BEP52 padding hashes
        let target_len = current_level.len().next_power_of_two();
        let padding_hash = compute_padding_hash(layer);
        while current_level.len() < target_len {
            current_level.push(padding_hash);
        }

        while current_level.len() > 1 {
            let mut next_level = Vec::with_capacity(current_level.len() / 2);

            for pair in current_level.chunks(2) {
                let mut hasher = Sha256::new();
                hasher.update(pair[0]);
                hasher.update(pair[1]);
                let hash = hasher.finalize();
                let mut node = [0u8; 32];
                node.copy_from_slice(&hash);
                next_level.push(node);
            }

            current_level = next_level;
        }

        current_level[0]
    }

    /// Compute the piece root for a file per BEP52.
    /// Each piece is hashed as a merkle tree of 16 KiB blocks.
    fn compute_piece_root(piece_data: &[u8]) -> [u8; 32] {
        let block_hashes = compute_block_hashes(piece_data);
        compute_merkle_root(&block_hashes)
    }

    /// Compute per-file piece roots for BEP52.
    /// Returns a vector of piece roots for the file, where each piece root
    /// is the merkle root of its 16 KiB blocks.
    fn compute_file_piece_roots(file_data: &[u8], piece_length: u64) -> Vec<[u8; 32]> {
        let piece_len = piece_length as usize;
        let mut piece_roots = Vec::new();

        if piece_len == 0 {
            return piece_roots;
        }

        for chunk in file_data.chunks(piece_len) {
            piece_roots.push(compute_piece_root(chunk));
        }

        piece_roots
    }

    /// BEP52 pieces root: merkle root of all piece roots for a file.
    fn compute_pieces_root(piece_roots: &[[u8; 32]]) -> [u8; 32] {
        compute_merkle_root(piece_roots)
    }

    /// Bencode writer for deterministic, canonical encoding.
    struct BencodeWriter {
        buf: Vec<u8>,
    }

    impl BencodeWriter {
        fn new() -> Self {
            Self { buf: Vec::new() }
        }

        fn dict_start(&mut self) {
            self.buf.push(b'd');
        }

        fn list_start(&mut self) {
            self.buf.push(b'l');
        }

        fn end(&mut self) {
            self.buf.push(b'e');
        }

        fn string(&mut self, s: &str) {
            self.buf
                .extend_from_slice(format!("{}:", s.len()).as_bytes());
            self.buf.extend_from_slice(s.as_bytes());
        }

        fn bytes(&mut self, b: &[u8]) {
            self.buf
                .extend_from_slice(format!("{}:", b.len()).as_bytes());
            self.buf.extend_from_slice(b);
        }

        fn int(&mut self, n: u64) {
            self.buf.extend_from_slice(format!("i{}e", n).as_bytes());
        }

        fn append_raw(&mut self, data: &[u8]) {
            self.buf.extend_from_slice(data);
        }

        fn into_inner(self) -> Vec<u8> {
            self.buf
        }
    }

    /// Per-file info for BEP52 file tree.
    struct FileTreeEntry {
        /// File path components (for nested structure)
        path_components: Vec<String>,
        /// File size
        size: u64,
        /// Pieces root (merkle root of piece roots)
        pieces_root: [u8; 32],
    }

    /// Build BEP52 file tree bencoded structure.
    /// The file tree is a nested dictionary keyed by path components.
    fn build_file_tree_bencode(entries: &[FileTreeEntry]) -> Vec<u8> {
        // Build nested dictionary structure
        // For simplicity, we handle the common case of flat or simple nested files

        let mut writer = BencodeWriter::new();
        writer.dict_start();

        // Sort entries by path for deterministic output
        let mut sorted_entries: Vec<&FileTreeEntry> = entries.iter().collect();
        sorted_entries.sort_by(|a, b| a.path_components.cmp(&b.path_components));

        // Group by first path component
        let mut current_dir: Option<&str> = None;
        let mut dir_entries: Vec<&FileTreeEntry> = Vec::new();

        for entry in &sorted_entries {
            if entry.path_components.len() == 1 {
                // Top-level file
                let filename = &entry.path_components[0];
                writer.string(filename);
                writer.dict_start();
                // Empty string key contains file attributes
                writer.append_raw(b"0:");
                writer.dict_start();
                writer.string("length");
                writer.int(entry.size);
                writer.string("pieces root");
                writer.bytes(&entry.pieces_root);
                writer.end(); // attrs dict end
                writer.end(); // file dict end
            } else {
                // Nested file - handle first component as directory
                let dir = &entry.path_components[0];

                if current_dir.is_some() && current_dir != Some(dir) {
                    // Flush previous directory
                    if !dir_entries.is_empty() {
                        // Recursively build subdirectory
                        let sub_entries: Vec<FileTreeEntry> = dir_entries
                            .iter()
                            .map(|e| FileTreeEntry {
                                path_components: e.path_components[1..].to_vec(),
                                size: e.size,
                                pieces_root: e.pieces_root,
                            })
                            .collect();
                        if let Some(dir_name) = current_dir {
                            writer.string(dir_name);
                            writer.append_raw(&build_file_tree_bencode(&sub_entries));
                        }
                        dir_entries.clear();
                    }
                }

                current_dir = Some(dir);
                dir_entries.push(entry);
            }
        }

        // Flush remaining directory entries
        if let Some(dir) = current_dir {
            if !dir_entries.is_empty() {
                let sub_entries: Vec<FileTreeEntry> = dir_entries
                    .iter()
                    .map(|e| FileTreeEntry {
                        path_components: e.path_components[1..].to_vec(),
                        size: e.size,
                        pieces_root: e.pieces_root,
                    })
                    .collect();
                writer.string(dir);
                writer.append_raw(&build_file_tree_bencode(&sub_entries));
            }
        }

        writer.end(); // dict end
        writer.into_inner()
    }

    /// Compute v1 infohash (SHA-1 of bencoded info dict).
    fn compute_v1_infohash(
        name: &str,
        piece_length: u64,
        piece_hashes: &[[u8; 20]],
        files: &[(PathBuf, u64)],
        total_size: u64,
    ) -> [u8; 20] {
        // Build a canonical bencoded info dict with lexicographically sorted keys.
        let mut writer = BencodeWriter::new();
        writer.dict_start();

        if files.len() == 1 {
            writer.string("length");
            writer.int(total_size);
        } else {
            writer.string("files");
            writer.list_start();
            let mut sorted_files: Vec<&(PathBuf, u64)> = files.iter().collect();
            sorted_files.sort_by(|a, b| a.0.cmp(&b.0));
            for (path, size) in sorted_files {
                writer.dict_start();
                writer.string("length");
                writer.int(*size);
                writer.string("path");
                writer.list_start();
                for component in path.components() {
                    let s = component.as_os_str().to_string_lossy();
                    writer.string(&s);
                }
                writer.end(); // path list end
                writer.end(); // file dict end
            }
            writer.end(); // files list end
        }

        writer.string("name");
        writer.string(name);
        writer.string("piece length");
        writer.int(piece_length);
        writer.string("pieces");
        let mut pieces = Vec::with_capacity(piece_hashes.len() * 20);
        for hash in piece_hashes {
            pieces.extend_from_slice(hash);
        }
        writer.bytes(&pieces);
        writer.end(); // dict end

        let info = writer.into_inner();
        let result = Sha1::digest(&info);
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&result);
        hash
    }

    /// Compute v2 infohash (SHA-256 of bencoded info dict with meta version 2).
    ///
    /// Per BEP52, the info dict contains:
    /// - "file tree": nested dict of files with their pieces roots
    /// - "meta version": integer 2
    /// - "name": torrent name
    /// - "piece length": piece size in bytes
    ///
    /// Keys must be sorted lexicographically for deterministic encoding.
    fn compute_v2_infohash(
        name: &str,
        piece_length: u64,
        file_tree_entries: &[FileTreeEntry],
    ) -> [u8; 32] {
        // Build properly bencoded info dictionary
        // Keys must be in sorted order: "file tree", "meta version", "name", "piece length"
        let mut writer = BencodeWriter::new();
        writer.dict_start();

        // "file tree" (key: "9:file tree")
        writer.string("file tree");
        writer.append_raw(&build_file_tree_bencode(file_tree_entries));

        // "meta version" (key: "12:meta version")
        writer.string("meta version");
        writer.int(2);

        // "name" (key: "4:name")
        writer.string("name");
        writer.string(name);

        // "piece length" (key: "12:piece length")
        writer.string("piece length");
        writer.int(piece_length);
        writer.end(); // dict end

        // Hash the bencoded info dict
        let info = writer.into_inner();
        let hash = Sha256::digest(&info);
        let mut result = [0u8; 32];
        result.copy_from_slice(&hash);
        result
    }

    impl BitTorrentBackend for RealBitTorrentBackend {
        fn create_torrent(
            &self,
            source_dir: &Path,
            piece_length: u64,
            name: &str,
        ) -> Result<TorrentMetadata> {
            // Collect all files in the source directory
            let files = collect_files(source_dir, source_dir)?;
            if files.is_empty() {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "No files found in source directory",
                )));
            }

            // Calculate total size
            let total_size: u64 = files.iter().map(|(_, size)| *size).sum();

            // Read all file contents concatenated for v1
            let data = read_files_concat(source_dir, &files)?;

            // Compute piece hashes for v1 (SHA-1)
            let piece_hashes_v1 = compute_v1_piece_hashes(&data, piece_length);

            // Compute v1 infohash
            let info_hash_v1 =
                compute_v1_infohash(name, piece_length, &piece_hashes_v1, &files, total_size);

            // For v2, compute per-file piece roots (BEP52 compliant)
            let mut file_tree_entries = Vec::new();
            let mut torrent_files = Vec::new();

            for (path, size) in &files {
                // Read individual file data
                let file_path = source_dir.join(path);
                let file_data = fs::read(&file_path)?;

                // Compute per-file piece roots (merkle roots of pieces)
                let piece_roots = compute_file_piece_roots(&file_data, piece_length);

                // Compute pieces root (merkle root of piece roots)
                let pieces_root = compute_pieces_root(&piece_roots);

                // Build path components for file tree
                let path_components: Vec<String> = path
                    .components()
                    .filter_map(|c| {
                        if let std::path::Component::Normal(s) = c {
                            s.to_str().map(|s| s.to_string())
                        } else {
                            None
                        }
                    })
                    .collect();

                file_tree_entries.push(FileTreeEntry {
                    path_components,
                    size: *size,
                    pieces_root,
                });

                torrent_files.push(TorrentFile {
                    path: path.clone(),
                    size: *size,
                    piece_hashes: piece_roots, // Per-file piece roots, not global
                });
            }

            // Compute v2 infohash with proper file tree
            let info_hash = compute_v2_infohash(name, piece_length, &file_tree_entries);

            // Build hybrid magnet URI with both v1 and v2 hashes
            let magnet_uri = format!(
                "magnet:?xt=urn:btih:{}&xt=urn:btmh:1220{}",
                hex::encode(info_hash_v1),
                hex::encode(info_hash)
            );

            Ok(TorrentMetadata {
                info_hash,
                info_hash_v1: Some(info_hash_v1),
                piece_length,
                files: torrent_files,
                total_size,
                magnet_uri,
                piece_hashes_v1,
                v1_hashes_complete: true, // Hashes computed during torrent creation
            })
        }

        fn add_magnet(&mut self, magnet_uri: &str, download_dir: &Path) -> Result<[u8; 32]> {
            let session = self.get_session()?;

            let info_hash = self.runtime.block_on(async {
                let opts = AddTorrentOptions {
                    output_folder: Some(download_dir.to_string_lossy().to_string()),
                    ..Default::default()
                };

                let add_torrent = AddTorrent::from_url(magnet_uri);

                let response = session
                    .add_torrent(add_torrent, Some(opts))
                    .await
                    .map_err(|e| {
                        Error::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            e.to_string(),
                        ))
                    })?;

                let handle = response.into_handle().ok_or_else(|| {
                    Error::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Failed to get torrent handle",
                    ))
                })?;

                // Extract info hash from the handle
                let info = handle.info_hash();
                let mut hash = [0u8; 32];

                // librqbit uses 20-byte v1 hash, pad to 32 for v2 compatibility
                let bytes = &info.0;
                hash[..bytes.len().min(32)].copy_from_slice(&bytes[..bytes.len().min(32)]);

                // Extract v1 infohash
                let mut info_hash_v1 = [0u8; 20];
                info_hash_v1.copy_from_slice(&info.0);

                let metadata = TorrentMetadata {
                    info_hash: hash,
                    info_hash_v1: Some(info_hash_v1),
                    piece_length: 262144,
                    files: vec![],
                    total_size: 0,
                    magnet_uri: magnet_uri.to_string(),
                    piece_hashes_v1: vec![],
                    v1_hashes_complete: false, // Hashes populated on-demand via compute_piece_hashes()
                };

                self.torrents.write().unwrap().insert(
                    hash,
                    TorrentHandle {
                        managed: handle,
                        metadata,
                        download_dir: download_dir.to_path_buf(),
                    },
                );

                Ok::<[u8; 32], Error>(hash)
            })?;

            Ok(info_hash)
        }

        fn add_torrent(
            &mut self,
            metadata: TorrentMetadata,
            download_dir: &Path,
        ) -> Result<[u8; 32]> {
            // Add via magnet URI
            self.add_magnet(&metadata.magnet_uri, download_dir)
        }

        fn remove_torrent(&mut self, info_hash: &[u8; 32]) -> Result<bool> {
            let mut torrents = self.torrents.write().unwrap();
            if let Some(handle) = torrents.remove(info_hash) {
                // Torrent removal is handled when the handle is dropped
                drop(handle);
                return Ok(true);
            }
            Ok(false)
        }

        fn get_status(&self, info_hash: &[u8; 32]) -> Option<TorrentStatus> {
            let torrents = self.torrents.read().unwrap();
            torrents.get(info_hash).map(|handle| {
                let stats = handle.managed.stats();
                if stats.progress_bytes == stats.total_bytes && stats.total_bytes > 0 {
                    TorrentStatus::Seeding
                } else {
                    // Check live stats for activity
                    // Speed.mbps is megabits per second, convert to bytes: mbps * 1_000_000 / 8
                    let is_active = stats
                        .live
                        .as_ref()
                        .map(|live| live.upload_speed.mbps > 0.0 || live.download_speed.mbps > 0.0)
                        .unwrap_or(false);

                    if is_active {
                        TorrentStatus::Downloading
                    } else {
                        TorrentStatus::Metadata
                    }
                }
            })
        }

        fn get_stats(&self, info_hash: &[u8; 32]) -> Option<TorrentStats> {
            let torrents = self.torrents.read().unwrap();
            torrents.get(info_hash).map(|handle| {
                let stats = handle.managed.stats();
                let piece_length = handle.metadata.piece_length;

                // Calculate piece counts from bytes
                let total_pieces = if piece_length > 0 {
                    stats.total_bytes.div_ceil(piece_length)
                } else {
                    0
                };
                let have_pieces = if piece_length > 0 && stats.total_bytes > 0 {
                    (stats.progress_bytes * total_pieces) / stats.total_bytes
                } else {
                    0
                };

                // Extract live stats if available
                // Speed.mbps is megabits per second, convert to bytes: mbps * 125_000
                let (download_rate, upload_rate, connected_peers) = stats
                    .live
                    .as_ref()
                    .map(|live| {
                        (
                            (live.download_speed.mbps * 125_000.0) as u64,
                            (live.upload_speed.mbps * 125_000.0) as u64,
                            live.snapshot.peer_stats.queued
                                + live.snapshot.peer_stats.connecting
                                + live.snapshot.peer_stats.live,
                        )
                    })
                    .unwrap_or((0, 0, 0));

                TorrentStats {
                    total_size: stats.total_bytes,
                    downloaded: stats.progress_bytes,
                    uploaded: stats.uploaded_bytes,
                    total_pieces,
                    have_pieces,
                    connected_peers,
                    download_rate,
                    upload_rate,
                }
            })
        }

        fn pause(&mut self, info_hash: &[u8; 32]) -> Result<()> {
            let session = self.get_session()?;
            let torrents = self.torrents.read().unwrap();
            if let Some(handle) = torrents.get(info_hash) {
                let managed = handle.managed.clone();
                self.runtime.block_on(async {
                    let _ = session.pause(&managed).await;
                });
            }
            Ok(())
        }

        fn resume(&mut self, info_hash: &[u8; 32]) -> Result<()> {
            let session = self.get_session()?;
            let torrents = self.torrents.read().unwrap();
            if let Some(handle) = torrents.get(info_hash) {
                let managed = handle.managed.clone();
                self.runtime.block_on(async {
                    let _ = session.unpause(&managed).await;
                });
            }
            Ok(())
        }

        fn get_piece(&self, info_hash: &[u8; 32], piece_index: u64) -> Result<Option<Vec<u8>>> {
            let torrents = self.torrents.read().unwrap();
            let handle = match torrents.get(info_hash) {
                Some(h) => h,
                None => return Ok(None),
            };

            // Check if we have this piece
            let stats = handle.managed.stats();
            let piece_length = handle.metadata.piece_length;
            let total_pieces = if piece_length > 0 {
                stats.total_bytes.div_ceil(piece_length)
            } else {
                0
            };

            if piece_index >= total_pieces {
                return Ok(None);
            }

            // Check if metadata is populated (required for magnet-added torrents)
            // If files is empty but stats show content, metadata needs refresh via refresh_metadata()
            if handle.metadata.files.is_empty() {
                if stats.total_bytes > 0 {
                    // Metadata available from librqbit but not yet populated locally
                    // Caller should call refresh_metadata() first
                    return Err(Error::Protocol(
                        "Torrent metadata not populated. Call refresh_metadata() first."
                            .to_string(),
                    ));
                }
                // Metadata not yet received from peers
                return Ok(None);
            }

            if handle.metadata.total_size == 0 {
                // Metadata shows no content - likely still waiting for metadata from peers
                return Ok(None);
            }

            // Read piece data from downloaded files on disk
            // Map piece index to file(s) and byte ranges
            let piece_len = piece_length as usize;
            let start_byte = piece_index as usize * piece_len;
            let end_byte =
                ((piece_index + 1) as usize * piece_len).min(handle.metadata.total_size as usize);
            let piece_size = end_byte - start_byte;

            if piece_size == 0 {
                return Ok(None);
            }

            let mut piece_data = Vec::with_capacity(piece_size);
            let mut current_byte = 0usize;

            // Iterate through files to find piece data
            for file in &handle.metadata.files {
                let file_start = current_byte;
                let file_end = current_byte + file.size as usize;

                // Check if this file contains any of the piece
                if file_end > start_byte && file_start < end_byte {
                    // Calculate the overlap
                    let read_start = start_byte.saturating_sub(file_start);
                    let read_end = (end_byte - file_start).min(file.size as usize);

                    // Read from file
                    let file_path = handle.download_dir.join(&file.path);
                    if file_path.exists() {
                        let mut f = fs::File::open(&file_path)?;
                        f.seek(std::io::SeekFrom::Start(read_start as u64))?;

                        let bytes_to_read = read_end - read_start;
                        let mut buffer = vec![0u8; bytes_to_read];
                        f.read_exact(&mut buffer)?;
                        piece_data.extend_from_slice(&buffer);
                    } else {
                        // File doesn't exist yet (downloading)
                        return Ok(None);
                    }
                }

                current_byte = file_end;

                // Stop if we've read all the piece data
                if piece_data.len() >= piece_size {
                    break;
                }
            }

            if piece_data.is_empty() {
                // Try reading from single-file torrent layout
                // librqbit may store single-file torrents directly
                if handle.metadata.files.len() == 1 {
                    let file = &handle.metadata.files[0];
                    let file_path = handle.download_dir.join(&file.path);
                    if file_path.exists() {
                        let mut f = fs::File::open(&file_path)?;
                        f.seek(std::io::SeekFrom::Start(start_byte as u64))?;

                        let mut buffer = vec![0u8; piece_size];
                        let bytes_read = f.read(&mut buffer)?;
                        buffer.truncate(bytes_read);
                        return Ok(Some(buffer));
                    }
                }
                return Ok(None);
            }

            Ok(Some(piece_data))
        }

        fn verify_piece(
            &self,
            info_hash: &[u8; 32],
            piece_index: u64,
            data: &[u8],
        ) -> Result<bool> {
            let torrents = self.torrents.read().unwrap();
            let handle = match torrents.get(info_hash) {
                Some(h) => h,
                None => return Ok(false),
            };

            let piece_idx = piece_index as usize;
            let piece_length = handle.metadata.piece_length as usize;

            // BEP 52: Prefer v2 verification (SHA-256) over v1 (SHA-1) when available.
            // v2 uses per-file piece roots with merkle trees of 16 KiB blocks.
            // We try v2 first because:
            // 1. SHA-256 is cryptographically stronger than SHA-1
            // 2. Per-file piece roots allow partial verification
            // 3. v1 hashes may be placeholders (not computed) for magnet-added torrents

            // Try v2 verification first using per-file piece roots
            if !handle.metadata.files.is_empty() && piece_length > 0 {
                // Calculate which file(s) this piece belongs to
                let global_start_byte = piece_idx * piece_length;
                let global_end_byte = global_start_byte + data.len();
                let mut file_offset = 0usize;

                for file in &handle.metadata.files {
                    let file_start = file_offset;
                    let file_end = file_offset + file.size as usize;

                    // Check if this piece falls entirely within this file
                    if global_start_byte >= file_start && global_end_byte <= file_end {
                        // Calculate the piece index within this file
                        let byte_offset_in_file = global_start_byte - file_start;
                        let file_piece_idx = byte_offset_in_file / piece_length;

                        // Check if we have valid v2 hashes for this file piece
                        // (non-empty and not all zeros - placeholder detection)
                        if file_piece_idx < file.piece_hashes.len() {
                            let expected_root = &file.piece_hashes[file_piece_idx];
                            // Check if this is a placeholder (all zeros)
                            let is_placeholder = expected_root.iter().all(|&b| b == 0);
                            if !is_placeholder {
                                // For BEP52, verify using merkle root of 16 KiB blocks
                                let computed_root = compute_piece_root(data);
                                return Ok(&computed_root == expected_root);
                            }
                        }
                    }

                    file_offset = file_end;
                }
            }

            // Fall back to v1 verification (SHA-1) - uses global piece index
            // Only use v1 if v1_hashes_complete is true (not placeholders)
            if piece_idx < handle.metadata.piece_hashes_v1.len()
                && handle.metadata.v1_hashes_complete
            {
                let expected_hash = &handle.metadata.piece_hashes_v1[piece_idx];
                let mut hasher = Sha1::new();
                hasher.update(data);
                let computed = hasher.finalize();
                let mut computed_hash = [0u8; 20];
                computed_hash.copy_from_slice(&computed);
                return Ok(&computed_hash == expected_hash);
            }
            // v1 hashes exist but are placeholders - continue to fail closed

            // FAIL CLOSED: If we have no hashes to verify against, reject the piece.
            // This is a security-critical decision - we cannot accept unverified data.
            // The caller should ensure metadata is populated before attempting verification.
            //
            // Possible causes:
            // - Torrent added via magnet link and metadata not yet fetched
            // - compute_piece_hashes() not called after files downloaded
            // - Files partially downloaded (v1_hashes_complete=false)
            Err(Error::Protocol(format!(
                "Cannot verify piece {}: no valid hash data available. \
                 v1_hashes_complete={}, files_count={}. \
                 Call compute_piece_hashes() after files are fully downloaded.",
                piece_index,
                handle.metadata.v1_hashes_complete,
                handle.metadata.files.len()
            )))
        }

        fn compute_piece_hashes(&self, info_hash: &[u8; 32]) -> Result<bool> {
            RealBitTorrentBackend::compute_piece_hashes(self, info_hash)
        }

        fn refresh_metadata(&self, info_hash: &[u8; 32]) -> Result<bool> {
            RealBitTorrentBackend::refresh_metadata(self, info_hash)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::bittorrent::BitTorrentBackend;
        use std::fs;
        use std::path::PathBuf;
        use tempfile::tempdir;

        // ============ RealBackendConfig tests ============

        #[test]
        fn test_real_backend_config_default() {
            let config = RealBackendConfig::default();
            assert_eq!(config.download_dir, PathBuf::from("./downloads"));
            assert_eq!(config.listen_port, 0);
            assert!(config.enable_dht);
            assert!(config.enable_pex);
            assert_eq!(config.max_concurrent_downloads, 10);
            assert_eq!(config.max_upload_rate, 0);
            assert_eq!(config.max_download_rate, 0);
        }

        #[test]
        fn test_real_backend_config_custom() {
            let config = RealBackendConfig {
                download_dir: PathBuf::from("/tmp/test"),
                listen_port: 6881,
                enable_dht: false,
                enable_pex: false,
                max_concurrent_downloads: 5,
                max_upload_rate: 1000000,
                max_download_rate: 500000,
            };
            assert_eq!(config.download_dir, PathBuf::from("/tmp/test"));
            assert_eq!(config.listen_port, 6881);
            assert!(!config.enable_dht);
            assert!(!config.enable_pex);
            assert_eq!(config.max_concurrent_downloads, 5);
            assert_eq!(config.max_upload_rate, 1000000);
            assert_eq!(config.max_download_rate, 500000);
        }

        #[test]
        fn test_real_backend_config_clone() {
            let config = RealBackendConfig::default();
            let cloned = config.clone();
            assert_eq!(config.download_dir, cloned.download_dir);
            assert_eq!(config.listen_port, cloned.listen_port);
            assert_eq!(config.enable_dht, cloned.enable_dht);
        }

        #[test]
        fn test_real_backend_config_debug() {
            let config = RealBackendConfig::default();
            let debug_str = format!("{:?}", config);
            assert!(debug_str.contains("RealBackendConfig"));
            assert!(debug_str.contains("download_dir"));
        }

        // ============ RealBitTorrentBackend creation tests ============

        #[test]
        fn test_real_backend_new_success() {
            let config = RealBackendConfig::default();
            let result = RealBitTorrentBackend::new(config);
            assert!(result.is_ok());
        }

        #[test]
        fn test_real_backend_new_custom_config() {
            let temp_dir = tempdir().unwrap();
            let config = RealBackendConfig {
                download_dir: temp_dir.path().to_path_buf(),
                listen_port: 0,
                enable_dht: false,
                enable_pex: true,
                max_concurrent_downloads: 3,
                max_upload_rate: 0,
                max_download_rate: 0,
            };
            let result = RealBitTorrentBackend::new(config);
            assert!(result.is_ok());
        }

        #[test]
        fn test_real_backend_session_not_started() {
            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            // Session should not be started initially
            let session_result = backend.get_session();
            assert!(session_result.is_err());
        }

        #[test]
        fn test_real_backend_get_status_unknown_hash() {
            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let unknown_hash = [0u8; 32];
            assert!(backend.get_status(&unknown_hash).is_none());
        }

        #[test]
        fn test_real_backend_get_stats_unknown_hash() {
            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let unknown_hash = [0u8; 32];
            assert!(backend.get_stats(&unknown_hash).is_none());
        }

        // ============ Helper function tests ============

        #[test]
        fn test_compute_v1_piece_hashes_empty() {
            let data: &[u8] = &[];
            let hashes = compute_v1_piece_hashes(data, 16384);
            assert!(hashes.is_empty());
        }

        #[test]
        fn test_compute_v1_piece_hashes_single_piece() {
            let data = vec![0u8; 1000];
            let hashes = compute_v1_piece_hashes(&data, 16384);
            assert_eq!(hashes.len(), 1);
            assert_eq!(hashes[0].len(), 20); // SHA-1 is 20 bytes
        }

        #[test]
        fn test_compute_v1_piece_hashes_multiple_pieces() {
            let data = vec![0u8; 50000];
            let hashes = compute_v1_piece_hashes(&data, 16384);
            // 50000 / 16384 = 3.05, so 4 pieces
            assert_eq!(hashes.len(), 4);
        }

        #[test]
        fn test_compute_v1_piece_hashes_deterministic() {
            let data = b"Hello, BitTorrent!";
            let hashes1 = compute_v1_piece_hashes(data, 1024);
            let hashes2 = compute_v1_piece_hashes(data, 1024);
            assert_eq!(hashes1, hashes2);
        }

        #[test]
        fn test_compute_block_hashes_empty() {
            let data: &[u8] = &[];
            let hashes = compute_block_hashes(data);
            assert!(hashes.is_empty());
        }

        #[test]
        fn test_compute_block_hashes_single_block() {
            let data = vec![0u8; 1000]; // Less than 16 KiB
            let hashes = compute_block_hashes(&data);
            assert_eq!(hashes.len(), 1);
            assert_eq!(hashes[0].len(), 32); // SHA-256 is 32 bytes
        }

        #[test]
        fn test_compute_block_hashes_multiple_blocks() {
            let data = vec![0u8; 50000]; // ~3 blocks of 16 KiB
            let hashes = compute_block_hashes(&data);
            // 50000 / 16384 = 3.05, so 4 blocks
            assert_eq!(hashes.len(), 4);
        }

        #[test]
        fn test_compute_merkle_root_empty() {
            let leaves: &[[u8; 32]] = &[];
            let root = compute_merkle_root(leaves);
            // Empty data should return hash of empty string
            assert_eq!(root.len(), 32);
        }

        #[test]
        fn test_compute_merkle_root_single_leaf() {
            let leaf = [1u8; 32];
            let root = compute_merkle_root(&[leaf]);
            // Single leaf is the root
            assert_eq!(root, leaf);
        }

        #[test]
        fn test_compute_merkle_root_two_leaves() {
            let leaf1 = [1u8; 32];
            let leaf2 = [2u8; 32];
            let root = compute_merkle_root(&[leaf1, leaf2]);
            // Root should be hash of both leaves
            assert_ne!(root, leaf1);
            assert_ne!(root, leaf2);
        }

        #[test]
        fn test_compute_merkle_root_deterministic() {
            let leaves = vec![[1u8; 32], [2u8; 32], [3u8; 32]];
            let root1 = compute_merkle_root(&leaves);
            let root2 = compute_merkle_root(&leaves);
            assert_eq!(root1, root2);
        }

        #[test]
        fn test_compute_piece_root() {
            let data = vec![0u8; 32768]; // 2 blocks of 16 KiB
            let root = compute_piece_root(&data);
            assert_eq!(root.len(), 32);
        }

        #[test]
        fn test_compute_file_piece_roots_single_piece() {
            let data = vec![0u8; 1000];
            let roots = compute_file_piece_roots(&data, 16384);
            assert_eq!(roots.len(), 1);
        }

        #[test]
        fn test_compute_file_piece_roots_multiple_pieces() {
            let data = vec![0u8; 50000];
            let roots = compute_file_piece_roots(&data, 16384);
            assert_eq!(roots.len(), 4); // 50000 / 16384 = 3.05 -> 4 pieces
        }

        // ============ Bencode helper tests ============

        #[test]
        fn test_bencode_string() {
            let mut writer = BencodeWriter::new();
            writer.string("hello");
            assert_eq!(writer.into_inner(), b"5:hello".to_vec());
        }

        #[test]
        fn test_bencode_string_empty() {
            let mut writer = BencodeWriter::new();
            writer.string("");
            assert_eq!(writer.into_inner(), b"0:".to_vec());
        }

        #[test]
        fn test_bencode_bytes() {
            let data = [1u8, 2, 3, 4];
            let mut writer = BencodeWriter::new();
            writer.bytes(&data);
            let encoded = writer.into_inner();
            assert_eq!(&encoded[..2], b"4:");
            assert_eq!(&encoded[2..], &data);
        }

        #[test]
        fn test_bencode_int() {
            let mut writer = BencodeWriter::new();
            writer.int(42);
            assert_eq!(writer.into_inner(), b"i42e".to_vec());
        }

        #[test]
        fn test_bencode_int_zero() {
            let mut writer = BencodeWriter::new();
            writer.int(0);
            assert_eq!(writer.into_inner(), b"i0e".to_vec());
        }

        #[test]
        fn test_bencode_int_large() {
            let mut writer = BencodeWriter::new();
            writer.int(1234567890);
            assert_eq!(writer.into_inner(), b"i1234567890e".to_vec());
        }

        // ============ collect_files tests ============

        #[test]
        fn test_collect_files_single_file() {
            let temp_dir = tempdir().unwrap();
            let file_path = temp_dir.path().join("test.txt");
            fs::write(&file_path, "hello world").unwrap();

            let files = collect_files(&file_path, temp_dir.path()).unwrap();
            assert_eq!(files.len(), 1);
            assert_eq!(files[0].0, PathBuf::from("test.txt"));
            assert_eq!(files[0].1, 11); // "hello world" is 11 bytes
        }

        #[test]
        fn test_collect_files_directory() {
            let temp_dir = tempdir().unwrap();

            fs::write(temp_dir.path().join("a.txt"), "aaa").unwrap();
            fs::write(temp_dir.path().join("b.txt"), "bbbbb").unwrap();

            let files = collect_files(temp_dir.path(), temp_dir.path()).unwrap();
            assert_eq!(files.len(), 2);

            // Files should be sorted
            assert_eq!(files[0].0, PathBuf::from("a.txt"));
            assert_eq!(files[0].1, 3);
            assert_eq!(files[1].0, PathBuf::from("b.txt"));
            assert_eq!(files[1].1, 5);
        }

        #[test]
        fn test_collect_files_nested_directory() {
            let temp_dir = tempdir().unwrap();

            let subdir = temp_dir.path().join("subdir");
            fs::create_dir(&subdir).unwrap();

            fs::write(temp_dir.path().join("root.txt"), "root").unwrap();
            fs::write(subdir.join("nested.txt"), "nested").unwrap();

            let files = collect_files(temp_dir.path(), temp_dir.path()).unwrap();
            assert_eq!(files.len(), 2);
        }

        #[test]
        fn test_collect_files_empty_directory() {
            let temp_dir = tempdir().unwrap();
            let files = collect_files(temp_dir.path(), temp_dir.path()).unwrap();
            assert!(files.is_empty());
        }

        // ============ read_files_concat tests ============

        #[test]
        fn test_read_files_concat_single_file() {
            let temp_dir = tempdir().unwrap();
            let file_path = temp_dir.path().join("test.txt");
            fs::write(&file_path, "hello").unwrap();

            let files = vec![(PathBuf::from("test.txt"), 5u64)];
            let data = read_files_concat(temp_dir.path(), &files).unwrap();
            assert_eq!(data, b"hello");
        }

        #[test]
        fn test_read_files_concat_multiple_files() {
            let temp_dir = tempdir().unwrap();
            fs::write(temp_dir.path().join("a.txt"), "aaa").unwrap();
            fs::write(temp_dir.path().join("b.txt"), "bbb").unwrap();

            let files = vec![
                (PathBuf::from("a.txt"), 3u64),
                (PathBuf::from("b.txt"), 3u64),
            ];
            let data = read_files_concat(temp_dir.path(), &files).unwrap();
            assert_eq!(data, b"aaabbb");
        }

        // ============ create_torrent tests (without network) ============

        #[test]
        fn test_create_torrent_single_file() {
            // Create a directory with a single file (the expected use case)
            let temp_dir = tempdir().unwrap();
            fs::write(
                temp_dir.path().join("test_file.txt"),
                "This is test content for torrent creation",
            )
            .unwrap();

            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            // Pass the directory, not the file
            let metadata = backend
                .create_torrent(temp_dir.path(), 16384, "test_torrent")
                .unwrap();

            assert!(!metadata.info_hash.iter().all(|&b| b == 0));
            assert!(metadata.info_hash_v1.is_some());
            assert_eq!(metadata.piece_length, 16384);
            assert_eq!(metadata.files.len(), 1);
            assert_eq!(metadata.total_size, 41); // "This is test content for torrent creation" is 41 bytes
            assert!(metadata.magnet_uri.starts_with("magnet:?"));
        }

        #[test]
        fn test_create_torrent_directory() {
            let temp_dir = tempdir().unwrap();
            fs::write(temp_dir.path().join("file1.txt"), "content one").unwrap();
            fs::write(temp_dir.path().join("file2.txt"), "content two").unwrap();

            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let metadata = backend
                .create_torrent(temp_dir.path(), 16384, "multi_file_torrent")
                .unwrap();

            assert_eq!(metadata.files.len(), 2);
            assert_eq!(metadata.total_size, 22); // 11 + 11 bytes
        }

        #[test]
        fn test_create_torrent_empty_directory_fails() {
            let temp_dir = tempdir().unwrap();

            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let result = backend.create_torrent(temp_dir.path(), 16384, "empty_torrent");
            assert!(result.is_err());
        }

        #[test]
        fn test_create_torrent_magnet_uri_format() {
            let temp_dir = tempdir().unwrap();
            fs::write(temp_dir.path().join("test.txt"), "test").unwrap();

            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let metadata = backend
                .create_torrent(temp_dir.path(), 16384, "test")
                .unwrap();

            // Magnet URI should contain both v1 and v2 hashes
            assert!(metadata.magnet_uri.contains("urn:btih:"));
            assert!(metadata.magnet_uri.contains("urn:btmh:1220"));
        }

        // ============ remove_torrent tests ============

        #[test]
        fn test_remove_torrent_unknown_hash() {
            let config = RealBackendConfig::default();
            let mut backend = RealBitTorrentBackend::new(config).unwrap();

            let unknown_hash = [0u8; 32];
            let result = backend.remove_torrent(&unknown_hash).unwrap();
            assert!(!result);
        }

        // ============ stop without start tests ============

        #[test]
        fn test_stop_without_start() {
            let config = RealBackendConfig::default();
            let mut backend = RealBitTorrentBackend::new(config).unwrap();

            // Stop should succeed even if never started
            let result = backend.stop();
            assert!(result.is_ok());
        }

        // ============ pause/resume without session tests ============

        #[test]
        fn test_pause_without_session() {
            let config = RealBackendConfig::default();
            let mut backend = RealBitTorrentBackend::new(config).unwrap();

            let hash = [0u8; 32];
            let result = backend.pause(&hash);
            assert!(result.is_err()); // Should fail - session not started
        }

        #[test]
        fn test_resume_without_session() {
            let config = RealBackendConfig::default();
            let mut backend = RealBitTorrentBackend::new(config).unwrap();

            let hash = [0u8; 32];
            let result = backend.resume(&hash);
            assert!(result.is_err()); // Should fail - session not started
        }

        // ============ get_piece tests ============

        #[test]
        fn test_get_piece_unknown_hash() {
            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let unknown_hash = [0u8; 32];
            let result = backend.get_piece(&unknown_hash, 0).unwrap();
            assert!(result.is_none());
        }

        // ============ verify_piece tests ============

        #[test]
        fn test_verify_piece_unknown_hash() {
            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let unknown_hash = [0u8; 32];
            let data = vec![0u8; 100];
            let result = backend.verify_piece(&unknown_hash, 0, &data).unwrap();
            assert!(!result);
        }

        // ============ refresh_metadata tests ============

        #[test]
        fn test_refresh_metadata_unknown_hash() {
            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let unknown_hash = [0u8; 32];
            let result = backend.refresh_metadata(&unknown_hash).unwrap();
            assert!(!result);
        }

        // ============ compute_piece_hashes tests ============

        #[test]
        fn test_compute_piece_hashes_unknown_hash() {
            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let unknown_hash = [0u8; 32];
            let result = backend.compute_piece_hashes(&unknown_hash).unwrap();
            assert!(!result);
        }

        // ============ BEP52 Golden Vector Tests ============
        //
        // These tests validate the merkle tree and infohash computations against
        // known values to ensure interoperability with other BEP52 implementations.

        #[test]
        fn test_bep52_padding_hash_leaf_layer() {
            // BEP52: leaf layer padding is SHA-256 of 16 KiB of zeros
            let zeros = vec![0u8; BEP52_BLOCK_SIZE];
            let expected_padding = Sha256::digest(&zeros);

            let computed_padding = compute_padding_hash(0);

            assert_eq!(
                computed_padding,
                expected_padding.as_slice(),
                "Leaf layer padding must be SHA-256 of 16 KiB zeros"
            );

            // Verify the computed padding hash is deterministic and non-zero
            // The exact value is: SHA-256 of 16384 zero bytes
            let known_hash_hex = "4fe7b59af6de3b665b67788cc2f99892ab827efae3a467342b3bb4e3bc8e5bfe";
            assert_eq!(
                hex::encode(computed_padding),
                known_hash_hex,
                "Leaf padding hash must match SHA-256 of 16 KiB zeros"
            );
        }

        #[test]
        fn test_bep52_padding_hash_internal_layers() {
            // Layer 1 padding = SHA-256(layer0_padding || layer0_padding)
            let layer0_padding = compute_padding_hash(0);
            let mut hasher = Sha256::new();
            hasher.update(layer0_padding);
            hasher.update(layer0_padding);
            let expected_layer1 = hasher.finalize();

            let computed_layer1 = compute_padding_hash(1);
            assert_eq!(
                computed_layer1,
                expected_layer1.as_slice(),
                "Layer 1 padding must be hash of two layer 0 paddings"
            );

            // Layer 2 padding = SHA-256(layer1_padding || layer1_padding)
            let mut hasher2 = Sha256::new();
            hasher2.update(computed_layer1);
            hasher2.update(computed_layer1);
            let expected_layer2 = hasher2.finalize();

            let computed_layer2 = compute_padding_hash(2);
            assert_eq!(
                computed_layer2,
                expected_layer2.as_slice(),
                "Layer 2 padding must be hash of two layer 1 paddings"
            );
        }

        #[test]
        fn test_bep52_merkle_root_with_padding() {
            // Test with 3 leaves (requires padding to 4)
            let leaf1 = [1u8; 32];
            let leaf2 = [2u8; 32];
            let leaf3 = [3u8; 32];

            let root = compute_merkle_root(&[leaf1, leaf2, leaf3]);

            // Compute expected root manually:
            // Level 0: [leaf1, leaf2, leaf3, padding_hash_0]
            // Level 1: [hash(leaf1||leaf2), hash(leaf3||padding_hash_0)]
            // Level 2: [hash(level1[0]||level1[1])]
            let padding = compute_padding_hash(0);

            let mut h1 = Sha256::new();
            h1.update(leaf1);
            h1.update(leaf2);
            let pair1: [u8; 32] = h1.finalize().into();

            let mut h2 = Sha256::new();
            h2.update(leaf3);
            h2.update(padding);
            let pair2: [u8; 32] = h2.finalize().into();

            let mut h_root = Sha256::new();
            h_root.update(pair1);
            h_root.update(pair2);
            let expected_root: [u8; 32] = h_root.finalize().into();

            assert_eq!(
                root, expected_root,
                "Merkle root with padding must use BEP52 padding hashes"
            );
        }

        #[test]
        fn test_bep52_golden_vector_single_block() {
            // Golden vector: a single 16 KiB block of 'A' bytes
            let data = vec![0x41u8; BEP52_BLOCK_SIZE]; // 16 KiB of 'A'
            let piece_root = compute_piece_root(&data);

            // For a single block, the piece root is just the hash of that block
            let expected = Sha256::digest(&data);
            assert_eq!(
                piece_root,
                expected.as_slice(),
                "Single block piece root should be block hash"
            );

            // Golden vector hash for 16 KiB of 'A' (0x41)
            // SHA-256 of 16384 bytes of 0x41
            let known_hash_hex = "1bd4db450abc8914c2fac721cace2704ff4c16028e6d07293154dad289835694";
            assert_eq!(hex::encode(piece_root), known_hash_hex);
        }

        #[test]
        fn test_bep52_golden_vector_two_blocks() {
            // Golden vector: 2 blocks (32 KiB) of different data
            let mut data = vec![0x41u8; BEP52_BLOCK_SIZE]; // First block: 'A'
            data.extend(vec![0x42u8; BEP52_BLOCK_SIZE]); // Second block: 'B'

            let piece_root = compute_piece_root(&data);

            // For two blocks, root = hash(hash(block1) || hash(block2))
            let hash1 = Sha256::digest(&data[..BEP52_BLOCK_SIZE]);
            let hash2 = Sha256::digest(&data[BEP52_BLOCK_SIZE..]);

            let mut h = Sha256::new();
            h.update(hash1);
            h.update(hash2);
            let expected: [u8; 32] = h.finalize().into();

            assert_eq!(
                piece_root, expected,
                "Two-block piece root should be hash of both block hashes"
            );
        }

        #[test]
        fn test_bep52_golden_vector_three_blocks() {
            // Golden vector: 3 blocks (48 KiB) - tests padding behavior
            let mut data = vec![0x41u8; BEP52_BLOCK_SIZE];
            data.extend(vec![0x42u8; BEP52_BLOCK_SIZE]);
            data.extend(vec![0x43u8; BEP52_BLOCK_SIZE]);

            let piece_root = compute_piece_root(&data);

            // For 3 blocks: pad to 4, then build tree
            let hash1 = Sha256::digest(&data[..BEP52_BLOCK_SIZE]);
            let hash2 = Sha256::digest(&data[BEP52_BLOCK_SIZE..2 * BEP52_BLOCK_SIZE]);
            let hash3 = Sha256::digest(&data[2 * BEP52_BLOCK_SIZE..]);
            let padding = compute_padding_hash(0);

            // Level 1
            let mut h1 = Sha256::new();
            h1.update(hash1);
            h1.update(hash2);
            let pair1: [u8; 32] = h1.finalize().into();

            let mut h2 = Sha256::new();
            h2.update(hash3);
            h2.update(padding);
            let pair2: [u8; 32] = h2.finalize().into();

            // Root
            let mut h_root = Sha256::new();
            h_root.update(pair1);
            h_root.update(pair2);
            let expected: [u8; 32] = h_root.finalize().into();

            assert_eq!(
                piece_root, expected,
                "Three-block piece root must use proper BEP52 padding"
            );
        }

        #[test]
        fn test_bep52_infohash_deterministic() {
            // Create a torrent twice with the same content and verify identical infohash
            let temp_dir1 = tempdir().unwrap();
            let temp_dir2 = tempdir().unwrap();

            let content = b"Deterministic content for BEP52 infohash test";
            fs::write(temp_dir1.path().join("test.txt"), content).unwrap();
            fs::write(temp_dir2.path().join("test.txt"), content).unwrap();

            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let metadata1 = backend
                .create_torrent(temp_dir1.path(), 16384, "test")
                .unwrap();
            let metadata2 = backend
                .create_torrent(temp_dir2.path(), 16384, "test")
                .unwrap();

            assert_eq!(
                metadata1.info_hash, metadata2.info_hash,
                "Same content must produce identical v2 infohash"
            );
            assert_eq!(
                metadata1.info_hash_v1, metadata2.info_hash_v1,
                "Same content must produce identical v1 infohash"
            );
        }

        #[test]
        fn test_bep52_infohash_changes_with_content() {
            // Different content must produce different infohash
            let temp_dir1 = tempdir().unwrap();
            let temp_dir2 = tempdir().unwrap();

            fs::write(temp_dir1.path().join("test.txt"), b"Content A").unwrap();
            fs::write(temp_dir2.path().join("test.txt"), b"Content B").unwrap();

            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let metadata1 = backend
                .create_torrent(temp_dir1.path(), 16384, "test")
                .unwrap();
            let metadata2 = backend
                .create_torrent(temp_dir2.path(), 16384, "test")
                .unwrap();

            assert_ne!(
                metadata1.info_hash, metadata2.info_hash,
                "Different content must produce different v2 infohash"
            );
        }

        #[test]
        fn test_bep52_infohash_changes_with_name() {
            // Same content but different name must produce different infohash
            let temp_dir = tempdir().unwrap();
            fs::write(temp_dir.path().join("test.txt"), b"Same content").unwrap();

            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let metadata1 = backend
                .create_torrent(temp_dir.path(), 16384, "name_one")
                .unwrap();
            let metadata2 = backend
                .create_torrent(temp_dir.path(), 16384, "name_two")
                .unwrap();

            assert_ne!(
                metadata1.info_hash, metadata2.info_hash,
                "Different torrent names must produce different v2 infohash"
            );
        }

        #[test]
        fn test_bep52_piece_length_affects_merkle_tree() {
            // Different piece lengths should produce different piece roots
            let temp_dir = tempdir().unwrap();
            // Create content larger than default piece length
            let content = vec![0x41u8; 65536]; // 64 KiB
            fs::write(temp_dir.path().join("large.txt"), &content).unwrap();

            let config = RealBackendConfig::default();
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let metadata1 = backend
                .create_torrent(temp_dir.path(), 16384, "test")
                .unwrap();
            let metadata2 = backend
                .create_torrent(temp_dir.path(), 32768, "test")
                .unwrap();

            // Piece hashes should differ because piece boundaries differ
            assert_ne!(
                metadata1.files[0].piece_hashes.len(),
                metadata2.files[0].piece_hashes.len(),
                "Different piece lengths should produce different piece counts"
            );
        }

        // ============ Positive-path tests for backend operations ============

        #[test]
        fn test_verify_piece_with_valid_torrent() {
            // Create a torrent and verify pieces can be checked
            let temp_dir = tempdir().unwrap();
            let content = b"Test content for piece verification";
            fs::write(temp_dir.path().join("test.txt"), content).unwrap();

            let config = RealBackendConfig {
                download_dir: temp_dir.path().to_path_buf(),
                ..Default::default()
            };
            let backend = RealBitTorrentBackend::new(config).unwrap();

            let metadata = backend
                .create_torrent(temp_dir.path(), 16384, "test")
                .unwrap();

            // The piece hashes should be computable
            assert!(!metadata.piece_hashes_v1.is_empty());
            assert!(!metadata.files[0].piece_hashes.is_empty());

            // Verify the v1 piece hash is correct
            let mut hasher = Sha1::new();
            hasher.update(content);
            let expected_v1_hash = hasher.finalize();
            assert_eq!(
                &metadata.piece_hashes_v1[0][..],
                expected_v1_hash.as_slice(),
                "v1 piece hash should match SHA-1 of content"
            );

            // Verify the v2 piece root is correct
            let block_hashes = compute_block_hashes(content);
            let expected_piece_root = compute_merkle_root(&block_hashes);
            assert_eq!(
                metadata.files[0].piece_hashes[0], expected_piece_root,
                "v2 piece root should match computed merkle root"
            );
        }

        #[test]
        fn test_compute_pieces_root_single_piece() {
            // For a single piece, pieces_root equals the piece root
            let piece_root = [42u8; 32];
            let pieces_root = compute_pieces_root(&[piece_root]);
            assert_eq!(pieces_root, piece_root);
        }

        #[test]
        fn test_compute_pieces_root_multiple_pieces() {
            // For multiple pieces, pieces_root is the merkle root of piece roots
            let piece_root1 = [1u8; 32];
            let piece_root2 = [2u8; 32];
            let piece_root3 = [3u8; 32];

            let pieces_root = compute_pieces_root(&[piece_root1, piece_root2, piece_root3]);

            // Should match manual computation
            let expected = compute_merkle_root(&[piece_root1, piece_root2, piece_root3]);
            assert_eq!(pieces_root, expected);
        }
    }
}

#[cfg(not(feature = "bittorrent"))]
pub mod real_backend {
    //! Stub module when bittorrent feature is not enabled.

    /// Stub error for when BitTorrent is not available.
    #[derive(Debug)]
    pub struct BitTorrentNotAvailable;

    impl std::fmt::Display for BitTorrentNotAvailable {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "bittorrent feature is not enabled. Enable it with: cargo build --features bittorrent"
            )
        }
    }

    impl std::error::Error for BitTorrentNotAvailable {}
}

pub use real_backend::*;
