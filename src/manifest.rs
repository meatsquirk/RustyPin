//! DCPP Collection Manifest Structures
//!
//! This module defines the Manifest and Item structures as specified in Section 8
//! of the DCPP/1.0 Wire Protocol specification.

use crate::error::{Error, Result};
use crate::types::{
    unix_timestamp_secs, AccessMode, CollectionType, ItemStatus, MediaType, SourceType, StorageType,
};
use serde::{Deserialize, Serialize};

/// Protocol version string
pub const PROTOCOL_VERSION: &str = "dcpp/1.0";

/// Default shard size in bytes (1 GB)
pub const DEFAULT_SHARD_SIZE: u64 = 1_073_741_824;

/// Default probe interval in seconds (24 hours)
pub const DEFAULT_PROBE_INTERVAL: u32 = 86400;

/// Threshold for using external items index (10,000 items)
pub const EXTERNAL_INDEX_THRESHOLD: u32 = 10_000;

/// Encryption configuration for private collections - Section 3.4
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncryptionConfig {
    /// Encryption algorithm (always "aes-256-gcm" for now)
    pub algorithm: String,
    /// Identifier for current Collection Key
    pub key_id: String,
}

impl EncryptionConfig {
    /// Create a new encryption config with AES-256-GCM
    pub fn aes256gcm(key_id: impl Into<String>) -> Self {
        Self {
            algorithm: "aes-256-gcm".to_string(),
            key_id: key_id.into(),
        }
    }
}

/// Source information for blockchain-sourced content
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourceInfo {
    /// Source type
    #[serde(rename = "type")]
    pub source_type: SourceType,
    /// Chain identifier (if blockchain)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    /// Contract address (if blockchain)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
}

impl SourceInfo {
    /// Create blockchain source info
    pub fn blockchain(chain: impl Into<String>, contract: impl Into<String>) -> Self {
        Self {
            source_type: SourceType::Blockchain,
            chain: Some(chain.into()),
            contract: Some(contract.into()),
        }
    }

    /// Create user-generated source info
    pub fn user_generated() -> Self {
        Self {
            source_type: SourceType::UserGenerated,
            chain: None,
            contract: None,
        }
    }

    /// Create import source info
    pub fn import() -> Self {
        Self {
            source_type: SourceType::Import,
            chain: None,
            contract: None,
        }
    }
}

/// Sub-collection information for hierarchical collections
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubCollection {
    /// Sub-collection ID
    pub id: String,
    /// Human-readable name
    pub name: String,
    /// Folder path (e.g., "/photos/2024")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Number of items in this sub-collection
    pub item_count: u32,
}

/// Sharding configuration for large collections - Section 11
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShardingConfig {
    /// Whether sharding is enabled
    pub enabled: bool,
    /// Number of shards
    pub shard_count: u32,
    /// Target bytes per shard
    pub shard_size_bytes: u64,
}

impl ShardingConfig {
    /// Create a new sharding config
    pub fn new(shard_count: u32) -> Self {
        Self {
            enabled: true,
            shard_count,
            shard_size_bytes: DEFAULT_SHARD_SIZE,
        }
    }

    /// Create sharding config with custom shard size
    pub fn with_size(shard_count: u32, shard_size_bytes: u64) -> Self {
        Self {
            enabled: true,
            shard_count,
            shard_size_bytes,
        }
    }

    /// Create disabled sharding config
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            shard_count: 0,
            shard_size_bytes: 0,
        }
    }
}

/// BitTorrent information - Section 12
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TorrentInfo {
    /// BitTorrent v2 infohash
    pub infohash: String,
    /// Magnet URI
    pub magnet: String,
    /// Bytes per piece
    pub piece_length: u32,
}

impl TorrentInfo {
    /// Create new torrent info
    pub fn new(infohash: impl Into<String>, magnet: impl Into<String>, piece_length: u32) -> Self {
        Self {
            infohash: infohash.into(),
            magnet: magnet.into(),
            piece_length,
        }
    }

    /// Calculate recommended piece length based on collection size - Section 12.1
    pub fn recommended_piece_length(total_size_bytes: u64) -> u32 {
        if total_size_bytes < 1_073_741_824 {
            // < 1 GB
            262_144 // 256 KB
        } else if total_size_bytes < 10_737_418_240 {
            // 1-10 GB
            1_048_576 // 1 MB
        } else {
            // > 10 GB
            4_194_304 // 4 MB
        }
    }
}

/// File metadata for backup/folder type items
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileMetadata {
    /// File creation timestamp
    pub created_at: u64,
    /// File modification timestamp
    pub modified_at: u64,
    /// Unix permissions (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<u32>,
}

impl FileMetadata {
    /// Create new file metadata
    pub fn new(created_at: u64, modified_at: u64) -> Self {
        Self {
            created_at,
            modified_at,
            permissions: None,
        }
    }

    /// Set Unix permissions
    pub fn with_permissions(mut self, permissions: u32) -> Self {
        self.permissions = Some(permissions);
        self
    }
}

/// Media file entry for items with multiple assets
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaFile {
    /// Media type
    #[serde(rename = "type")]
    pub media_type: MediaType,
    /// Content CID
    pub cid: String,
    /// File size in bytes
    pub size_bytes: u64,
    /// MIME type
    pub mime_type: String,
}

impl MediaFile {
    /// Create new media file entry
    pub fn new(
        media_type: MediaType,
        cid: impl Into<String>,
        size_bytes: u64,
        mime_type: impl Into<String>,
    ) -> Self {
        Self {
            media_type,
            cid: cid.into(),
            size_bytes,
            mime_type: mime_type.into(),
        }
    }
}

/// Item structure - Section 8.2
///
/// Represents an individual piece of content within a collection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// Unique identifier within collection
    pub item_id: String,
    /// NFT token ID (for nft-collection type)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    /// File path (for backup/folder types)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Display name
    pub name: String,
    /// Primary content CID
    pub cid: String,
    /// Size in bytes
    pub size_bytes: u64,
    /// MIME type
    pub mime_type: String,
    /// CID of metadata JSON (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_cid: Option<String>,
    /// Additional media assets (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media: Option<Vec<MediaFile>>,
    /// File metadata for backups (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_meta: Option<FileMetadata>,
    /// Storage type
    pub storage_type: StorageType,
    /// Item status
    pub status: ItemStatus,
}

impl Item {
    /// Create a new item
    pub fn new(
        item_id: impl Into<String>,
        name: impl Into<String>,
        cid: impl Into<String>,
        size_bytes: u64,
        mime_type: impl Into<String>,
    ) -> Self {
        Self {
            item_id: item_id.into(),
            token_id: None,
            path: None,
            name: name.into(),
            cid: cid.into(),
            size_bytes,
            mime_type: mime_type.into(),
            metadata_cid: None,
            media: None,
            file_meta: None,
            storage_type: StorageType::Ipfs,
            status: ItemStatus::Unknown,
        }
    }

    /// Create an NFT item
    pub fn nft(
        token_id: impl Into<String>,
        name: impl Into<String>,
        cid: impl Into<String>,
        size_bytes: u64,
        mime_type: impl Into<String>,
    ) -> Self {
        let token_id_str = token_id.into();
        Self {
            item_id: token_id_str.clone(),
            token_id: Some(token_id_str),
            path: None,
            name: name.into(),
            cid: cid.into(),
            size_bytes,
            mime_type: mime_type.into(),
            metadata_cid: None,
            media: None,
            file_meta: None,
            storage_type: StorageType::Ipfs,
            status: ItemStatus::Unknown,
        }
    }

    /// Create a file item (for backups/folders)
    pub fn file(
        path: impl Into<String>,
        name: impl Into<String>,
        cid: impl Into<String>,
        size_bytes: u64,
        mime_type: impl Into<String>,
        file_meta: FileMetadata,
    ) -> Self {
        let path_str = path.into();
        Self {
            item_id: path_str.clone(),
            token_id: None,
            path: Some(path_str),
            name: name.into(),
            cid: cid.into(),
            size_bytes,
            mime_type: mime_type.into(),
            metadata_cid: None,
            media: None,
            file_meta: Some(file_meta),
            storage_type: StorageType::Local,
            status: ItemStatus::LocalOnly,
        }
    }

    /// Set metadata CID
    pub fn with_metadata(mut self, metadata_cid: impl Into<String>) -> Self {
        self.metadata_cid = Some(metadata_cid.into());
        self
    }

    /// Add media files
    pub fn with_media(mut self, media: Vec<MediaFile>) -> Self {
        self.media = Some(media);
        self
    }

    /// Set storage type
    pub fn with_storage_type(mut self, storage_type: StorageType) -> Self {
        self.storage_type = storage_type;
        self
    }

    /// Set status
    pub fn with_status(mut self, status: ItemStatus) -> Self {
        self.status = status;
        self
    }
}

/// Collection Manifest - Section 8.1
///
/// Canonical record of a collection's contents, structure, and metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    /// Protocol version string
    pub protocol: String,
    /// Collection type
    #[serde(rename = "type")]
    pub collection_type: CollectionType,

    // Access control
    /// Access mode (public or private)
    pub access_mode: AccessMode,
    /// Encryption config (required for private)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption: Option<EncryptionConfig>,

    // Identification
    /// Unique collection identifier
    pub collection_id: String,
    /// Human-readable name
    pub name: String,
    /// Optional description
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Source origin info (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceInfo>,

    // Versioning
    /// Manifest version number
    pub version: u32,
    /// Unix timestamp when created
    pub created_at: u64,
    /// Unix timestamp of last update
    pub updated_at: u64,

    // Content summary
    /// Total items in collection
    pub total_items: u32,
    /// Total content size in bytes
    pub total_size_bytes: u64,
    /// CID of merkle root (IPFS UnixFS DAG)
    pub merkle_root: String,

    // Hierarchy
    /// Parent collection ID (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_collection: Option<String>,
    /// Sub-collections (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_collections: Option<Vec<SubCollection>>,

    /// Sharding configuration (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sharding: Option<ShardingConfig>,

    // Health probing
    /// Requested probe interval in seconds
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_interval: Option<u32>,

    /// BitTorrent v2 metadata
    pub torrent: TorrentInfo,

    // Items
    /// Inline items (for small collections)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<Item>>,
    /// CID of external items index (for large collections)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items_index_cid: Option<String>,
}

impl Manifest {
    /// Create a new public manifest
    pub fn new_public(
        collection_id: impl Into<String>,
        name: impl Into<String>,
        collection_type: CollectionType,
        torrent: TorrentInfo,
    ) -> Self {
        let now = unix_timestamp_secs();

        Self {
            protocol: PROTOCOL_VERSION.to_string(),
            collection_type,
            access_mode: AccessMode::Public,
            encryption: None,
            collection_id: collection_id.into(),
            name: name.into(),
            description: None,
            source: None,
            version: 1,
            created_at: now,
            updated_at: now,
            total_items: 0,
            total_size_bytes: 0,
            merkle_root: String::new(),
            parent_collection: None,
            sub_collections: None,
            sharding: None,
            probe_interval: None,
            torrent,
            items: Some(Vec::new()),
            items_index_cid: None,
        }
    }

    /// Create a new private manifest
    pub fn new_private(
        collection_id: impl Into<String>,
        name: impl Into<String>,
        collection_type: CollectionType,
        encryption: EncryptionConfig,
        torrent: TorrentInfo,
    ) -> Self {
        let mut manifest = Self::new_public(collection_id, name, collection_type, torrent);
        manifest.access_mode = AccessMode::Private;
        manifest.encryption = Some(encryption);
        manifest
    }

    /// Set description
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Set source info
    pub fn with_source(mut self, source: SourceInfo) -> Self {
        self.source = Some(source);
        self
    }

    /// Set sharding config
    pub fn with_sharding(mut self, sharding: ShardingConfig) -> Self {
        self.sharding = Some(sharding);
        self
    }

    /// Set probe interval
    pub fn with_probe_interval(mut self, interval_secs: u32) -> Self {
        self.probe_interval = Some(interval_secs);
        self
    }

    /// Add items to the manifest
    pub fn with_items(mut self, items: Vec<Item>) -> Self {
        self.total_items = items.len() as u32;
        self.total_size_bytes = items.iter().map(|i| i.size_bytes).sum();
        self.items = Some(items);
        self
    }

    /// Set external items index
    pub fn with_items_index(
        mut self,
        items_index_cid: impl Into<String>,
        total_items: u32,
        total_size_bytes: u64,
    ) -> Self {
        self.items = None;
        self.items_index_cid = Some(items_index_cid.into());
        self.total_items = total_items;
        self.total_size_bytes = total_size_bytes;
        self
    }

    /// Check if items should use external index
    pub fn should_use_external_index(&self) -> bool {
        self.total_items > EXTERNAL_INDEX_THRESHOLD
    }

    /// Check if collection needs sharding (> 1 GB)
    pub fn should_be_sharded(&self) -> bool {
        self.total_size_bytes > DEFAULT_SHARD_SIZE
    }

    /// Increment version and update timestamp
    pub fn increment_version(&mut self) {
        self.version += 1;
        self.updated_at = unix_timestamp_secs();
    }

    /// Sort items by token_id (lexicographic string sort) per RFC Section 8.2.3.
    ///
    /// This MUST be called before computing merkle_root to ensure
    /// deterministic hash computation.
    ///
    /// For items without token_id (e.g., backup collections), falls back to item_id.
    pub fn sort_items(&mut self) {
        if let Some(ref mut items) = self.items {
            items.sort_by(|a, b| {
                // Per RFC 8.2.3: sort by token_id (lexicographic string sort)
                // Fall back to item_id for non-NFT collections
                let a_key = a.token_id.as_deref().unwrap_or(&a.item_id);
                let b_key = b.token_id.as_deref().unwrap_or(&b.item_id);
                a_key.cmp(b_key)
            });
        }
    }

    /// Compute and update the merkle_root field per RFC Section 8.2.3.
    ///
    /// This function builds a DAG-PB merkle structure:
    /// 1. Sort items by token_id (lexicographic string sort)
    /// 2. Create a DAG-PB leaf node for each item containing its CIDs
    /// 3. Create a DAG-PB root node linking to each leaf (by token_id)
    /// 4. Compute the root CID using dag-pb codec
    pub fn recompute_merkle_root(&mut self) {
        use cid::Cid;

        // First, sort items by token_id per RFC 8.2.3
        self.sort_items();

        let items_for_hash: Vec<&Item> = match &self.items {
            Some(items) => items.iter().collect(),
            None => {
                // For external index, we can't compute merkle_root here
                // It would need to be computed from the external items
                return;
            }
        };

        if items_for_hash.is_empty() {
            self.merkle_root = String::new();
            return;
        }

        #[derive(serde::Serialize)]
        struct ItemMerkleData<'a> {
            key: &'a str,
            cid: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            metadata_cid: Option<&'a str>,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            media_cids: Vec<&'a str>,
        }

        let mut links = Vec::with_capacity(items_for_hash.len());

        for item in items_for_hash {
            let key = item.token_id.as_deref().unwrap_or(&item.item_id);

            let media_cids: Vec<&str> = item
                .media
                .as_ref()
                .map(|media| media.iter().map(|m| m.cid.as_str()).collect())
                .unwrap_or_default();

            let item_data = ItemMerkleData {
                key,
                cid: &item.cid,
                metadata_cid: item.metadata_cid.as_deref(),
                media_cids,
            };

            let mut cbor_data = Vec::new();
            if ciborium::into_writer(&item_data, &mut cbor_data).is_err() {
                return;
            }

            let leaf_bytes = encode_pb_node(&[], &cbor_data);
            let leaf_cid =
                crate::cid_verify::compute_cid(&leaf_bytes, crate::cid_verify::Multicodec::DagPb);

            let leaf_cid_bytes = match Cid::try_from(leaf_cid.as_str()) {
                Ok(cid) => cid.to_bytes(),
                Err(_) => return,
            };

            links.push(PbLink {
                hash: leaf_cid_bytes,
                name: key.to_string(),
                tsize: leaf_bytes.len() as u64,
            });
        }

        // Build root DAG-PB node with links to item leaves.
        let root_bytes = encode_pb_node(&links, &[]);
        self.merkle_root =
            crate::cid_verify::compute_cid(&root_bytes, crate::cid_verify::Multicodec::DagPb);
    }

    /// Update items, recompute totals, sort, and update merkle_root.
    ///
    /// This is the preferred method for modifying items as it ensures
    /// all invariants are maintained.
    pub fn set_items(&mut self, items: Vec<Item>) {
        self.total_items = items.len() as u32;
        self.total_size_bytes = items.iter().map(|i| i.size_bytes).sum();
        self.items = Some(items);
        self.recompute_merkle_root();
    }

    /// Serialize to CBOR
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| Error::CborSerialize(e.to_string()))?;
        Ok(buf)
    }

    /// Deserialize from CBOR
    pub fn from_cbor(data: &[u8]) -> Result<Self> {
        ciborium::from_reader(data).map_err(|e| Error::CborDeserialize(e.to_string()))
    }
}

// ============================================================================
// DAG-PB Encoding Helpers (Merkle Root)
// ============================================================================

/// DAG-PB link representation for merkle root encoding.
struct PbLink {
    hash: Vec<u8>,
    name: String,
    tsize: u64,
}

/// Encode a DAG-PB node (PBNode).
///
/// PBNode fields:
/// - links (field 1, length-delimited)
/// - data (field 2, length-delimited)
fn encode_pb_node(links: &[PbLink], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();

    for link in links {
        let link_bytes = encode_pb_link(link);
        encode_len_delimited_field(1, &link_bytes, &mut out);
    }

    if !data.is_empty() {
        encode_len_delimited_field(2, data, &mut out);
    }

    out
}

/// Encode a DAG-PB link (PBLink).
///
/// PBLink fields:
/// - hash (field 1, length-delimited)
/// - name (field 2, length-delimited)
/// - tsize (field 3, varint)
fn encode_pb_link(link: &PbLink) -> Vec<u8> {
    let mut out = Vec::new();

    encode_len_delimited_field(1, &link.hash, &mut out);
    encode_len_delimited_field(2, link.name.as_bytes(), &mut out);
    encode_varint_field(3, link.tsize, &mut out);

    out
}

fn encode_len_delimited_field(field_number: u32, data: &[u8], out: &mut Vec<u8>) {
    encode_key(field_number, 2, out); // wire type 2 = length-delimited
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn encode_varint_field(field_number: u32, value: u64, out: &mut Vec<u8>) {
    encode_key(field_number, 0, out); // wire type 0 = varint
    encode_varint(value, out);
}

fn encode_key(field_number: u32, wire_type: u8, out: &mut Vec<u8>) {
    let key = ((field_number as u64) << 3) | (wire_type as u64);
    encode_varint(key, out);
}

fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// External items index - Section 8.3
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemsIndex {
    /// Collection ID
    pub collection_id: String,
    /// Items array
    pub items: Vec<Item>,
}

impl ItemsIndex {
    /// Create a new items index
    pub fn new(collection_id: impl Into<String>, items: Vec<Item>) -> Self {
        Self {
            collection_id: collection_id.into(),
            items,
        }
    }

    /// Serialize to CBOR
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| Error::CborSerialize(e.to_string()))?;
        Ok(buf)
    }

    /// Deserialize from CBOR
    pub fn from_cbor(data: &[u8]) -> Result<Self> {
        ciborium::from_reader(data).map_err(|e| Error::CborDeserialize(e.to_string()))
    }
}

/// Shard manifest - Section 11.8
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShardManifest {
    /// Collection ID
    pub collection_id: String,
    /// Shard ID
    pub shard_id: u32,
    /// Item IDs in this shard
    pub item_ids: Vec<String>,
    /// Number of items
    pub item_count: u32,
    /// Total size in bytes
    pub size_bytes: u64,
    /// CID of shard merkle root
    pub merkle_root: String,
    /// BitTorrent info for this shard
    pub torrent: TorrentInfo,
}

impl ShardManifest {
    /// Create a new shard manifest
    pub fn new(
        collection_id: impl Into<String>,
        shard_id: u32,
        item_ids: Vec<String>,
        size_bytes: u64,
        merkle_root: impl Into<String>,
        torrent: TorrentInfo,
    ) -> Self {
        Self {
            collection_id: collection_id.into(),
            shard_id,
            item_count: item_ids.len() as u32,
            item_ids,
            size_bytes,
            merkle_root: merkle_root.into(),
            torrent,
        }
    }

    /// Serialize to CBOR
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).map_err(|e| Error::CborSerialize(e.to_string()))?;
        Ok(buf)
    }

    /// Deserialize from CBOR
    pub fn from_cbor(data: &[u8]) -> Result<Self> {
        ciborium::from_reader(data).map_err(|e| Error::CborDeserialize(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encryption_config() {
        let config = EncryptionConfig::aes256gcm("key-v1");
        assert_eq!(config.algorithm, "aes-256-gcm");
        assert_eq!(config.key_id, "key-v1");
    }

    #[test]
    fn test_source_info_variants() {
        let blockchain = SourceInfo::blockchain("eth", "0xBC4CA0...");
        assert_eq!(blockchain.source_type, SourceType::Blockchain);
        assert_eq!(blockchain.chain, Some("eth".to_string()));
        assert_eq!(blockchain.contract, Some("0xBC4CA0...".to_string()));

        let user = SourceInfo::user_generated();
        assert_eq!(user.source_type, SourceType::UserGenerated);
        assert!(user.chain.is_none());

        let import = SourceInfo::import();
        assert_eq!(import.source_type, SourceType::Import);
    }

    #[test]
    fn test_sharding_config() {
        let config = ShardingConfig::new(10);
        assert!(config.enabled);
        assert_eq!(config.shard_count, 10);
        assert_eq!(config.shard_size_bytes, DEFAULT_SHARD_SIZE);

        let config = ShardingConfig::with_size(5, 500_000_000);
        assert_eq!(config.shard_count, 5);
        assert_eq!(config.shard_size_bytes, 500_000_000);

        let config = ShardingConfig::disabled();
        assert!(!config.enabled);
    }

    #[test]
    fn test_torrent_info_piece_length() {
        // < 1 GB -> 256 KB
        assert_eq!(TorrentInfo::recommended_piece_length(500_000_000), 262_144);

        // 1-10 GB -> 1 MB
        assert_eq!(
            TorrentInfo::recommended_piece_length(5_000_000_000),
            1_048_576
        );

        // > 10 GB -> 4 MB
        assert_eq!(
            TorrentInfo::recommended_piece_length(20_000_000_000),
            4_194_304
        );
    }

    #[test]
    fn test_file_metadata() {
        let meta = FileMetadata::new(1000, 2000).with_permissions(0o644);
        assert_eq!(meta.created_at, 1000);
        assert_eq!(meta.modified_at, 2000);
        assert_eq!(meta.permissions, Some(0o644));
    }

    #[test]
    fn test_item_creation() {
        let item = Item::new("item-1", "Test Item", "Qm...", 1024, "image/png")
            .with_metadata("QmMeta...")
            .with_status(ItemStatus::Available);

        assert_eq!(item.item_id, "item-1");
        assert_eq!(item.name, "Test Item");
        assert_eq!(item.cid, "Qm...");
        assert_eq!(item.size_bytes, 1024);
        assert_eq!(item.metadata_cid, Some("QmMeta...".to_string()));
        assert_eq!(item.status, ItemStatus::Available);
    }

    #[test]
    fn test_nft_item() {
        let item = Item::nft("1234", "BAYC #1234", "Qm...", 5000, "image/png");
        assert_eq!(item.item_id, "1234");
        assert_eq!(item.token_id, Some("1234".to_string()));
        assert!(item.path.is_none());
    }

    #[test]
    fn test_file_item() {
        let meta = FileMetadata::new(1000, 2000);
        let item = Item::file(
            "/photos/vacation.jpg",
            "vacation.jpg",
            "Qm...",
            3000,
            "image/jpeg",
            meta,
        );

        assert_eq!(item.item_id, "/photos/vacation.jpg");
        assert_eq!(item.path, Some("/photos/vacation.jpg".to_string()));
        assert!(item.file_meta.is_some());
        assert_eq!(item.storage_type, StorageType::Local);
        assert_eq!(item.status, ItemStatus::LocalOnly);
    }

    #[test]
    fn test_manifest_public_creation() {
        let torrent = TorrentInfo::new("abc123", "magnet:?xt=...", 262144);
        let manifest = Manifest::new_public(
            "eth:0xBC4CA0",
            "Bored Ape Yacht Club",
            CollectionType::NftCollection,
            torrent,
        )
        .with_description("A collection of 10,000 unique Bored Ape NFTs")
        .with_source(SourceInfo::blockchain("eth", "0xBC4CA0..."));

        assert_eq!(manifest.protocol, PROTOCOL_VERSION);
        assert_eq!(manifest.collection_type, CollectionType::NftCollection);
        assert_eq!(manifest.access_mode, AccessMode::Public);
        assert!(manifest.encryption.is_none());
        assert_eq!(manifest.name, "Bored Ape Yacht Club");
        assert!(manifest.description.is_some());
        assert!(manifest.source.is_some());
    }

    #[test]
    fn test_manifest_private_creation() {
        let torrent = TorrentInfo::new("abc123", "magnet:?xt=...", 262144);
        let encryption = EncryptionConfig::aes256gcm("key-v1");
        let manifest = Manifest::new_private(
            "private:xyz789",
            "Family Photos 2024",
            CollectionType::PhotoLibrary,
            encryption,
            torrent,
        );

        assert_eq!(manifest.access_mode, AccessMode::Private);
        assert!(manifest.encryption.is_some());
        assert_eq!(
            manifest.encryption.as_ref().unwrap().algorithm,
            "aes-256-gcm"
        );
    }

    #[test]
    fn test_manifest_with_items() {
        let items = vec![
            Item::new("1", "Item 1", "Qm1", 1000, "image/png"),
            Item::new("2", "Item 2", "Qm2", 2000, "image/png"),
            Item::new("3", "Item 3", "Qm3", 3000, "image/png"),
        ];

        let torrent = TorrentInfo::new("abc", "magnet:?xt=...", 262144);
        let manifest = Manifest::new_public("test", "Test", CollectionType::Dataset, torrent)
            .with_items(items);

        assert_eq!(manifest.total_items, 3);
        assert_eq!(manifest.total_size_bytes, 6000);
        assert!(manifest.items.is_some());
        assert_eq!(manifest.items.as_ref().unwrap().len(), 3);
    }

    #[test]
    fn test_manifest_with_external_index() {
        let torrent = TorrentInfo::new("abc", "magnet:?xt=...", 262144);
        let manifest = Manifest::new_public("test", "Test", CollectionType::Dataset, torrent)
            .with_items_index("QmIndex...", 15000, 1_000_000_000);

        assert!(manifest.items.is_none());
        assert_eq!(manifest.items_index_cid, Some("QmIndex...".to_string()));
        assert_eq!(manifest.total_items, 15000);
        assert_eq!(manifest.total_size_bytes, 1_000_000_000);
    }

    #[test]
    fn test_manifest_should_use_external_index() {
        let torrent = TorrentInfo::new("abc", "magnet:?xt=...", 262144);

        let small = Manifest::new_public("test", "Test", CollectionType::Dataset, torrent.clone())
            .with_items(vec![Item::new("1", "Item", "Qm", 100, "text/plain")]);
        assert!(!small.should_use_external_index());

        let mut large = Manifest::new_public("test", "Test", CollectionType::Dataset, torrent);
        large.total_items = 15000;
        assert!(large.should_use_external_index());
    }

    #[test]
    fn test_manifest_should_be_sharded() {
        let torrent = TorrentInfo::new("abc", "magnet:?xt=...", 262144);

        let mut small =
            Manifest::new_public("test", "Test", CollectionType::Dataset, torrent.clone());
        small.total_size_bytes = 500_000_000; // 500 MB
        assert!(!small.should_be_sharded());

        let mut large = Manifest::new_public("test", "Test", CollectionType::Dataset, torrent);
        large.total_size_bytes = 2_000_000_000; // 2 GB
        assert!(large.should_be_sharded());
    }

    #[test]
    fn test_manifest_increment_version() {
        let torrent = TorrentInfo::new("abc", "magnet:?xt=...", 262144);
        let mut manifest = Manifest::new_public("test", "Test", CollectionType::Dataset, torrent);

        assert_eq!(manifest.version, 1);
        let original_updated = manifest.updated_at;

        std::thread::sleep(std::time::Duration::from_millis(10));
        manifest.increment_version();

        assert_eq!(manifest.version, 2);
        assert!(manifest.updated_at >= original_updated);
    }

    #[test]
    fn test_manifest_merkle_root_deterministic() {
        let torrent = TorrentInfo::new("abc", "magnet:?xt=...", 262144);

        let item_a = Item::nft("2", "NFT #2", "QmCid2", 2000, "image/png")
            .with_metadata("QmMeta2")
            .with_media(vec![MediaFile::new(
                MediaType::Image,
                "QmMedia2",
                1500,
                "image/png",
            )]);

        let item_b = Item::nft("1", "NFT #1", "QmCid1", 1000, "image/png")
            .with_metadata("QmMeta1")
            .with_media(vec![MediaFile::new(
                MediaType::Image,
                "QmMedia1",
                900,
                "image/png",
            )]);

        let mut manifest_a = Manifest::new_public(
            "test",
            "Test",
            CollectionType::NftCollection,
            torrent.clone(),
        );
        manifest_a.set_items(vec![item_a.clone(), item_b.clone()]);

        let mut manifest_b =
            Manifest::new_public("test", "Test", CollectionType::NftCollection, torrent);
        manifest_b.set_items(vec![item_b, item_a]);

        assert!(!manifest_a.merkle_root.is_empty());
        assert_eq!(manifest_a.merkle_root, manifest_b.merkle_root);
    }

    #[test]
    fn test_manifest_cbor_roundtrip() {
        let items = vec![
            Item::new("1", "Item 1", "Qm1", 1000, "image/png"),
            Item::new("2", "Item 2", "Qm2", 2000, "image/png"),
        ];

        let torrent = TorrentInfo::new("abc123", "magnet:?xt=...", 262144);
        let manifest = Manifest::new_public(
            "eth:0xBC4CA0",
            "Test Collection",
            CollectionType::NftCollection,
            torrent,
        )
        .with_description("Test description")
        .with_items(items);

        let cbor = manifest.to_cbor().unwrap();
        let decoded = Manifest::from_cbor(&cbor).unwrap();

        assert_eq!(manifest.collection_id, decoded.collection_id);
        assert_eq!(manifest.name, decoded.name);
        assert_eq!(manifest.description, decoded.description);
        assert_eq!(manifest.total_items, decoded.total_items);
        assert_eq!(manifest.total_size_bytes, decoded.total_size_bytes);
    }

    #[test]
    fn test_items_index_cbor_roundtrip() {
        let items = vec![
            Item::new("1", "Item 1", "Qm1", 1000, "image/png"),
            Item::new("2", "Item 2", "Qm2", 2000, "image/png"),
        ];

        let index = ItemsIndex::new("eth:0xBC4CA0", items);
        let cbor = index.to_cbor().unwrap();
        let decoded = ItemsIndex::from_cbor(&cbor).unwrap();

        assert_eq!(index.collection_id, decoded.collection_id);
        assert_eq!(index.items.len(), decoded.items.len());
    }

    #[test]
    fn test_shard_manifest_cbor_roundtrip() {
        let torrent = TorrentInfo::new("abc123", "magnet:?xt=...", 262144);
        let shard = ShardManifest::new(
            "eth:0xBC4CA0",
            0,
            vec!["1".to_string(), "2".to_string(), "3".to_string()],
            5000,
            "QmRoot...",
            torrent,
        );

        let cbor = shard.to_cbor().unwrap();
        let decoded = ShardManifest::from_cbor(&cbor).unwrap();

        assert_eq!(shard.collection_id, decoded.collection_id);
        assert_eq!(shard.shard_id, decoded.shard_id);
        assert_eq!(shard.item_count, decoded.item_count);
        assert_eq!(shard.item_ids, decoded.item_ids);
    }

    #[test]
    fn test_media_file() {
        let media = MediaFile::new(MediaType::Video, "QmVideo...", 50_000_000, "video/mp4");
        assert_eq!(media.media_type, MediaType::Video);
        assert_eq!(media.cid, "QmVideo...");
        assert_eq!(media.size_bytes, 50_000_000);
    }

    #[test]
    fn test_item_with_media() {
        let media = vec![
            MediaFile::new(MediaType::Image, "QmImage...", 1000, "image/png"),
            MediaFile::new(MediaType::Video, "QmVideo...", 50000, "video/mp4"),
        ];

        let item = Item::nft("1", "NFT #1", "QmMain...", 1000, "image/png").with_media(media);

        assert!(item.media.is_some());
        assert_eq!(item.media.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn test_sub_collection() {
        let sub = SubCollection {
            id: "photos-2024".to_string(),
            name: "2024 Photos".to_string(),
            path: Some("/photos/2024".to_string()),
            item_count: 150,
        };

        assert_eq!(sub.id, "photos-2024");
        assert_eq!(sub.path, Some("/photos/2024".to_string()));
        assert_eq!(sub.item_count, 150);
    }
}
