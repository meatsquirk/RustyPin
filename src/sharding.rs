//! DCPP Collection Sharding
//!
//! This module implements the shard assignment algorithm as specified in Section 11
//! of the DCPP/1.0 Wire Protocol specification.

use crate::error::{Error, Result};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// Default shard size threshold (1 GB)
pub const SHARD_SIZE_THRESHOLD: u64 = 1_073_741_824;

/// Shard assignment for a node
#[derive(Debug, Clone, PartialEq)]
pub struct ShardAssignment {
    /// Shards the node is required to guard
    pub required_shards: HashSet<u32>,
    /// Additional shards the node has volunteered for
    pub volunteer_shards: HashSet<u32>,
}

impl ShardAssignment {
    /// Create a new shard assignment
    pub fn new(required_shards: HashSet<u32>) -> Self {
        Self {
            required_shards,
            volunteer_shards: HashSet::new(),
        }
    }

    /// Add a volunteer shard
    pub fn add_volunteer(&mut self, shard_id: u32) {
        self.volunteer_shards.insert(shard_id);
    }

    /// Get all shards (required + volunteer)
    pub fn all_shards(&self) -> HashSet<u32> {
        self.required_shards
            .union(&self.volunteer_shards)
            .copied()
            .collect()
    }

    /// Check if node guards a specific shard
    pub fn guards_shard(&self, shard_id: u32) -> bool {
        self.required_shards.contains(&shard_id) || self.volunteer_shards.contains(&shard_id)
    }
}

/// Shard calculator for managing shard assignments
pub struct ShardCalculator {
    /// Total number of shards
    shard_count: u32,
    /// Collection ID
    collection_id: String,
}

impl ShardCalculator {
    /// Create a new shard calculator
    pub fn new(collection_id: impl Into<String>, shard_count: u32) -> Self {
        Self {
            shard_count,
            collection_id: collection_id.into(),
        }
    }

    /// Calculate shard count based on total size - Section 11.3
    pub fn calculate_shard_count(total_size_bytes: u64, shard_size_bytes: u64) -> u32 {
        if shard_size_bytes == 0 {
            return 1;
        }
        total_size_bytes.div_ceil(shard_size_bytes) as u32
    }

    /// Get shard for a numeric item ID (NFT token ID) - Section 11.1.1
    ///
    /// For NFT collections where item_id is a token ID string representing
    /// an unsigned integer.
    pub fn get_shard_for_numeric_id(&self, item_id: &str, items_per_shard: u64) -> Result<u32> {
        if items_per_shard == 0 {
            return Err(Error::ShardAssignment(
                "items_per_shard cannot be zero".to_string(),
            ));
        }

        // Parse as u64 (we handle common cases, not full uint256)
        // Remove leading zeros as per spec, but handle the case where the string is all zeros
        let trimmed = item_id.trim_start_matches('0');
        let token_id: u64 = if trimmed.is_empty() {
            0 // String was all zeros, so value is 0
        } else {
            trimmed.parse().map_err(|_| {
                Error::ShardAssignment(format!("Invalid numeric item_id: {}", item_id))
            })?
        };

        let shard_id = (token_id / items_per_shard) as u32;
        Ok(shard_id.min(self.shard_count.saturating_sub(1)))
    }

    /// Get shard for a non-numeric item ID (hash-based) - Section 11.1.2
    ///
    /// For private collections, files, or any non-NFT content.
    pub fn get_shard_for_hash_id(&self, item_id: &str) -> u32 {
        if self.shard_count == 0 {
            return 0;
        }

        let mut hasher = Sha256::new();
        hasher.update(item_id.as_bytes());
        let hash = hasher.finalize();

        // Take first 8 bytes as u64
        let hash_value = u64::from_be_bytes([
            hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
        ]);

        (hash_value % self.shard_count as u64) as u32
    }

    /// Assign shards to a node based on owned item IDs - Section 11.4
    ///
    /// For NFT collections, owned_item_ids are the token IDs the node owns on-chain.
    /// For private collections, this is typically empty and hash-based assignment is used.
    pub fn assign_shards(
        &self,
        node_id: &[u8],
        owned_item_ids: &[String],
        items_per_shard: Option<u64>,
    ) -> ShardAssignment {
        let mut required_shards = HashSet::new();

        // Step 1: Find shards containing owned items
        for item_id in owned_item_ids {
            let shard_id = if let Some(ips) = items_per_shard {
                // Numeric (NFT) assignment
                self.get_shard_for_numeric_id(item_id, ips)
                    .unwrap_or_else(|_| {
                        // Fall back to hash-based if parsing fails
                        self.get_shard_for_hash_id(item_id)
                    })
            } else {
                // Hash-based assignment
                self.get_shard_for_hash_id(item_id)
            };
            required_shards.insert(shard_id);
        }

        // Step 2: If no owned items, assign based on node ID hash
        if required_shards.is_empty() && self.shard_count > 0 {
            let shard_id = self.get_shard_for_node(node_id);
            required_shards.insert(shard_id);
        }

        ShardAssignment::new(required_shards)
    }

    /// Get default shard assignment for a node (based on node ID hash)
    pub fn get_shard_for_node(&self, node_id: &[u8]) -> u32 {
        if self.shard_count == 0 {
            return 0;
        }

        let mut hasher = Sha256::new();
        hasher.update(node_id);
        hasher.update(self.collection_id.as_bytes());
        let hash = hasher.finalize();

        // Take first 8 bytes as u64
        let hash_value = u64::from_be_bytes([
            hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
        ]);

        (hash_value % self.shard_count as u64) as u32
    }

    /// Get the shard count
    pub fn shard_count(&self) -> u32 {
        self.shard_count
    }

    /// Get the collection ID
    pub fn collection_id(&self) -> &str {
        &self.collection_id
    }
}

/// Item-to-shard mapping for building shard manifests
pub struct ShardBuilder {
    collection_id: String,
    shard_count: u32,
    /// Items assigned to each shard: shard_id -> (item_ids, total_size)
    shards: Vec<(Vec<String>, u64)>,
}

impl ShardBuilder {
    /// Create a new shard builder
    pub fn new(collection_id: impl Into<String>, shard_count: u32) -> Self {
        let mut shards = Vec::with_capacity(shard_count as usize);
        for _ in 0..shard_count {
            shards.push((Vec::new(), 0));
        }

        Self {
            collection_id: collection_id.into(),
            shard_count,
            shards,
        }
    }

    /// Add an item to a specific shard
    pub fn add_item(&mut self, shard_id: u32, item_id: String, size_bytes: u64) {
        if (shard_id as usize) < self.shards.len() {
            let shard = &mut self.shards[shard_id as usize];
            shard.0.push(item_id);
            shard.1 += size_bytes;
        }
    }

    /// Get items for a specific shard
    pub fn get_shard_items(&self, shard_id: u32) -> Option<(&[String], u64)> {
        self.shards
            .get(shard_id as usize)
            .map(|(items, size)| (items.as_slice(), *size))
    }

    /// Get all shard information
    pub fn get_all_shards(&self) -> Vec<(u32, &[String], u64)> {
        self.shards
            .iter()
            .enumerate()
            .map(|(id, (items, size))| (id as u32, items.as_slice(), *size))
            .collect()
    }

    /// Get shard count
    pub fn shard_count(&self) -> u32 {
        self.shard_count
    }

    /// Get the collection ID
    pub fn collection_id(&self) -> &str {
        &self.collection_id
    }
}

/// Calculate which shard a new item should go into based on cumulative size - Section 11.3
///
/// This is used when building manifests where shard boundaries are determined by
/// cumulative size rather than fixed item ID ranges.
pub fn assign_item_to_shard_by_size(
    current_shard: u32,
    current_shard_size: u64,
    item_size: u64,
    shard_size_bytes: u64,
) -> u32 {
    if current_shard_size + item_size > shard_size_bytes {
        current_shard + 1
    } else {
        current_shard
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shard_count_calculation() {
        // 500 MB with 1 GB shard size -> 1 shard
        assert_eq!(
            ShardCalculator::calculate_shard_count(500_000_000, SHARD_SIZE_THRESHOLD),
            1
        );

        // 2 GB with 1 GB shard size -> 2 shards
        assert_eq!(
            ShardCalculator::calculate_shard_count(2_000_000_000, SHARD_SIZE_THRESHOLD),
            2
        );

        // 25 GB with 1 GB shard size -> 25 shards
        assert_eq!(
            ShardCalculator::calculate_shard_count(25_000_000_000, SHARD_SIZE_THRESHOLD),
            24
        );

        // Edge case: exact boundary
        assert_eq!(
            ShardCalculator::calculate_shard_count(SHARD_SIZE_THRESHOLD, SHARD_SIZE_THRESHOLD),
            1
        );

        // Edge case: zero size
        assert_eq!(
            ShardCalculator::calculate_shard_count(0, SHARD_SIZE_THRESHOLD),
            0
        );
    }

    #[test]
    fn test_numeric_shard_assignment() {
        let calc = ShardCalculator::new("eth:0xBC4CA0", 10);

        // Items per shard: 1000
        assert_eq!(calc.get_shard_for_numeric_id("0", 1000).unwrap(), 0);
        assert_eq!(calc.get_shard_for_numeric_id("999", 1000).unwrap(), 0);
        assert_eq!(calc.get_shard_for_numeric_id("1000", 1000).unwrap(), 1);
        assert_eq!(calc.get_shard_for_numeric_id("5432", 1000).unwrap(), 5);
        assert_eq!(calc.get_shard_for_numeric_id("9999", 1000).unwrap(), 9);

        // Leading zeros should be stripped
        assert_eq!(calc.get_shard_for_numeric_id("0007", 1000).unwrap(), 0);
        assert_eq!(calc.get_shard_for_numeric_id("001234", 1000).unwrap(), 1);
    }

    #[test]
    fn test_numeric_shard_clamped_to_max() {
        let calc = ShardCalculator::new("eth:0xBC4CA0", 10);

        // Item ID beyond shard range should be clamped to last shard
        assert_eq!(calc.get_shard_for_numeric_id("15000", 1000).unwrap(), 9);
    }

    #[test]
    fn test_hash_shard_assignment() {
        let calc = ShardCalculator::new("private:abc123", 10);

        // Hash-based assignment should be deterministic
        let shard1 = calc.get_shard_for_hash_id("/photos/vacation.jpg");
        let shard2 = calc.get_shard_for_hash_id("/photos/vacation.jpg");
        assert_eq!(shard1, shard2);

        // Different items should (usually) get different shards
        let shard_a = calc.get_shard_for_hash_id("/photos/a.jpg");
        let shard_b = calc.get_shard_for_hash_id("/photos/b.jpg");
        // Note: They might be the same by chance, but testing distribution

        // Should be within range
        assert!(shard_a < 10);
        assert!(shard_b < 10);
    }

    #[test]
    fn test_hash_shard_distribution() {
        let calc = ShardCalculator::new("test", 10);
        let mut shard_counts = vec![0u32; 10];

        // Generate 1000 items and check distribution
        for i in 0..1000 {
            let item_id = format!("/path/item_{}.dat", i);
            let shard = calc.get_shard_for_hash_id(&item_id);
            shard_counts[shard as usize] += 1;
        }

        // Each shard should have roughly 100 items (with some variance)
        // Check that no shard has less than 50 or more than 150 (reasonable for random distribution)
        for count in &shard_counts {
            assert!(
                *count >= 50 && *count <= 150,
                "Shard count {} is outside expected range",
                count
            );
        }
    }

    #[test]
    fn test_node_shard_assignment() {
        let calc = ShardCalculator::new("eth:0xBC4CA0", 10);

        let node_id = vec![1, 2, 3, 4, 5, 6, 7, 8];
        let shard = calc.get_shard_for_node(&node_id);
        assert!(shard < 10);

        // Same node should always get same shard
        let shard2 = calc.get_shard_for_node(&node_id);
        assert_eq!(shard, shard2);

        // Different collection should give different result
        let calc2 = ShardCalculator::new("eth:0xOTHER", 10);
        let shard3 = calc2.get_shard_for_node(&node_id);
        // Note: Might be same by chance, but likely different
        // Just verify it's in range
        assert!(shard3 < 10);
    }

    #[test]
    fn test_assign_shards_with_owned_items() {
        let calc = ShardCalculator::new("eth:0xBC4CA0", 10);
        let node_id = vec![1, 2, 3, 4];

        // Node owns tokens in shards 2 and 5
        let owned = vec!["2500".to_string(), "5001".to_string()];
        let assignment = calc.assign_shards(&node_id, &owned, Some(1000));

        assert!(assignment.required_shards.contains(&2));
        assert!(assignment.required_shards.contains(&5));
        assert_eq!(assignment.required_shards.len(), 2);
    }

    #[test]
    fn test_assign_shards_no_owned_items() {
        let calc = ShardCalculator::new("eth:0xBC4CA0", 10);
        let node_id = vec![1, 2, 3, 4];

        // Node owns no items, should get hash-based assignment
        let assignment = calc.assign_shards(&node_id, &[], Some(1000));

        assert_eq!(assignment.required_shards.len(), 1);
        let shard = *assignment.required_shards.iter().next().unwrap();
        assert!(shard < 10);

        // Should match direct node assignment
        assert_eq!(shard, calc.get_shard_for_node(&node_id));
    }

    #[test]
    fn test_shard_assignment_with_volunteers() {
        let calc = ShardCalculator::new("eth:0xBC4CA0", 10);
        let node_id = vec![1, 2, 3, 4];

        let mut assignment = calc.assign_shards(&node_id, &["3500".to_string()], Some(1000));
        assert!(assignment.required_shards.contains(&3));

        // Volunteer for additional shards
        assignment.add_volunteer(7);
        assignment.add_volunteer(8);

        assert!(assignment.guards_shard(3)); // Required
        assert!(assignment.guards_shard(7)); // Volunteer
        assert!(assignment.guards_shard(8)); // Volunteer
        assert!(!assignment.guards_shard(0)); // Neither

        let all = assignment.all_shards();
        assert_eq!(all.len(), 3);
        assert!(all.contains(&3));
        assert!(all.contains(&7));
        assert!(all.contains(&8));
    }

    #[test]
    fn test_shard_builder() {
        let mut builder = ShardBuilder::new("test", 5);

        builder.add_item(0, "item1".to_string(), 100);
        builder.add_item(0, "item2".to_string(), 200);
        builder.add_item(1, "item3".to_string(), 300);
        builder.add_item(2, "item4".to_string(), 400);

        let (items, size) = builder.get_shard_items(0).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(size, 300);

        let (items, size) = builder.get_shard_items(1).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(size, 300);

        let all_shards = builder.get_all_shards();
        assert_eq!(all_shards.len(), 5);
    }

    #[test]
    fn test_assign_item_to_shard_by_size() {
        let shard_size = 1000;

        // Item fits in current shard
        assert_eq!(assign_item_to_shard_by_size(0, 500, 400, shard_size), 0);

        // Item causes overflow to next shard
        assert_eq!(assign_item_to_shard_by_size(0, 800, 300, shard_size), 1);

        // Exact boundary
        assert_eq!(assign_item_to_shard_by_size(0, 1000, 1, shard_size), 1);
    }

    #[test]
    fn test_zero_shard_count_edge_cases() {
        let calc = ShardCalculator::new("test", 0);

        assert_eq!(calc.get_shard_for_hash_id("test"), 0);
        assert_eq!(calc.get_shard_for_node(&[1, 2, 3]), 0);

        let assignment = calc.assign_shards(&[1, 2, 3], &[], None);
        assert!(assignment.required_shards.is_empty());
    }

    #[test]
    fn test_invalid_numeric_id() {
        let calc = ShardCalculator::new("test", 10);

        // Non-numeric string should fail
        assert!(calc.get_shard_for_numeric_id("abc", 1000).is_err());
        assert!(calc.get_shard_for_numeric_id("12.5", 1000).is_err());
        assert!(calc.get_shard_for_numeric_id("-1", 1000).is_err());
    }

    #[test]
    fn test_hash_based_fallback() {
        let calc = ShardCalculator::new("test", 10);
        let node_id = vec![1, 2, 3, 4];

        // If numeric parsing fails, should fall back to hash-based
        let owned = vec!["not-a-number".to_string()];
        let assignment = calc.assign_shards(&node_id, &owned, Some(1000));

        // Should have one shard assigned (hash-based)
        assert_eq!(assignment.required_shards.len(), 1);
    }

    #[test]
    fn test_private_collection_assignment() {
        // Private collections use hash-based assignment
        let calc = ShardCalculator::new("private:xyz123", 5);
        let node_id = vec![10, 20, 30];

        // Files use paths as item IDs
        let owned = vec![
            "/photos/vacation/img001.jpg".to_string(),
            "/photos/vacation/img002.jpg".to_string(),
        ];

        // Pass None for items_per_shard to use hash-based
        let assignment = calc.assign_shards(&node_id, &owned, None);

        // Should have shards based on hash of paths
        assert!(!assignment.required_shards.is_empty());
        for shard in &assignment.required_shards {
            assert!(*shard < 5);
        }
    }
}
