//! Cross-Platform Testing Module
//!
//! This module provides testing infrastructure to verify DCPP works correctly
//! across Windows, Linux, and macOS platforms.

use std::env;

use crate::types::unix_timestamp_secs_checked;

/// Platform information.
#[derive(Debug, Clone)]
pub struct PlatformInfo {
    /// Operating system name
    pub os: String,
    /// OS version
    pub os_version: String,
    /// Architecture (x86_64, aarch64, etc.)
    pub arch: String,
    /// Rust version
    pub rust_version: String,
    /// Endianness
    pub endian: Endianness,
    /// Pointer size in bits
    pub pointer_size: usize,
}

/// Endianness of the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    /// Little-endian (x86, ARM)
    Little,
    /// Big-endian (network order)
    Big,
}

impl PlatformInfo {
    /// Get current platform information.
    pub fn current() -> Self {
        Self {
            os: env::consts::OS.to_string(),
            os_version: get_os_version(),
            arch: env::consts::ARCH.to_string(),
            rust_version: rustc_version(),
            endian: if cfg!(target_endian = "little") {
                Endianness::Little
            } else {
                Endianness::Big
            },
            pointer_size: std::mem::size_of::<usize>() * 8,
        }
    }

    /// Check if running on Windows.
    pub fn is_windows(&self) -> bool {
        self.os == "windows"
    }

    /// Check if running on macOS.
    pub fn is_macos(&self) -> bool {
        self.os == "macos"
    }

    /// Check if running on Linux.
    pub fn is_linux(&self) -> bool {
        self.os == "linux"
    }

    /// Check if running on 64-bit platform.
    pub fn is_64bit(&self) -> bool {
        self.pointer_size == 64
    }
}

/// Get OS version string.
fn get_os_version() -> String {
    #[cfg(target_os = "windows")]
    {
        "Windows".to_string()
    }
    #[cfg(target_os = "macos")]
    {
        "macOS".to_string()
    }
    #[cfg(target_os = "linux")]
    {
        "Linux".to_string()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        "Unknown".to_string()
    }
}

/// Get Rust compiler version.
fn rustc_version() -> String {
    env!("CARGO_PKG_RUST_VERSION").to_string()
}

/// Cross-platform test result.
#[derive(Debug, Clone)]
pub struct PlatformTestResult {
    /// Test name
    pub name: String,
    /// Platform info
    pub platform: PlatformInfo,
    /// Whether test passed
    pub passed: bool,
    /// Error message if failed
    pub error: Option<String>,
    /// Additional notes
    pub notes: Vec<String>,
}

/// Cross-platform test suite.
pub struct PlatformTestSuite {
    platform: PlatformInfo,
    results: Vec<PlatformTestResult>,
}

impl Default for PlatformTestSuite {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformTestSuite {
    /// Create a new test suite.
    pub fn new() -> Self {
        Self {
            platform: PlatformInfo::current(),
            results: Vec::new(),
        }
    }

    /// Run all platform-specific tests.
    pub fn run_all(&mut self) -> Vec<PlatformTestResult> {
        self.results.clear();

        // Core functionality tests
        self.test_byte_order();
        self.test_path_handling();
        self.test_file_io();
        self.test_network_byte_order();
        self.test_time_handling();
        self.test_random_generation();
        self.test_crypto_operations();
        self.test_memory_alignment();

        self.results.clone()
    }

    /// Test byte order handling.
    fn test_byte_order(&mut self) {
        use crate::framing::Profile1;
        use crate::types::MessageType;

        let payload = vec![1, 2, 3, 4, 5];
        let encoded = Profile1::encode(MessageType::Hello, &payload);

        let result = match encoded {
            Ok(data) => {
                // Verify the encoded data can be decoded
                match Profile1::decode(&data) {
                    Ok((msg_type, decoded)) => {
                        if decoded == payload && msg_type == MessageType::Hello {
                            PlatformTestResult {
                                name: "byte_order".to_string(),
                                platform: self.platform.clone(),
                                passed: true,
                                error: None,
                                notes: vec![format!("Endianness: {:?}", self.platform.endian)],
                            }
                        } else {
                            PlatformTestResult {
                                name: "byte_order".to_string(),
                                platform: self.platform.clone(),
                                passed: false,
                                error: Some("Payload mismatch after roundtrip".to_string()),
                                notes: vec![],
                            }
                        }
                    }
                    Err(e) => PlatformTestResult {
                        name: "byte_order".to_string(),
                        platform: self.platform.clone(),
                        passed: false,
                        error: Some(format!("Decode failed: {}", e)),
                        notes: vec![],
                    },
                }
            }
            Err(e) => PlatformTestResult {
                name: "byte_order".to_string(),
                platform: self.platform.clone(),
                passed: false,
                error: Some(format!("Encode failed: {}", e)),
                notes: vec![],
            },
        };

        self.results.push(result);
    }

    /// Test path handling across platforms.
    fn test_path_handling(&mut self) {
        use crate::storage::{FileSystemStorage, StorageBackend};
        use std::fs;

        let temp_dir = env::temp_dir().join("dcpp_platform_test");
        let _ = fs::remove_dir_all(&temp_dir);

        let result = match FileSystemStorage::new(temp_dir.clone()) {
            Ok(storage) => {
                // Test storing data (which creates the collection directory)
                // Use store_verified() which computes the CID from data
                match storage.store_verified("test_collection", None, b"test data") {
                    Ok(_cid) => {
                        // Clean up
                        let _ = fs::remove_dir_all(&temp_dir);

                        PlatformTestResult {
                            name: "path_handling".to_string(),
                            platform: self.platform.clone(),
                            passed: true,
                            error: None,
                            notes: vec![format!("Temp dir: {:?}", env::temp_dir())],
                        }
                    }
                    Err(e) => PlatformTestResult {
                        name: "path_handling".to_string(),
                        platform: self.platform.clone(),
                        passed: false,
                        error: Some(format!("Store failed: {}", e)),
                        notes: vec![],
                    },
                }
            }
            Err(e) => PlatformTestResult {
                name: "path_handling".to_string(),
                platform: self.platform.clone(),
                passed: false,
                error: Some(format!("Storage creation failed: {}", e)),
                notes: vec![],
            },
        };

        self.results.push(result);
    }

    /// Test file I/O operations.
    fn test_file_io(&mut self) {
        use crate::storage::{FileSystemStorage, StorageBackend};
        use std::fs;

        let temp_dir = env::temp_dir().join("dcpp_file_io_test");
        let _ = fs::remove_dir_all(&temp_dir);

        let test_data = b"Test data for cross-platform file I/O";

        let result = match FileSystemStorage::new(temp_dir.clone()) {
            Ok(storage) => {
                // Use store_verified() which computes CID from data and returns it
                match storage.store_verified("test", None, test_data) {
                    Ok(cid) => {
                        // Retrieve using the computed CID
                        match storage.retrieve("test", &cid) {
                            Ok(Some(data)) => {
                                let _ = fs::remove_dir_all(&temp_dir);

                                if data == test_data {
                                    PlatformTestResult {
                                        name: "file_io".to_string(),
                                        platform: self.platform.clone(),
                                        passed: true,
                                        error: None,
                                        notes: vec!["Read/write roundtrip successful".to_string()],
                                    }
                                } else {
                                    PlatformTestResult {
                                        name: "file_io".to_string(),
                                        platform: self.platform.clone(),
                                        passed: false,
                                        error: Some("Data mismatch".to_string()),
                                        notes: vec![],
                                    }
                                }
                            }
                            Ok(None) => PlatformTestResult {
                                name: "file_io".to_string(),
                                platform: self.platform.clone(),
                                passed: false,
                                error: Some("Retrieved data was None".to_string()),
                                notes: vec![],
                            },
                            Err(e) => PlatformTestResult {
                                name: "file_io".to_string(),
                                platform: self.platform.clone(),
                                passed: false,
                                error: Some(format!("Retrieve failed: {}", e)),
                                notes: vec![],
                            },
                        }
                    }
                    Err(e) => PlatformTestResult {
                        name: "file_io".to_string(),
                        platform: self.platform.clone(),
                        passed: false,
                        error: Some(format!("Store failed: {}", e)),
                        notes: vec![],
                    },
                }
            }
            Err(e) => PlatformTestResult {
                name: "file_io".to_string(),
                platform: self.platform.clone(),
                passed: false,
                error: Some(format!("Storage creation failed: {}", e)),
                notes: vec![],
            },
        };

        self.results.push(result);
    }

    /// Test network byte order (big-endian) encoding.
    fn test_network_byte_order(&mut self) {
        // Test that we correctly handle network byte order
        let value: u32 = 0x12345678;
        let bytes = value.to_be_bytes();

        let expected = [0x12, 0x34, 0x56, 0x78];

        let passed = bytes == expected;

        self.results.push(PlatformTestResult {
            name: "network_byte_order".to_string(),
            platform: self.platform.clone(),
            passed,
            error: if passed {
                None
            } else {
                Some("Big-endian encoding mismatch".to_string())
            },
            notes: vec![format!("Native endian: {:?}", self.platform.endian)],
        });
    }

    /// Test time handling.
    fn test_time_handling(&mut self) {
        let result = match unix_timestamp_secs_checked() {
            Ok(timestamp) => {
                // Timestamp should be reasonable (after 2020, before 2100)
                let reasonable = timestamp > 1577836800 && timestamp < 4102444800;

                PlatformTestResult {
                    name: "time_handling".to_string(),
                    platform: self.platform.clone(),
                    passed: reasonable,
                    error: if reasonable {
                        None
                    } else {
                        Some(format!("Unreasonable timestamp: {}", timestamp))
                    },
                    notes: vec![format!("Current timestamp: {}", timestamp)],
                }
            }
            Err(e) => PlatformTestResult {
                name: "time_handling".to_string(),
                platform: self.platform.clone(),
                passed: false,
                error: Some(format!("Time error: {}", e)),
                notes: vec![],
            },
        };

        self.results.push(result);
    }

    /// Test random number generation.
    fn test_random_generation(&mut self) {
        use crate::signing::KeyPair;

        // Generate multiple key pairs and check for uniqueness
        let mut keys = Vec::new();
        for _ in 0..100 {
            keys.push(KeyPair::generate().public_key_bytes());
        }

        // Check uniqueness
        let mut sorted = keys.clone();
        sorted.sort();
        sorted.dedup();

        let all_unique = sorted.len() == keys.len();

        self.results.push(PlatformTestResult {
            name: "random_generation".to_string(),
            platform: self.platform.clone(),
            passed: all_unique,
            error: if all_unique {
                None
            } else {
                Some("Duplicate keys generated".to_string())
            },
            notes: vec![format!("Generated {} unique keys", sorted.len())],
        });
    }

    /// Test cryptographic operations.
    fn test_crypto_operations(&mut self) {
        use crate::messages::{AnnounceMessage, CollectionAnnouncement};
        use crate::signing::{sign_announce, verify_announce, KeyPair};

        let key_pair = KeyPair::generate();

        let mut announce = AnnounceMessage::new(
            key_pair.peer_id(),
            vec![CollectionAnnouncement {
                id: "test".to_string(),
                manifest_cid: "QmTest".to_string(),
                coverage: 0.5,
                shard_ids: None,
            }],
        );

        let result = match sign_announce(&mut announce, &key_pair) {
            Ok(_) => match verify_announce(&announce, &key_pair.public_key_bytes()) {
                Ok(valid) => PlatformTestResult {
                    name: "crypto_operations".to_string(),
                    platform: self.platform.clone(),
                    passed: valid,
                    error: if valid {
                        None
                    } else {
                        Some("Signature verification failed".to_string())
                    },
                    notes: vec!["Ed25519 sign/verify successful".to_string()],
                },
                Err(e) => PlatformTestResult {
                    name: "crypto_operations".to_string(),
                    platform: self.platform.clone(),
                    passed: false,
                    error: Some(format!("Verify error: {}", e)),
                    notes: vec![],
                },
            },
            Err(e) => PlatformTestResult {
                name: "crypto_operations".to_string(),
                platform: self.platform.clone(),
                passed: false,
                error: Some(format!("Sign error: {}", e)),
                notes: vec![],
            },
        };

        self.results.push(result);
    }

    /// Test memory alignment requirements.
    fn test_memory_alignment(&mut self) {
        use crate::messages::{HelloMessage, Message};
        use crate::types::{Capability, MessageType};

        // Create a message and check it serializes correctly
        let hello = HelloMessage::new(
            vec![1, 2, 3, 4, 5, 6, 7, 8],
            vec![Capability::Guardian],
            vec!["test".to_string()],
        );

        // Wrap in Message enum for serialization
        let wrapped = Message::Hello(hello.clone());
        let result = match wrapped.to_cbor() {
            Ok(data) => match Message::from_cbor(MessageType::Hello, &data) {
                Ok(Message::Hello(decoded)) => {
                    let matches = decoded.node_id == hello.node_id
                        && decoded.capabilities == hello.capabilities
                        && decoded.collections == hello.collections;

                    PlatformTestResult {
                        name: "memory_alignment".to_string(),
                        platform: self.platform.clone(),
                        passed: matches,
                        error: if matches {
                            None
                        } else {
                            Some("Data mismatch after roundtrip".to_string())
                        },
                        notes: vec![format!("Pointer size: {} bits", self.platform.pointer_size)],
                    }
                }
                Ok(_) => PlatformTestResult {
                    name: "memory_alignment".to_string(),
                    platform: self.platform.clone(),
                    passed: false,
                    error: Some("Wrong message type returned".to_string()),
                    notes: vec![],
                },
                Err(e) => PlatformTestResult {
                    name: "memory_alignment".to_string(),
                    platform: self.platform.clone(),
                    passed: false,
                    error: Some(format!("Decode error: {}", e)),
                    notes: vec![],
                },
            },
            Err(e) => PlatformTestResult {
                name: "memory_alignment".to_string(),
                platform: self.platform.clone(),
                passed: false,
                error: Some(format!("Encode error: {}", e)),
                notes: vec![],
            },
        };

        self.results.push(result);
    }

    /// Get test summary.
    pub fn summary(&self) -> PlatformTestSummary {
        let total = self.results.len();
        let passed = self.results.iter().filter(|r| r.passed).count();

        PlatformTestSummary {
            platform: self.platform.clone(),
            total_tests: total,
            passed,
            failed: total - passed,
        }
    }
}

/// Summary of platform test results.
#[derive(Debug)]
pub struct PlatformTestSummary {
    /// Platform info
    pub platform: PlatformInfo,
    /// Total tests run
    pub total_tests: usize,
    /// Tests passed
    pub passed: usize,
    /// Tests failed
    pub failed: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_platform_info() {
        let info = PlatformInfo::current();
        println!("Platform: {} {} ({})", info.os, info.os_version, info.arch);
        println!("Pointer size: {} bits", info.pointer_size);
        println!("Endianness: {:?}", info.endian);

        assert!(!info.os.is_empty());
        assert!(!info.arch.is_empty());
    }

    #[test]
    fn test_platform_test_suite() {
        let mut suite = PlatformTestSuite::new();
        let results = suite.run_all();

        for result in &results {
            println!(
                "{}: {} {}",
                result.name,
                if result.passed { "PASS" } else { "FAIL" },
                result.error.as_deref().unwrap_or("")
            );
        }

        let summary = suite.summary();
        println!(
            "\nPlatform {} {}: {}/{} tests passed",
            summary.platform.os, summary.platform.arch, summary.passed, summary.total_tests
        );

        // All tests should pass on supported platforms
        assert_eq!(summary.failed, 0, "Some platform tests failed");
    }
}
