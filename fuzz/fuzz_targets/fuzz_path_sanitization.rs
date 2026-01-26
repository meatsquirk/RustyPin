//! Fuzz test for storage path sanitization.
//!
//! This fuzzer tests the robustness of collection ID and CID sanitization
//! to ensure no path traversal attacks are possible.

#![no_main]

use libfuzzer_sys::fuzz_target;
use arbitrary::Arbitrary;
use dcpp_wire_protocol::storage::FileSystemStorage;

#[derive(Arbitrary, Debug)]
struct FuzzInput {
    collection_id: String,
    cid: String,
}

fuzz_target!(|input: FuzzInput| {
    // Test collection ID sanitization
    let safe_id = FileSystemStorage::safe_collection_id(&input.collection_id);

    // Verify sanitization properties:
    // 1. No path separators
    assert!(!safe_id.contains('/'), "safe_id contains /");
    assert!(!safe_id.contains('\\'), "safe_id contains \\");

    // 2. No parent directory references
    assert!(!safe_id.contains(".."), "safe_id contains ..");

    // 3. Length is bounded
    assert!(safe_id.len() <= 256, "safe_id exceeds 256 chars");

    // 4. Only safe characters (alphanumeric, dash, underscore)
    assert!(
        safe_id.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_'),
        "safe_id contains unsafe characters"
    );

    // Test CID sanitization
    let safe_cid = FileSystemStorage::safe_cid(&input.cid);

    // Verify sanitization properties:
    // 1. No path separators
    assert!(!safe_cid.contains('/'), "safe_cid contains /");
    assert!(!safe_cid.contains('\\'), "safe_cid contains \\");

    // 2. No parent directory references
    assert!(!safe_cid.contains(".."), "safe_cid contains ..");

    // 3. Length is bounded
    assert!(safe_cid.len() <= 512, "safe_cid exceeds 512 chars");

    // 4. Only alphanumeric characters
    assert!(
        safe_cid.chars().all(|c| c.is_alphanumeric()),
        "safe_cid contains non-alphanumeric characters"
    );
});
