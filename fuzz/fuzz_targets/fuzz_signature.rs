//! Fuzz test for signature verification.
//!
//! This fuzzer tests the robustness of Ed25519 signature verification
//! to ensure it doesn't panic on malformed inputs.

#![no_main]

use libfuzzer_sys::fuzz_target;
use arbitrary::Arbitrary;
use dcpp_wire_protocol::messages::AnnounceMessage;
use dcpp_wire_protocol::signing;

#[derive(Arbitrary, Debug)]
struct FuzzSignatureInput {
    /// Simulated node_id (will be used as public key bytes)
    node_id: Vec<u8>,
    /// Simulated signature bytes
    signature: Vec<u8>,
    /// Collection ID
    collection_id: String,
    /// Manifest CID
    manifest_cid: String,
    /// Sequence number
    seq: u64,
}

fuzz_target!(|input: FuzzSignatureInput| {
    // Don't fuzz with empty data that would cause other issues
    if input.node_id.is_empty() || input.signature.is_empty() {
        return;
    }

    // Create an announce message with arbitrary data
    let announce = AnnounceMessage {
        node_id: input.node_id.clone(),
        announce_seq: input.seq,
        expires_at: 0,
        timestamp: 0,
        collections: vec![dcpp_wire_protocol::messages::CollectionAnnouncement {
            id: input.collection_id,
            manifest_cid: input.manifest_cid,
            coverage: 0.5,
            shard_ids: None,
        }],
        signature: Some(input.signature),
    };

    // Try to verify with the node_id as the "public key"
    // This should not panic, just return false or error
    // Only attempt if we have exactly 32 bytes (Ed25519 public key size)
    if input.node_id.len() == 32 {
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&input.node_id);
        let _ = signing::verify_announce(&announce, &pubkey);
    }

    // Also try extracting public key from peer ID
    let _ = signing::pubkey_from_peer_id(&input.node_id);
});
