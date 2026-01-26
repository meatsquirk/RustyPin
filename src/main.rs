//! DCPP Wire Protocol Example
//!
//! This binary demonstrates basic usage of the DCPP wire protocol library.

use dcpp_wire_protocol::{
    framing::Profile1,
    manifest::{Item, Manifest, TorrentInfo},
    messages::{AnnounceMessage, CollectionAnnouncement, HelloMessage, Message},
    signing::{sign_announce, verify_announce, KeyPair},
    types::{Capability, CollectionType, MessageType},
};

fn main() {
    println!("DCPP Wire Protocol - Proof of Concept Implementation");
    println!("=====================================================\n");

    // Generate a key pair for this node
    let key_pair = KeyPair::generate();
    println!("Generated node key pair:");
    println!("  Peer ID: {}", hex::encode(&key_pair.peer_id()[..8]));
    println!(
        "  Public Key: {}\n",
        hex::encode(&key_pair.public_key_bytes()[..8])
    );

    // Create a HELLO message
    let hello = HelloMessage::new(
        key_pair.peer_id(),
        vec![
            Capability::Guardian,
            Capability::Seeder,
            Capability::Private,
        ],
        vec!["eth:0xBC4CA0".to_string()],
    )
    .with_user_agent(format!("dcpp-rs/{}", dcpp_wire_protocol::VERSION));

    println!("Created HELLO message:");
    println!("  Capabilities: {:?}", hello.capabilities);
    println!("  Collections: {:?}", hello.collections);
    println!("  User Agent: {:?}\n", hello.user_agent);

    // Serialize and frame the message
    let message = Message::Hello(hello);
    let payload = message.to_cbor().expect("Failed to serialize");

    // Use full envelope framing (Profile1) for all production traffic
    let framed = Profile1::encode(MessageType::Hello, &payload).expect("Failed to frame");

    println!("Message framing (full envelope):");
    println!("  Payload size: {} bytes", payload.len());
    println!(
        "  Framed size: {} bytes (includes magic, version, CRC32C)\n",
        framed.len()
    );

    // Create and sign an ANNOUNCE message
    let mut announce = AnnounceMessage::new(
        key_pair.peer_id(),
        vec![CollectionAnnouncement {
            id: "eth:0xBC4CA0EdBa4FdB7e6944C6Ef82a61dD0f41B09".to_string(),
            manifest_cid: "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG".to_string(),
            coverage: 1.0,
            shard_ids: None,
        }],
    );

    sign_announce(&mut announce, &key_pair).expect("Failed to sign");

    println!("Created and signed ANNOUNCE message:");
    println!("  Sequence: {}", announce.announce_seq);
    println!("  Collections: {}", announce.collections.len());
    println!(
        "  Signature: {} bytes\n",
        announce.signature.as_ref().unwrap().len()
    );

    // Verify the signature
    let verified =
        verify_announce(&announce, &key_pair.public_key_bytes()).expect("Verification error");
    println!(
        "Signature verification: {}\n",
        if verified { "PASSED" } else { "FAILED" }
    );

    // Create a sample manifest
    let torrent = TorrentInfo::new(
        "abc123def456789",
        "magnet:?xt=urn:btih:abc123def456789",
        TorrentInfo::recommended_piece_length(500_000_000),
    );

    let items = vec![
        Item::nft("1", "BAYC #1", "QmItem1...", 2_500_000, "image/png"),
        Item::nft("2", "BAYC #2", "QmItem2...", 3_000_000, "image/png"),
        Item::nft("3", "BAYC #3", "QmItem3...", 2_800_000, "image/png"),
    ];

    let manifest = Manifest::new_public(
        "eth:0xBC4CA0EdBa4FdB7e6944C6Ef82a61dD0f41B09",
        "Bored Ape Yacht Club",
        CollectionType::NftCollection,
        torrent,
    )
    .with_description("A collection of 10,000 unique Bored Ape NFTs")
    .with_items(items);

    println!("Created collection manifest:");
    println!("  Collection ID: {}", manifest.collection_id);
    println!("  Name: {}", manifest.name);
    println!("  Type: {:?}", manifest.collection_type);
    println!("  Total Items: {}", manifest.total_items);
    println!("  Total Size: {} bytes", manifest.total_size_bytes);
    println!("  Needs Sharding: {}\n", manifest.should_be_sharded());

    // Serialize manifest
    let manifest_cbor = manifest.to_cbor().expect("Failed to serialize manifest");
    println!("Manifest serialized: {} bytes\n", manifest_cbor.len());

    // Demonstrate private collection ID derivation
    let collection_key = b"my-secret-family-photos-key";
    let private_id = dcpp_wire_protocol::derive_private_collection_id(collection_key);
    println!("Private collection ID derivation:");
    println!("  Key: [hidden]");
    println!("  Derived ID: {}\n", private_id);

    // Demonstrate DHT key derivation
    let public_dht_key = dcpp_wire_protocol::derive_public_dht_key("eth:0xBC4CA0");
    let private_dht_key = dcpp_wire_protocol::derive_private_dht_key(collection_key);
    println!("DHT key derivation:");
    println!(
        "  Public collection DHT key: {}...",
        hex::encode(&public_dht_key[..16])
    );
    println!(
        "  Private collection DHT key: {}...\n",
        hex::encode(&private_dht_key[..16])
    );

    println!("DCPP Wire Protocol implementation complete!");
    println!("Run `cargo test` to verify all unit tests pass.");
}
