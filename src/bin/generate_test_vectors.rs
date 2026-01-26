//! Generate test vectors for cross-implementation validation
//!
//! This binary generates JSON test vectors that can be used to validate
//! the Python implementation produces identical byte sequences.
//!
//! All test vectors use full envelope framing (Profile1).
//!
//! Usage:
//!     cargo run --bin generate_test_vectors > test_vectors.json
//!
//! The output can be used by the Python test suite:
//!     cp test_vectors.json pythonsrc/tests/test_vectors.json
//!     cd pythonsrc && pytest tests/test_interop.py -v

use dcpp_wire_protocol::{
    framing::Profile1,
    manifest::{Manifest, TorrentInfo},
    messages::{
        AnnounceMessage, Challenge, ChallengeResponse, CollectionAnnouncement, ErrorMessage,
        GetManifestMessage, GetMembersMessage, GetPeersMessage, GoodbyeMessage, HealthProbeMessage,
        HealthResponseMessage, HelloMessage, InviteMessage, JoinAckMessage, JoinMessage,
        LeaveMessage, ManifestMessage, MemberInfo, MembersMessage, Message, PeerInfo, PeersMessage,
        RevokeMessage, PROTOCOL_VERSION,
    },
    signing::{sign_announce, sign_revoke, KeyPair},
    types::{Capability, CollectionType, ErrorCode, MemberStatus, MessageType, Permission},
};
use serde::Serialize;

/// A test vector for cross-implementation validation
#[derive(Serialize)]
struct TestVector {
    name: String,
    message_type: u16,
    payload: serde_json::Value,
    cbor_hex: String,
    /// Full envelope framed message (Profile1)
    framed_hex: String,
}

/// Namespace derivation test vector for DHT keys and pubsub topics
#[derive(Serialize)]
struct NamespaceVector {
    name: String,
    input: String,
    input_hex: Option<String>,
    output: String,
}

/// Serialize bytes as hex string in JSON
fn bytes_to_json(bytes: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "$bytes": hex::encode(bytes)
    })
}

/// Convert a message to JSON-serializable payload representation
fn message_to_json_payload(msg: &Message) -> serde_json::Value {
    match msg {
        Message::Hello(h) => serde_json::json!({
            "version": h.version,
            "node_id": bytes_to_json(&h.node_id),
            "capabilities": h.capabilities.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            "collections": h.collections,
            "timestamp": h.timestamp,
            "user_agent": h.user_agent,
        }),
        Message::GetManifest(gm) => {
            let mut m = serde_json::Map::new();
            m.insert("collection_id".into(), serde_json::json!(gm.collection_id));
            if let Some(v) = gm.version {
                m.insert("version".into(), serde_json::json!(v));
            }
            if let Some(sv) = gm.since_version {
                m.insert("since_version".into(), serde_json::json!(sv));
            }
            serde_json::Value::Object(m)
        }
        Message::GetPeers(gp) => {
            let mut m = serde_json::Map::new();
            m.insert("collection_id".into(), serde_json::json!(gp.collection_id));
            if let Some(s) = gp.shard_id {
                m.insert("shard_id".into(), serde_json::json!(s));
            }
            m.insert("max_peers".into(), serde_json::json!(gp.max_peers));
            serde_json::Value::Object(m)
        }
        Message::Goodbye(g) => {
            let mut m = serde_json::Map::new();
            m.insert("reason".into(), serde_json::json!(g.reason.to_string()));
            if let Some(ref cols) = g.collections {
                m.insert("collections".into(), serde_json::json!(cols));
            }
            serde_json::Value::Object(m)
        }
        Message::Error(e) => serde_json::json!({
            "code": e.code,
            "message": e.message,
            "request_type": e.request_type,
        }),
        Message::HealthProbe(hp) => serde_json::json!({
            "collection_id": hp.collection_id,
            "challenges": hp.challenges.iter().map(|c| serde_json::json!({
                "cid": c.cid,
                "offset": c.offset,
                "length": c.length,
            })).collect::<Vec<_>>(),
            "nonce": bytes_to_json(&hp.nonce),
        }),
        Message::HealthResponse(hr) => serde_json::json!({
            "nonce": bytes_to_json(&hr.nonce),
            "responses": hr.responses.iter().map(|r| {
                let mut m = serde_json::Map::new();
                m.insert("cid".into(), serde_json::json!(r.cid));
                if let Some(ref data) = r.data {
                    m.insert("data".into(), bytes_to_json(data));
                }
                if let Some(ref error) = r.error {
                    m.insert("error".into(), serde_json::json!(error));
                }
                serde_json::Value::Object(m)
            }).collect::<Vec<_>>(),
        }),
        Message::Announce(a) => {
            let mut m = serde_json::Map::new();
            m.insert("node_id".into(), bytes_to_json(&a.node_id));
            m.insert("announce_seq".into(), serde_json::json!(a.announce_seq));
            m.insert(
                "collections".into(),
                serde_json::json!(a
                    .collections
                    .iter()
                    .map(|c| {
                        let mut cm = serde_json::Map::new();
                        cm.insert("id".into(), serde_json::json!(c.id));
                        cm.insert("manifest_cid".into(), serde_json::json!(c.manifest_cid));
                        cm.insert("coverage".into(), serde_json::json!(c.coverage));
                        if let Some(ref shards) = c.shard_ids {
                            cm.insert("shard_ids".into(), serde_json::json!(shards));
                        }
                        serde_json::Value::Object(cm)
                    })
                    .collect::<Vec<_>>()),
            );
            m.insert("timestamp".into(), serde_json::json!(a.timestamp));
            m.insert("expires_at".into(), serde_json::json!(a.expires_at));
            if let Some(ref sig) = a.signature {
                m.insert("signature".into(), bytes_to_json(sig));
            }
            serde_json::Value::Object(m)
        }
        Message::Peers(p) => serde_json::json!({
            "collection_id": p.collection_id,
            "peers": p.peers.iter().map(|peer| serde_json::json!({
                "node_id": bytes_to_json(&peer.node_id),
                "multiaddrs": peer.multiaddrs,
                "coverage": peer.coverage,
                "last_seen": peer.last_seen,
                "response_quality": peer.response_quality,
            })).collect::<Vec<_>>(),
        }),
        Message::Manifest(m) => {
            // Note: manifest is a nested object, not bytes
            serde_json::json!({
                "collection_id": m.collection_id,
                "manifest": {
                    "protocol": m.manifest.protocol,
                    "type": m.manifest.collection_type.to_string(),
                    "access_mode": m.manifest.access_mode.to_string(),
                    "collection_id": m.manifest.collection_id,
                    "name": m.manifest.name,
                    "version": m.manifest.version,
                    "created_at": m.manifest.created_at,
                    "updated_at": m.manifest.updated_at,
                    "total_items": m.manifest.total_items,
                    "total_size_bytes": m.manifest.total_size_bytes,
                    "merkle_root": m.manifest.merkle_root,
                    "torrent": {
                        "infohash": m.manifest.torrent.infohash,
                        "magnet": m.manifest.torrent.magnet,
                        "piece_length": m.manifest.torrent.piece_length,
                    },
                },
                "signature": m.signature.as_ref().map(|s| bytes_to_json(s)),
            })
        }
        Message::Invite(inv) => serde_json::json!({
            "collection_id": inv.collection_id,
            "invite_token": bytes_to_json(&inv.invite_token),
            "expires_at": inv.expires_at,
            "inviter_id": bytes_to_json(&inv.inviter_id),
            "permissions": inv.permissions.to_string(),
        }),
        Message::Join(j) => serde_json::json!({
            "collection_id": j.collection_id,
            "invite_token": bytes_to_json(&j.invite_token),
            "node_id": bytes_to_json(&j.node_id),
            "timestamp": j.timestamp,
        }),
        Message::JoinAck(ja) => serde_json::json!({
            "collection_id": ja.collection_id,
            "node_id": bytes_to_json(&ja.node_id),
            "collection_key": bytes_to_json(&ja.collection_key),
            "member_since": ja.member_since,
            "permissions": ja.permissions.to_string(),
        }),
        Message::Leave(l) => {
            let mut m = serde_json::Map::new();
            m.insert("collection_id".into(), serde_json::json!(l.collection_id));
            m.insert("node_id".into(), bytes_to_json(&l.node_id));
            if let Some(ref reason) = l.reason {
                m.insert("reason".into(), serde_json::json!(reason));
            }
            serde_json::Value::Object(m)
        }
        Message::Revoke(r) => {
            let mut m = serde_json::Map::new();
            m.insert("collection_id".into(), serde_json::json!(r.collection_id));
            m.insert("revoked_node_id".into(), bytes_to_json(&r.revoked_node_id));
            m.insert("admin_id".into(), bytes_to_json(&r.admin_id));
            if let Some(ref reason) = r.reason {
                m.insert("reason".into(), serde_json::json!(reason));
            }
            m.insert("timestamp".into(), serde_json::json!(r.timestamp));
            if let Some(ref sig) = r.signature {
                m.insert("signature".into(), bytes_to_json(sig));
            }
            serde_json::Value::Object(m)
        }
        Message::GetMembers(gm) => serde_json::json!({
            "collection_id": gm.collection_id,
            "requester_id": bytes_to_json(&gm.requester_id),
        }),
        Message::Members(m) => {
            let members_json: Vec<serde_json::Value> = m
                .members
                .iter()
                .map(|member| {
                    serde_json::json!({
                        "node_id": bytes_to_json(&member.node_id),
                        "permissions": member.permissions.to_string(),
                        "joined_at": member.joined_at,
                        "last_seen": member.last_seen,
                        "status": member.status.to_string(),
                    })
                })
                .collect();
            serde_json::json!({
                "collection_id": m.collection_id,
                "members": members_json,
                "total_count": m.total_count,
            })
        }
        _ => serde_json::json!({}),
    }
}

fn main() {
    let mut vectors: Vec<TestVector> = Vec::new();

    // Test Vector 1: Minimal HELLO
    let hello_minimal = HelloMessage::new(vec![0x01, 0x02, 0x03, 0x04], vec![], vec![]);
    // Override timestamp for reproducibility
    let hello_minimal = HelloMessage {
        timestamp: 1704067200,
        ..hello_minimal
    };
    let msg = Message::Hello(hello_minimal);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "hello_minimal".into(),
        message_type: MessageType::Hello.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Hello, &payload).unwrap()),
    });

    // Test Vector 2: Full HELLO
    let hello_full = HelloMessage {
        version: PROTOCOL_VERSION.to_string(),
        node_id: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        capabilities: vec![
            Capability::Guardian,
            Capability::Seeder,
            Capability::Private,
        ],
        collections: vec!["eth:0xBC4CA0".into(), "polygon:0x123456".into()],
        timestamp: 1704067200,
        user_agent: Some("dcpp-test/1.0".into()),
    };
    let msg = Message::Hello(hello_full);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "hello_full".into(),
        message_type: MessageType::Hello.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Hello, &payload).unwrap()),
    });

    // Test Vector 3: GET_MANIFEST (latest)
    let get_manifest_latest =
        GetManifestMessage::latest("eth:0xBC4CA0EdBa4FdB7e6944C6Ef82a61dD0f41B09");
    let msg = Message::GetManifest(get_manifest_latest);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "get_manifest_latest".into(),
        message_type: MessageType::GetManifest.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::GetManifest, &payload).unwrap()),
    });

    // Test Vector 4: GET_MANIFEST with version
    let get_manifest_version = GetManifestMessage::version("eth:0xBC4CA0", 5);
    let msg = Message::GetManifest(get_manifest_version);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "get_manifest_version".into(),
        message_type: MessageType::GetManifest.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::GetManifest, &payload).unwrap()),
    });

    // Test Vector 5: GET_MANIFEST with since_version
    let get_manifest_diff = GetManifestMessage::since("eth:0xBC4CA0", 3);
    let msg = Message::GetManifest(get_manifest_diff);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "get_manifest_diff".into(),
        message_type: MessageType::GetManifest.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::GetManifest, &payload).unwrap()),
    });

    // Test Vector 6: GET_PEERS basic
    let get_peers_basic = GetPeersMessage::new("eth:0xBC4CA0");
    let msg = Message::GetPeers(get_peers_basic);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "get_peers_basic".into(),
        message_type: MessageType::GetPeers.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::GetPeers, &payload).unwrap()),
    });

    // Test Vector 7: GET_PEERS with shard
    let get_peers_shard = GetPeersMessage::for_shard("eth:0xBC4CA0", 5).with_max_peers(50);
    let msg = Message::GetPeers(get_peers_shard);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "get_peers_shard".into(),
        message_type: MessageType::GetPeers.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::GetPeers, &payload).unwrap()),
    });

    // Test Vector 8: GOODBYE shutdown
    let goodbye_shutdown = GoodbyeMessage::shutdown();
    let msg = Message::Goodbye(goodbye_shutdown);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "goodbye_shutdown".into(),
        message_type: MessageType::Goodbye.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Goodbye, &payload).unwrap()),
    });

    // Test Vector 9: GOODBYE leaving collections
    let goodbye_leaving =
        GoodbyeMessage::leaving(vec!["eth:0xBC4CA0".into(), "eth:0xDEADBEEF".into()]);
    let msg = Message::Goodbye(goodbye_leaving);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "goodbye_leaving".into(),
        message_type: MessageType::Goodbye.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Goodbye, &payload).unwrap()),
    });

    // Test Vector 10: ERROR response
    let error_unknown = ErrorMessage::new(
        ErrorCode::UnknownCollection,
        "Collection not found",
        MessageType::GetManifest,
    );
    let msg = Message::Error(error_unknown);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "error_unknown_collection".into(),
        message_type: MessageType::Error.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Error, &payload).unwrap()),
    });

    // Test Vector 11: HEALTH_PROBE
    let health_probe = HealthProbeMessage::with_nonce(
        "eth:0xBC4CA0",
        vec![
            Challenge::new("QmTestCid1", 0, 256),
            Challenge::new("QmTestCid2", 1024, 512),
        ],
        vec![
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F,
        ],
    );
    let msg = Message::HealthProbe(health_probe);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "health_probe".into(),
        message_type: MessageType::HealthProbe.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::HealthProbe, &payload).unwrap()),
    });

    // Test Vector 12: HEALTH_RESPONSE
    let health_response = HealthResponseMessage::new(
        vec![
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F,
        ],
        vec![
            ChallengeResponse::success("QmTestCid1", vec![0xDE, 0xAD, 0xBE, 0xEF]),
            ChallengeResponse::error("QmTestCid2", "Content not available"),
        ],
    );
    let msg = Message::HealthResponse(health_response);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "health_response".into(),
        message_type: MessageType::HealthResponse.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::HealthResponse, &payload).unwrap()),
    });

    // Test Vector 13: ANNOUNCE (unsigned)
    let announce_unsigned = AnnounceMessage {
        node_id: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        announce_seq: 1704067200,
        collections: vec![CollectionAnnouncement {
            id: "eth:0xBC4CA0".into(),
            manifest_cid: "QmManifestCid123".into(),
            coverage: 1.0,
            shard_ids: Some(vec![0, 1, 2]),
        }],
        timestamp: 1704067200,
        expires_at: 1704070800, // +1 hour
        signature: None,
    };
    let msg = Message::Announce(announce_unsigned);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "announce_unsigned".into(),
        message_type: MessageType::Announce.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Announce, &payload).unwrap()),
    });

    // Test Vector 14: ANNOUNCE (signed) - for signature cross-verification
    // Use a deterministic key for reproducible test vectors
    let key_pair = KeyPair::generate();
    let mut announce_signed = AnnounceMessage {
        node_id: key_pair.peer_id(),
        announce_seq: 1704067200,
        collections: vec![CollectionAnnouncement {
            id: "eth:0xBC4CA0".into(),
            manifest_cid: "QmManifestCid123".into(),
            coverage: 0.85,
            shard_ids: None,
        }],
        timestamp: 1704067200,
        expires_at: 1704070800,
        signature: None,
    };
    sign_announce(&mut announce_signed, &key_pair).unwrap();
    let msg = Message::Announce(announce_signed);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "announce_signed".into(),
        message_type: MessageType::Announce.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Announce, &payload).unwrap()),
    });

    // Test Vector 15: PEERS response
    let peers_response = PeersMessage::new(
        "eth:0xBC4CA0",
        vec![
            PeerInfo::new(
                vec![0x11, 0x22, 0x33, 0x44],
                vec!["/ip4/192.168.1.1/tcp/4001".into()],
                1.0,
            )
            .with_response_quality(0.95),
            PeerInfo::new(
                vec![0x55, 0x66, 0x77, 0x88],
                vec!["/ip4/10.0.0.1/tcp/4001".into(), "/ip6/::1/tcp/4001".into()],
                0.75,
            )
            .with_response_quality(0.80),
        ],
    );
    let msg = Message::Peers(peers_response);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "peers_response".into(),
        message_type: MessageType::Peers.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Peers, &payload).unwrap()),
    });

    // Test Vector 16: PEERS empty
    let peers_empty = PeersMessage::empty("eth:0xDEADBEEF");
    let msg = Message::Peers(peers_empty);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "peers_empty".into(),
        message_type: MessageType::Peers.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Peers, &payload).unwrap()),
    });

    // Test Vector 17: MANIFEST response
    let manifest = Manifest::new_public(
        "eth:0xBC4CA0",
        "Bored Ape Yacht Club",
        CollectionType::NftCollection,
        TorrentInfo::new("abc123def456", "magnet:?xt=urn:btih:abc123def456", 262144),
    );
    // Override timestamps for reproducibility
    let manifest = Manifest {
        version: 5,
        created_at: 1700000000,
        updated_at: 1704067200,
        total_items: 10000,
        total_size_bytes: 10_000_000_000,
        merkle_root: "QmMerkleRoot123".into(),
        ..manifest
    };
    let manifest_msg = ManifestMessage::new("eth:0xBC4CA0", manifest);
    let msg = Message::Manifest(manifest_msg);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "manifest_response".into(),
        message_type: MessageType::Manifest.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Manifest, &payload).unwrap()),
    });

    // =========================================================================
    // Membership Messages (Private Collections) - P1
    // =========================================================================

    // Test Vector 18: INVITE
    let admin_kp = KeyPair::generate();
    let invite = InviteMessage {
        collection_id: "private:abc123def456".to_string(),
        invite_token: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        expires_at: 1704153600, // Fixed timestamp for reproducibility
        inviter_id: admin_kp.peer_id(),
        permissions: Permission::Member,
    };
    let msg = Message::Invite(invite);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "invite".into(),
        message_type: MessageType::Invite.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Invite, &payload).unwrap()),
    });

    // Test Vector 19: JOIN
    let member_kp = KeyPair::generate();
    let join = JoinMessage {
        collection_id: "private:abc123def456".to_string(),
        invite_token: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        node_id: member_kp.peer_id(),
        timestamp: 1704067200,
    };
    let msg = Message::Join(join);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "join".into(),
        message_type: MessageType::Join.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Join, &payload).unwrap()),
    });

    // Test Vector 20: JOIN_ACK
    let join_ack = JoinAckMessage {
        collection_id: "private:abc123def456".to_string(),
        node_id: member_kp.peer_id(),
        collection_key: vec![
            0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC,
            0xDE, 0xF0, 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x12, 0x34, 0x56, 0x78,
            0x9A, 0xBC, 0xDE, 0xF0,
        ],
        member_since: 1704067200,
        permissions: Permission::Member,
    };
    let msg = Message::JoinAck(join_ack);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "join_ack".into(),
        message_type: MessageType::JoinAck.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::JoinAck, &payload).unwrap()),
    });

    // Test Vector 21: LEAVE
    let leave = LeaveMessage {
        collection_id: "private:abc123def456".to_string(),
        node_id: member_kp.peer_id(),
        reason: Some("Moving to different node".to_string()),
    };
    let msg = Message::Leave(leave);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "leave".into(),
        message_type: MessageType::Leave.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Leave, &payload).unwrap()),
    });

    // Test Vector 22: REVOKE (unsigned)
    let revoke_unsigned = RevokeMessage {
        collection_id: "private:abc123def456".to_string(),
        revoked_node_id: member_kp.peer_id(),
        admin_id: admin_kp.peer_id(),
        reason: Some("Policy violation".to_string()),
        timestamp: 1704067200,
        signature: None,
    };
    let msg = Message::Revoke(revoke_unsigned);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "revoke_unsigned".into(),
        message_type: MessageType::Revoke.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Revoke, &payload).unwrap()),
    });

    // Test Vector 23: REVOKE (signed) - for cross-language signature verification
    let revoke_kp = KeyPair::generate();
    let mut revoke_signed = RevokeMessage {
        collection_id: "private:xyz789".to_string(),
        revoked_node_id: vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        admin_id: revoke_kp.peer_id(),
        reason: None,
        timestamp: 1704067200,
        signature: None,
    };
    sign_revoke(&mut revoke_signed, &revoke_kp).unwrap();
    let msg = Message::Revoke(revoke_signed);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "revoke_signed".into(),
        message_type: MessageType::Revoke.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Revoke, &payload).unwrap()),
    });

    // =========================================================================
    // P2 Messages - GET_MEMBERS and MEMBERS
    // =========================================================================

    // Test Vector 24: GET_MEMBERS
    let requester_kp = KeyPair::generate();
    let get_members = GetMembersMessage {
        collection_id: "private:abc123def456".to_string(),
        requester_id: requester_kp.peer_id(),
    };
    let msg = Message::GetMembers(get_members);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "get_members".into(),
        message_type: MessageType::GetMembers.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::GetMembers, &payload).unwrap()),
    });

    // Test Vector 25: MEMBERS (with members)
    let member1_kp = KeyPair::generate();
    let member2_kp = KeyPair::generate();
    let members_list = vec![
        MemberInfo {
            node_id: member1_kp.peer_id(),
            permissions: Permission::Admin,
            joined_at: 1704067200,
            last_seen: 1704153600,
            status: MemberStatus::Active,
        },
        MemberInfo {
            node_id: member2_kp.peer_id(),
            permissions: Permission::Member,
            joined_at: 1704070800,
            last_seen: 1704153600,
            status: MemberStatus::Active,
        },
    ];
    let members_msg = MembersMessage {
        collection_id: "private:abc123def456".to_string(),
        members: members_list,
        total_count: 2,
    };
    let msg = Message::Members(members_msg);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "members_with_members".into(),
        message_type: MessageType::Members.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Members, &payload).unwrap()),
    });

    // Test Vector 26: MEMBERS (empty)
    let members_empty = MembersMessage {
        collection_id: "private:xyz789".to_string(),
        members: vec![],
        total_count: 0,
    };
    let msg = Message::Members(members_empty);
    let payload = msg.to_cbor().unwrap();
    vectors.push(TestVector {
        name: "members_empty".into(),
        message_type: MessageType::Members.to_u16(),
        payload: message_to_json_payload(&msg),
        cbor_hex: hex::encode(&payload),
        framed_hex: hex::encode(Profile1::encode(MessageType::Members, &payload).unwrap()),
    });

    // =========================================================================
    // Namespace Derivation Vectors (DHT keys, pubsub topics)
    // =========================================================================

    use dcpp_wire_protocol::dht::{derive_private_pubsub_topic, derive_pubsub_topic};
    use dcpp_wire_protocol::signing::{derive_private_dht_key, derive_public_dht_key};

    let mut namespace_vectors: Vec<NamespaceVector> = Vec::new();

    // Public DHT key
    let collection_id = "eth:0xBC4CA0";
    let dht_key = derive_public_dht_key(collection_id);
    namespace_vectors.push(NamespaceVector {
        name: "public_dht_key".into(),
        input: collection_id.into(),
        input_hex: None,
        output: hex::encode(&dht_key),
    });

    // Public pubsub topic
    let topic = derive_pubsub_topic(collection_id);
    namespace_vectors.push(NamespaceVector {
        name: "public_pubsub_topic".into(),
        input: collection_id.into(),
        input_hex: None,
        output: topic,
    });

    // Private DHT key
    let collection_key = b"test-collection-key-32bytes!!!!";
    let private_dht_key = derive_private_dht_key(collection_key);
    namespace_vectors.push(NamespaceVector {
        name: "private_dht_key".into(),
        input: "test-collection-key-32bytes!!!!".into(),
        input_hex: Some(hex::encode(collection_key)),
        output: hex::encode(&private_dht_key),
    });

    // Private pubsub topic
    let private_topic = derive_private_pubsub_topic(collection_key);
    namespace_vectors.push(NamespaceVector {
        name: "private_pubsub_topic".into(),
        input: "test-collection-key-32bytes!!!!".into(),
        input_hex: Some(hex::encode(collection_key)),
        output: private_topic,
    });

    // Output as JSON
    let full_output = serde_json::json!({
        "message_vectors": vectors,
        "namespace_vectors": namespace_vectors,
    });
    let output = serde_json::to_string_pretty(&full_output).unwrap();
    println!("{}", output);

    eprintln!(
        "Generated {} message vectors and {} namespace vectors",
        vectors.len(),
        namespace_vectors.len()
    );
}
