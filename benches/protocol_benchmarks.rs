//! DCPP Protocol Benchmarks
//!
//! Performance benchmarks for the DCPP wire protocol implementation.
//! Run with: `cargo bench --features benchmarks`

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

use dcpp_wire_protocol::{
    framing::Profile1,
    messages::{
        AnnounceMessage, Challenge, CollectionAnnouncement, GetPeersMessage, HealthProbeMessage,
        HelloMessage, Message,
    },
    signing::{sign_announce, KeyPair},
    types::{Capability, MessageType},
};

/// Benchmark message serialization (CBOR encoding)
fn bench_message_serialization(c: &mut Criterion) {
    let mut group = c.benchmark_group("serialization");

    // HELLO message
    let key_pair = KeyPair::generate();
    let hello = HelloMessage::new(
        key_pair.peer_id(),
        vec![Capability::Guardian, Capability::Seeder],
        vec!["eth:0xBC4CA0".to_string()],
    );
    let hello_msg = Message::Hello(hello);

    group.bench_function("hello_to_cbor", |b| {
        b.iter(|| black_box(hello_msg.to_cbor().unwrap()))
    });

    // ANNOUNCE message (unsigned)
    let announce = AnnounceMessage::new(
        key_pair.peer_id(),
        vec![CollectionAnnouncement {
            id: "eth:0xBC4CA0".to_string(),
            manifest_cid: "QmTest123".to_string(),
            coverage: 0.85,
            shard_ids: Some(vec![0, 1, 2, 3, 4]),
        }],
    );
    let announce_msg = Message::Announce(announce);

    group.bench_function("announce_to_cbor", |b| {
        b.iter(|| black_box(announce_msg.to_cbor().unwrap()))
    });

    // HEALTH_PROBE message
    let challenges: Vec<Challenge> = (0..10)
        .map(|i| Challenge::new(format!("QmItem{}", i), i * 1024, 256))
        .collect();
    let probe = HealthProbeMessage::new("eth:0xBC4CA0", challenges);
    let probe_msg = Message::HealthProbe(probe);

    group.bench_function("health_probe_to_cbor", |b| {
        b.iter(|| black_box(probe_msg.to_cbor().unwrap()))
    });

    group.finish();
}

/// Benchmark message deserialization (CBOR decoding)
fn bench_message_deserialization(c: &mut Criterion) {
    let mut group = c.benchmark_group("deserialization");

    // Prepare serialized messages
    let key_pair = KeyPair::generate();
    let hello = HelloMessage::new(
        key_pair.peer_id(),
        vec![Capability::Guardian, Capability::Seeder],
        vec!["eth:0xBC4CA0".to_string()],
    );
    let hello_cbor = Message::Hello(hello).to_cbor().unwrap();

    group.bench_function("hello_from_cbor", |b| {
        b.iter(|| black_box(Message::from_cbor(MessageType::Hello, &hello_cbor).unwrap()))
    });

    let announce = AnnounceMessage::new(
        key_pair.peer_id(),
        vec![CollectionAnnouncement {
            id: "eth:0xBC4CA0".to_string(),
            manifest_cid: "QmTest123".to_string(),
            coverage: 0.85,
            shard_ids: Some(vec![0, 1, 2, 3, 4]),
        }],
    );
    let announce_cbor = Message::Announce(announce).to_cbor().unwrap();

    group.bench_function("announce_from_cbor", |b| {
        b.iter(|| black_box(Message::from_cbor(MessageType::Announce, &announce_cbor).unwrap()))
    });

    group.finish();
}

/// Benchmark wire framing
fn bench_framing(c: &mut Criterion) {
    let mut group = c.benchmark_group("framing");

    // Create payloads of various sizes
    let sizes = [64, 256, 1024, 4096, 16384];

    for size in sizes {
        let payload: Vec<u8> = (0..size).map(|i| (i % 256) as u8).collect();

        group.throughput(Throughput::Bytes(size as u64));

        group.bench_with_input(
            BenchmarkId::new("profile1_encode", size),
            &payload,
            |b, payload| {
                b.iter(|| black_box(Profile1::encode(MessageType::Hello, payload).unwrap()))
            },
        );
    }

    // Benchmark decoding
    let payload: Vec<u8> = (0..1024).map(|i| (i % 256) as u8).collect();
    let framed1 = Profile1::encode(MessageType::Hello, &payload).unwrap();

    group.bench_function("profile1_decode_1024", |b| {
        b.iter(|| black_box(Profile1::decode(&framed1).unwrap()))
    });

    group.finish();
}

/// Benchmark cryptographic operations
fn bench_crypto(c: &mut Criterion) {
    let mut group = c.benchmark_group("crypto");

    // Key pair generation
    group.bench_function("keypair_generate", |b| {
        b.iter(|| black_box(KeyPair::generate()))
    });

    // Signing
    let key_pair = KeyPair::generate();
    let mut announce = AnnounceMessage::new(
        key_pair.peer_id(),
        vec![CollectionAnnouncement {
            id: "eth:0xBC4CA0".to_string(),
            manifest_cid: "QmTest123".to_string(),
            coverage: 0.85,
            shard_ids: Some(vec![0, 1, 2, 3, 4]),
        }],
    );

    group.bench_function("sign_announce", |b| {
        b.iter(|| {
            let mut a = announce.clone();
            sign_announce(&mut a, &key_pair).unwrap();
            black_box(a)
        })
    });

    // Signature verification
    sign_announce(&mut announce, &key_pair).unwrap();
    let public_key = key_pair.public_key_bytes();

    group.bench_function("verify_announce", |b| {
        b.iter(|| {
            black_box(dcpp_wire_protocol::signing::verify_announce(&announce, &public_key).unwrap())
        })
    });

    group.finish();
}

/// Benchmark full message roundtrip (serialize + frame + decode + deserialize)
fn bench_roundtrip(c: &mut Criterion) {
    let mut group = c.benchmark_group("roundtrip");

    let key_pair = KeyPair::generate();

    // HELLO roundtrip
    let hello = HelloMessage::new(
        key_pair.peer_id(),
        vec![Capability::Guardian, Capability::Seeder],
        vec!["eth:0xBC4CA0".to_string()],
    );
    let hello_msg = Message::Hello(hello);

    group.bench_function("hello_profile1", |b| {
        b.iter(|| {
            let payload = hello_msg.to_cbor().unwrap();
            let framed = Profile1::encode(MessageType::Hello, &payload).unwrap();
            let (msg_type, decoded_payload) = Profile1::decode(&framed).unwrap();
            black_box(Message::from_cbor(msg_type, &decoded_payload).unwrap())
        })
    });

    // GET_PEERS roundtrip
    let get_peers = GetPeersMessage::new("eth:0xBC4CA0").with_max_peers(10);
    let get_peers_msg = Message::GetPeers(get_peers);

    group.bench_function("get_peers_profile1", |b| {
        b.iter(|| {
            let payload = get_peers_msg.to_cbor().unwrap();
            let framed = Profile1::encode(MessageType::GetPeers, &payload).unwrap();
            let (msg_type, decoded_payload) = Profile1::decode(&framed).unwrap();
            black_box(Message::from_cbor(msg_type, &decoded_payload).unwrap())
        })
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_message_serialization,
    bench_message_deserialization,
    bench_framing,
    bench_crypto,
    bench_roundtrip,
);

criterion_main!(benches);
