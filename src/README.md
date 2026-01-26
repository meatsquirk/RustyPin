# DCPP Rust Implementation

Rust proof-of-concept implementation of the Distributed Content Preservation Protocol (DCPP) wire protocol.

## Quick Start

```bash
# Build core library
cargo build

# Run tests
cargo test

# Build with all features
cargo build --features full
cargo test --features full
```

## Installation

### Prerequisites

- Rust 1.70 or higher
- Cargo (Rust package manager)

### Step 1: Build Core Library

```bash
cd /path/to/DistributedContentPreservationProtocol
cargo build
```

This compiles the core protocol with required dependencies:
- `ciborium` - CBOR serialization
- `serde` - Serialization framework
- `crc32c` - CRC-32C checksum (Castagnoli)
- `ed25519-dalek` - Ed25519 signatures
- `sha2` - SHA-256 hashing
- `cid` / `multihash` - CID verification

### Step 2: Enable libp2p Networking (Optional)

For real P2P networking with Kademlia DHT and GossipSub:

```bash
cargo build --features libp2p-host
```

This adds:
- `libp2p 0.54` with TCP, Noise, Yamux, Kademlia, GossipSub
- `tokio` async runtime
- `futures` / `async-trait`

**Platform-specific notes:**

```bash
# Ubuntu/Debian - install OpenSSL development headers
sudo apt-get install pkg-config libssl-dev

# macOS
brew install openssl
export OPENSSL_DIR=$(brew --prefix openssl)
```

### Step 3: Enable BitTorrent Support (Optional)

For BEP 52 compliant hybrid v1+v2 torrents:

```bash
cargo build --features bittorrent
```

This adds:
- `librqbit 8.1` - Rust BitTorrent library
- `sha1` - SHA-1 for v1 piece hashes
- `anyhow` / `tracing`

### Step 4: Enable All Features

```bash
cargo build --features full
```

The `full` feature enables both `libp2p-host` and `bittorrent`.

### Step 5: Enable Benchmarks (Optional)

```bash
cargo bench --features benchmarks
```

## Feature Flags

| Feature | Description | Dependencies Added |
|---------|-------------|-------------------|
| `default` | Core protocol only | None |
| `libp2p-host` | P2P networking | libp2p, tokio, futures, async-trait |
| `bittorrent` | BitTorrent support | librqbit, sha1, anyhow, tracing |
| `benchmarks` | Performance benchmarks | criterion |
| `full` | All production features | libp2p-host + bittorrent |

## Running Tests

```bash
# Core tests only
cargo test

# With libp2p
cargo test --features libp2p-host

# With BitTorrent
cargo test --features bittorrent

# All features
cargo test --features full

# Run specific test module
cargo test framing::tests
cargo test messages::tests
cargo test signing::tests
```

### Integration Tests

```bash
# Run integration test binary
cargo run --features full --bin integration_test

# Run E2E tests (may require network)
cargo test --features full e2e_tests
```

## Running Binaries

### DCPP Daemon

```bash
# Start daemon for a collection
cargo run --bin dcpp_daemon -- -c eth:0xBC4CA0

# With custom port
cargo run --bin dcpp_daemon -- -c eth:0xBC4CA0 -p 9000
```

### DCPP Client

```bash
# Send HELLO
cargo run --bin dcpp_client -- hello

# Get peers
cargo run --bin dcpp_client -- get-peers eth:0xBC4CA0

# Health probe
cargo run --bin dcpp_client -- health-probe eth:0xBC4CA0
```

### Generate Test Vectors

```bash
# Generate test vectors for Python interop
cargo run --bin generate_test_vectors > pythonsrc/tests/test_vectors.json
```

## Running Benchmarks

```bash
# Run all benchmarks
cargo bench --features benchmarks

# Run specific benchmark
cargo bench --features benchmarks -- serialization
cargo bench --features benchmarks -- framing
cargo bench --features benchmarks -- crypto
```

## Troubleshooting

### librqbit Compilation Fails

```bash
# Ensure OpenSSL development headers are installed
# Ubuntu/Debian
sudo apt-get install pkg-config libssl-dev

# macOS
brew install openssl
export OPENSSL_DIR=$(brew --prefix openssl)

# Clean and rebuild
cargo clean
cargo build --features bittorrent
```

### libp2p Compilation Fails

```bash
# Install protobuf compiler
# Ubuntu/Debian
sudo apt-get install protobuf-compiler

# macOS
brew install protobuf

# Clean and rebuild
cargo clean
cargo build --features libp2p-host
```

### Linker Errors on macOS

```bash
# Ensure Xcode command line tools are installed
xcode-select --install

# Set library paths if needed
export LIBRARY_PATH="$LIBRARY_PATH:/opt/homebrew/lib"
```

## Project Structure

```
src/
├── lib.rs              # Library root
├── framing.rs          # Wire framing (full envelope with CRC32C)
├── messages.rs         # Message types
├── signing.rs          # Ed25519 signatures + canonical CBOR
├── types.rs            # Protocol constants and types
├── storage.rs          # Storage backends
├── dht.rs              # DHT discovery
├── cid_verify.rs       # CID verification
├── libp2p_host.rs      # Simulated libp2p host (test-only)
├── libp2p_real.rs      # Real libp2p host (feature-gated)
├── bittorrent.rs       # BitTorrent backend
├── bittorrent_real.rs  # Real BitTorrent (feature-gated)
├── e2e_tests.rs        # End-to-end test harness
├── security_audit.rs   # Security audit tests
├── load_tests.rs       # Load testing
├── platform_tests.rs   # Cross-platform tests
└── bin/
    ├── dcpp_daemon.rs          # TCP daemon (test-only)
    ├── dcpp_client.rs          # TCP client (test-only)
    ├── generate_test_vectors.rs # Test vector generator
    └── integration_test.rs      # Integration test binary

benches/
└── protocol_benchmarks.rs  # Criterion benchmarks

fuzz/
└── fuzz_targets/           # Cargo-fuzz targets
    ├── fuzz_full_envelope_decode.rs
    ├── fuzz_cbor_messages.rs
    └── fuzz_manifest_parsing.rs
```

## Dependency Diagram

```mermaid
flowchart TB
    subgraph DCPP["dcpp_wire_protocol Rust Crate"]
        direction TB
        CORE[Core Protocol]
        STORAGE[Storage Backend]
        DHT[DHT Discovery]
        LIBP2P_MOD[libp2p Host]
        BT[BitTorrent Backend]
        BENCH[Benchmarks]
    end

    subgraph REQUIRED["Required Dependencies"]
        ciborium["ciborium 0.2<br/>CBOR serialization"]
        serde["serde 1.0<br/>Serialization framework"]
        serde_bytes["serde_bytes 0.11<br/>Byte array handling"]
        crc32c["crc32c 0.6<br/>CRC-32C checksum"]
        ed25519["ed25519-dalek 2.1<br/>Ed25519 signatures"]
        rand["rand 0.8<br/>Random generation"]
        sha2["sha2 0.10<br/>SHA-256 hashing"]
        cid["cid 0.11<br/>CID parsing"]
        multihash["multihash 0.19<br/>Multihash support"]
        thiserror["thiserror 1.0<br/>Error handling"]
    end

    subgraph LIBP2P_FEATURE["Feature: libp2p-host"]
        direction TB
        libp2p["libp2p 0.54<br/>P2P networking"]
        tokio["tokio 1.0<br/>Async runtime"]
        futures["futures 0.3<br/>Async utilities"]
        async_trait["async-trait 0.1"]
    end

    subgraph LIBP2P_SUBS["libp2p Features"]
        tcp["tcp"]
        noise["noise"]
        yamux["yamux"]
        kad["kad (Kademlia DHT)"]
        gossipsub["gossipsub (Pub/Sub)"]
    end

    subgraph BT_FEATURE["Feature: bittorrent"]
        direction TB
        librqbit["librqbit 8.1<br/>BitTorrent library"]
        sha1["sha1 0.10<br/>v1 piece hashes"]
        anyhow["anyhow 1.0"]
        tracing["tracing 0.1"]
    end

    subgraph BENCH_FEATURE["Feature: benchmarks"]
        criterion["criterion 0.5<br/>Benchmarking"]
    end

    CORE --> ciborium
    CORE --> serde
    CORE --> serde_bytes
    CORE --> crc32c
    CORE --> ed25519
    CORE --> rand
    CORE --> sha2
    CORE --> thiserror

    STORAGE --> CORE
    STORAGE --> cid
    STORAGE --> multihash

    DHT --> CORE
    DHT -.->|"Real Kademlia"| libp2p

    LIBP2P_MOD --> CORE
    LIBP2P_MOD -.-> libp2p
    LIBP2P_MOD -.-> tokio
    LIBP2P_MOD -.-> futures
    LIBP2P_MOD -.-> async_trait

    libp2p --> tcp
    libp2p --> noise
    libp2p --> yamux
    libp2p --> kad
    libp2p --> gossipsub

    BT --> CORE
    BT -.-> librqbit
    BT -.-> sha1
    BT -.-> anyhow
    BT -.-> tracing
    BT -.-> tokio

    BENCH --> CORE
    BENCH -.-> criterion
    BENCH -.-> tokio

    classDef required fill:#c8e6c9,stroke:#2e7d32
    classDef optional fill:#fff3e0,stroke:#ef6c00
    classDef module fill:#f3e5f5,stroke:#7b1fa2
    classDef feature fill:#fce4ec,stroke:#c2185b

    class ciborium,serde,serde_bytes,crc32c,ed25519,rand,sha2,cid,multihash,thiserror required
    class libp2p,tokio,futures,async_trait,librqbit,sha1,anyhow,tracing,criterion optional
    class tcp,noise,yamux,kad,gossipsub feature
    class CORE,STORAGE,DHT,LIBP2P_MOD,BT,BENCH module
```

## Feature Flag Diagram

```mermaid
flowchart LR
    subgraph FLAGS["Cargo Features"]
        DEFAULT["default<br/>(empty)"]
        LIBP2P_HOST["libp2p-host"]
        BITTORRENT["bittorrent"]
        BENCHMARKS["benchmarks"]
        FULL["full"]
    end

    subgraph ENABLES["Enables"]
        E1["libp2p + tokio +<br/>futures + async-trait"]
        E2["librqbit + tokio +<br/>anyhow + tracing + sha1"]
        E3["criterion + tokio"]
    end

    LIBP2P_HOST --> E1
    BITTORRENT --> E2
    BENCHMARKS --> E3
    FULL --> LIBP2P_HOST
    FULL --> BITTORRENT

    subgraph COMMANDS["Build Commands"]
        C1["cargo build"]
        C2["cargo build --features libp2p-host"]
        C3["cargo build --features bittorrent"]
        C4["cargo build --features full"]
        C5["cargo bench --features benchmarks"]
    end

    DEFAULT -.-> C1
    LIBP2P_HOST -.-> C2
    BITTORRENT -.-> C3
    FULL -.-> C4
    BENCHMARKS -.-> C5

    classDef flag fill:#e8f5e9,stroke:#388e3c
    classDef cmd fill:#fff8e1,stroke:#f9a825

    class DEFAULT,LIBP2P_HOST,BITTORRENT,BENCHMARKS,FULL flag
    class C1,C2,C3,C4,C5 cmd
```
