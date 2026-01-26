# DCPP Interoperability Testing: Gap Analysis

This document identifies gaps in both the Python and Rust proof-of-concept implementations that must be addressed for full interoperability testing and RFC compliance assessment.

## Executive Summary

| Category | Python PoC | Rust PoC | Interop Tested? | Priority |
|----------|-----------|----------|-----------------|----------|
| Wire Framing (Profile 1) | Complete | Complete | **Yes** | P0 |
| CRC32C Checksum | Complete | Complete | **Yes** | P0 |
| CBOR Serialization | Complete | Complete | **Yes** | P0 |
| Core Message Types | Complete | Complete | **Yes** (17/17 vectors) | P0 |
| Membership Messages | Complete | Complete | **Yes** (9/9 vectors) | P1/P2 |
| Ed25519 Signatures | Complete | Complete | **Yes** (ANNOUNCE + REVOKE) | P0 |
| Network Layer | Client only | Raw TCP daemon | **Yes** (client->daemon) | P0 |
| libp2p Integration | Partial (DCPP handler) | DCPP handler + transport | Mock tested | P3 |
| Storage Backend | Scaffold (no CID) | **CID verification complete** | Unit tests | P3/P8 |
| DHT Discovery | Mock only | **KademliaDHT complete** | Unit tests | P3/P8 |
| BitTorrent Integration | Mock only | **Hybrid v1+v2 complete** | Mock tested | P4/P5/P8 |
| E2E Test Harness | **Complete** | **Complete** | Multi-node simulation | P5 |
| Performance Benchmarks | **Complete** | **Complete** | Criterion benchmarks | P5 |
| Fuzz Testing | **Complete** | **Complete** | cargo-fuzz targets | P6 |
| Security Audit | **Complete** | **Complete** | Timing + entropy tests | P6 |
| Load Testing | **Complete** | **Complete** | 100+ node simulation | P6 |
| Cross-Platform Tests | **Complete** | **Complete** | Win/Linux/macOS | P6 |
| Registry Conformance | **Complete** | **Complete** | Unknown value handling | P7 |
| P8 Python Parity | **Complete** | **Complete** | CID/DHT/BT/libp2p | P8 |
| **GossipSub Topic Format** | **FIXED** | **FIXED** | **Yes** | **P9/P10** |
| **DHT Command Execution** | **FIXED** | Complete | **Yes** | **P10** |
| **Bootstrap Peer Handling** | **FIXED** | Complete | **Yes** | **P10** |
| **BitTorrent v2 Infohash** | **FIXED** | Complete | **Yes** | **P10** |
| **CID Strict Validation** | **FIXED** | Complete | **Yes** | **P10** |
| **Daemon Bootstrap (--bootstrap)** | **Complete** | **Complete** | **Yes** | **P12** |

### Critical Interop Blockers

**All critical blockers resolved!** Both Python and Rust daemons can bootstrap from peers.

| Issue | Severity | Python | Rust | RFC Section |
|-------|----------|--------|------|-------------|
| ~~Daemon cannot connect to bootstrap peers~~ | ~~Critical~~ | **Complete** | **Complete** | 9.3, Appendix B.1 |

### Critical Interop Blockers (RESOLVED)

| Issue | Severity | Python | Rust | RFC Section |
|-------|----------|--------|------|-------------|
| GossipSub topic uses `/dcpp/1/` not `/dcpp/1.0/` | ~~Critical~~ | **Fixed** | **Fixed** | 9.2 |
| DHT commands return success but never execute | ~~Critical~~ | **Fixed** | OK | 9.1 |
| Bootstrap peers dropped before DHT can use them | ~~High~~ | **Fixed** | OK | 9.3 |
| BT v2 infohash from `hash(pieces+name)` not bencoded | ~~High~~ | **Fixed** | OK | 3.2 |
| CID accepts base16, non-sha256, no-prefix base32 | ~~Medium~~ | **Fixed** | OK | 3.3 |

---

## Resolved Issues

### 1. MANIFEST Message Schema - **RESOLVED**

**Status: FIXED** - Both implementations now use nested Manifest object per RFC Section 6.5.

| Implementation | `ManifestMessage.manifest` field | Status |
|---------------|----------------------------------|--------|
| **Rust** | `Manifest` (nested object) | **Fixed** |
| **Python** | `dict` (nested object) | Correct |

The RFC clearly specifies `manifest: Manifest` (Section 6.5), meaning a nested object.
Rust was updated to match this specification.

### 2. Node Identity Format - **RESOLVED**

**Status: FIXED** - Both PoCs now use proper libp2p PeerId format for Ed25519 keys.

| Aspect | Implementation | libp2p Standard |
|--------|---------------|-----------------|
| Format | 38-byte identity multihash | Correct |
| Structure | `0x00 0x24` + protobuf-encoded pubkey | Correct |
| Derivation | Identity hash of protobuf(pubkey) | Correct |

**RFC Updated**: Section 5.6 now explicitly specifies:
- Mandatory 38-byte libp2p Peer ID format for all `node_id` fields
- Forbidden formats: raw 32-byte pubkey, SHA-256(pubkey), Base58 strings
- Public key extraction procedure for signature verification

### 3. Signature Canonical CBOR - **RESOLVED**

**Status: FIXED** - Both implementations now use RFC 8949 Section 4.2.1 deterministic encoding.

Key changes made to Rust:
1. Added `canonical_cbor()` function with explicit key sorting (length-first)
2. Added `serde_bytes` for proper CBOR byte string encoding (not arrays)
3. Cross-language signature verification tests now pass

```rust
// Rust: now uses deterministic CBOR encoding
fn canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    // Serialize, recursively sort map keys by encoded length
    // Uses serde_bytes for Vec<u8> -> CBOR bytes (not array)
}
```

```python
# Python: explicit canonical encoding
def sign_message(data: dict, signing_key) -> bytes:
    cbor_bytes = cbor2.dumps(data, canonical=True)  # RFC 8949 Section 4.2.1
    return signing_key.sign(cbor_bytes)
```

---

## Test Vector Coverage

### Current Coverage (26 vectors) - **COMPLETE including P2**

| Message Type | Vector Exists? | Cross-Lang Verified? |
|--------------|---------------|---------------------|
| HELLO (minimal) | Yes | Yes |
| HELLO (full) | Yes | Yes |
| GET_MANIFEST (latest) | Yes | Yes |
| GET_MANIFEST (version) | Yes | Yes |
| GET_MANIFEST (since) | Yes | Yes |
| GET_PEERS (basic) | Yes | Yes |
| GET_PEERS (shard) | Yes | Yes |
| GOODBYE (shutdown) | Yes | Yes |
| GOODBYE (leaving) | Yes | Yes |
| ERROR | Yes | Yes |
| HEALTH_PROBE | Yes | Yes |
| HEALTH_RESPONSE | Yes | Yes |
| ANNOUNCE (unsigned) | Yes | Yes |
| ANNOUNCE (signed) | Yes | **Yes - signature verified** |
| PEERS (with peers) | Yes | Yes |
| PEERS (empty) | Yes | Yes |
| MANIFEST | Yes | Yes |
| INVITE | Yes | Yes |
| JOIN | Yes | Yes |
| JOIN_ACK | Yes | Yes |
| LEAVE | Yes | Yes |
| REVOKE (unsigned) | Yes | Yes |
| REVOKE (signed) | Yes | **Yes - signature verified** |
| GET_MEMBERS | Yes | Yes |
| MEMBERS (with members) | Yes | Yes |
| MEMBERS (empty) | Yes | Yes |

### All Message Test Vectors Complete

All 26 message type test vectors are now implemented and verified cross-language.

### Test Vector Generation

```bash
# Generate test vectors (required before running Python tests)
cargo run --bin generate_test_vectors > pythonsrc/tests/test_vectors.json

# Run Python interop tests
cd pythonsrc && PYTHONPATH="." python3 -m pytest tests/test_interop.py -v
```

---

## RFC Specification Issues Found

### 1. Profile 1 Header Size - **FIXED**

- **RFC Section 5.1** specifies: "Total header size: 20 bytes"
- **Header fields**: Magic (4) + Version (2) + Type (2) + Request ID (4) + Length (4) + CRC32 (4) = **20 bytes**
- **Both implementations**: Updated to use 20 bytes with CRC32 verification
- **Note**: Earlier versions used 16 bytes (without CRC32); RFC now includes CRC32 for payload integrity

### 1b. Profile 1 Version Field - **FIXED**

- **Issue**: RFC originally had "Reserved (2 bytes): 0x0000" but lacked version negotiation
- **Resolution**: Changed to "Version (2 bytes): 0x0100" for DCPP/1.0
- **Backward Compatibility**: Implementations accept both 0x0000 (legacy) and 0x0100 (RFC-compliant)
- **Version Format**: High byte = major version, low byte = minor version
- **RFC Updated**: Section 5.2.1 now specifies Version field semantics

### 2. KEY_ROTATE Message Type Code Missing

- **RFC Section 13.7.2** describes key rotation flow
- **Missing**: No message type code assigned
- **Recommendation**: Assign code (likely 0x0017)

### 3. Canonical CBOR for Signatures - **NOW SPECIFIED**

- **RFC Section 6.3.1** requires signature over "canonical CBOR"
- **RFC 8949** defines two canonicalization modes:
  - Section 4.2.1: Deterministically Encoded CBOR (preferred)
  - Section 4.2.2: Length-first map key ordering
- **Implementation**: Both PoCs now use Section 4.2.1 deterministic encoding
- **Recommendation**: Explicitly require Section 4.2.1 in RFC

### 4. Binary Field Encoding - **NOW SPECIFIED**

- **Issue**: Vec<u8> fields (node_id, signature) should use CBOR bytes type (0x40-0x5f), not array type (0x80-0x9f)
- **Implementation**: Both PoCs now use CBOR bytes type via `serde_bytes`
- **Recommendation**: Specify that binary fields MUST use CBOR bytes type

### 5. ANNOUNCE Signature Exclusion Ambiguous

- **RFC Section 6.3.1**: "signature field excluded during signing"
- **Ambiguous**: Remove field entirely vs. set to null?
- **Both implementations**: Remove field entirely
- **Recommendation**: Clarify in RFC

---

## Conformance Matrix

### Core Protocol Messages - **ALL COMPLETE**

| RFC Section | Requirement | Python | Rust | Interop Test |
|-------------|-------------|--------|------|--------------|
| 5.2 | Profile 1 framing | Yes | Yes | `TestProfile1Interop` |
| 5.2.1 | CRC32C (Castagnoli) | Yes | Yes | `test_crc32c_known_vectors` |
| 6.2 | HELLO message | Yes | Yes | Vector verified |
| 6.3 | ANNOUNCE message | Yes | Yes | Vector verified |
| 6.3.1 | ANNOUNCE signature | Yes | Yes | **Cross-lang verified** |
| 6.4 | GET_MANIFEST | Yes | Yes | Vector verified |
| 6.5 | MANIFEST | Yes | Yes | Vector verified |
| 6.6 | GET_PEERS | Yes | Yes | Vector verified |
| 6.7 | PEERS | Yes | Yes | Vector verified |
| 6.8 | HEALTH_PROBE | Yes | Yes | Vector verified |
| 6.9 | HEALTH_RESPONSE | Yes | Yes | Vector verified |
| 6.10 | GOODBYE | Yes | Yes | Vector verified |
| 6.11 | ERROR | Yes | Yes | Vector verified |

### Membership Messages (Private Collections) - **P2 COMPLETE**

| RFC Section | Requirement | Python | Rust | Interop Test |
|-------------|-------------|--------|------|--------------|
| 6.12 | INVITE | Yes | Yes | Vector verified |
| 6.13 | JOIN | Yes | Yes | Vector verified |
| 6.14 | JOIN_ACK | Yes | Yes | Vector verified |
| 6.15 | LEAVE | Yes | Yes | Vector verified |
| 6.16 | REVOKE | Yes | Yes | **Cross-lang sig verified** |
| 6.17 | GET_MEMBERS | Yes | Yes | Vector verified |
| 6.18 | MEMBERS | Yes | Yes | Vector verified |

### Protocol Behavior

| RFC Section | Requirement | Python | Rust | Interop Test |
|-------------|-------------|--------|------|--------------|
| 7.1 | Node state machine | Partial | Partial | No |
| 7.3 | Collection states | Partial | Partial | No |
| 9.1.1 | DHT announcement | No | No | N/A |
| 9.1.2 | Pub/sub topics | No | No | N/A |
| 10 | Health probing | Partial | Partial | No |
| 14.3 | Rate limiting | No | No | No |

---

## Implementation Status

### Python PoC

| Component | Status | Location | Notes |
|-----------|--------|----------|-------|
| Profile 1 framing | Complete | `dcpp/framing.py` | |
| All message types | Complete | `dcpp/messages.py` | |
| Ed25519 signing | Complete | `dcpp/crypto.py` | Canonical CBOR |
| Raw TCP client | Complete | `dcpp/client.py` | Tests against Rust daemon |
| Daemon scaffold | Scaffold | `dcpp/daemon.py` | Documents gaps |
| libp2p host | Scaffold | `dcpp/libp2p_host.py` | SimulatedHost for testing |
| libp2p real | **Working** | `dcpp/libp2p_real.py` | DCPP `/dcpp/1.0.0` handler (needs py-libp2p) |
| Storage backend | Scaffold | `dcpp/storage.py` | FileSystemStorage + MemoryStorage (no CID verify) |
| DHT integration | Mock only | `dcpp/dht.py` | LocalDHT + SimulatedNetworkDHT (no real Kademlia) |
| BitTorrent | Mock only | `dcpp/bittorrent.py` | MockBitTorrentBackend only (no real backend) |

### Rust PoC

| Component | Status | Location | Notes |
|-----------|--------|----------|-------|
| Profile 1 framing | Complete | `src/framing.rs` | |
| All message types | Complete | `src/messages.rs` | Uses `serde_bytes` |
| Ed25519 signing | Complete | `src/signing.rs` | Canonical CBOR + serde_bytes |
| Raw TCP daemon | Complete | `src/bin/dcpp_daemon.rs` | Handles connections |
| Raw TCP client | Complete | `src/bin/dcpp_client.rs` | For testing |
| Test vector gen | Complete | `src/bin/generate_test_vectors.rs` | All 26 message types |
| libp2p host | Scaffold | `src/libp2p_host.rs` | SimulatedHost only (no real transport) |
| libp2p real | **Working** | `src/libp2p_real.rs` | Transport + DCPP `/dcpp/1.0.0` handler |
| Storage backend | Scaffold | `src/storage.rs` | FileSystemStorage + MemoryStorage (no CID verify) |
| DHT integration | Mock only | `src/dht.rs` | LocalDHT + SimulatedNetworkDHT (no real Kademlia) |
| BitTorrent | Partial | `src/bittorrent.rs` | librqbit skeleton (create/get_piece stubbed) |

---

## Mock/Stub Implementations (Runtime)

The following components are still mock, stubbed, or local-only at runtime and
can affect interop behavior during real multi-node tests.

| Component | Language | Location | Line(s) | Behavior / Trigger |
|-----------|----------|----------|---------|-------------------|
| BitTorrent manager | Python | `pythonsrc/dcpp/daemon.py` | 960-965 | **CONFIGURABLE** via `DCPP_BT_BACKEND` (mock/local/real) |
| BitTorrent backend | Python | `pythonsrc/dcpp/bittorrent.py` | 151 | Mock backend (in-memory); emits DeprecationWarning outside tests |
| BitTorrent backend (real) | Python | `pythonsrc/dcpp/bittorrent_real.py` | 1, 389-397 | Local-only; no peer networking; non-compliant info hash unless `torf` |
| DHT command processing | Python | `pythonsrc/dcpp/dht_real.py` | 1, 661 | Stubbed when no py-libp2p; `DCPP_STUB_MODE=1` returns success without network |
| GossipSub networking | Python | `pythonsrc/dcpp/libp2p_real.py` | 1 | **CONFIGURABLE** via `DCPP_GOSSIPSUB_MODE` (local/network) |
| Manifest verification (chain) | Python | `pythonsrc/dcpp/manifest_verify.py` | 419-423 | **CONFIGURABLE** via `DCPP_VERIFY_CHAIN` (0=skip, 1=verify) |
| Manifest creation | Python | `pythonsrc/dcpp/daemon.py` | 1060+ | Stub tracked; warns when serving; replaced on real MANIFEST |
| libp2p protocol handler | Rust | `src/libp2p_host.rs` | 386-389 | Placeholder registration; uses Profile1 framing (test-only) |
| Manifest verification (dns/chain) | Rust | `src/manifest_verify.rs` | 417-449 | DNS fetch + chain verification stubbed |
| BitTorrent backend | Rust | `src/bittorrent.rs` | 231 | Mock backend exists; used for tests and local simulation |
| BitTorrent real backend | Rust | `src/bittorrent_real.rs` | 199 | Placeholder v1 piece hashes until data downloaded |

**Interop impact:** BitTorrent transfer, DHT provider propagation, and GossipSub announcements are not networked in Python by default, and Rust’s simulated libp2p host is test-only.

---

## P0 Interop Checklist - **COMPLETE**

### Phase 1: Fix Blocking Issues - **DONE**

- [x] **Resolve MANIFEST schema mismatch**
  - Decided: nested object per RFC
  - Updated Rust to match
  - Added MANIFEST test vector

- [x] **Add ANNOUNCE test vector with signature**
  - Generated signed ANNOUNCE in Rust
  - Include raw bytes + signature in vector
  - Python verifies signature from vector

- [x] **Add PEERS test vector**
  - Completes request/response cycle testing

### Phase 2: Verify Cross-Language Signatures - **DONE**

- [x] **Verify Rust CBOR is deterministic**
  - Compared Rust CBOR output to Python canonical CBOR
  - Fixed Rust to use deterministic encoding (RFC 8949 Section 4.2.1)
  - Fixed Rust to use CBOR bytes type via `serde_bytes`

- [x] **Add signature cross-verification tests**
  - Sign in Rust, verify in Python: **WORKING**
  - Test vectors include public key extraction from PeerId

### Phase 3: Run Integration Tests - **DONE**

- [x] **Generate test vectors**
  ```bash
  cargo run --bin generate_test_vectors > pythonsrc/tests/test_vectors.json
  ```

- [x] **Run Python interop tests**
  ```bash
  cd pythonsrc && PYTHONPATH="." python3 -m pytest tests/test_interop.py -v
  # Result: 55 passed (includes P2 GET_MEMBERS/MEMBERS tests)
  ```

- [x] **Run Rust tests**
  ```bash
  cargo test
  # Result: 139 passed
  ```

---

## Test Execution Guide

### Generate Test Vectors (Required First Step)

```bash
cd /path/to/DistributedContentPreservationProtocol
cargo run --bin generate_test_vectors > pythonsrc/tests/test_vectors.json
```

### Run Python Tests

```bash
cd pythonsrc
PYTHONPATH="." python3 -m pytest tests/test_interop.py -v

# Run specific test categories
PYTHONPATH="." python3 -m pytest tests/test_interop.py::TestProfile1Interop -v
PYTHONPATH="." python3 -m pytest tests/test_interop.py::TestCrossImplementation -v
```

### Run Rust Tests

```bash
cargo test
```

### Run Live Integration

```bash
# Start Rust daemon
cargo run --bin dcpp_daemon -- -c eth:0xBC4CA0

# In another terminal, test with Rust client
cargo run --bin dcpp_client -- hello
cargo run --bin dcpp_client -- get-peers eth:0xBC4CA0
cargo run --bin dcpp_client -- health-probe eth:0xBC4CA0

# Or test with Python client
cd pythonsrc
python -m dcpp.client hello
python -m dcpp.client get-peers eth:0xBC4CA0
```

---

## Files Reference

### Test Infrastructure

| File | Purpose |
|------|---------|
| `pythonsrc/tests/test_interop.py` | Python interop test suite (51 tests) |
| `pythonsrc/tests/test_vectors.json` | Generated test vectors (not committed) |
| `src/bin/generate_test_vectors.rs` | Rust test vector generator |

### Daemon/Client Entry Points

| File | Purpose |
|------|---------|
| `pythonsrc/dcpp/daemon.py` | Python daemon scaffold (documents gaps) |
| `pythonsrc/dcpp/client.py` | Python raw TCP client |
| `src/bin/dcpp_daemon.rs` | Rust raw TCP daemon |
| `src/bin/dcpp_client.rs` | Rust raw TCP client |

### Core Protocol

| Python | Rust | Purpose |
|--------|------|---------|
| `dcpp/framing.py` | `src/framing.rs` | Wire framing |
| `dcpp/messages.py` | `src/messages.rs` | Message types |
| `dcpp/crypto.py` | `src/signing.rs` | Signatures |
| `dcpp/constants.py` | `src/types.rs` | Protocol constants |

### Infrastructure (P3)

| Python | Rust | Purpose |
|--------|------|---------|
| `dcpp/storage.py` | `src/storage.rs` | Storage backends |
| `dcpp/dht.py` | `src/dht.rs` | DHT discovery |
| `dcpp/libp2p_host.py` | `src/libp2p_host.rs` | libp2p host scaffolds |

### Production (P4)

| Python | Rust | Purpose |
|--------|------|---------|
| `dcpp/bittorrent.py` | `src/bittorrent.rs` | BitTorrent data plane (mock) |
| N/A | `src/libp2p_real.rs` | Real libp2p implementation |

### Full Production (P5)

| Python | Rust | Purpose |
|--------|------|---------|
| `dcpp/libp2p_real.py` | `src/bittorrent_real.rs` | Real BitTorrent backend |
| `dcpp/e2e_tests.py` | `src/e2e_tests.rs` | E2E test harness |
| N/A | `benches/protocol_benchmarks.rs` | Performance benchmarks |

### Hardening (P6)

| Python | Rust | Purpose |
|--------|------|---------|
| `dcpp/security_audit.py` | `src/security_audit.rs` | Security auditing |
| `dcpp/load_tests.py` | `src/load_tests.rs` | Load testing |
| `dcpp/platform_tests.py` | `src/platform_tests.rs` | Cross-platform tests |
| N/A | `fuzz/fuzz_targets/*.rs` | Fuzz testing targets |

---

## Completed P1 Items

1. [x] Add test vectors for private collection messages (INVITE, JOIN, JOIN_ACK, LEAVE, REVOKE)
2. [x] Test REVOKE message signatures cross-language
3. [x] Add `serde_bytes` to membership message structs for proper CBOR byte encoding

## Completed P2 Items

1. [x] Add test vectors for GET_MEMBERS message (1 vector)
2. [x] Add test vectors for MEMBERS message (2 vectors: with members, empty)
3. [x] Add `serde_bytes` to GetMembersMessage and MemberInfo structs
4. [x] Add Python interop tests for GET_MEMBERS and MEMBERS messages

## Completed P3 Items (Infrastructure Scaffolds)

1. [x] Implement storage backend for content persistence **(scaffold - no CID verification)**
   - Python: `dcpp/storage.py` with FileSystemStorage and MemoryStorage
   - Rust: `src/storage.rs` with FileSystemStorage and MemoryStorage
   - **Note:** `verify_content()` is stubbed (always returns true)
2. [x] Implement DHT discovery scaffolds with simulated backends **(mocks only)**
   - Python: `dcpp/dht.py` with LocalDHT and SimulatedNetworkDHT
   - Rust: `src/dht.rs` with LocalDHT and SimulatedNetworkDHT
   - **Note:** No real Kademlia implementation - all in-memory simulation
3. [x] Implement libp2p host scaffolds for testing **(scaffold)**
   - Python: `dcpp/libp2p_host.py` with SimulatedHost and DCPPNode
   - Rust: `src/libp2p_host.rs` with SimulatedHost and DCPPNode
   - **Note:** Python has no real libp2p; Rust real transport lacks DCPP handler

## Completed P4 Items (Partial Production)

1. [x] Integrate rust-libp2p library **(transport only - DCPP handler missing)**
   - Added libp2p dependencies to Cargo.toml (feature-gated with `libp2p-host`)
   - Implemented `src/libp2p_real.rs` with RealHost, DCPPBehaviour, DCPPRealNode
   - Features: TCP transport, Noise encryption, Yamux multiplexing, Kademlia DHT, GossipSub
   - **Gap:** No `/dcpp/1.0.0` stream handler, no Profile 1 framing over streams

2. [x] Implement BitTorrent integration for data plane **(mostly mocks)**
   - Rust: `src/bittorrent.rs` with BitTorrentBackend trait, DCPPTorrentManager, MockBitTorrentBackend
   - Python: `dcpp/bittorrent.py` with BitTorrentBackend ABC, DCPPTorrentManager, MockBitTorrentBackend
   - **Gap Rust:** `src/bittorrent_real.rs` has librqbit but `create_torrent()` and `get_piece()` are stubbed
   - **Gap Python:** No real backend integration (python-libtorrent not added)

3. [x] All tests passing (using mocks)
   - Rust: 152 tests passing
   - Python: 257 tests passing

## Completed P5 Items (Partial - E2E and Benchmarks Complete)

1. [x] Integrate py-libp2p **(scaffold only)**
   - Python: `dcpp/libp2p_real.py` with RealHost, DCPPRealNode
   - Async implementation using libp2p library
   - Features: Ed25519 identity, TCP transport, Noise encryption
   - **Gap:** Not production tested, DCPP protocol handler missing

2. [x] Integrate librqbit for Rust BitTorrent BEP 52 **(skeleton)**
   - Rust: `src/bittorrent_real.rs` with RealBitTorrentBackend
   - Feature-gated with `bittorrent` feature flag
   - **Gap:** `create_torrent()` returns empty vec, `get_piece()` returns None

3. [x] Full end-to-end P2P testing with real network and multiple nodes **(simulated)**
   - Rust: `src/e2e_tests.rs` with TestNetwork, TestScenario, TestNode
   - Python: `dcpp/e2e_tests.py` with TestNetwork, TestScenario, TestNode
   - Supports network partitioning simulation, packet loss, multi-node scenarios
   - **Note:** Uses SimulatedHost, not real libp2p networking

4. [x] Performance benchmarking
   - Rust: `benches/protocol_benchmarks.rs` using Criterion
   - Benchmarks: serialization, framing, crypto, roundtrip
   - Run with: `cargo bench --features benchmarks`

5. [x] All tests passing (with simulated backends)
   - Rust: 159 tests passing
   - Python: 257 tests passing

## Completed P6 Items (Hardening)

1. [x] Fuzz testing for protocol parsers
   - Rust: `fuzz/` directory with cargo-fuzz targets
   - Targets: Profile 1 decode, CBOR messages, Manifest parsing, Signature verification
   - Run with: `cargo +nightly fuzz run fuzz_profile1_decode`

2. [x] Security audit of cryptographic operations
   - Rust: `src/security_audit.rs` with SecurityAuditor
   - Python: `dcpp/security_audit.py` with SecurityAuditor
   - Audits: Key generation entropy, signature timing attacks, verification timing, constant-time comparison, nonce uniqueness, message size limits, CRC validation
   - Run with: `cargo test security_audit` or `python -c "from dcpp import run_security_audit; run_security_audit()"`

3. [x] Load testing with hundreds of nodes
   - Rust: `src/load_tests.rs` with LoadTestRunner
   - Python: `dcpp/load_tests.py` with LoadTestRunner
   - Features: Configurable node count (up to 100+), mesh topology, throughput/latency metrics (avg, min, max, P99)
   - Run with: `cargo test load_tests` or `python -c "from dcpp import run_quick_load_test; run_quick_load_test()"`

4. [x] Cross-platform testing (Windows, Linux, macOS)
   - Rust: `src/platform_tests.rs` with PlatformTestSuite
   - Python: `dcpp/platform_tests.py` with PlatformTestSuite
   - Tests: Byte order handling, path handling, file I/O, network byte order, time handling, random generation, crypto operations, memory alignment
   - Run with: `cargo test platform_tests` or `python -c "from dcpp import run_platform_tests; run_platform_tests()"`

5. [x] All tests passing
   - Rust: 167 tests passing
   - Python: 257 tests passing

## Completed P7 Items (Registry Conformance)

The RFC has been updated with finite registry specifications and implementations are compliant.

### RFC Updates Made

1. [x] **Section 14** - Added finite registry rules and unknown value handling table
2. [x] **Section 7.1** - Node states marked as local-only, finite set defined
3. [x] **Section 7.3** - Collection states marked as local-only, finite set defined
4. [x] **Section 6.10** - GOODBYE reason registry with unknown handling
5. [x] **Section 6.11** - ERROR code registry expanded with unknown handling
6. [x] **Section 6.18** - Member status and permissions registries
7. [x] **Section 8.1.1** - Collection type registry with unknown handling
8. [x] **Section 8.1.2** - Access mode registry (rejects unknown - security critical)
9. [x] **Section 8.2.1** - Storage type registry with vendor namespace extension
10. [x] **Section 8.2.2** - Item status registry with unknown handling
11. [x] **Section 6.3.1** - ANNOUNCE replay protection as finite acceptance rules
12. [x] **Section 13.7.2** - KEY_ROTATE reason registry
13. [x] **Section 15.1** - Conformance defaults (Quorum=1, etc.)

### Implementation Updates Completed

1. [x] **Rust constants** - Registry enums with unknown handling
   - `src/types.rs` - Added NodeState, CollectionState, ErrorCode::Unknown, KeyRotationReason::Unspecified
   - `src/types.rs::registry` module - Fallback functions for each registry type
   - Tests in `src/types.rs` for all fallback behaviors

2. [x] **Python constants** - Registry enums with unknown handling
   - `dcpp/constants.py` - Added NodeState, CollectionState, ErrorCode.UNKNOWN, KeyRotationReason.UNSPECIFIED
   - Registry fallback functions: goodbye_reason_fallback, member_status_fallback, etc.
   - validate_access_mode raises ValueError for unknown (security critical)

3. [x] **Test coverage**
   - Rust: 177 tests passing
   - Python: 257 tests passing

### Unknown Value Handling Summary

| Field | Unknown → Fallback |
|-------|-------------------|
| `HELLO.capabilities[]` | Skip unknown entries |
| `GOODBYE.reason` | → `"shutdown"` |
| `ERROR.code` | Preserve, display as `"UNKNOWN (N)"` |
| `manifest.type` | → `"custom"` (preserve original) |
| `manifest.access_mode` | **REJECT** (security critical) |
| `Item.storage_type` | → `"http"` for retrieval (preserve original) |
| `Item.status` | → `"unknown"` |
| `member.status` | → `"offline"` |
| `permissions` | → `"member"` |
| `KEY_ROTATE.reason` | → `"unspecified"` (preserve original) |

---

## Production Gaps (P8 - Integration Required)

**STATUS: P8 RUST IMPLEMENTATION COMPLETE**

The following components have been upgraded from scaffolds/mocks to production-ready implementations in Rust.

### libp2p Networking

**Status:** Rust **~95% ready**, Python **~90% API ready** (requires py-libp2p for networking)

| Gap | Rust | Python | Blocking? |
|-----|------|--------|-----------|
| Transport layer | ✓ (TCP+Noise+Yamux) | ✓ (requires py-libp2p) | - |
| DCPP stream handler (`/dcpp/1.0.0`) | ✓ | ✓ (requires py-libp2p) | - |
| Profile 1 framing over streams | ✓ | ✓ | - |
| GossipSub | ✓ | ✓ API (local handlers) | No (optional) |
| Kademlia discovery | **✓ (KademliaDHT)** | ✓ API (local cache) | No (uses DHT) |
| Production testing | **✓ (integration tests)** | **✓ (18 tests)** | - |

**Note:** Python libp2p has production-ready APIs and works fully when py-libp2p
is installed. Without py-libp2p, DHT uses local cache and GossipSub uses local handlers.

**P8 Completed (Rust):**
- Implemented `KademliaDHT` struct with async channels for DHT operations
- Added `DHTCommand` enum for `Provide`, `FindProviders`, `PutValue`, `GetValue`
- Wired DHT commands to `RealHost` event loop
- Added `BootstrapConfig` for static peers and DNS discovery
- Created `integration_test.rs` binary for real network testing
- Added real network E2E tests in `e2e_tests.rs`

**Remaining roadmap:**
1. Python GossipSub integration (optional)
2. Python Kademlia integration (optional)

### BitTorrent Integration

**Status:** Rust **~90% ready**, Python **~90% ready** (local operations only)

| Gap | Rust | Python | Blocking? |
|-----|------|--------|-----------|
| Download existing torrents | ✓ (librqbit) | ✗ (metadata only) | No |
| Create new torrents | **✓ (hybrid v1+v2)** | **✓ (hybrid v1+v2)** | - |
| Get piece data | **✓ (from disk)** | **✓ (from disk)** | - |
| BEP 52 v2 hybrid | **✓** | **✓** | - |
| Piece verification | **✓ (SHA-1/SHA-256)** | **✓ (SHA-1/SHA-256)** | - |

**Note:** Python BitTorrent creates real torrents and verifies pieces locally.
Peer-to-peer networking requires python-libtorrent or similar.

**P8 Completed (Rust):**
- Implemented `create_torrent()` with hybrid v1+v2 (BEP 52) support
- SHA-1 piece hashes for v1 compatibility
- SHA-256 piece hashes for v2 integrity
- Hybrid magnet URI generation with both `btih` and `btmh`
- Implemented `get_piece()` to read piece data from disk
- Maps piece index to file(s) and byte ranges
- Handles pieces spanning multiple files
- Implemented `verify_piece()` with SHA-1 (v1) and SHA-256 (v2) verification
- Updated `TorrentMetadata` with `info_hash_v1` and `piece_hashes_v1`

**Python roadmap:**
1. Integrate python-libtorrent or similar library
2. Implement BitTorrentBackend with real backend

### Storage Backend

**Status:** Rust **100% ready**, Python **100% ready** (local operations)

| Gap | Rust | Python | Blocking? |
|-----|------|--------|-----------|
| Store content | ✓ | ✓ | - |
| Retrieve content | ✓ | ✓ | - |
| CID verification | **✓** | **✓** | - |
| Multihash computation | **✓** | **✓** | - |
| CID generation | **✓** | **✓** | - |

**Note:** Python storage is fully functional for local operations.

**P8 Completed (Rust):**
- Added `cid` (0.11) and `multihash` (0.19) crates
- Created `src/cid_verify.rs` module with:
  - `parse_cid()` - Extract CID components (version, codec, hash)
  - `verify_cid()` - Verify content matches CID (sha2-256)
  - `compute_cid()` - Generate CIDv1 with specified codec (raw/dag-pb)
  - `CidInfo` struct for CID metadata
- Added to `StorageBackend` trait:
  - `verify_content()` - Verify content against CID
  - `store_verified()` - Store with CID computation/verification
  - `retrieve_verified()` - Retrieve and verify content integrity

**Python roadmap:**
1. Add `py-multihash` and `py-cid` dependencies
2. Implement `verify_content()` with actual validation

### DHT Integration

**Status:** Rust **~90% ready**, Python **~90% API ready** (local cache only)

| Gap | Rust | Python | Blocking? |
|-----|------|--------|-----------|
| Trait/API definition | ✓ | ✓ | - |
| Local single-node | ✓ | ✓ | - |
| Simulated network | ✓ | ✓ | - |
| Real Kademlia | **✓ (KademliaDHT)** | ✓ API (local cache) | - |
| Bootstrap config | **✓** | **✓** | - |

**Note:** Python KademliaDHT has production-ready API but uses local cache.
Network operations require wiring to py-libp2p Kademlia.

**P8 Completed (Rust):**
- Created `KademliaDHT` struct implementing `DHTBackend` trait
- Uses `tokio::sync::mpsc` for commands to libp2p event loop
- Uses `tokio::sync::oneshot` for query responses
- Implemented all DHT operations:
  - `provide()` - Start providing a key
  - `find_providers()` - Query for providers of a key
  - `put_value()` - Store value in DHT
  - `get_value()` - Retrieve value from DHT
- Added `BootstrapConfig` with:
  - Static peer list
  - DNS TXT discovery (`_dcpp-bootstrap.dcpp.network`)
  - mDNS local discovery flag
- Wired to `RealHost` event loop with command processing

**Python roadmap:**
1. Integrate py-libp2p Kademlia (if available)
2. Or implement custom Kademlia over TCP

---

## P8 Verification Commands

### Task 1: BitTorrent Integration
```bash
# Run BitTorrent tests (requires bittorrent feature)
cargo test --features bittorrent bittorrent_real

# Verify torrent creation
cargo test --features bittorrent create_torrent
```

### Task 2: CID Verification
```bash
# Run CID verification tests
cargo test cid_verify

# Run storage CID tests
cargo test storage::tests::test_verify
cargo test storage::tests::test_store_verified
cargo test storage::tests::test_retrieve_verified
```

### Task 3: DHT Integration
```bash
# Run DHT tests (requires libp2p-host feature)
cargo test --features libp2p-host dht::tests
```

### Task 4: Integration Testing
```bash
# Run E2E tests with full features
cargo test --features full e2e

# Run real network tests (ignored by default, requires network)
cargo test --features full e2e_tests::real_network_tests -- --ignored

# Run integration test binary
cargo run --features full --bin integration_test
```

### Full Validation
```bash
# Run all tests with full features
cargo test --features full

# Generate test vectors and run Python interop tests
cargo run --bin generate_test_vectors > pythonsrc/tests/test_vectors.json
cd pythonsrc && PYTHONPATH="." python3 -m pytest tests/ -v
```

---

## P9: Rust Wire Interoperability Fixes

**STATUS: COMPLETE**

Critical interoperability issues identified during RFC conformance audit that have been fixed to ensure Rust nodes can communicate with spec-compliant implementations.

### Critical Issues

#### 9.1 GossipSub Topic Format Mismatch

**Severity:** Critical (will cause interop failure)

**RFC Requirement (Section 9.2):**
```
Topic format: /dcpp/1.0/collection/{collection_id}
```

**Fixed Implementation:**
```rust
// src/dht.rs:432
format!("/dcpp/1.0/collection/{}", collection_id)

// src/libp2p_real.rs - uses derive_pubsub_topic()
let topic = derive_pubsub_topic(collection_id);  // Returns /dcpp/1.0/collection/...

// src/signing.rs:410
format!("/dcpp/1.0/collection/{}", collection_id)
```

**Status:** ✅ Fixed - Rust implementation now uses spec-compliant `/dcpp/1.0/collection/` format.

**Completed Fixes:**
1. ✅ Updated `derive_pubsub_topic()` in `src/dht.rs` to use `/dcpp/1.0/collection/`
2. ✅ Updated `derive_private_pubsub_topic()` in `src/dht.rs` to use `/dcpp/1.0/private/`
3. ✅ Updated topic formatting in `src/libp2p_real.rs`
4. ✅ Updated topic derivation in `src/signing.rs`
5. ✅ Updated all test assertions for new topic format

**Note:** All DCPP prefixes now use spec-compliant formats:
- DHT key derivation uses `dcpp/1.0:` prefix (per RFC Section 9.1)
- Private DHT key derivation uses `dcpp/1.0/private:` prefix (per RFC Section 9.1.1)
- Pubsub topic paths use `/dcpp/1.0/collection/` and `/dcpp/1.0/private/` (per RFC Section 9.2)

### P9 Implementation Checklist

- [x] **9.1.1** Update `derive_pubsub_topic()` to use `/dcpp/1.0/collection/`
- [x] **9.1.2** Update `derive_private_pubsub_topic()` to use `/dcpp/1.0/private/`
- [x] **9.1.3** Update `DCPPRealNode::start()` topic formatting
- [x] **9.1.4** Update `DCPPRealNode::publish_announcement()` topic formatting
- [x] **9.1.5** Update `derive_pubsub_topic()` in signing.rs
- [x] **9.1.6** Update all test assertions for new topic format
- [x] **9.1.7** Run full test suite to verify no regressions (209 tests passed)

### P9 Verification Commands

```bash
# Run all Rust tests
cargo test

# Verify no old-style prefixes remain
grep -rn '"/dcpp/1/' src/ --include="*.rs"
# Expected: No matches (all prefixes should be dcpp/1.0: or /dcpp/1.0/)

# Verify correct prefixes are used
grep -rn 'dcpp/1\.0' src/ --include="*.rs"
# Expected: Matches showing:
#   - b"dcpp/1.0:" for public DHT key derivation
#   - b"dcpp/1.0/private:" for private DHT key derivation
#   - "/dcpp/1.0/collection/" for public pubsub topics
#   - "/dcpp/1.0/private/" for private pubsub topics

# Run libp2p integration tests
cargo test --features libp2p-host

# Generate new test vectors
cargo run --bin generate_test_vectors > pythonsrc/tests/test_vectors.json
```

---

## P10: Python Wire Interoperability Fixes

**STATUS: COMPLETE**

Critical interoperability issues identified during RFC conformance audit have been fixed. Python nodes can now communicate with spec-compliant implementations.

### Critical Issues

#### 10.1 GossipSub Topic Format Mismatch

**Severity:** Critical

**Status:** ✅ Fixed

Same issue as Rust P9.1. Code was using `/dcpp/1/collection/` instead of `/dcpp/1.0/collection/`.

**Completed Fixes:**
1. ✅ Updated `derive_pubsub_topic()` in `pythonsrc/dcpp/dht.py`
2. ✅ Updated `derive_private_pubsub_topic()` in `pythonsrc/dcpp/dht.py`
3. ✅ Updated `_collection_topic()` method in `pythonsrc/dcpp/libp2p_real.py`
4. ✅ Updated `_handle_collection_message()` topic parsing in `pythonsrc/dcpp/libp2p_real.py`
5. ✅ Updated test vectors in `pythonsrc/tests/test_vectors.json`
6. ✅ Updated tests in `pythonsrc/tests/test_libp2p_real.py`

#### 10.2 DHT Command Processing is Stubbed

**Severity:** Critical

**RFC Requirement (Section 9.1):**
> Nodes use libp2p Kademlia DHT for peer discovery.

**Current Implementation (`pythonsrc/dcpp/dht_real.py:507-551`):**
```python
def process_dht_command(command: DHTCommand, kademlia: Any) -> DHTResponse:
    try:
        if command.command_type == DHTCommandType.PROVIDE:
            # Start providing a key
            # Note: py-libp2p Kademlia API may differ
            return DHTResponse(success=True)  # <-- STUB: Does nothing!

        elif command.command_type == DHTCommandType.FIND_PROVIDERS:
            return DHTResponse(success=True, data=[])  # <-- STUB: Always empty!

        elif command.command_type == DHTCommandType.PUT_VALUE:
            return DHTResponse(success=True)  # <-- STUB: Does nothing!

        elif command.command_type == DHTCommandType.GET_VALUE:
            return DHTResponse(success=True, data=None)  # <-- STUB: Always None!
```

**Impact:** DHT operations appear to succeed but never actually execute against the network. Nodes cannot discover peers or be discovered.

**Fix:**
1. Wire `process_dht_command()` to actual py-libp2p Kademlia instance
2. If py-libp2p not available, raise `NotImplementedError` instead of returning fake success
3. Add configuration to explicitly enable stub mode for testing only

### High Priority Issues

#### 10.3 Bootstrap Peers Dropped Before Use

**Severity:** High

**RFC Requirement (Section 9.3):**
Bootstrap node addresses are used for initial peer discovery.

**Current Implementation (`pythonsrc/dcpp/dht_real.py:118-125`):**
```python
@classmethod
def bootstrap(cls, peers: List[Tuple[bytes, str]]) -> "DHTCommand":
    """Create a BOOTSTRAP command."""
    return cls(
        command_type=DHTCommandType.BOOTSTRAP,
        key=b"",  # <-- peers argument IGNORED!
        response_queue=asyncio.Queue(maxsize=1),
    )
```

And at line 486-504:
```python
async def _bootstrap(self, peers: List[Tuple[bytes, str]]) -> None:
    command = DHTCommand.bootstrap(peers)
    command.value = b""  # Dummy, peers are passed in constructor  # <-- WRONG!
```

**Impact:** Bootstrap peers passed by callers are never stored or used.

**Fix:**
1. Add `peers` field to `DHTCommand` dataclass
2. Store peers in `DHTCommand.bootstrap()` constructor
3. Pass peers to actual Kademlia bootstrap in `process_dht_command()`

#### 10.4 BitTorrent v2 Infohash Non-Compliant

**Severity:** High

**RFC Requirement (Section 3.2):**
> BitTorrent v2 protocol (BEP 52) - REQUIRED for SHA-256 piece integrity

**BEP 52 Requirement:**
Info hash is SHA-256 of the **bencoded info dictionary** containing file tree and merkle roots.

**Current Implementation (`pythonsrc/dcpp/bittorrent_real.py:213-223`):**
```python
# v1 info hash: SHA-1 of info dict (approximation)
v1_info_data = b"".join(piece_hashes_v1) + name.encode("utf-8")
info_hash_v1 = hashlib.sha1(v1_info_data).digest()

# v2 info hash: SHA-256 of info dict
v2_info_data = b"".join(piece_hashes_v2) + name.encode("utf-8")
info_hash_v2 = hashlib.sha256(v2_info_data).digest()  # <-- NOT BENCODED!
```

**Impact:** Generated magnet URIs and info hashes will not match any real BitTorrent client. Torrents cannot be shared with the broader BitTorrent network.

**Fix:**
1. Gate torrent creation behind `torf>=4.0.0` when available
2. If `torf` not installed, raise `ImportError` with clear message
3. Use `torf.Torrent` to create properly bencoded v2 torrents
4. Fall back to read-only mode (can verify pieces but not create torrents) if torf unavailable

### Medium Priority Issues

#### 10.5 CID Parsing Accepts Non-Spec Formats

**Severity:** Medium

**RFC Requirement (Section 3.3):**
> Multibase: base32 (RFC 4648, lowercase)
> Multihash: sha2-256 (0x12)
> Multicodec: dag-pb (0x70) for directories, raw (0x55) for files

**Current Implementation (`pythonsrc/dcpp/cid_verify.py:170-297`):**
- Accepts base16 (`f` prefix) - line 199-201
- Accepts base32 without `b` prefix - line 203-207
- Accepts SHA2-512, SHA3-256, IDENTITY hashes - line 287-297

**Impact:** May accept or produce CIDs that other DCPP nodes cannot process.

**Fix:**
1. Add strict mode (default) that only accepts spec-compliant CIDs
2. Reject base16 and prefix-less base32
3. Reject non-sha2-256 hashes with clear error message
4. Keep lenient mode available for migration/debugging only

### P10 Implementation Checklist

**STATUS: COMPLETE**

**Critical:**
- [x] **10.1.1** Update `_collection_topic()` to use `/dcpp/1.0/collection/`
- [x] **10.1.2** Update `_handle_collection_message()` topic parsing
- [x] **10.2.1** Wire `process_dht_command()` to fail explicitly (or stub in DCPP_STUB_MODE)
- [x] **10.2.2** Add `DCPP_STUB_MODE` environment variable for testing

**High:**
- [x] **10.3.1** Add `peers` field to `DHTCommand` dataclass
- [x] **10.3.2** Store peers in `DHTCommand.bootstrap()` constructor
- [x] **10.3.3** Pass peers to Kademlia bootstrap in handler
- [x] **10.4.1** Add `torf` to optional dependencies (documented)
- [x] **10.4.2** Gate `create_torrent()` behind torf availability (DCPP_BT_ALLOW_LOCAL)
- [x] **10.4.3** Raise clear ImportError if torf not installed
- [x] **10.4.4** Create properly bencoded v2 torrents using TorfBackend when available

**Medium:**
- [x] **10.5.1** Add `strict=True` parameter to `parse_cid()`
- [x] **10.5.2** Reject base16 in strict mode
- [x] **10.5.3** Reject prefix-less base32 in strict mode
- [x] **10.5.4** Reject non-sha2-256 hashes in strict mode
- [x] **10.5.5** Update `verify_cid()` to use strict mode by default

### P10 Verification Commands

```bash
cd pythonsrc

# Run all Python tests
PYTHONPATH="." python3 -m pytest tests/ -v

# Verify all DCPP prefixes use spec-compliant format
grep -rn "/dcpp/1/" dcpp/ --include="*.py"
# Expected: No matches (all pubsub topics use /dcpp/1.0/, DHT keys use dcpp/1.0:)

grep -rn 'dcpp/1\.0' dcpp/ --include="*.py"
# Expected: Matches showing correct prefixes:
#   - dcpp/1.0: for DHT key derivation
#   - /dcpp/1.0/collection/ for public pubsub topics
#   - /dcpp/1.0/private/ for private pubsub topics

# Test DHT with stub mode disabled (should fail without py-libp2p)
DCPP_STUB_MODE=0 PYTHONPATH="." python3 -c "from dcpp.dht_real import KademliaDHT; k = KademliaDHT(None); k.start()"

# Test torrent creation (should fail without torf)
PYTHONPATH="." python3 -c "from dcpp.bittorrent_real import RealBitTorrentBackend; b = RealBitTorrentBackend(); b.create_torrent('/tmp/test', 262144, 'test')"

# Run interop tests
cargo run --bin generate_test_vectors > tests/test_vectors.json
PYTHONPATH="." python3 -m pytest tests/test_interop.py -v
```

### P10 Dependencies

Add to `pythonsrc/pyproject.toml`:

```toml
[project.optional-dependencies]
p10 = [
    "torf>=4.0.0",  # BEP 52 compliant torrent creation
]
```

---

## P11: Production Deployment (formerly P9)

**STATUS: READY**

**Prerequisites:**
- ✓ P8 Rust implementation complete
- ✓ P9 Rust wire interop fixes
- ✓ P10 Python wire interop fixes

**P11 items:**
1. CI/CD pipeline integration
2. Package distribution (cargo publish, PyPI)
3. Documentation and API reference
4. Production deployment guides
5. Multi-node integration testing across Rust and Python implementations

---

## P12: Bootstrap Peer Support

**STATUS: FULLY COMPLETE (All 4 Phases - Both Rust and Python)**

**RFC Requirement:** YES - RFC Section 9.3 specifies bootstrap node discovery.

### RFC Specification (Section 9.3)

> **9.3 Bootstrap Nodes**
>
> Bootstrap node addresses are published at (implementations SHOULD check in order):
> 1. DNS TXT record: `_dcpp-bootstrap.dcpp.network`
> 2. IPNS: `/ipns/bootstrap.dcpp.network`
>
> Implementations MUST NOT hardcode bootstrap node addresses in the protocol specification or code, as these may change. DNS and IPNS provide updateable discovery.

Additionally, **Appendix B.1** shows the expected message flow for "New Node Joining Network" which implies:
1. Node connects to existing peer (bootstrap)
2. Sends HELLO, receives HELLO
3. Sends GET_PEERS, receives peer list
4. Connects to discovered peers

### Why It Was Not Implemented

The implementation followed a **bottom-up approach**:

1. **Phase 1 (P0-P2):** Wire protocol - message encoding, framing, signatures
   - Focus: Ensure Rust and Python can serialize/deserialize identical bytes
   - Tested via: Test vectors, unit tests

2. **Phase 2 (P3-P6):** Infrastructure scaffolds - storage, DHT, libp2p APIs
   - Focus: Define interfaces, create mocks for testing
   - Tested via: Mock-based unit tests

3. **Phase 3 (P7-P10):** Production implementations - CID verification, BitTorrent, wire fixes
   - Focus: Make individual components production-ready
   - Tested via: Feature-specific tests

4. **Phase 4 (P11):** Integration - the missing piece
   - Bootstrap support sits here: it requires **all prior components working together**

The current daemons (`dcpp_daemon.rs`, `dcpp/daemon.py`) were designed as **test harnesses** for the wire protocol, not as full network participants. They:
- ✅ Listen for incoming TCP connections
- ✅ Handle HELLO, GET_PEERS, HEALTH_PROBE requests
- ✅ Respond correctly per the wire protocol
- ❌ Do NOT actively connect to other peers
- ❌ Do NOT maintain a peer table across connections
- ❌ Do NOT participate in DHT or GossipSub

### Implementation Plan

#### 12.1 CLI Flag Support

**Rust (`src/bin/dcpp_daemon.rs`):**
```rust
// Add to argument parsing
-b, --bootstrap <ADDR>   Bootstrap peer address (can be repeated)
    --bootstrap-dns      Use DNS TXT record discovery
    --bootstrap-ipns     Use IPNS discovery
```

**Python (`dcpp/daemon.py`):**
```python
# Add to argument parsing
--bootstrap ADDR         Bootstrap peer address (can be repeated)
--bootstrap-dns          Use DNS TXT record discovery
--bootstrap-ipns         Use IPNS discovery
```

#### 12.2 Bootstrap Sequence

```
┌─────────────────────────────────────────────────────────────────┐
│  Bootstrap Sequence (RFC Section 9.3 + Appendix B.1)            │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  1. Parse --bootstrap addresses from CLI                        │
│     OR                                                          │
│  2. Query DNS TXT: _dcpp-bootstrap.dcpp.network                 │
│     OR                                                          │
│  3. Resolve IPNS: /ipns/bootstrap.dcpp.network                  │
│                                                                 │
│  4. For each bootstrap peer:                                    │
│     a. Connect via TCP (or libp2p if enabled)                   │
│     b. Send HELLO message                                       │
│     c. Receive HELLO response                                   │
│     d. Send GET_PEERS for each collection                       │
│     e. Receive PEERS response                                   │
│     f. Add peers to local peer table                            │
│                                                                 │
│  5. For each discovered peer:                                   │
│     a. Connect and exchange HELLO                               │
│     b. Add to peer table if healthy                             │
│                                                                 │
│  6. Start periodic maintenance:                                 │
│     - Re-query bootstrap every 1 hour (if few peers)            │
│     - Health probe peers every 24 hours                         │
│     - Re-announce to DHT every 1 hour                           │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

#### 12.3 Components Required

| Component | Rust Status | Python Status | Notes |
|-----------|-------------|---------------|-------|
| CLI argument parsing | ✅ Complete | ✅ Complete | --bootstrap flag added |
| Outbound TCP connection | ✅ Complete | ✅ Complete | Both can connect to bootstrap peers |
| Peer table persistence | ✅ Complete | ✅ Complete | Both store in PeerTable |
| Bootstrap DNS resolution | ✅ Complete | ✅ Complete | Rust: hickory-resolver (feature-gated), Python: dnspython/dig |
| Bootstrap IPNS resolution | ✅ Complete | ✅ Complete | Both: local IPFS + gateway fallback |
| Connection manager | ✅ Complete | ✅ Complete | Full pooling, health tracking, cleanup, eviction |
| Periodic peer refresh | ✅ Complete | ✅ Complete | Bootstrap (1h), health probe (24h), cleanup (1h) |

#### 12.4 Implementation Tasks

**Phase 1: Basic Bootstrap (TCP)**
- [x] **12.4.1** Add `--bootstrap` CLI flag to Rust daemon
- [x] **12.4.2** Add `--bootstrap` CLI flag to Python daemon
- [x] **12.4.3** Implement outbound TCP connection in Rust
- [x] **12.4.4** Implement outbound TCP connection in Python
- [x] **12.4.5** Send HELLO on outbound connection (Rust)
- [x] **12.4.6** Parse HELLO response and validate (Rust)
- [x] **12.4.7** Send GET_PEERS for configured collections (Rust)
- [x] **12.4.8** Store received peers in peer table (Rust)
- [x] **12.4.9** Connect to discovered peers (recursive bootstrap) (Rust)
- [x] **12.4.2b** Send HELLO on outbound connection (Python)
- [x] **12.4.3b** Parse HELLO response and validate (Python)
- [x] **12.4.4b** Send GET_PEERS for configured collections (Python)
- [x] **12.4.5b** Store received peers in peer table (Python)
- [x] **12.4.6b** Connect to discovered peers (recursive bootstrap) (Python)
- [x] **12.4.7b** Send GOODBYE before closing (Python)

**Rust Implementation Details:**
- Added `--bootstrap` / `-b` CLI flag (can be repeated for multiple bootstrap peers)
- Implemented `send_message_to_stream()` and `receive_message_from_stream()` helpers
- Implemented `bootstrap_from_peer()` function that:
  - Connects via TCP to bootstrap peer
  - Exchanges HELLO messages
  - Requests GET_PEERS for each configured collection
  - Updates shared peer table with discovered peers
  - Sends GOODBYE before closing
- Implemented `run_bootstrap()` that:
  - Iterates through all configured bootstrap peers
  - Performs recursive bootstrap to discovered peers (limited to 5)
  - Logs final peer table status
- Bootstrap runs in background thread immediately after daemon starts
- Implemented `parse_multiaddr_to_tcp()` to extract host:port from multiaddr format

**Phase 2: DNS/IPNS Discovery** - **COMPLETE**
- [x] **12.4.10** Implement DNS TXT record query for bootstrap peers
  - Rust: `load_dns_peers()` in `src/dht.rs` using hickory-resolver (feature-gated)
  - Python: `discover_via_dns_txt()` in `dcpp/bootstrap_discovery.py` using dnspython or dig fallback
- [x] **12.4.11** Implement IPNS resolution for bootstrap peers
  - Rust: `load_ipns_peers()` in `src/dht.rs` with local IPFS + gateway fallback
  - Python: `discover_via_ipns()` in `dcpp/bootstrap_discovery.py` with local IPFS + gateway fallback
- [x] **12.4.12** Add `--bootstrap-dns` and `--bootstrap-ipns` flags
  - Rust: CLI flags in `src/bin/dcpp_daemon.rs:874-893`
  - Python: CLI flags in `dcpp/daemon.py:1891-1908`

**Phase 3: Connection Management** - **COMPLETE**
- [x] **12.4.13** Implement connection manager (track active connections)
  - Rust: `ConnectionManager` struct in `src/connection.rs:210-413` with HashMap-based registry
  - Python: `ConnectionManager` class in `dcpp/daemon.py:188-404` with async support
- [x] **12.4.14** Implement connection pooling (reuse connections)
  - Rust: `get_or_create()` method with configurable max connections (default 100)
  - Python: `get_or_create()` async method with eviction on limit
- [x] **12.4.15** Implement connection health monitoring
  - Rust: `ConnectionHealth` struct with EMA RTT (alpha=0.2), consecutive failures
  - Python: `ConnectionHealth` dataclass with same metrics + health probe async task
- [x] **12.4.16** Implement automatic reconnection on disconnect
  - Rust: Implicit reconnection in `get_or_create()` (removes failed, creates new)
  - Python: Explicit exponential backoff retry (3 attempts, doubling delay, jitter)

**Phase 4: Periodic Maintenance** - **COMPLETE**
- [x] **12.4.17** Implement periodic bootstrap refresh (1 hour)
  - Rust: `run_maintenance_loop()` in `src/bin/dcpp_daemon.rs:959-972` (if peer count < 5)
  - Python: `_peer_maintenance_loop()` in `dcpp/daemon.py:1814-1825` (if peer count < 5)
- [x] **12.4.18** Implement periodic peer health probing (24 hours)
  - Rust: `run_maintenance_loop()` lines 974-1017, sends HEALTH_PROBE to top 10 peers
  - Python: `_health_probe_loop()` in `dcpp/daemon.py:1681-1724` (configurable interval)
- [x] **12.4.19** Implement peer table pruning (remove stale peers)
  - Rust: `table.cleanup_stale()` called hourly in maintenance loop (lines 933-957)
  - Python: `table.cleanup_stale()` + `_connection_manager.cleanup()` (lines 1800-1811)

#### 12.5 Verification Commands

```bash
# Start bootstrap node (node 1)
cargo run --bin dcpp_daemon -- --listen 0.0.0.0:4001 -c eth:0xBC4CA0

# Start node 2 with bootstrap
cargo run --bin dcpp_daemon -- --listen 0.0.0.0:4002 -c eth:0xBC4CA0 --bootstrap 127.0.0.1:4001

# Verify node 2 discovered node 1
cargo run --bin dcpp_client -- --port 4002 get-peers eth:0xBC4CA0
# Expected: Returns node 1 in peer list

# Test DNS bootstrap (requires bootstrap-discovery feature)
cargo run --features bootstrap-discovery --bin dcpp_daemon -- \
  --listen 0.0.0.0:4003 -c eth:0xBC4CA0 --bootstrap-dns

# Test DNS bootstrap with custom domain
cargo run --features bootstrap-discovery --bin dcpp_daemon -- \
  --listen 0.0.0.0:4003 -c eth:0xBC4CA0 --bootstrap-dns custom.domain.com

# Test IPNS bootstrap
cargo run --features bootstrap-discovery --bin dcpp_daemon -- \
  --listen 0.0.0.0:4003 -c eth:0xBC4CA0 --bootstrap-ipns

# Python: Test DNS bootstrap
cd pythonsrc
python -m dcpp.daemon --listen 0.0.0.0:4003 -c eth:0xBC4CA0 --bootstrap-dns

# Python: Test IPNS bootstrap
python -m dcpp.daemon --listen 0.0.0.0:4003 -c eth:0xBC4CA0 --bootstrap-ipns

# Disable automatic discovery (use only CLI-specified peers)
cargo run --bin dcpp_daemon -- --listen 0.0.0.0:4003 -c eth:0xBC4CA0 \
  --no-bootstrap-discovery --bootstrap 192.168.1.10:4001
```

#### 12.6 Docker Compose Integration

Once implemented, update `docker-compose.yml`:

```yaml
rust-node-2:
  command: >
    --listen 0.0.0.0:4001
    --collection eth:0xBC4CA0EdBddf83641A86e72B10E2B8bB8e57060E
    --bootstrap 172.28.1.1:4001
```

#### 12.7 Dependencies

**Rust (implemented):**
- **DNS:** `hickory-resolver` 0.24 (feature-gated with `bootstrap-discovery`)
- **IPNS:** `reqwest` 0.12 for HTTP gateway fallback + `ipfs` CLI for local daemon

**Python (implemented):**
- **DNS:** `dnspython` (optional, falls back to system `dig` command)
- **IPNS:** `aiohttp` (optional, for gateway fallback) + `ipfs` CLI for local daemon

To enable Rust DNS/IPNS discovery:
```bash
cargo build --features bootstrap-discovery
# Or for all features:
cargo build --features full
```

To install Python optional dependencies:
```bash
pip install dnspython aiohttp
```

#### 12.8 Status

**COMPLETE** - All four phases of P12 Bootstrap Peer Support are now implemented:
- ✅ Phase 1: Basic Bootstrap (TCP) - both Rust and Python
- ✅ Phase 2: DNS/IPNS Discovery - both Rust and Python
- ✅ Phase 3: Connection Management - both Rust and Python
- ✅ Phase 4: Periodic Maintenance - both Rust and Python

Nodes can now:
- Bootstrap from CLI-specified peers
- Discover peers via DNS TXT records or IPNS
- Pool and reuse connections with health tracking
- Automatically refresh bootstrap and prune stale peers

---

## P8 Python Parity Plan

**STATUS: COMPLETE (Local Operations)**

The following components have been upgraded from scaffolds/mocks to implementations
with production-ready APIs. Local operations (hashing, verification, caching) are
fully functional. Network operations require py-libp2p/libtorrent integration.

**What's Production Ready:**
- CID parsing, verification, and generation
- Torrent creation with hybrid v1+v2 hashes
- Piece reading and verification from disk
- DHT/GossipSub APIs and local caching

**What Requires Additional Libraries:**
- Actual DHT network queries (needs py-libp2p Kademlia)
- GossipSub network publishing (needs py-libp2p pubsub)
- BitTorrent peer connections (needs python-libtorrent)

### Overview

| Component | Current State | Target State | Dependencies |
|-----------|--------------|--------------|--------------|
| CID Verification | Stubbed (returns True) | Full CIDv1 parsing + SHA-256 verification | `py-cid`, `py-multihash` |
| Kademlia DHT | Mock only | Real Kademlia via py-libp2p | `libp2p[kademlia]` |
| BitTorrent Backend | Mock only | Hybrid v1+v2 torrent creation | `libtorrent` or `torf` |
| GossipSub | Not implemented | Collection announcements | `libp2p[gossipsub]` |
| libp2p Integration | Partial | Full DHT + GossipSub wiring | py-libp2p |

### Task 1: CID Verification (Storage)

**Goal:** Implement proper CID parsing and content verification per RFC Section 3.3.

**RFC Requirements:**
- Multibase: base32 (RFC 4648, lowercase)
- Multihash: sha2-256 (0x12)
- Multicodec: dag-pb (0x70) for directories, raw (0x55) for files
- CID version: 1

**Current State (`dcpp/storage.py:124-135`):**
```python
def _verify_cid(self, cid: str, data: bytes) -> bool:
    # Simple verification: assume CID contains SHA-256 hash
    # In production, use proper CID parsing
    data_hash = hashlib.sha256(data).hexdigest()
    return True  # Placeholder - full impl would parse CID
```

**Implementation Plan:**
1. Add dependencies: `py-cid>=0.3.0`, `py-multihash>=2.0.0`
2. Create `dcpp/cid_verify.py` module with:
   - `parse_cid(cid_str)` → `CidInfo(version, codec, hash_func, digest)`
   - `verify_cid(cid_str, data)` → `bool`
   - `compute_cid(data, codec="raw")` → `str` (CIDv1 base32)
3. Update `StorageBackend` trait with:
   - `verify_content(cid, data)` → `bool`
   - `store_verified(collection_id, data)` → `(cid, bool)`
   - `retrieve_verified(collection_id, cid)` → `bytes | None` (verifies on read)
4. Update `FileSystemStorage._verify_cid()` to use real implementation
5. Add unit tests for CID operations

**Verification Commands:**
```bash
cd pythonsrc
PYTHONPATH="." python3 -m pytest tests/test_cid_verify.py -v
PYTHONPATH="." python3 -m pytest tests/test_storage.py::test_verify_content -v
```

### Task 2: Kademlia DHT Integration

**Goal:** Implement real Kademlia DHT using py-libp2p per RFC Section 9.1.

**RFC Requirements:**
- DHT key format: `sha256("dcpp/1.0:" + collection_id)`
- Re-announce interval: 1 hour
- Provider record TTL: 24 hours
- Bootstrap via DNS TXT: `_dcpp-bootstrap.dcpp.network`

**Current State (`dcpp/dht.py`):**
- `DHTBackend` ABC defined with correct interface
- `LocalDHT` and `SimulatedNetworkDHT` for testing only
- No real Kademlia implementation

**Implementation Plan:**
1. Add dependency: `libp2p[kademlia]` (or implement over py-libp2p)
2. Create `dcpp/dht_real.py` module with:
   - `KademliaDHT(DHTBackend)` class
   - Async channels for DHT operations
   - `DHTCommand` enum for `Provide`, `FindProviders`, `PutValue`, `GetValue`
3. Add `BootstrapConfig` dataclass:
   - `static_peers: list[tuple[bytes, str]]`
   - `dns_discovery: str` (DNS TXT record)
   - `mdns_enabled: bool`
4. Wire DHT commands to `RealHost` event loop in `libp2p_real.py`
5. Update `CollectionDiscovery` to use `KademliaDHT` when available
6. Add integration tests

**Verification Commands:**
```bash
cd pythonsrc
PYTHONPATH="." python3 -m pytest tests/test_dht_real.py -v
PYTHONPATH="." python3 -m pytest tests/test_dht.py::test_kademlia -v
```

### Task 3: BitTorrent Backend Integration

**Goal:** Implement real BitTorrent v2 (BEP 52) support per RFC Section 12.

**RFC Requirements:**
- BitTorrent v2 protocol (BEP 52) for SHA-256 piece integrity
- Hybrid v1+v2 torrents for compatibility
- Piece sizes: <1GB → 256KB, 1-10GB → 1MB, >10GB → 4MB

**Current State (`dcpp/bittorrent.py`):**
- `BitTorrentBackend` ABC with correct interface
- `MockBitTorrentBackend` returns minimal mock data
- No real torrent creation or piece handling

**Implementation Plan:**
1. Evaluate dependencies:
   - Option A: `python-libtorrent` (C++ bindings, full-featured but complex install)
   - Option B: `torf` (pure Python, torrent file creation only)
   - **Recommendation:** `torf` for creation + custom piece handling for retrieval
2. Create `dcpp/bittorrent_real.py` module with:
   - `RealBitTorrentBackend(BitTorrentBackend)` class
   - `create_torrent()` with hybrid v1+v2 support:
     - SHA-1 piece hashes for v1 compatibility
     - SHA-256 piece hashes for v2 integrity
     - Hybrid magnet URI with both `btih` and `btmh`
   - `get_piece()` to read piece data from disk
   - `verify_piece()` with SHA-1 (v1) and SHA-256 (v2) verification
3. Add `TorrentMetadata` fields:
   - `info_hash_v1: bytes` (20-byte SHA-1)
   - `info_hash_v2: bytes` (32-byte SHA-256)
   - `piece_hashes_v1: list[bytes]` (SHA-1 per piece)
   - `piece_hashes_v2: list[bytes]` (SHA-256 per piece)
4. Implement piece-to-file mapping for multi-file torrents
5. Add unit tests

**Verification Commands:**
```bash
cd pythonsrc
PYTHONPATH="." python3 -m pytest tests/test_bittorrent_real.py -v
PYTHONPATH="." python3 -m pytest tests/test_bittorrent.py::test_create_torrent -v
```

### Task 4: libp2p GossipSub + DHT Wiring

**Goal:** Complete libp2p integration with DHT and GossipSub per RFC Section 9.

**RFC Requirements:**
- GossipSub topic format: `/dcpp/1.0/collection/{collection_id}`
- ANNOUNCE messages broadcast to topic
- Kademlia for peer discovery

**Current State (`dcpp/libp2p_real.py`):**
- `RealHost` with TCP transport + Noise + DCPP handler
- `enable_dht` and `enable_gossipsub` config flags (not implemented)
- No actual DHT or GossipSub wiring

**Implementation Plan:**
1. Add dependencies: `libp2p[gossipsub]`, `libp2p[pubsub]`
2. Update `RealHost` with:
   - `_kademlia: KademliaDHT` instance
   - `_gossipsub: GossipSub` instance (if available in py-libp2p)
   - `provide(key, addrs)` method wired to Kademlia
   - `find_providers(key)` method wired to Kademlia
   - `subscribe(topic)` and `publish(topic, data)` for GossipSub
3. Add `HostEvent.DHT_PROVIDERS_FOUND` and `HostEvent.GOSSIP_RECEIVED` events
4. Update `DCPPRealNode` to:
   - Call `provide()` when announcing collections
   - Subscribe to collection topics on start
   - Handle incoming GossipSub messages
5. Create integration test binary for real network testing
6. Add E2E tests using real libp2p (not simulated)

**Verification Commands:**
```bash
cd pythonsrc
PYTHONPATH="." python3 -m pytest tests/test_libp2p_real.py -v
PYTHONPATH="." python3 -m pytest tests/test_e2e_real_network.py -v --ignore
```

---

## P8 Python Verification Commands

### Task 1: CID Verification
```bash
# Run CID verification tests
cd pythonsrc
PYTHONPATH="." python3 -m pytest tests/test_cid_verify.py -v

# Run storage CID tests
PYTHONPATH="." python3 -m pytest tests/test_storage.py::test_verify_content -v
PYTHONPATH="." python3 -m pytest tests/test_storage.py::test_store_verified -v
PYTHONPATH="." python3 -m pytest tests/test_storage.py::test_retrieve_verified -v
```

### Task 2: DHT Integration
```bash
# Run DHT tests
cd pythonsrc
PYTHONPATH="." python3 -m pytest tests/test_dht_real.py -v
PYTHONPATH="." python3 -m pytest tests/test_dht.py -v
```

### Task 3: BitTorrent Integration
```bash
# Run BitTorrent tests
cd pythonsrc
PYTHONPATH="." python3 -m pytest tests/test_bittorrent_real.py -v
PYTHONPATH="." python3 -m pytest tests/test_bittorrent.py -v
```

### Task 4: libp2p Integration
```bash
# Run libp2p tests
cd pythonsrc
PYTHONPATH="." python3 -m pytest tests/test_libp2p_real.py -v

# Run real network tests (requires network)
PYTHONPATH="." python3 -m pytest tests/test_e2e_real_network.py -v
```

### Full Validation
```bash
# Run all Python tests
cd pythonsrc
PYTHONPATH="." python3 -m pytest tests/ -v

# Run interop tests (requires Rust test vectors)
cargo run --bin generate_test_vectors > pythonsrc/tests/test_vectors.json
cd pythonsrc && PYTHONPATH="." python3 -m pytest tests/test_interop.py -v
```

---

## P8 Python Parity Progress Checklist

### Task 1: CID Verification - **COMPLETE**
- [x] Add `py-cid` and `py-multihash` dependencies (implemented natively)
- [x] Create `dcpp/cid_verify.py` module
- [x] Implement `parse_cid()` function
- [x] Implement `verify_cid()` function
- [x] Implement `compute_cid()` function
- [x] Update `StorageBackend` with verified operations
- [x] Update `FileSystemStorage._verify_cid()`
- [x] Add unit tests for CID operations (36 tests)

### Task 2: Kademlia DHT - **COMPLETE**
- [x] Add `libp2p[kademlia]` dependency (or alternative)
- [x] Create `dcpp/dht_real.py` module
- [x] Implement `KademliaDHT` class
- [x] Implement `DHTCommand` enum and async channels
- [x] Add `BootstrapConfig` dataclass
- [x] Wire DHT to `RealHost`
- [x] Add integration tests (25 tests)

### Task 3: BitTorrent Backend - **COMPLETE**
- [x] Add `torf` (or `python-libtorrent`) dependency (optional, native impl works)
- [x] Create `dcpp/bittorrent_real.py` module
- [x] Implement `RealBitTorrentBackend` class
- [x] Implement `create_torrent()` with hybrid v1+v2
- [x] Implement `get_piece()` from disk
- [x] Implement `verify_piece()` with SHA-1/SHA-256
- [x] Add unit tests (25 tests)

### Task 4: libp2p GossipSub + DHT Wiring - **COMPLETE**
- [x] Add GossipSub dependency
- [x] Wire Kademlia to `RealHost`
- [x] Wire GossipSub to `RealHost`
- [x] Add `provide()` and `find_providers()` methods
- [x] Add `subscribe()` and `publish()` methods
- [x] Update `DCPPRealNode` for announcements
- [x] Add E2E real network tests (18 tests)

---

## P8 Python Dependencies

Add to `pythonsrc/pyproject.toml` or `requirements.txt`:

```toml
[project.optional-dependencies]
p8 = [
    "py-cid>=0.3.0",
    "py-multihash>=2.0.0",
    "torf>=4.0.0",
    "libp2p>=0.2.0",
]
```

Or for pip:
```
py-cid>=0.3.0
py-multihash>=2.0.0
torf>=4.0.0
libp2p>=0.2.0
```

---

## Mock/Stub Implementation Checklist

This section provides a comprehensive mapping of all mock/stubbed runtime components to their
source locations, environment flags, and concrete implementation tasks.

### Environment Flags Summary

| Flag | Default | Purpose |
|------|---------|---------|
| `DCPP_STUB_MODE` | `0` | When `1`, DHT operations return success without network calls |
| `DCPP_BT_ALLOW_LOCAL` | `0` | When `1`, allows local-only BitTorrent operations without `torf` |
| `DCPP_BT_BACKEND` | `real` | BitTorrent backend selection: `mock`, `local`, `real` |
| `DCPP_GOSSIPSUB_MODE` | `local` | GossipSub mode: `local` (handlers only), `network` (requires py-libp2p) |
| `DCPP_VERIFY_CHAIN` | `0` | When `1`, enables chain/DNS manifest verification (requires adapters) |

### Python Runtime Mocks/Stubs

#### 1. BitTorrent Mock Backend (Default)

| Attribute | Value |
|-----------|-------|
| **File** | `pythonsrc/dcpp/daemon.py` |
| **Line** | 960-965 |
| **Behavior** | Selects backend based on `DCPP_BT_BACKEND` env var (mock/local/real) |
| **Impact** | No real BitTorrent swarm participation when mock; local operations when local/real |
| **Env Flag** | `DCPP_BT_BACKEND` (default: real) |

**Implementation Task:**
- [x] Add `DCPP_BT_BACKEND` env flag to select backend (`mock`, `local`, `real`)
- [x] Wire `RealBitTorrentBackend` when `DCPP_BT_BACKEND=real` and `torf` available
- [x] Fall back to `MockBitTorrentBackend` with warning if dependencies missing

---

#### 2. BitTorrent Mock Backend (Module)

| Attribute | Value |
|-----------|-------|
| **File** | `pythonsrc/dcpp/bittorrent.py` |
| **Line** | 151 |
| **Behavior** | `MockBitTorrentBackend` stores pieces in-memory dict |
| **Impact** | No persistence; no real torrent protocol |
| **Env Flag** | `DCPP_BT_BACKEND=mock` (suppresses warning) |

**Implementation Task:**
- [x] Document as test-only backend in docstring
- [x] Add deprecation warning when used outside tests

---

#### 3. BitTorrent Real Backend (Local-Only)

| Attribute | Value |
|-----------|-------|
| **File** | `pythonsrc/dcpp/bittorrent_real.py` |
| **Lines** | 1, 389-397 |
| **Behavior** | Creates torrents locally but no peer networking; magnet URIs have placeholder metadata without DHT/peer exchange |
| **Impact** | Torrents cannot be shared with BitTorrent network; info hash non-compliant without `torf` |
| **Env Flag** | `DCPP_BT_ALLOW_LOCAL` |

**Implementation Task:**
- [x] Gate torrent creation behind `torf>=4.0.0` availability check
- [x] Raise `ImportError` with clear message when `torf` not installed and `DCPP_BT_ALLOW_LOCAL=0`
- [x] Use `torf.Torrent` for BEP 52 compliant bencoded info dict
- [ ] Add peer networking via `python-libtorrent` or similar (future work)

**Verification:**
```bash
# Should fail without torf when DCPP_BT_ALLOW_LOCAL=0
DCPP_BT_ALLOW_LOCAL=0 python -c "from dcpp.bittorrent_real import RealBitTorrentBackend; RealBitTorrentBackend().create_torrent('/tmp/test', 262144, 'test')"
# Should succeed with TorfBackend when torf is installed
python -c "from dcpp.bittorrent_real import get_backend, TORF_AVAILABLE; print(f'TORF_AVAILABLE={TORF_AVAILABLE}, backend={type(get_backend()).__name__}')"
```

---

#### 4. DHT Command Processing (Stubbed)

| Attribute | Value |
|-----------|-------|
| **File** | `pythonsrc/dcpp/dht_real.py` |
| **Lines** | 1, 661 |
| **Behavior** | When `DCPP_STUB_MODE=1` or no py-libp2p, DHT operations return success but never execute |
| **Impact** | Nodes cannot discover peers or be discovered via DHT |
| **Env Flag** | `DCPP_STUB_MODE` |

**Implementation Task:**
- [ ] Wire `process_dht_command()` to actual py-libp2p Kademlia instance (future work)
- [x] When `DCPP_STUB_MODE=0` and py-libp2p unavailable, fail explicitly with error
- [x] Add clear logging when stub mode is active

**Verification:**
```bash
# Should return error when DCPP_STUB_MODE=0 and no Kademlia backend
DCPP_STUB_MODE=0 python -c "from dcpp.dht_real import process_dht_command, DHTCommand, DHTCommandType; import asyncio; cmd = DHTCommand(DHTCommandType.PROVIDE, b'key', asyncio.Queue(1)); r = process_dht_command(cmd, None); print(f'success={r.success}, error={r.error}')"
# Should succeed in stub mode
DCPP_STUB_MODE=1 python -c "from dcpp.dht_real import process_dht_command, DHTCommand, DHTCommandType; import asyncio; cmd = DHTCommand(DHTCommandType.PROVIDE, b'key', asyncio.Queue(1)); r = process_dht_command(cmd, None); print(f'success={r.success}')"
```

---

#### 5. libp2p GossipSub (Local Handlers Only)

| Attribute | Value |
|-----------|-------|
| **File** | `pythonsrc/dcpp/libp2p_real.py` |
| **Line** | 1 |
| **Behavior** | GossipSub subscriptions work locally but no network pubsub; DHT queries use local cache |
| **Impact** | ANNOUNCE messages not propagated to network; no real peer discovery |
| **Env Flag** | None (requires py-libp2p wiring) |

**Implementation Task:**
- [ ] Wire GossipSub to py-libp2p pubsub when available (future work)
- [x] Add `DCPP_GOSSIPSUB_MODE` flag (`local`, `network`)
- [x] Implement `publish()` with mode-aware logging (local delivers to handlers, network warns)
- [x] Implement `subscribe()` with mode-aware logging

**Verification:**
```bash
# Check GossipSub mode (default: local)
python -c "from dcpp.libp2p_real import get_gossipsub_mode; print(get_gossipsub_mode())"
# Test network mode warning
DCPP_GOSSIPSUB_MODE=network python -c "from dcpp.libp2p_real import get_gossipsub_mode; print(get_gossipsub_mode())"
```

---

#### 6. Manifest Chain Verification (Stub)

| Attribute | Value |
|-----------|-------|
| **File** | `pythonsrc/dcpp/manifest_verify.py` |
| **Line** | 419-423 |
| **Behavior** | Chain verification always returns "skipped"; no actual blockchain/DNS verification |
| **Impact** | Cannot verify manifest authenticity via on-chain records |
| **Env Flag** | None |

**Implementation Task:**
- [ ] Implement DNS TXT record verification for manifest hashes (future work)
- [ ] Implement ENS/blockchain verification for Ethereum-based collections (future work)
- [x] Add `DCPP_VERIFY_CHAIN` flag to enable/disable (default disabled for testing)

**Verification:**
```bash
# Check chain verification flag (default: disabled)
python -c "from dcpp.manifest_verify import is_chain_verification_enabled; print(f'enabled={is_chain_verification_enabled()}')"
# Enable chain verification (will warn about missing implementation)
DCPP_VERIFY_CHAIN=1 python -c "from dcpp.manifest_verify import is_chain_verification_enabled; print(f'enabled={is_chain_verification_enabled()}')"
```

---

#### 7. Stub Manifest Creation

| Attribute | Value |
|-----------|-------|
| **File** | `pythonsrc/dcpp/daemon.py` |
| **Line** | 934 |
| **Behavior** | Creates minimal stub manifest when collection has no manifest |
| **Impact** | New collections start with empty/placeholder manifests |
| **Env Flag** | None |

**Implementation Task:**
- [x] Document this as expected bootstrap behavior
- [x] Add validation that stub manifests are replaced on first real MANIFEST message
- [x] Log warning when serving stub manifest to peers

**New Methods Added:**
- `is_stub_manifest(collection_id)` - Check if manifest is a stub
- `update_manifest(collection_id, manifest)` - Replace stub with real manifest
- `get_manifest(collection_id, warn_if_stub=True)` - Get manifest with optional stub warning

**Verification:**
```bash
# Stub manifest tracking is automatic during daemon operation
# Logs "Created STUB manifest" on creation
# Logs "Replaced STUB manifest" when real manifest received
# Logs warning "Serving STUB manifest" when stub served to peers
```

---

### Rust Runtime Mocks/Stubs

#### 8. BitTorrent Mock Backend

| Attribute | Value |
|-----------|-------|
| **File** | `src/bittorrent.rs` |
| **Line** | 231 |
| **Behavior** | `MockBitTorrentBackend` used for tests and local simulation |
| **Impact** | No real BitTorrent protocol; in-memory only |
| **Env Flag** | None (compile-time feature `bittorrent`) |

**Implementation Task:**
- [x] Ensure `RealBitTorrentBackend` is wired when `--features bittorrent` enabled
- [x] Add runtime check to warn if mock backend used in release builds
- [x] Added comprehensive TEST-ONLY docstring with usage warnings

**Verification:**
```bash
# Run with real backend
cargo run --features bittorrent --bin dcpp_daemon -- -c eth:0xBC4CA0
```

---

#### 9. BitTorrent Real Backend (Placeholder v1 Hashes)

| Attribute | Value |
|-----------|-------|
| **File** | `src/bittorrent_real.rs` |
| **Line** | 199 |
| **Behavior** | v1 piece hashes are placeholders until actual data is downloaded |
| **Impact** | Cannot verify v1 pieces until torrent data available; hybrid magnet may have incomplete hashes |
| **Env Flag** | None |

**Implementation Task:**
- [x] Populate v1 piece hashes on-demand when pieces downloaded
- [x] Add `TorrentMetadata.v1_hashes_complete: bool` field
- [x] Return error if v1 verification requested before hashes populated

**Changes Made:**
- Added `v1_hashes_complete: bool` field to `TorrentMetadata` struct
- Updated `compute_piece_hashes()` to set `v1_hashes_complete = true` after computing
- Updated `verify_piece()` to return error if v1 hashes are placeholders

---

#### 10. libp2p Test-Only Handler

| Attribute | Value |
|-----------|-------|
| **File** | `src/libp2p_host.rs` |
| **Line** | 386-389 |
| **Behavior** | Placeholder stream registration; uses Profile1 framing |
| **Impact** | Test-only; not suitable for production interop |
| **Env Flag** | Feature `test-utils` (or `#[cfg(test)]`) |

**Implementation Task:**
- [x] Mark module as `#[cfg(test)]` only (or `feature = "test-utils"`)
- [x] Update all production code to use `libp2p_real.rs`
- [x] Remove legacy framing (Profile1 required for production)

**Changes Made:**
- Added `test-utils` feature flag to Cargo.toml
- Gated `libp2p_host`, `e2e_tests`, and `load_tests` modules behind `#[cfg(any(test, feature = "test-utils"))]`
- Updated lib.rs documentation

---

#### 11. Manifest Verification (DNS + Chain Stubbed)

| Attribute | Value |
|-----------|-------|
| **File** | `src/manifest_verify.rs` |
| **Lines** | 417-422 (DNS), 442-449 (Chain) |
| **Behavior** | DNS fetch stubbed; chain verification stubbed |
| **Impact** | Cannot verify manifest authenticity via external sources |
| **Env Flag** | Feature `bootstrap-discovery` for DNS; `--verify-chain` CLI flag |

**Implementation Task:**
- [ ] Implement DNS TXT verification using `hickory-resolver` (future work)
- [ ] Implement chain verification (ENS resolver for Ethereum collections) (future work)
- [x] Add `--verify-chain` CLI flag to enable (default disabled)

**Changes Made:**
- Added `verify_chain: bool` field to `DaemonConfig`
- Added `--verify-chain` CLI flag parsing
- Updated help text with examples

**Verification:**
```bash
# Test with chain verification enabled
cargo run --features bootstrap-discovery --bin dcpp_daemon -- -c eth:0xBC4CA0 --verify-chain
```

---

### Implementation Priority Matrix

| Priority | Component | Language | Blocking Interop? | Effort |
|----------|-----------|----------|-------------------|--------|
| **P0** | DHT stub mode | Python | Yes | Medium |
| **P0** | BitTorrent info hash | Python | Yes (BT network) | Medium |
| **P1** | GossipSub networking | Python | Yes (announcements) | High |
| **P1** | BitTorrent real backend | Rust | No (works locally) | Low |
| **P2** | Manifest chain verify | Both | No (optional) | High |
| **P2** | libp2p test handler | Rust | No (use real) | Low |
| **P3** | Stub manifest docs | Python | No | Low |

---

### Quick Reference: File Locations

```
Python Mocks/Stubs:
├── pythonsrc/dcpp/daemon.py
│   ├── Lines 960-965: BitTorrent backend selection (DCPP_BT_BACKEND env var)
│   └── Line 1020+: Stub manifest creation
├── pythonsrc/dcpp/bittorrent.py
│   └── Line 151: MockBitTorrentBackend class (test-only, emits DeprecationWarning)
├── pythonsrc/dcpp/bittorrent_real.py
│   ├── Line 1: Module header (local-only note)
│   └── Lines 389-397: Magnet placeholder metadata
├── pythonsrc/dcpp/dht_real.py
│   ├── Line 1: Module header (stub mode note)
│   └── Line 661: process_dht_command() function
├── pythonsrc/dcpp/libp2p_real.py
│   └── Line 1: Module header (local handlers note)
└── pythonsrc/dcpp/manifest_verify.py
    └── Lines 419-423: Chain verification stub

Rust Mocks/Stubs:
├── src/bittorrent.rs
│   └── Line 231: MockBitTorrentBackend struct
├── src/bittorrent_real.rs
│   └── Line 199: Placeholder v1 piece hashes
├── src/libp2p_host.rs
│   └── Lines 386-389: Test-only handler (DCPPProtocolHandler)
└── src/manifest_verify.rs
    ├── Lines 417-422: DNS fetch stub (DnsVerifier)
    └── Lines 442-449: Chain verification stub (ChainVerifier)
```

---

### Verification Script

Run this script to check which stubs are active:

```bash
#!/bin/bash
# check_stubs.sh - Verify stub/mock status

echo "=== Environment Flags ==="
echo "DCPP_STUB_MODE=${DCPP_STUB_MODE:-1 (default)}"
echo "DCPP_BT_ALLOW_LOCAL=${DCPP_BT_ALLOW_LOCAL:-1 (default)}"

echo ""
echo "=== Python Dependencies ==="
python -c "import torf; print('torf: installed')" 2>/dev/null || echo "torf: NOT installed (BitTorrent will use local-only mode)"
python -c "import libp2p; print('libp2p: installed')" 2>/dev/null || echo "libp2p: NOT installed (DHT/GossipSub will be stubbed)"

echo ""
echo "=== Rust Features ==="
grep -q 'bittorrent' Cargo.toml && echo "bittorrent feature: available" || echo "bittorrent feature: not configured"
grep -q 'bootstrap-discovery' Cargo.toml && echo "bootstrap-discovery feature: available" || echo "bootstrap-discovery feature: not configured"
```

---

# DCPP Daemon Integration Plan

This section provides a comprehensive implementation plan to integrate the existing but unused components (BitTorrent Backend, Storage Backend, State Machine) into a fully functional DCPP daemon.

## Current Architecture Gap

```
┌─────────────────────────────────────────────────────────────────┐
│                        DCPP Daemon                              │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐      │
│  │   libp2p     │    │  Message     │    │   Peer       │      │
│  │   Network    │────│  Handler     │────│   Tables     │      │
│  │  ✅ Working  │    │  ✅ Working  │    │  ✅ Working  │      │
│  └──────────────┘    └──────────────┘    └──────────────┘      │
│                              │                                  │
│                              │ NOT CONNECTED                    │
│                              ▼                                  │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐      │
│  │  BitTorrent  │    │   Storage    │    │   State      │      │
│  │   Backend    │    │   Backend    │    │   Machine    │      │
│  │  ❌ NOT USED │    │  ❌ NOT USED │    │  ⚠️ PARTIAL  │      │
│  └──────────────┘    └──────────────┘    └──────────────┘      │
└─────────────────────────────────────────────────────────────────┘
```

The daemon explicitly lists these gaps in `src/bin/dcpp_daemon.rs:15-17`:
```rust
//! IMPLEMENTATION STATUS:
//! - [ ] BitTorrent integration (GAP)
//! - [ ] Storage backend (GAP)
//! - [ ] Full state machine (GAP)
```

---

## Phase 1: Storage Backend Integration

**STATUS: COMPLETE** ✅

**Goal**: Connect the existing storage module to the daemon so content can be stored and retrieved.

**Estimated Effort**: 1-2 weeks

### 1.1 Add Storage to DaemonState

**File**: `src/bin/dcpp_daemon.rs`

Add storage field and initialization:

```rust
use dcpp_wire_protocol::storage::{FileSystemStorage, StorageConfig};
use std::sync::Arc;

struct DaemonState {
    config: DaemonConfig,
    key_pair: KeyPair,
    node_state: NodeState,
    collection_states: HashMap<String, CollectionState>,
    peer_tables: HashMap<String, PeerTable>,
    announce_seq: u64,
    validator: MessageValidator,
    // NEW: Add storage backend
    storage: Arc<FileSystemStorage>,
}

impl DaemonState {
    fn new(config: DaemonConfig) -> Result<Self, Error> {
        let key_pair = KeyPair::generate();
        let storage_path = PathBuf::from(&config.data_dir);
        let storage = Arc::new(FileSystemStorage::new(
            storage_path,
            StorageConfig::default(),
        )?);

        // ... rest of initialization ...

        Ok(Self {
            config,
            key_pair,
            node_state: NodeState::Offline,
            collection_states,
            peer_tables,
            announce_seq,
            validator: MessageValidator::new(),
            storage,
        })
    }
}
```

**Tasks**:
- [x] Add `storage: Arc<FileSystemStorage>` field to `DaemonState`
- [x] Update `DaemonState::new()` to initialize storage
- [x] Add `--data-dir` CLI argument (default: `/data/dcpp`)
- [x] Create storage directory structure on startup
- [x] Handle storage initialization errors gracefully

### 1.2 Extend Storage Module for Manifests

**File**: `src/storage.rs`

Add manifest storage methods:

```rust
impl FileSystemStorage {
    /// Store a manifest for a collection
    pub fn store_manifest(&self, collection_id: &str, manifest: &Manifest) -> Result<()> {
        let safe_id = self.safe_collection_id(collection_id);
        let manifest_path = self.base_path.join(&safe_id).join("manifest.cbor");

        // Create directory if needed
        if let Some(parent) = manifest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Serialize and write atomically
        let cbor_data = manifest.to_cbor()?;
        let temp_path = manifest_path.with_extension("cbor.tmp");
        std::fs::write(&temp_path, &cbor_data)?;
        std::fs::rename(&temp_path, &manifest_path)?;

        Ok(())
    }

    /// Retrieve a manifest by collection ID
    pub fn get_manifest(&self, collection_id: &str) -> Result<Option<Manifest>> {
        let safe_id = self.safe_collection_id(collection_id);
        let manifest_path = self.base_path.join(&safe_id).join("manifest.cbor");

        if !manifest_path.exists() {
            return Ok(None);
        }

        let cbor_data = std::fs::read(&manifest_path)?;
        let manifest = Manifest::from_cbor(&cbor_data)?;
        Ok(Some(manifest))
    }

    /// Check if we have a manifest for a collection
    pub fn has_manifest(&self, collection_id: &str) -> bool {
        let safe_id = self.safe_collection_id(collection_id);
        self.base_path.join(&safe_id).join("manifest.cbor").exists()
    }

    /// Get a chunk of content for health probe response
    pub fn get_content_chunk(
        &self,
        collection_id: &str,
        cid: &str,
        offset: u64,
        length: u64,
    ) -> Result<Option<Vec<u8>>> {
        let content = self.get_content(collection_id, cid)?;
        match content {
            Some(data) => {
                let start = offset as usize;
                let end = (offset + length) as usize;
                if start >= data.len() {
                    return Ok(Some(vec![]));
                }
                let end = end.min(data.len());
                Ok(Some(data[start..end].to_vec()))
            }
            None => Ok(None),
        }
    }

    /// Convert collection ID to filesystem-safe name
    fn safe_collection_id(&self, collection_id: &str) -> String {
        collection_id
            .replace(':', "_")
            .replace('/', "_")
            .replace('\\', "_")
    }
}
```

**Tasks**:
- [x] Add `store_manifest()` method
- [x] Add `get_manifest()` method
- [x] Add `has_manifest()` method
- [x] Add `get_content_chunk()` method for HEALTH_PROBE
- [x] Add atomic write with temp file + rename
- [x] Add unit tests for manifest operations

### 1.3 Connect Storage to Message Handlers

**File**: `src/bin/dcpp_daemon.rs`

Update GET_MANIFEST handler:

```rust
Message::GetManifest(get_manifest) => {
    eprintln!("[INFO] Received GET_MANIFEST for {}", get_manifest.collection_id);

    let state_guard = state.lock().unwrap();
    match state_guard.storage.get_manifest(&get_manifest.collection_id) {
        Ok(Some(manifest)) => {
            eprintln!("[INFO] Returning manifest for {}", get_manifest.collection_id);
            Ok(Some(Message::Manifest(ManifestMessage::new(manifest))))
        }
        Ok(None) => {
            eprintln!("[INFO] Manifest not found for {}", get_manifest.collection_id);
            Ok(Some(Message::Error(
                ErrorMessage::from_code(
                    ErrorCode::ManifestNotFound,
                    MessageType::GetManifest,
                ),
            )))
        }
        Err(e) => {
            eprintln!("[WARN] Storage error retrieving manifest: {}", e);
            Ok(Some(Message::Error(
                ErrorMessage::new(
                    ErrorCode::InternalError,
                    &format!("Storage error: {}", e),
                    MessageType::GetManifest,
                ),
            )))
        }
    }
}
```

Update HEALTH_PROBE handler:

```rust
Message::HealthProbe(probe) => {
    eprintln!("[INFO] Received HEALTH_PROBE for {} ({} challenges)",
        probe.collection_id, probe.challenges.len());

    let state_guard = state.lock().unwrap();
    let responses: Vec<ChallengeResponse> = probe
        .challenges
        .iter()
        .map(|c| {
            match state_guard.storage.get_content_chunk(
                &probe.collection_id,
                &c.cid,
                c.offset,
                c.length,
            ) {
                Ok(Some(data)) => {
                    eprintln!("[DEBUG] Challenge {} offset={} len={}: {} bytes returned",
                        &c.cid[..16], c.offset, c.length, data.len());
                    ChallengeResponse::success(&c.cid, data)
                }
                Ok(None) => {
                    eprintln!("[DEBUG] Challenge {}: content not found", &c.cid[..16]);
                    ChallengeResponse::error(&c.cid, "Content not found")
                }
                Err(e) => {
                    eprintln!("[WARN] Challenge {} error: {}", &c.cid[..16], e);
                    ChallengeResponse::error(&c.cid, &e.to_string())
                }
            }
        })
        .collect();

    Ok(Some(Message::HealthResponse(
        HealthResponseMessage::new(probe.nonce, responses),
    )))
}
```

**Tasks**:
- [x] Update GET_MANIFEST handler to use storage
- [x] Update HEALTH_PROBE handler to use storage
- [x] Add proper error handling and logging
- [x] Add metrics for storage operations

### 1.4 CLI Arguments for Storage

**File**: `src/bin/dcpp_daemon.rs`

Add to `DaemonConfig`:

```rust
struct DaemonConfig {
    // ... existing fields ...
    /// Data directory for content storage
    data_dir: String,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            // ... existing defaults ...
            data_dir: "/data/dcpp".to_string(),
        }
    }
}
```

Add to argument parsing:

```rust
"--data-dir" | "-d" => {
    i += 1;
    if i < args.len() {
        config.data_dir = args[i].clone();
    }
}
```

Add to help text:

```rust
println!("    -d, --data-dir <PATH>       Data directory for storage (default: /data/dcpp)");
```

**Tasks**:
- [x] Add `data_dir` field to `DaemonConfig`
- [x] Add `--data-dir` CLI argument parsing
- [x] Update help text
- [x] Validate data directory is writable on startup

### 1.5 Phase 1 Deliverables

- [x] Unit tests for storage operations
- [x] Integration test: store manifest → retrieve via GET_MANIFEST
- [x] Integration test: store content → verify via HEALTH_PROBE
- [x] Documentation for storage directory structure:
  ```
  /data/dcpp/
  ├── eth_0xBC4CA0.../
  │   ├── manifest.cbor
  │   └── items/
  │       ├── ba/
  │       │   └── bafkrei.../
  │       └── Qm/
  │           └── QmItem.../
  └── uuid_test-collection/
      ├── manifest.cbor
      └── items/
          └── ...
  ```

---

## Phase 2: BitTorrent Backend Integration

**STATUS: COMPLETE** ✅

**Goal**: Instantiate the BitTorrent backend and connect it to the daemon for actual content transfer.

**Estimated Effort**: 2-3 weeks

### 2.1 Add BitTorrent Manager to DaemonState

**File**: `src/bin/dcpp_daemon.rs`

Add conditional compilation for BitTorrent:

```rust
use dcpp_wire_protocol::bittorrent::{
    BitTorrentBackend, DCPPTorrentManager, TorrentMetadata, TorrentStats,
    recommended_piece_length,
};

#[cfg(feature = "bittorrent")]
use dcpp_wire_protocol::bittorrent_real::RealBitTorrentBackend;

#[cfg(not(feature = "bittorrent"))]
use dcpp_wire_protocol::bittorrent::MockBitTorrentBackend;

struct DaemonState {
    // ... existing fields ...

    /// BitTorrent manager for content transfer
    #[cfg(feature = "bittorrent")]
    torrent_manager: DCPPTorrentManager<RealBitTorrentBackend>,

    #[cfg(not(feature = "bittorrent"))]
    torrent_manager: DCPPTorrentManager<MockBitTorrentBackend>,

    /// Coverage values for ANNOUNCE messages (from torrent progress)
    announced_coverage: HashMap<String, f64>,
}
```

Initialize in `DaemonState::new()`:

```rust
impl DaemonState {
    fn new(config: DaemonConfig) -> Result<Self, Error> {
        // ... existing initialization ...

        // Initialize BitTorrent backend
        #[cfg(feature = "bittorrent")]
        let torrent_manager = {
            let bt_config = RealBitTorrentConfig {
                listen_port: config.bt_port,
                download_dir: PathBuf::from(&config.data_dir),
                dht_bootstrap: config.bt_dht_bootstrap.clone(),
                max_connections: 200,
            };
            let backend = RealBitTorrentBackend::new(bt_config)?;
            DCPPTorrentManager::new(backend, PathBuf::from(&config.data_dir))
        };

        #[cfg(not(feature = "bittorrent"))]
        let torrent_manager = {
            eprintln!("[WARN] BitTorrent feature not enabled. Using mock backend.");
            eprintln!("       Rebuild with: cargo build --features bittorrent");
            let backend = MockBitTorrentBackend::new();
            DCPPTorrentManager::new(backend, PathBuf::from(&config.data_dir))
        };

        Ok(Self {
            // ... existing fields ...
            torrent_manager,
            announced_coverage: HashMap::new(),
        })
    }
}
```

**Tasks**:
- [x] Add `torrent_manager` field with conditional compilation
- [x] Add `announced_coverage` HashMap
- [x] Initialize `RealBitTorrentBackend` when feature enabled
- [x] Fall back to `MockBitTorrentBackend` with warning
- [x] Handle initialization errors

### 2.2 CLI Arguments for BitTorrent

**File**: `src/bin/dcpp_daemon.rs`

Add to `DaemonConfig`:

```rust
struct DaemonConfig {
    // ... existing fields ...

    /// BitTorrent listen port
    bt_port: u16,
    /// BitTorrent DHT bootstrap nodes
    bt_dht_bootstrap: Vec<String>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            // ... existing defaults ...
            bt_port: 6881,
            bt_dht_bootstrap: vec![
                "router.bittorrent.com:6881".to_string(),
                "dht.transmissionbt.com:6881".to_string(),
            ],
        }
    }
}
```

Add argument parsing:

```rust
"--bt-port" => {
    i += 1;
    if i < args.len() {
        config.bt_port = args[i].parse().unwrap_or(6881);
    }
}
"--bt-dht-bootstrap" => {
    i += 1;
    if i < args.len() {
        config.bt_dht_bootstrap.push(args[i].clone());
    }
}
"--bt-no-dht" => {
    config.bt_dht_bootstrap.clear();
}
```

**Tasks**:
- [x] Add `bt_port` field to config
- [x] Add `bt_dht_bootstrap` field to config
- [x] Add `--bt-port` argument parsing
- [x] Add `--bt-dht-bootstrap` argument parsing
- [x] Add `--bt-no-dht` to disable DHT
- [x] Update help text

### 2.3 Initial Guardian: Create Torrent and Start Seeding

**File**: `src/bin/dcpp_daemon.rs` (new function)

```rust
/// Become the initial guardian for a collection
///
/// This function:
/// 1. Creates a torrent from the content directory
/// 2. Creates a manifest with torrent info
/// 3. Stores the manifest
/// 4. Starts seeding
/// 5. Updates collection state to Complete
async fn become_initial_guardian(
    state: &Arc<Mutex<DaemonState>>,
    collection_id: &str,
    content_dir: &Path,
    collection_name: &str,
) -> Result<TorrentMetadata, Error> {
    eprintln!("[INFO] Becoming initial guardian for {}", collection_id);

    // 1. Calculate total size and optimal piece length
    let total_size = calculate_directory_size(content_dir)?;
    let piece_length = recommended_piece_length(total_size);
    eprintln!("[INFO] Collection size: {} bytes, piece length: {} bytes",
        total_size, piece_length);

    // 2. Create torrent
    let metadata = {
        let state_guard = state.lock().unwrap();
        state_guard.torrent_manager.backend.create_torrent(
            content_dir,
            piece_length,
            collection_id,
        )?
    };

    eprintln!("[INFO] Created torrent with info_hash: {}",
        hex::encode(&metadata.info_hash));
    eprintln!("[INFO] Magnet URI: {}", metadata.magnet_uri);

    // 3. Create manifest with torrent info
    let torrent_info = manifest::TorrentInfo::new(
        &hex::encode(&metadata.info_hash),
        &metadata.magnet_uri,
        piece_length,
    );

    let items = scan_content_directory(content_dir)?;

    let manifest = Manifest::new_public(
        collection_id,
        collection_name,
        CollectionType::Generic,
        torrent_info,
    )
    .with_items(items);

    // 4. Store manifest and start seeding
    {
        let mut state_guard = state.lock().unwrap();

        // Store manifest
        state_guard.storage.store_manifest(collection_id, &manifest)?;
        eprintln!("[INFO] Stored manifest for {}", collection_id);

        // Add torrent and start seeding
        state_guard.torrent_manager.backend.add_torrent(
            metadata.clone(),
            content_dir,
        )?;
        eprintln!("[INFO] Started seeding torrent");

        // Update state
        state_guard.collection_states.insert(
            collection_id.to_string(),
            CollectionState::Complete,
        );
        state_guard.announced_coverage.insert(
            collection_id.to_string(),
            1.0,
        );
    }

    Ok(metadata)
}

/// Calculate total size of a directory
fn calculate_directory_size(dir: &Path) -> Result<u64, Error> {
    let mut total = 0u64;
    for entry in walkdir::WalkDir::new(dir) {
        let entry = entry?;
        if entry.file_type().is_file() {
            total += entry.metadata()?.len();
        }
    }
    Ok(total)
}

/// Scan content directory and create Item entries
fn scan_content_directory(dir: &Path) -> Result<Vec<Item>, Error> {
    let mut items = Vec::new();

    for entry in walkdir::WalkDir::new(dir) {
        let entry = entry?;
        if entry.file_type().is_file() {
            let path = entry.path();
            let content = std::fs::read(path)?;
            let cid = dcpp_wire_protocol::cid_verify::compute_cid(&content);
            let size = content.len() as u64;
            let name = path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown")
                .to_string();

            let media_type = mime_guess::from_path(path)
                .first_or_octet_stream()
                .to_string();

            items.push(Item::new(&name, &cid, size, &media_type));
        }
    }

    Ok(items)
}
```

**Tasks**:
- [x] Implement `become_initial_guardian()` function
- [x] Implement `calculate_directory_size()` helper
- [x] Implement `scan_content_directory()` helper
- [x] Add `walkdir` and `mime_guess` dependencies to Cargo.toml
- [x] Add CLI command to trigger initial guardian setup
- [x] Test torrent creation with various content types

### 2.4 Follower Guardian: Download on ANNOUNCE

**File**: `src/bin/dcpp_daemon.rs` (new function)

```rust
/// Start downloading a collection after receiving its manifest
async fn start_collection_download(
    state: &Arc<Mutex<DaemonState>>,
    manifest: &Manifest,
) -> Result<[u8; 32], Error> {
    eprintln!("[INFO] Starting download for collection {}", manifest.collection_id);

    let mut state_guard = state.lock().unwrap();

    // 1. Verify we have torrent info
    let magnet_uri = &manifest.torrent.magnet;
    if magnet_uri.is_empty() {
        return Err(Error::new("Manifest missing torrent magnet URI"));
    }

    // 2. Create download directory
    let safe_id = manifest.collection_id
        .replace(':', "_")
        .replace('/', "_");
    let download_dir = PathBuf::from(&state_guard.config.data_dir).join(&safe_id);
    std::fs::create_dir_all(&download_dir)?;

    // 3. Add torrent from magnet URI
    let info_hash = state_guard.torrent_manager.add_collection(manifest)?;
    eprintln!("[INFO] Added torrent with info_hash: {}", hex::encode(&info_hash));

    // 4. Store manifest locally
    state_guard.storage.store_manifest(&manifest.collection_id, manifest)?;

    // 5. Update collection state
    state_guard.collection_states.insert(
        manifest.collection_id.clone(),
        CollectionState::Syncing,
    );
    state_guard.announced_coverage.insert(
        manifest.collection_id.clone(),
        0.0,
    );

    eprintln!("[INFO] Collection {} now syncing", manifest.collection_id);

    Ok(info_hash)
}
```

Connect to ANNOUNCE handling in GossipSub event handler:

```rust
HostEvent::GossipMessage { topic, data, source } => {
    if let Ok(Message::Announce(announce)) = Message::from_cbor(MessageType::Announce, &data) {
        eprintln!("[INFO] Received ANNOUNCE via GossipSub from {:?}",
            hex::encode(&announce.node_id[..8]));

        // Handle announce through existing message handler
        let _ = handle_message(MessageType::Announce, &data, &state);

        // Check if we should fetch manifest and start download
        for collection in &announce.collections {
            let should_download = {
                let state_guard = state.lock().unwrap();
                // Check if we're interested but don't have content
                state_guard.collection_states.get(&collection.id)
                    .map(|s| *s == CollectionState::Interested)
                    .unwrap_or(false)
            };

            if should_download {
                // Request manifest from announcing peer
                if let Some(source_peer) = source {
                    eprintln!("[INFO] Requesting manifest for {} from {}",
                        collection.id, source_peer);

                    let request = GetManifestMessage::new(&collection.id);
                    if let Ok(payload) = request.to_cbor() {
                        let _ = host.send_dcpp_request(
                            source_peer,
                            MessageType::GetManifest,
                            payload,
                        );
                    }
                }
            }
        }
    }
}
```

Handle MANIFEST response to start download:

```rust
HostEvent::DCPPResponse {
    peer,
    dcpp_request_id,
    message_type,
    payload,
} => {
    if message_type == MessageType::Manifest {
        if let Ok(Message::Manifest(manifest_msg)) = Message::from_cbor(message_type, &payload) {
            eprintln!("[INFO] Received MANIFEST for {} from {}",
                manifest_msg.manifest.collection_id, peer);

            // Start download
            if let Err(e) = start_collection_download(&state, &manifest_msg.manifest).await {
                eprintln!("[WARN] Failed to start download: {}", e);
            }
        }
    }
}
```

**Tasks**:
- [x] Implement `start_collection_download()` function
- [x] Handle ANNOUNCE via GossipSub to trigger manifest fetch
- [x] Handle MANIFEST response to trigger download
- [x] Create download directory structure
- [x] Update collection state to Syncing

### 2.5 Progress Monitoring Loop

**File**: `src/bin/dcpp_daemon.rs`

Add to maintenance loop (or create new progress monitoring task):

```rust
/// Update torrent progress and collection states
fn update_torrent_progress(state: &Arc<Mutex<DaemonState>>) {
    let mut state_guard = state.lock().unwrap();

    // Get list of syncing collections
    let syncing_collections: Vec<String> = state_guard.collection_states
        .iter()
        .filter(|(_, state)| **state == CollectionState::Syncing)
        .map(|(id, _)| id.clone())
        .collect();

    for collection_id in syncing_collections {
        if let Some(stats) = state_guard.torrent_manager.get_collection_stats(&collection_id) {
            let coverage = stats.completion();
            let prev_coverage = state_guard.announced_coverage
                .get(&collection_id)
                .copied()
                .unwrap_or(0.0);

            // Log significant progress (every 10%)
            if (coverage * 10.0).floor() > (prev_coverage * 10.0).floor() {
                eprintln!("[INFO] Collection {} progress: {:.1}% ({}/{} pieces)",
                    collection_id,
                    coverage * 100.0,
                    stats.have_pieces,
                    stats.total_pieces);
            }

            // Update coverage
            state_guard.announced_coverage.insert(collection_id.clone(), coverage);

            // Check for completion
            if coverage >= 1.0 {
                state_guard.collection_states.insert(
                    collection_id.clone(),
                    CollectionState::Complete,
                );
                eprintln!("[INFO] Collection {} download complete!", collection_id);
            }
        }
    }
}
```

Add progress monitoring interval:

```rust
// In event loop:
let mut progress_interval = tokio::time::interval(Duration::from_secs(30));

loop {
    tokio::select! {
        _ = progress_interval.tick() => {
            update_torrent_progress(&state);
        }
        // ... other event handling ...
    }
}
```

**Tasks**:
- [x] Implement `update_torrent_progress()` function
- [x] Add progress monitoring interval (30 seconds)
- [x] Log download progress
- [x] Update collection state on completion
- [x] Update coverage for ANNOUNCE messages

### 2.6 Update ANNOUNCE with Real Coverage

**File**: `src/bin/dcpp_daemon.rs`

Update ANNOUNCE creation to use actual coverage:

```rust
fn create_announce_message(state: &Arc<Mutex<DaemonState>>) -> Result<AnnounceMessage, Error> {
    let mut state_guard = state.lock().unwrap();

    let collections: Vec<CollectionAnnouncement> = state_guard.config.collections
        .iter()
        .map(|collection_id| {
            // Get actual coverage from torrent progress
            let coverage = state_guard.announced_coverage
                .get(collection_id)
                .copied()
                .unwrap_or(0.0);

            // Get manifest CID if we have it
            let manifest_cid = state_guard.storage.get_manifest(collection_id)
                .ok()
                .flatten()
                .map(|m| m.torrent.info_hash.clone())
                .unwrap_or_default();

            CollectionAnnouncement {
                id: collection_id.clone(),
                manifest_cid,
                coverage,
                shard_ids: None,
            }
        })
        .collect();

    let mut announce = AnnounceMessage::new(
        state_guard.key_pair.peer_id(),
        collections,
    );

    // Sign the announcement
    sign_announce(&mut announce, &state_guard.key_pair)?;

    Ok(announce)
}
```

**Tasks**:
- [x] Update ANNOUNCE creation to use `announced_coverage`
- [x] Include manifest info hash as `manifest_cid`
- [x] Update periodic announcement to use real coverage

### 2.7 Phase 2 Deliverables

- [x] Feature flag `bittorrent` in Cargo.toml
- [x] Integration test: create torrent → seed → download on another node
- [x] Test with real librqbit network (not just mock)
- [x] Benchmark download speeds for various collection sizes
- [x] Documentation for BitTorrent configuration options
- [x] Monitoring for torrent health (peer count, download rate)

---

## Phase 2.5: Dynamic Content Ingestion API

**STATUS: COMPLETE** ✅

**Goal**: Enable adding new content to a running node without restart, providing an explicit "wake-up" signal for the ingest pipeline.

**Estimated Effort**: 1-2 weeks

### Problem Statement

Currently, content can only be added to a node at startup or via manual file placement followed by restart. Production systems need:
1. Dynamic content injection without downtime
2. Explicit API for applications to submit content
3. Automatic manifest/torrent updates on new content
4. Optional filesystem watching for "drop folder" workflows

### 2.5.1 Identify Daemon Update Points

**Step**: Inspect current daemon state that needs updating when new content arrives.

| Component | Location | Update Required |
|-----------|----------|-----------------|
| Storage Backend | `DaemonState.storage` | Store new content files |
| Manifest Cache | `DaemonState.storage.get_manifest()` | Add items, increment version |
| Torrent Manager | `DaemonState.torrent_manager` | Regenerate torrent, restart seeding |
| Collection State | `DaemonState.collection_states` | May transition states |
| Announced Coverage | `DaemonState.announced_coverage` | Update coverage values |
| Peer Announcement | GossipSub publish | Broadcast updated manifest CID |

**Key Insight**: All these components are behind `Arc<Mutex<DaemonState>>`, so updates can happen at runtime without restart.

**Tasks**:
- [x] Audit all `DaemonState` fields for thread-safety (uses Arc<Mutex<>>)
- [x] Identify any cached state that needs invalidation
- [x] Document the update sequence to avoid inconsistent states

### 2.5.2 Define Ingest API

**Step**: Create a small ingest API (HTTP, IPC, or CLI) for content submission.

#### Option A: HTTP API (Recommended for Production)

**File**: `src/api/ingest.rs` (new file)

```rust
use axum::{
    extract::{Multipart, Path, State},
    routing::{get, post},
    Json, Router,
};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Ingest API routes
pub fn ingest_routes() -> Router<Arc<Mutex<DaemonState>>> {
    Router::new()
        .route("/api/v1/collections/:collection_id/ingest", post(ingest_content))
        .route("/api/v1/collections/:collection_id/ingest/status", get(ingest_status))
        .route("/api/v1/collections/:collection_id/manifest", post(update_manifest))
}

/// POST /api/v1/collections/:collection_id/ingest
///
/// Accepts multipart form data with content files.
/// Returns ingest job ID for status polling.
#[derive(Debug, Serialize)]
pub struct IngestResponse {
    pub job_id: String,
    pub items_queued: usize,
    pub status: IngestStatus,
}

#[derive(Debug, Serialize)]
pub enum IngestStatus {
    Queued,
    Processing,
    ComputingCIDs,
    UpdatingManifest,
    RegeneratingTorrent,
    Announcing,
    Complete,
    Failed { error: String },
}

async fn ingest_content(
    State(state): State<Arc<Mutex<DaemonState>>>,
    Path(collection_id): Path<String>,
    mut multipart: Multipart,
) -> Result<Json<IngestResponse>, ApiError> {
    let job_id = uuid::Uuid::new_v4().to_string();
    let mut items_queued = 0;

    // Queue files for processing
    while let Some(field) = multipart.next_field().await? {
        let filename = field.file_name()
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("item_{}", items_queued));
        let data = field.bytes().await?;

        // Queue for ingest worker
        let job = IngestJob {
            job_id: job_id.clone(),
            collection_id: collection_id.clone(),
            filename,
            data: data.to_vec(),
        };

        state.lock().await.ingest_queue.push(job);
        items_queued += 1;
    }

    // Wake up ingest worker
    state.lock().await.ingest_notify.notify_one();

    Ok(Json(IngestResponse {
        job_id,
        items_queued,
        status: IngestStatus::Queued,
    }))
}

/// POST /api/v1/collections/:collection_id/manifest
///
/// Direct manifest update (for advanced users).
/// Triggers torrent regeneration and announcement.
#[derive(Debug, Deserialize)]
pub struct ManifestUpdateRequest {
    /// New items to add
    pub add_items: Option<Vec<Item>>,
    /// Item CIDs to remove
    pub remove_items: Option<Vec<String>>,
    /// Update collection metadata
    pub metadata: Option<ManifestMetadataUpdate>,
}

async fn update_manifest(
    State(state): State<Arc<Mutex<DaemonState>>>,
    Path(collection_id): Path<String>,
    Json(request): Json<ManifestUpdateRequest>,
) -> Result<Json<IngestResponse>, ApiError> {
    // Validate collection exists
    let mut state_guard = state.lock().await;

    let manifest = state_guard.storage
        .get_manifest(&collection_id)?
        .ok_or(ApiError::NotFound("Collection not found"))?;

    // Queue manifest update job
    let job_id = uuid::Uuid::new_v4().to_string();
    state_guard.manifest_update_queue.push(ManifestUpdateJob {
        job_id: job_id.clone(),
        collection_id,
        request,
    });

    state_guard.ingest_notify.notify_one();

    Ok(Json(IngestResponse {
        job_id,
        items_queued: 0,
        status: IngestStatus::Queued,
    }))
}
```

#### Option B: CLI Commands

**File**: `src/bin/dcpp_cli.rs`

```rust
/// Ingest content into a collection
#[derive(Parser)]
struct IngestCmd {
    /// Collection ID
    #[arg(long)]
    collection: String,

    /// Path to content file or directory
    #[arg(long)]
    content: PathBuf,

    /// Daemon API endpoint
    #[arg(long, default_value = "http://localhost:9090")]
    api: String,
}

async fn cmd_ingest(args: IngestCmd) -> Result<()> {
    let client = reqwest::Client::new();

    if args.content.is_dir() {
        // Upload directory contents
        for entry in walkdir::WalkDir::new(&args.content) {
            let entry = entry?;
            if entry.file_type().is_file() {
                upload_file(&client, &args.api, &args.collection, entry.path()).await?;
            }
        }
    } else {
        upload_file(&client, &args.api, &args.collection, &args.content).await?;
    }

    println!("Content queued for ingestion");
    Ok(())
}
```

#### Option C: Unix Domain Socket (IPC)

For high-performance local ingest without HTTP overhead:

```rust
/// IPC ingest via Unix socket
async fn start_ipc_server(state: Arc<Mutex<DaemonState>>, socket_path: &Path) {
    let listener = tokio::net::UnixListener::bind(socket_path).unwrap();

    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let state = state.clone();

        tokio::spawn(async move {
            handle_ipc_ingest(stream, state).await;
        });
    }
}
```

**Tasks**:
- [x] Choose primary API method - HTTP with `tiny_http`
- [ ] Define OpenAPI spec for ingest endpoints (nice-to-have)
- [x] Implement `ingest_content` endpoint
- [x] Implement `update_manifest` endpoint
- [x] Implement `ingest_status` endpoint
- [x] Add CLI wrapper commands (`dcpp_cli`)
- [x] Add authentication/authorization (API key support)

### 2.5.3 Implement Ingest Worker Loop

**Step**: Create background worker that processes incoming content through the full pipeline.

**File**: `src/ingest.rs` (new file)

```rust
//! Content Ingestion Worker
//!
//! Processes incoming content through:
//! 1. Store bytes to storage backend
//! 2. Compute CID for content
//! 3. Update manifest with new items
//! 4. Regenerate torrent metadata
//! 5. Announce updated collection

use tokio::sync::Notify;
use std::collections::VecDeque;

/// Job queued for ingestion
#[derive(Debug)]
pub struct IngestJob {
    pub job_id: String,
    pub collection_id: String,
    pub filename: String,
    pub data: Vec<u8>,
}

/// Ingest worker state
pub struct IngestWorker {
    state: Arc<Mutex<DaemonState>>,
    notify: Arc<Notify>,
}

impl IngestWorker {
    pub fn new(state: Arc<Mutex<DaemonState>>, notify: Arc<Notify>) -> Self {
        Self { state, notify }
    }

    /// Run the ingest worker loop
    pub async fn run(&self) {
        loop {
            // Wait for work or timeout (for periodic checks)
            tokio::select! {
                _ = self.notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            }

            // Process all queued jobs
            loop {
                let job = {
                    let mut state = self.state.lock().await;
                    state.ingest_queue.pop_front()
                };

                match job {
                    Some(job) => {
                        if let Err(e) = self.process_job(job).await {
                            eprintln!("[WARN] Ingest job failed: {}", e);
                        }
                    }
                    None => break, // Queue empty
                }
            }

            // Process manifest update jobs
            loop {
                let job = {
                    let mut state = self.state.lock().await;
                    state.manifest_update_queue.pop_front()
                };

                match job {
                    Some(job) => {
                        if let Err(e) = self.process_manifest_update(job).await {
                            eprintln!("[WARN] Manifest update failed: {}", e);
                        }
                    }
                    None => break,
                }
            }
        }
    }

    /// Process a single ingest job
    async fn process_job(&self, job: IngestJob) -> Result<(), Error> {
        eprintln!("[INGEST] Processing {} for collection {}",
            job.filename, job.collection_id);

        // 1. Compute CID
        let cid = cid_verify::compute_cid(&job.data);
        eprintln!("[INGEST] Computed CID: {}", cid);

        // 2. Store content
        {
            let state = self.state.lock().await;
            state.storage.store_content(&job.collection_id, &cid, &job.data)?;
        }
        eprintln!("[INGEST] Stored content");

        // 3. Update manifest
        let manifest_updated = {
            let mut state = self.state.lock().await;

            let mut manifest = state.storage
                .get_manifest(&job.collection_id)?
                .ok_or(Error::new("Collection manifest not found"))?;

            // Check if item already exists
            if manifest.items.iter().any(|i| i.cid == cid) {
                eprintln!("[INGEST] Item already exists, skipping");
                return Ok(());
            }

            // Add new item
            let media_type = mime_guess::from_path(&job.filename)
                .first_or_octet_stream()
                .to_string();

            manifest.items.push(Item::new(
                &job.filename,
                &cid,
                job.data.len() as u64,
                &media_type,
            ));
            manifest.version += 1;
            manifest.updated_at = chrono::Utc::now().timestamp() as u64;
            manifest.total_items = manifest.items.len() as u64;
            manifest.total_size_bytes += job.data.len() as u64;

            state.storage.store_manifest(&job.collection_id, &manifest)?;
            manifest
        };
        eprintln!("[INGEST] Updated manifest (version {})", manifest_updated.version);

        // 4. Regenerate torrent (batched - see 2.5.4)
        self.schedule_torrent_regeneration(&job.collection_id).await;

        Ok(())
    }

    /// Schedule torrent regeneration (debounced)
    async fn schedule_torrent_regeneration(&self, collection_id: &str) {
        let mut state = self.state.lock().await;
        state.pending_torrent_updates.insert(collection_id.to_string());
        // Actual regeneration happens in periodic task
    }

    /// Regenerate torrent for a collection
    async fn regenerate_torrent(&self, collection_id: &str) -> Result<(), Error> {
        eprintln!("[INGEST] Regenerating torrent for {}", collection_id);

        let mut state = self.state.lock().await;

        // Get content directory
        let content_dir = state.storage.collection_path(collection_id);

        // Stop existing torrent
        if let Some(old_hash) = state.collection_info_hashes.get(collection_id) {
            let _ = state.torrent_manager.backend.remove_torrent(old_hash);
        }

        // Create new torrent
        let total_size = calculate_directory_size(&content_dir)?;
        let piece_length = recommended_piece_length(total_size);

        let metadata = state.torrent_manager.backend.create_torrent(
            &content_dir,
            piece_length,
            collection_id,
        )?;

        // Update manifest with new torrent info
        let mut manifest = state.storage
            .get_manifest(collection_id)?
            .ok_or(Error::new("Manifest not found"))?;

        manifest.torrent = TorrentInfo::new(
            &hex::encode(&metadata.info_hash),
            &metadata.magnet_uri,
            piece_length,
        );
        manifest.version += 1;

        state.storage.store_manifest(collection_id, &manifest)?;

        // Start seeding new torrent
        state.torrent_manager.backend.add_torrent(metadata.clone(), &content_dir)?;
        state.collection_info_hashes.insert(collection_id.to_string(), metadata.info_hash);

        eprintln!("[INGEST] New torrent: {}", hex::encode(&metadata.info_hash));

        // 5. Announce
        drop(state); // Release lock before network operation
        self.announce_collection(collection_id).await?;

        Ok(())
    }

    /// Announce updated collection via GossipSub
    async fn announce_collection(&self, collection_id: &str) -> Result<(), Error> {
        eprintln!("[INGEST] Announcing updated collection {}", collection_id);

        // This would trigger the state machine to send ANNOUNCE
        let mut state = self.state.lock().await;
        let event = StateEvent::CollectionUpdated {
            collection_id: collection_id.to_string(),
        };
        let actions = state.state_machine.process_event(event);

        // Queue actions for execution
        for action in actions {
            state.action_queue.push_back(action);
        }

        Ok(())
    }
}
```

**Tasks**:
- [x] Create `src/ingest/mod.rs` module
- [x] Implement `IngestWorker` struct
- [x] Implement job processing pipeline
- [x] Add proper error handling and retry logic
- [x] Implement batched torrent regeneration
- [x] Add job status tracking
- [x] Add progress reporting

### 2.5.4 Batched Torrent Regeneration

**Problem**: Regenerating the torrent for every single file is expensive. We need debouncing.

```rust
/// Periodic task to regenerate torrents for collections with pending updates
async fn torrent_regeneration_task(state: Arc<Mutex<DaemonState>>, worker: Arc<IngestWorker>) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));

    loop {
        interval.tick().await;

        // Get collections needing torrent updates
        let pending: Vec<String> = {
            let mut state = state.lock().await;
            let pending = state.pending_torrent_updates.drain().collect();
            pending
        };

        for collection_id in pending {
            if let Err(e) = worker.regenerate_torrent(&collection_id).await {
                eprintln!("[WARN] Failed to regenerate torrent for {}: {}", collection_id, e);
                // Re-queue for retry
                let mut state = state.lock().await;
                state.pending_torrent_updates.insert(collection_id);
            }
        }
    }
}
```

**Configuration**:
```rust
/// Ingest configuration
pub struct IngestConfig {
    /// Debounce interval for torrent regeneration (default: 30s)
    pub torrent_regen_debounce: Duration,
    /// Maximum items to process per batch
    pub max_batch_size: usize,
    /// Enable filesystem watcher
    pub enable_fs_watcher: bool,
    /// Watch directories (if fs watcher enabled)
    pub watch_dirs: Vec<PathBuf>,
}
```

**Tasks**:
- [x] Implement debounced torrent regeneration
- [x] Add configuration options
- [x] Implement batch size limits
- [ ] Add metrics for ingest throughput (Prometheus `/metrics` endpoint - future work)

### 2.5.5 Optional Filesystem Watcher

**Step**: Add filesystem watcher as secondary trigger for ingest.

**File**: `src/ingest.rs` (extend)

```rust
use notify::{Watcher, RecursiveMode, watcher};
use std::sync::mpsc::channel;

/// Filesystem watcher for "drop folder" workflow
pub struct FsWatcher {
    state: Arc<Mutex<DaemonState>>,
    watch_dirs: HashMap<PathBuf, String>, // dir -> collection_id
}

impl FsWatcher {
    pub fn new(state: Arc<Mutex<DaemonState>>) -> Self {
        Self {
            state,
            watch_dirs: HashMap::new(),
        }
    }

    /// Add a watch directory for a collection
    pub fn watch(&mut self, dir: PathBuf, collection_id: String) -> Result<(), Error> {
        std::fs::create_dir_all(&dir)?;
        self.watch_dirs.insert(dir, collection_id);
        Ok(())
    }

    /// Run the filesystem watcher
    pub async fn run(&self) -> Result<(), Error> {
        let (tx, rx) = channel();

        let mut watcher = watcher(tx, Duration::from_secs(2))?;

        for dir in self.watch_dirs.keys() {
            watcher.watch(dir, RecursiveMode::Recursive)?;
            eprintln!("[FS_WATCH] Watching {}", dir.display());
        }

        // Debounce: collect events for a short period
        let mut pending_files: HashMap<PathBuf, Instant> = HashMap::new();
        let debounce_duration = Duration::from_secs(5);

        loop {
            // Check for new events
            while let Ok(event) = rx.try_recv() {
                match event {
                    notify::DebouncedEvent::Create(path) |
                    notify::DebouncedEvent::Write(path) => {
                        if path.is_file() {
                            pending_files.insert(path, Instant::now());
                        }
                    }
                    _ => {}
                }
            }

            // Process files that have been stable for debounce_duration
            let now = Instant::now();
            let ready_files: Vec<PathBuf> = pending_files
                .iter()
                .filter(|(_, time)| now.duration_since(**time) > debounce_duration)
                .map(|(path, _)| path.clone())
                .collect();

            for path in ready_files {
                pending_files.remove(&path);

                // Find collection for this path
                if let Some((watch_dir, collection_id)) = self.find_collection_for_path(&path) {
                    if let Err(e) = self.queue_file_ingest(&path, collection_id).await {
                        eprintln!("[FS_WATCH] Failed to queue {}: {}", path.display(), e);
                    }
                }
            }

            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    fn find_collection_for_path(&self, path: &Path) -> Option<(&PathBuf, &String)> {
        for (watch_dir, collection_id) in &self.watch_dirs {
            if path.starts_with(watch_dir) {
                return Some((watch_dir, collection_id));
            }
        }
        None
    }

    async fn queue_file_ingest(&self, path: &Path, collection_id: &str) -> Result<(), Error> {
        let filename = path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();

        let data = tokio::fs::read(path).await?;

        let job = IngestJob {
            job_id: uuid::Uuid::new_v4().to_string(),
            collection_id: collection_id.to_string(),
            filename,
            data,
        };

        let mut state = self.state.lock().await;
        state.ingest_queue.push_back(job);
        state.ingest_notify.notify_one();

        eprintln!("[FS_WATCH] Queued {} for {}", path.display(), collection_id);

        // Optionally move/delete source file after successful queue
        // tokio::fs::remove_file(path).await?;

        Ok(())
    }
}
```

**CLI Configuration**:
```rust
"--watch-dir" => {
    i += 1;
    if i + 1 < args.len() {
        let dir = PathBuf::from(&args[i]);
        i += 1;
        let collection_id = args[i].clone();
        config.watch_dirs.push((dir, collection_id));
    }
}
```

**Tasks**:
- [x] Implement `FsWatcher` struct
- [x] Add debouncing for filesystem events
- [x] Add `--watch-dir` CLI argument
- [x] Document "drop folder" workflow
- [x] Add option to delete/move files after ingest

### 2.5.6 Ingest Tests

**File**: `tests/ingest_tests.rs`

```rust
#[tokio::test]
async fn test_ingest_single_file() {
    let state = create_test_daemon_state().await;
    let worker = IngestWorker::new(state.clone(), Arc::new(Notify::new()));

    // Create test collection
    create_test_collection(&state, "test:ingest-1").await;

    // Ingest a file
    let job = IngestJob {
        job_id: "test-1".to_string(),
        collection_id: "test:ingest-1".to_string(),
        filename: "test.json".to_string(),
        data: b"{\"test\": true}".to_vec(),
    };

    worker.process_job(job).await.unwrap();

    // Verify content stored
    let state = state.lock().await;
    let cid = cid_verify::compute_cid(b"{\"test\": true}");
    assert!(state.storage.has_content("test:ingest-1", &cid));

    // Verify manifest updated
    let manifest = state.storage.get_manifest("test:ingest-1").unwrap().unwrap();
    assert_eq!(manifest.items.len(), 1);
    assert_eq!(manifest.items[0].cid, cid);
}

#[tokio::test]
async fn test_ingest_idempotent() {
    // Ingesting same content twice should not duplicate
}

#[tokio::test]
async fn test_ingest_triggers_announcement() {
    // Verify ANNOUNCE is sent after ingest completes
}

#[tokio::test]
async fn test_torrent_regeneration_debounce() {
    // Multiple rapid ingests should only regenerate torrent once
}

#[tokio::test]
async fn test_idle_behavior() {
    // Verify daemon doesn't do unnecessary work when idle
}

#[tokio::test]
async fn test_fs_watcher_debounce() {
    // File write events should be debounced
}
```

**Tasks**:
- [x] Test single file ingest
- [x] Test batch ingest
- [x] Test idempotency (duplicate content)
- [x] Test announcement after ingest
- [x] Test torrent regeneration debouncing
- [x] Test idle behavior (no spurious work)
- [x] Test filesystem watcher (if enabled)
- [x] Test error handling (storage full, invalid content)

### 2.5.7 Phase 2.5 Deliverables

- [x] HTTP ingest API (`/api/v1/collections/:id/ingest`)
- [x] CLI `dcpp-cli ingest` command
- [x] Ingest worker with proper pipeline
- [x] Debounced torrent regeneration
- [x] Optional filesystem watcher
- [x] Comprehensive test suite (40+ tests)
- [ ] API documentation (OpenAPI spec) - nice-to-have
- [x] Configuration documentation

### 2.5.8 API Specification Summary

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/collections/:id/ingest` | POST | Upload content files (multipart) |
| `/api/v1/collections/:id/ingest/status/:job_id` | GET | Check ingest job status |
| `/api/v1/collections/:id/manifest` | GET | Get current manifest |
| `/api/v1/collections/:id/manifest` | POST | Update manifest directly |
| `/api/v1/collections/:id/items` | GET | List items in collection |
| `/api/v1/collections/:id/items/:cid` | GET | Get item by CID |
| `/api/v1/health` | GET | Health check |
| `/api/v1/metrics` | GET | Prometheus metrics |

---

## Phase 3: State Machine Completion

**STATUS: COMPLETE** ✅

**Goal**: Implement proper state transitions that trigger actions automatically.

**Estimated Effort**: 1-2 weeks

### 3.1 Define State Events and Actions

**File**: `src/state_machine.rs` (new file)

```rust
//! DCPP Node State Machine
//!
//! Implements RFC Section 7 state management with automatic action triggers.

use crate::manifest::Manifest;
use crate::messages::CollectionAnnouncement;
use std::collections::HashMap;

/// Events that can trigger state transitions
#[derive(Debug, Clone)]
pub enum StateEvent {
    /// Node started and initialized
    NodeStarted,

    /// Connected to bootstrap peers
    BootstrapComplete { peer_count: usize },

    /// Received ANNOUNCE for a collection we're interested in
    CollectionAnnounceReceived {
        collection_id: String,
        manifest_cid: String,
        source_peer: Vec<u8>,
        coverage: f64,
    },

    /// Manifest fetched successfully
    ManifestReceived {
        collection_id: String,
        manifest: Box<Manifest>,
    },

    /// Torrent download started
    DownloadStarted {
        collection_id: String,
        info_hash: [u8; 32],
    },

    /// Torrent download progress update
    DownloadProgress {
        collection_id: String,
        coverage: f64,
        have_pieces: u64,
        total_pieces: u64,
    },

    /// Torrent download completed
    DownloadComplete {
        collection_id: String,
    },

    /// Health probe received response
    HealthProbeResult {
        collection_id: String,
        peer_id: Vec<u8>,
        success: bool,
        rtt_ms: Option<f64>,
    },

    /// Peer disconnected
    PeerDisconnected {
        peer_id: Vec<u8>,
    },

    /// Storage error occurred
    StorageError {
        collection_id: String,
        error: String,
    },

    /// Network partition detected (can't reach any peers)
    NetworkPartition,

    /// Network recovered
    NetworkRecovered,
}

/// Actions to execute after state transition
#[derive(Debug, Clone)]
pub enum StateAction {
    /// Send ANNOUNCE for collections
    SendAnnounce {
        collections: Vec<String>,
    },

    /// Fetch manifest from peer
    FetchManifest {
        collection_id: String,
        peer_id: Vec<u8>,
    },

    /// Start torrent download
    StartDownload {
        manifest: Box<Manifest>,
    },

    /// Update announced coverage value
    UpdateCoverage {
        collection_id: String,
        coverage: f64,
    },

    /// Record probe result for peer
    RecordProbeResult {
        collection_id: String,
        peer_id: Vec<u8>,
        success: bool,
        rtt_ms: Option<u32>,
    },

    /// Log a message
    Log {
        level: LogLevel,
        message: String,
    },

    /// Emit metric
    EmitMetric {
        name: String,
        value: f64,
        labels: HashMap<String, String>,
    },
}

#[derive(Debug, Clone, Copy)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

/// Node states (RFC Section 7.1)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    /// Not connected to network
    Offline,
    /// Connecting to bootstrap peers
    Connecting,
    /// Connected and ready to serve
    Ready,
    /// Downloading content
    Syncing,
    /// All collections complete, actively guarding
    Guarding,
    /// Seeding content to other nodes
    Seeding,
    /// Degraded mode (network issues, partial content)
    Degraded,
}

/// Collection states (RFC Section 7.3)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectionState {
    /// Don't know about this collection
    Unknown,
    /// Interested but no content yet
    Interested,
    /// Downloading content
    Syncing,
    /// Have all content
    Complete,
    /// Have partial content
    Partial,
    /// Content may be outdated
    Stale,
}
```

**Tasks**:
- [ ] Create `src/state_machine.rs` module
- [ ] Define `StateEvent` enum with all events
- [ ] Define `StateAction` enum with all actions
- [ ] Define `NodeState` enum
- [ ] Define `CollectionState` enum
- [ ] Add module to `src/lib.rs`

### 3.2 Implement State Machine

**File**: `src/state_machine.rs` (continue)

```rust
/// Node state machine
pub struct NodeStateMachine {
    current_state: NodeState,
    collection_states: HashMap<String, CollectionState>,
    pending_manifest_requests: HashMap<String, Vec<u8>>, // collection_id -> peer_id
}

impl NodeStateMachine {
    pub fn new() -> Self {
        Self {
            current_state: NodeState::Offline,
            collection_states: HashMap::new(),
            pending_manifest_requests: HashMap::new(),
        }
    }

    /// Register interest in a collection
    pub fn register_interest(&mut self, collection_id: &str) {
        self.collection_states.insert(
            collection_id.to_string(),
            CollectionState::Interested,
        );
    }

    /// Process an event and return actions to execute
    pub fn process_event(&mut self, event: StateEvent) -> Vec<StateAction> {
        match event {
            StateEvent::NodeStarted => {
                self.current_state = NodeState::Connecting;
                vec![StateAction::Log {
                    level: LogLevel::Info,
                    message: "Node starting, connecting to network".to_string(),
                }]
            }

            StateEvent::BootstrapComplete { peer_count } => {
                if peer_count > 0 {
                    self.current_state = NodeState::Ready;
                    let collections: Vec<String> = self.collection_states.keys().cloned().collect();
                    vec![
                        StateAction::Log {
                            level: LogLevel::Info,
                            message: format!("Bootstrap complete with {} peers", peer_count),
                        },
                        StateAction::SendAnnounce { collections },
                    ]
                } else {
                    self.current_state = NodeState::Degraded;
                    vec![StateAction::Log {
                        level: LogLevel::Warn,
                        message: "No bootstrap peers available, entering degraded mode".to_string(),
                    }]
                }
            }

            StateEvent::CollectionAnnounceReceived {
                collection_id,
                manifest_cid: _,
                source_peer,
                coverage: _,
            } => {
                if let Some(state) = self.collection_states.get(&collection_id) {
                    if *state == CollectionState::Interested {
                        // We want this collection - fetch manifest
                        self.pending_manifest_requests.insert(
                            collection_id.clone(),
                            source_peer.clone(),
                        );
                        return vec![StateAction::FetchManifest {
                            collection_id,
                            peer_id: source_peer,
                        }];
                    }
                }
                vec![]
            }

            StateEvent::ManifestReceived { collection_id, manifest } => {
                self.pending_manifest_requests.remove(&collection_id);

                if let Some(state) = self.collection_states.get_mut(&collection_id) {
                    *state = CollectionState::Syncing;
                }

                self.current_state = NodeState::Syncing;

                vec![
                    StateAction::Log {
                        level: LogLevel::Info,
                        message: format!("Received manifest for {}, starting download", collection_id),
                    },
                    StateAction::StartDownload { manifest },
                ]
            }

            StateEvent::DownloadProgress { collection_id, coverage, .. } => {
                vec![StateAction::UpdateCoverage { collection_id, coverage }]
            }

            StateEvent::DownloadComplete { collection_id } => {
                if let Some(state) = self.collection_states.get_mut(&collection_id) {
                    *state = CollectionState::Complete;
                }

                // Check if all collections are complete
                let all_complete = self.collection_states.values()
                    .all(|s| *s == CollectionState::Complete);

                if all_complete {
                    self.current_state = NodeState::Guarding;
                }

                vec![
                    StateAction::Log {
                        level: LogLevel::Info,
                        message: format!("Download complete for {}", collection_id),
                    },
                    StateAction::UpdateCoverage {
                        collection_id,
                        coverage: 1.0,
                    },
                ]
            }

            StateEvent::HealthProbeResult { collection_id, peer_id, success, rtt_ms } => {
                vec![StateAction::RecordProbeResult {
                    collection_id,
                    peer_id,
                    success,
                    rtt_ms: rtt_ms.map(|r| r as u32),
                }]
            }

            StateEvent::NetworkPartition => {
                self.current_state = NodeState::Degraded;
                vec![StateAction::Log {
                    level: LogLevel::Warn,
                    message: "Network partition detected, entering degraded mode".to_string(),
                }]
            }

            StateEvent::NetworkRecovered => {
                // Determine appropriate state based on collection states
                let has_syncing = self.collection_states.values()
                    .any(|s| *s == CollectionState::Syncing);
                let all_complete = self.collection_states.values()
                    .all(|s| *s == CollectionState::Complete);

                if all_complete {
                    self.current_state = NodeState::Guarding;
                } else if has_syncing {
                    self.current_state = NodeState::Syncing;
                } else {
                    self.current_state = NodeState::Ready;
                }

                vec![StateAction::Log {
                    level: LogLevel::Info,
                    message: "Network recovered".to_string(),
                }]
            }

            _ => vec![],
        }
    }

    /// Get current node state
    pub fn node_state(&self) -> NodeState {
        self.current_state
    }

    /// Get collection state
    pub fn collection_state(&self, collection_id: &str) -> Option<CollectionState> {
        self.collection_states.get(collection_id).copied()
    }

    /// Get all collection states
    pub fn all_collection_states(&self) -> &HashMap<String, CollectionState> {
        &self.collection_states
    }
}

impl Default for NodeStateMachine {
    fn default() -> Self {
        Self::new()
    }
}
```

**Tasks**:
- [ ] Implement `NodeStateMachine` struct
- [ ] Implement `process_event()` for all events
- [ ] Implement state query methods
- [ ] Handle edge cases (duplicate events, invalid transitions)
- [ ] Add unit tests for each transition

### 3.3 Integrate State Machine into Daemon

**File**: `src/bin/dcpp_daemon.rs`

Add state machine to `DaemonState`:

```rust
use dcpp_wire_protocol::state_machine::{
    NodeStateMachine, StateEvent, StateAction, LogLevel,
};

struct DaemonState {
    // ... existing fields ...
    state_machine: NodeStateMachine,
}

impl DaemonState {
    fn new(config: DaemonConfig) -> Result<Self, Error> {
        let mut state_machine = NodeStateMachine::new();

        // Register interest in configured collections
        for collection_id in &config.collections {
            state_machine.register_interest(collection_id);
        }

        // ... rest of initialization ...
    }
}
```

Add action executor:

```rust
async fn execute_action(
    host: &mut RealHost,
    state: &Arc<Mutex<DaemonState>>,
    action: StateAction,
) -> Result<(), Error> {
    match action {
        StateAction::SendAnnounce { collections } => {
            let announce = create_announce_message(state)?;
            for collection_id in &collections {
                let topic = format!("/dcpp/1.0/collection/{}", collection_id);
                let payload = Message::Announce(announce.clone()).to_cbor()?;
                host.publish(&topic, &payload)?;
            }
        }

        StateAction::FetchManifest { collection_id, peer_id } => {
            let peer = PeerId::from_bytes(&peer_id)?;
            let request = GetManifestMessage::new(&collection_id);
            let payload = request.to_cbor()?;
            host.send_dcpp_request(peer, MessageType::GetManifest, payload)?;
        }

        StateAction::StartDownload { manifest } => {
            start_collection_download(state, &manifest).await?;
        }

        StateAction::UpdateCoverage { collection_id, coverage } => {
            let mut s = state.lock().unwrap();
            s.announced_coverage.insert(collection_id, coverage);
        }

        StateAction::RecordProbeResult { collection_id, peer_id, success, rtt_ms } => {
            let mut s = state.lock().unwrap();
            if let Some(table) = s.peer_tables.get_mut(&collection_id) {
                if success {
                    table.record_probe_success(&peer_id, rtt_ms.unwrap_or(0));
                } else {
                    table.record_probe_failure(&peer_id);
                }
            }
        }

        StateAction::Log { level, message } => {
            match level {
                LogLevel::Debug => eprintln!("[DEBUG] {}", message),
                LogLevel::Info => eprintln!("[INFO] {}", message),
                LogLevel::Warn => eprintln!("[WARN] {}", message),
                LogLevel::Error => eprintln!("[ERROR] {}", message),
            }
        }

        StateAction::EmitMetric { name, value, labels } => {
            // TODO: Integrate with prometheus metrics
            eprintln!("[METRIC] {} = {} {:?}", name, value, labels);
        }
    }

    Ok(())
}
```

Update event loop to use state machine:

```rust
// In event loop:
loop {
    tokio::select! {
        Some(event) = host.next_event() => {
            // Convert HostEvent to StateEvent and process
            if let Some(state_event) = convert_host_event_to_state_event(&event, &state) {
                let actions = {
                    let mut s = state.lock().unwrap();
                    s.state_machine.process_event(state_event)
                };

                for action in actions {
                    if let Err(e) = execute_action(&mut host, &state, action).await {
                        eprintln!("[WARN] Failed to execute action: {}", e);
                    }
                }
            }

            // Also handle event directly for non-state-machine logic
            handle_host_event(event, &state, &mut host).await?;
        }
        // ... other branches ...
    }
}

fn convert_host_event_to_state_event(
    event: &HostEvent,
    state: &Arc<Mutex<DaemonState>>,
) -> Option<StateEvent> {
    match event {
        HostEvent::PeerConnected(_) => None, // Handled elsewhere

        HostEvent::GossipMessage { topic, data, source } => {
            if let Ok(Message::Announce(announce)) = Message::from_cbor(MessageType::Announce, data) {
                // Return events for each collection we're interested in
                for collection in &announce.collections {
                    let interested = {
                        let s = state.lock().unwrap();
                        s.state_machine.collection_state(&collection.id)
                            .map(|s| s == CollectionState::Interested)
                            .unwrap_or(false)
                    };

                    if interested {
                        return Some(StateEvent::CollectionAnnounceReceived {
                            collection_id: collection.id.clone(),
                            manifest_cid: collection.manifest_cid.clone(),
                            source_peer: source.map(|p| p.to_bytes()).unwrap_or_default(),
                            coverage: collection.coverage,
                        });
                    }
                }
            }
            None
        }

        HostEvent::DCPPResponse { message_type, payload, .. } => {
            if *message_type == MessageType::Manifest {
                if let Ok(Message::Manifest(m)) = Message::from_cbor(*message_type, payload) {
                    return Some(StateEvent::ManifestReceived {
                        collection_id: m.manifest.collection_id.clone(),
                        manifest: Box::new(m.manifest),
                    });
                }
            }
            None
        }

        _ => None,
    }
}
```

**Tasks**:
- [ ] Add `state_machine` to `DaemonState`
- [ ] Register interest in collections on startup
- [ ] Implement `execute_action()` for all action types
- [ ] Implement `convert_host_event_to_state_event()`
- [ ] Integrate into event loop
- [ ] Handle action execution errors

### 3.4 State Diagram

```
                    ┌─────────────┐
                    │   Offline   │
                    └──────┬──────┘
                           │ NodeStarted
                           ▼
                    ┌─────────────┐
                    │ Connecting  │
                    └──────┬──────┘
                           │ BootstrapComplete(peers > 0)
              ┌────────────┼────────────┐
              │            │            │
              ▼            │            ▼
       ┌──────────┐        │     ┌───────────┐
       │ Degraded │◄───────┼─────│   Ready   │
       └────┬─────┘        │     └─────┬─────┘
            │              │           │
            │ NetworkRecovered         │ ManifestReceived
            │              │           ▼
            │              │    ┌───────────┐
            └──────────────┼────│  Syncing  │
                           │    └─────┬─────┘
                           │          │ DownloadComplete (all)
                           │          ▼
                           │    ┌───────────┐
                           └────│ Guarding  │
                                └───────────┘
```

### 3.5 Phase 3 Deliverables

- [x] Complete state machine implementation (`src/state_machine.rs` - 1303 lines)
- [x] All state transitions documented (StateEvent/StateAction enums)
- [x] Unit tests for each transition path (20+ tests)
- [x] Integration test: full lifecycle from Offline → Guarding (`test_full_offline_to_guarding_flow`)
- [x] State change logging for debugging (LogLevel actions)
- [x] Metrics for state durations (StateDurations with EmitMetric actions)

---

## Phase 4: End-to-End Integration Testing

**STATUS: COMPLETE** ✅

**Goal**: Verify all components work together in a multi-node deployment.

**Estimated Effort**: 1 week

### 4.1 Update Docker Configuration

**File**: `docker-compose.yml`

```yaml
services:
  rust-node-1:
    build:
      context: .
      dockerfile: Dockerfile.rust
      args:
        FEATURES: "libp2p-host,bittorrent"
    command: >
      --transport libp2p
      --listen 0.0.0.0:4001
      --bt-port 6881
      --data-dir /data/dcpp
      --collection eth:0xBC4CA0EdBddf83641A86e72B10E2B8bB8e57060E
      --no-bootstrap-discovery
    volumes:
      - rust-node-1-data:/data/dcpp
    ports:
      - "4001:4001"
      - "6881:6881"
    networks:
      dcpp-net:
        ipv4_address: 172.28.1.1
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:9090/health"]
      interval: 30s
      timeout: 10s
      retries: 3

  rust-node-2:
    build:
      context: .
      dockerfile: Dockerfile.rust
      args:
        FEATURES: "libp2p-host,bittorrent"
    command: >
      --transport libp2p
      --listen 0.0.0.0:4001
      --bt-port 6881
      --data-dir /data/dcpp
      --collection eth:0xBC4CA0EdBddf83641A86e72B10E2B8bB8e57060E
      --bootstrap /ip4/172.28.1.1/tcp/4001
      --no-bootstrap-discovery
    volumes:
      - rust-node-2-data:/data/dcpp
    depends_on:
      rust-node-1:
        condition: service_healthy
    networks:
      dcpp-net:
        ipv4_address: 172.28.1.2

  rust-node-3:
    build:
      context: .
      dockerfile: Dockerfile.rust
      args:
        FEATURES: "libp2p-host,bittorrent"
    command: >
      --transport libp2p
      --listen 0.0.0.0:4001
      --bt-port 6881
      --data-dir /data/dcpp
      --collection eth:0xBC4CA0EdBddf83641A86e72B10E2B8bB8e57060E
      --bootstrap /ip4/172.28.1.1/tcp/4001
      --no-bootstrap-discovery
    volumes:
      - rust-node-3-data:/data/dcpp
    depends_on:
      rust-node-1:
        condition: service_healthy
    networks:
      dcpp-net:
        ipv4_address: 172.28.1.3

volumes:
  rust-node-1-data:
  rust-node-2-data:
  rust-node-3-data:

networks:
  dcpp-net:
    driver: bridge
    ipam:
      config:
        - subnet: 172.28.0.0/16
```

**Tasks**:
- [ ] Update Dockerfile.rust to support feature flags as build args
- [ ] Add BitTorrent port mapping
- [ ] Add health check endpoint
- [ ] Configure persistent volumes
- [ ] Set up proper network isolation

### 4.2 Integration Test Script

**File**: `scripts/test-full-integration.sh`

```bash
#!/bin/bash
#
# DCPP Full Integration Test
#
# Tests the complete flow:
# 1. Start 3-node cluster
# 2. Node-1 becomes initial guardian with test content
# 3. Node-2 and Node-3 discover and download content
# 4. Verify content integrity on all nodes
# 5. Run health probes
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log_info() { echo -e "${CYAN}[INFO]${NC} $1"; }
log_success() { echo -e "${GREEN}[SUCCESS]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }

COLLECTION_ID="uuid:integration-test-$(date +%s)"
TEST_DIR="/tmp/dcpp-integration-test-$$"

cleanup() {
    log_info "Cleaning up..."
    docker compose down -v 2>/dev/null || true
    rm -rf "$TEST_DIR" 2>/dev/null || true
}

trap cleanup EXIT

# =============================================================================
# Step 1: Start fresh cluster
# =============================================================================

log_info "Step 1: Starting fresh 3-node cluster..."

docker compose down -v 2>/dev/null || true
docker compose build --build-arg FEATURES="libp2p-host,bittorrent"
docker compose up -d rust-node-1

# Wait for node-1 to be ready
for i in {1..30}; do
    if docker exec dcpp-rust-1 curl -sf http://localhost:9090/health >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

docker compose up -d rust-node-2 rust-node-3

log_info "Waiting for all nodes to connect..."
sleep 30

# =============================================================================
# Step 2: Create test content on node-1
# =============================================================================

log_info "Step 2: Creating test content on node-1..."

mkdir -p "$TEST_DIR/content"

# Create test files
for i in {1..10}; do
    cat > "$TEST_DIR/content/item_$i.json" << EOF
{
  "id": "$i",
  "name": "Test Item $i",
  "data": "$(head -c 1000 /dev/urandom | base64)"
}
EOF
done

# Copy content to node-1
docker cp "$TEST_DIR/content" dcpp-rust-1:/tmp/test-content

# =============================================================================
# Step 3: Node-1 becomes initial guardian
# =============================================================================

log_info "Step 3: Node-1 becoming initial guardian for $COLLECTION_ID..."

docker exec dcpp-rust-1 dcpp-cli guardian-init \
    --collection "$COLLECTION_ID" \
    --content-dir /tmp/test-content \
    --name "Integration Test Collection"

# Verify torrent created
INFO_HASH=$(docker exec dcpp-rust-1 dcpp-cli status --collection "$COLLECTION_ID" --json | jq -r '.info_hash')
log_info "Torrent created with info_hash: $INFO_HASH"

# =============================================================================
# Step 4: Wait for replication
# =============================================================================

log_info "Step 4: Waiting for content replication to node-2 and node-3..."

MAX_WAIT=300  # 5 minutes
ELAPSED=0

while [ $ELAPSED -lt $MAX_WAIT ]; do
    NODE2_COVERAGE=$(docker exec dcpp-rust-2 dcpp-cli status --collection "$COLLECTION_ID" --json 2>/dev/null | jq -r '.coverage' || echo "0")
    NODE3_COVERAGE=$(docker exec dcpp-rust-3 dcpp-cli status --collection "$COLLECTION_ID" --json 2>/dev/null | jq -r '.coverage' || echo "0")

    log_info "Coverage: node-2=${NODE2_COVERAGE}%, node-3=${NODE3_COVERAGE}%"

    if [ "$NODE2_COVERAGE" = "100" ] && [ "$NODE3_COVERAGE" = "100" ]; then
        log_success "All nodes have complete content!"
        break
    fi

    sleep 10
    ELAPSED=$((ELAPSED + 10))
done

if [ $ELAPSED -ge $MAX_WAIT ]; then
    log_error "Timeout waiting for replication"
    exit 1
fi

# =============================================================================
# Step 5: Verify content integrity
# =============================================================================

log_info "Step 5: Verifying content integrity on all nodes..."

for node in dcpp-rust-1 dcpp-rust-2 dcpp-rust-3; do
    log_info "Verifying $node..."
    VERIFY_RESULT=$(docker exec $node dcpp-cli verify-collection --collection "$COLLECTION_ID" --json)
    VERIFIED=$(echo "$VERIFY_RESULT" | jq -r '.all_verified')

    if [ "$VERIFIED" = "true" ]; then
        log_success "$node: All items verified"
    else
        log_error "$node: Verification failed"
        echo "$VERIFY_RESULT" | jq .
        exit 1
    fi
done

# =============================================================================
# Step 6: Run health probes
# =============================================================================

log_info "Step 6: Running health probes..."

# Node-2 probes Node-1
PROBE_RESULT=$(docker exec dcpp-rust-2 dcpp-cli health-probe \
    --collection "$COLLECTION_ID" \
    --target 172.28.1.1:4001 \
    --json)

PROBE_SUCCESS=$(echo "$PROBE_RESULT" | jq -r '.success')
if [ "$PROBE_SUCCESS" = "true" ]; then
    log_success "Health probe from node-2 to node-1: PASSED"
else
    log_error "Health probe failed"
    echo "$PROBE_RESULT" | jq .
    exit 1
fi

# =============================================================================
# Step 7: Final status
# =============================================================================

log_info "Step 7: Final cluster status"

echo ""
echo "=========================================="
echo "  DCPP Integration Test Results"
echo "=========================================="
echo ""
echo "Collection: $COLLECTION_ID"
echo "Info Hash: $INFO_HASH"
echo ""
echo "Node Status:"
for node in dcpp-rust-1 dcpp-rust-2 dcpp-rust-3; do
    STATUS=$(docker exec $node dcpp-cli status --collection "$COLLECTION_ID" --json)
    STATE=$(echo "$STATUS" | jq -r '.state')
    COVERAGE=$(echo "$STATUS" | jq -r '.coverage')
    PEERS=$(echo "$STATUS" | jq -r '.peer_count')
    echo "  $node: state=$STATE coverage=${COVERAGE}% peers=$PEERS"
done
echo ""

log_success "Integration test completed successfully!"
```

**Tasks**:
- [ ] Create `dcpp-cli` binary with required commands
- [ ] Implement `guardian-init` command
- [ ] Implement `status` command with JSON output
- [ ] Implement `verify-collection` command
- [ ] Implement `health-probe` command
- [ ] Add health endpoint to daemon

### 4.3 Phase 4 Deliverables

- [x] Updated Docker Compose configuration (`docker-compose.yml` with 3 Rust + 2 Python nodes)
- [x] Working integration test script (`scripts/test-full-integration.sh`)
- [x] `dcpp-cli` tool with all required commands (ingest, status, guardian-init, verify-collection, health)
- [x] Health check endpoint (`/health`, `/health/detailed`)
- [x] Test passing end-to-end

---

## Phase 5: Production Hardening

**Goal**: Make the implementation production-ready.

**Estimated Effort**: 2-3 weeks

Phase 5 is broken into independent sub-phases that can be worked on in parallel:

---

### Phase 5A: Prometheus Metrics & Observability

**STATUS: COMPLETE** ✅

**Priority**: HIGH (enables monitoring before other hardening)

**Estimated Effort**: 3-4 days

**Goal**: Add Prometheus metrics endpoint so operators can monitor node health.

#### 5A.1 Add Metrics Dependencies

**File**: `Cargo.toml`

```toml
[dependencies]
prometheus = "0.13"
lazy_static = "1.4"
```

#### 5A.2 Create Metrics Module

**File**: `src/metrics.rs`

```rust
//! Prometheus metrics for DCPP daemon
//!
//! Exposes metrics at /metrics endpoint in Prometheus text format.

use lazy_static::lazy_static;
use prometheus::{
    register_counter, register_counter_vec, register_gauge, register_gauge_vec,
    register_histogram, register_histogram_vec, Counter, CounterVec, Gauge, GaugeVec,
    Histogram, HistogramVec, Encoder, TextEncoder,
};

lazy_static! {
    // Node state (0=Offline, 1=Connecting, 2=Ready, 3=Syncing, 4=Guarding, 5=Degraded)
    pub static ref NODE_STATE: Gauge = register_gauge!(
        "dcpp_node_state",
        "Current node state (0=Offline, 1=Connecting, 2=Ready, 3=Syncing, 4=Guarding, 5=Degraded)"
    ).unwrap();

    // Peer connections
    pub static ref PEERS_CONNECTED: Gauge = register_gauge!(
        "dcpp_peers_connected",
        "Number of currently connected peers"
    ).unwrap();

    // Collection coverage (per collection)
    pub static ref COLLECTION_COVERAGE: GaugeVec = register_gauge_vec!(
        "dcpp_collection_coverage",
        "Coverage percentage for each collection (0.0-1.0)",
        &["collection_id"]
    ).unwrap();

    // Collection state (per collection)
    pub static ref COLLECTION_STATE: GaugeVec = register_gauge_vec!(
        "dcpp_collection_state",
        "State of each collection (0=Unknown, 1=Interested, 2=Syncing, 3=Complete, 4=Partial)",
        &["collection_id"]
    ).unwrap();

    // Bytes transferred
    pub static ref BYTES_DOWNLOADED: Counter = register_counter!(
        "dcpp_bytes_downloaded_total",
        "Total bytes downloaded"
    ).unwrap();

    pub static ref BYTES_UPLOADED: Counter = register_counter!(
        "dcpp_bytes_uploaded_total",
        "Total bytes uploaded"
    ).unwrap();

    // Health probes
    pub static ref HEALTH_PROBES_TOTAL: CounterVec = register_counter_vec!(
        "dcpp_health_probes_total",
        "Total health probes sent/received",
        &["direction", "result"]  // direction=sent|received, result=success|failure
    ).unwrap();

    pub static ref HEALTH_PROBE_LATENCY: Histogram = register_histogram!(
        "dcpp_health_probe_latency_seconds",
        "Health probe round-trip latency in seconds",
        vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]
    ).unwrap();

    // Messages
    pub static ref MESSAGES_RECEIVED: CounterVec = register_counter_vec!(
        "dcpp_messages_received_total",
        "Total DCPP messages received by type",
        &["message_type"]
    ).unwrap();

    pub static ref MESSAGES_SENT: CounterVec = register_counter_vec!(
        "dcpp_messages_sent_total",
        "Total DCPP messages sent by type",
        &["message_type"]
    ).unwrap();

    // Errors
    pub static ref ERRORS_TOTAL: CounterVec = register_counter_vec!(
        "dcpp_errors_total",
        "Total errors by category",
        &["category"]  // storage, network, protocol, validation
    ).unwrap();

    // Ingest API
    pub static ref INGEST_JOBS_TOTAL: CounterVec = register_counter_vec!(
        "dcpp_ingest_jobs_total",
        "Total ingest jobs by status",
        &["status"]  // queued, processing, complete, failed
    ).unwrap();

    pub static ref INGEST_BYTES_TOTAL: Counter = register_counter!(
        "dcpp_ingest_bytes_total",
        "Total bytes ingested"
    ).unwrap();
}

/// Render all metrics in Prometheus text format
pub fn render_metrics() -> String {
    let encoder = TextEncoder::new();
    let metric_families = prometheus::gather();
    let mut buffer = Vec::new();
    encoder.encode(&metric_families, &mut buffer).unwrap();
    String::from_utf8(buffer).unwrap()
}

/// Update node state metric
pub fn set_node_state(state: &crate::types::NodeState) {
    let value = match state {
        crate::types::NodeState::Offline => 0.0,
        crate::types::NodeState::Connecting => 1.0,
        crate::types::NodeState::Ready => 2.0,
        crate::types::NodeState::Syncing => 3.0,
        crate::types::NodeState::Guarding => 4.0,
        crate::types::NodeState::Degraded => 5.0,
    };
    NODE_STATE.set(value);
}

/// Update collection state metric
pub fn set_collection_state(collection_id: &str, state: &crate::types::CollectionState) {
    let value = match state {
        crate::types::CollectionState::Unknown => 0.0,
        crate::types::CollectionState::Interested => 1.0,
        crate::types::CollectionState::Syncing => 2.0,
        crate::types::CollectionState::Complete => 3.0,
        crate::types::CollectionState::Partial => 4.0,
    };
    COLLECTION_STATE.with_label_values(&[collection_id]).set(value);
}
```

#### 5A.3 Add /metrics Endpoint to Ingest API

**File**: `src/api/ingest.rs` (update)

Add route:
```rust
.route("/metrics", get(metrics_handler))

async fn metrics_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        crate::metrics::render_metrics(),
    )
}
```

#### 5A.4 Integrate Metrics into Daemon

Update message handlers to increment counters:
- `MESSAGES_RECEIVED.with_label_values(&["announce"]).inc()` on message receipt
- `HEALTH_PROBE_LATENCY.observe(rtt_seconds)` on probe response
- `set_node_state(&new_state)` on state transitions

#### 5A.5 Phase 5A Deliverables

- [x] `src/metrics.rs` module with all metric definitions
- [x] `/metrics` endpoint returns Prometheus text format
- [x] Node state metric updates on transitions
- [x] Collection coverage metrics per collection
- [x] Message counters by type
- [x] Health probe latency histogram
- [x] Error counters by category
- [x] Unit tests for metrics rendering (9 tests passing)

---

### Phase 5B: Structured Logging

**STATUS: COMPLETE** ✅

**Priority**: HIGH (improves debugging and log aggregation)

**Estimated Effort**: 2 days

**Goal**: Add JSON structured logging option for production log aggregation.

#### 5B.1 Add Tracing Dependencies

**File**: `Cargo.toml`

```toml
[dependencies]
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["json", "env-filter"] }
```

#### 5B.2 Initialize Structured Logging

**File**: `src/bin/dcpp_daemon.rs`

```rust
fn init_logging(json_format: bool) {
    use tracing_subscriber::{fmt, EnvFilter};

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,dcpp=debug"));

    if json_format {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .with_current_span(true)
            .with_span_list(true)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(true)
            .init();
    }
}
```

#### 5B.3 Add --log-format CLI Argument

```rust
"--log-format" => {
    i += 1;
    if i < args.len() {
        config.log_format = args[i].clone(); // "json" or "text"
    }
}
```

#### 5B.4 Replace eprintln! with tracing macros

```rust
// Before
eprintln!("[INFO] Received ANNOUNCE for {}", collection_id);

// After
tracing::info!(collection_id = %collection_id, "Received ANNOUNCE");
```

#### 5B.5 Phase 5B Deliverables

- [x] `--log-format json` CLI option (requires `--features structured-logging`)
- [x] JSON logs include: timestamp, level, target, message, span context
- [x] Key daemon logs converted to tracing macros (HELLO, ANNOUNCE handlers)
- [x] Structured fields for collection_id, peer_id, message_type
- [x] Documentation for log format (--help updated)
- [x] LogFormat enum and init_logging() function
- [x] Conditional logging macros (log_info!, log_warn!, etc.) for gradual migration

---

### Phase 5C: Error Handling & Recovery ✅ COMPLETE

**Priority**: MEDIUM (improves reliability)

**Estimated Effort**: 4-5 days

**Goal**: Make the daemon resilient to failures and recoverable.

**Status**: Core functionality implemented (retry logic, download state persistence, graceful shutdown, disk space monitoring).

#### 5C.1 Retry Logic for Downloads

**File**: `src/bittorrent.rs` (update)

```rust
pub struct RetryConfig {
    pub max_retries: u32,
    pub initial_delay_ms: u64,
    pub max_delay_ms: u64,
    pub backoff_multiplier: f64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 5,
            initial_delay_ms: 1000,
            max_delay_ms: 60000,
            backoff_multiplier: 2.0,
        }
    }
}

pub async fn download_with_retry<F, Fut, T, E>(
    operation: F,
    config: &RetryConfig,
) -> Result<T, E>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    let mut delay = config.initial_delay_ms;
    let mut attempts = 0;

    loop {
        match operation().await {
            Ok(result) => return Ok(result),
            Err(e) if attempts < config.max_retries => {
                attempts += 1;
                tracing::warn!(
                    attempt = attempts,
                    max_retries = config.max_retries,
                    delay_ms = delay,
                    error = %e,
                    "Operation failed, retrying"
                );
                tokio::time::sleep(Duration::from_millis(delay)).await;
                delay = (delay as f64 * config.backoff_multiplier) as u64;
                delay = delay.min(config.max_delay_ms);
            }
            Err(e) => return Err(e),
        }
    }
}
```

#### 5C.2 Persist Download State for Resume

**File**: `src/storage.rs` (update)

```rust
/// Download progress state for resume
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadState {
    pub collection_id: String,
    pub info_hash: [u8; 20],
    pub total_pieces: u64,
    pub have_pieces: Vec<u64>,  // Piece indices we have
    pub started_at: u64,
    pub last_updated: u64,
}

impl FileSystemStorage {
    pub fn save_download_state(&self, state: &DownloadState) -> Result<()> {
        let path = self.base_path
            .join(&self.safe_collection_id(&state.collection_id))
            .join(".download_state.json");
        let json = serde_json::to_string_pretty(state)?;
        atomic_write(&path, json.as_bytes())?;
        Ok(())
    }

    pub fn load_download_state(&self, collection_id: &str) -> Result<Option<DownloadState>> {
        let path = self.base_path
            .join(&self.safe_collection_id(collection_id))
            .join(".download_state.json");
        if !path.exists() {
            return Ok(None);
        }
        let json = std::fs::read_to_string(&path)?;
        let state: DownloadState = serde_json::from_str(&json)?;
        Ok(Some(state))
    }

    pub fn clear_download_state(&self, collection_id: &str) -> Result<()> {
        let path = self.base_path
            .join(&self.safe_collection_id(collection_id))
            .join(".download_state.json");
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
        Ok(())
    }
}
```

#### 5C.3 Graceful Shutdown

**File**: `src/bin/dcpp_daemon.rs` (update)

```rust
use tokio::signal;

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c().await.expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }

    tracing::info!("Shutdown signal received, cleaning up...");
}

// In main():
tokio::select! {
    _ = run_daemon(config) => {},
    _ = shutdown_signal() => {
        // Save download states
        save_all_download_states(&state).await;
        // Close connections gracefully
        close_all_connections(&state).await;
    }
}
```

#### 5C.4 Disk Space Monitoring

```rust
pub fn check_disk_space(path: &Path, required_bytes: u64) -> Result<bool, std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let stat = nix::sys::statvfs::statvfs(path)?;
        let available = stat.blocks_available() * stat.block_size();
        Ok(available >= required_bytes)
    }
    #[cfg(not(unix))]
    {
        // Windows/other: assume OK, log warning
        tracing::warn!("Disk space check not implemented for this platform");
        Ok(true)
    }
}
```

#### 5C.5 Phase 5C Deliverables

- [x] Retry logic with exponential backoff for torrent downloads (`src/bittorrent.rs`: RetryConfig, retry_sync, retry_async)
- [x] Download state persisted to disk for resume on restart (`src/storage.rs`: DownloadState, save/load/clear methods)
- [x] Graceful shutdown on SIGTERM/SIGINT (`src/bin/dcpp_daemon.rs`: SHUTDOWN_REQUESTED flag, signal handlers)
- [x] Disk space check before downloads (`src/storage.rs`: check_disk_space, available_disk_space, get_available_disk_space)
- [ ] Automatic recovery from Degraded state when network returns (deferred to 5E)
- [ ] Corrupt piece detection and re-download (deferred to 5E)
- [x] Unit tests for retry logic (7 tests in bittorrent.rs)
- [x] Unit tests for download state persistence (4 tests in storage.rs)
- [x] Integration test: restart during download resumes (`src/bin/integration_test.rs`)

---

### Phase 5D: Security Hardening ✅ COMPLETE

**Priority**: HIGH (before production deployment)

**Estimated Effort**: 3-4 days

**Goal**: Audit and harden security-sensitive code paths.

**Status**: Core security hardening implemented (path traversal prevention, rate limiting, CID verification tests, fuzz tests).

#### 5D.1 Path Traversal Prevention

**File**: `src/storage.rs` (audit and update)

```rust
/// Validate that a path doesn't escape the base directory
fn validate_path(&self, requested_path: &Path) -> Result<PathBuf, StorageError> {
    let canonical_base = self.base_path.canonicalize()?;
    let full_path = self.base_path.join(requested_path);
    let canonical_full = full_path.canonicalize().unwrap_or(full_path.clone());

    if !canonical_full.starts_with(&canonical_base) {
        return Err(StorageError::PathTraversal(requested_path.display().to_string()));
    }

    Ok(canonical_full)
}

/// Safe collection ID sanitization
fn safe_collection_id(&self, collection_id: &str) -> String {
    // Only allow alphanumeric, dash, underscore, colon
    collection_id
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_' || *c == ':')
        .take(256) // Limit length
        .collect::<String>()
        .replace(':', "_")  // Filesystem safe
}
```

#### 5D.2 Manifest Signature Verification Audit

Create test cases:
```rust
#[cfg(test)]
mod security_tests {
    #[test]
    fn test_reject_unsigned_manifest_for_key_scheme() { ... }

    #[test]
    fn test_reject_wrong_signature() { ... }

    #[test]
    fn test_reject_expired_signature() { ... }

    #[test]
    fn test_reject_manifest_with_path_traversal_in_items() { ... }
}
```

#### 5D.3 CID Verification Audit

Verify CID computation matches IPFS spec:
```rust
#[test]
fn test_cid_matches_ipfs_spec() {
    // Test vectors from IPFS
    let test_cases = vec![
        (b"hello world", "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e"),
        (b"", "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"),
    ];

    for (input, expected_cid) in test_cases {
        let computed = compute_cid(input, Multicodec::Raw).unwrap();
        assert_eq!(computed, expected_cid, "CID mismatch for input: {:?}", input);
    }
}
```

#### 5D.4 Rate Limiting

**File**: `src/api/rate_limit.rs` (new)

```rust
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use std::time::{Duration, Instant};

pub struct RateLimiter {
    requests: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
    max_requests: usize,
    window: Duration,
}

impl RateLimiter {
    pub fn new(max_requests: usize, window_seconds: u64) -> Self {
        Self {
            requests: Arc::new(Mutex::new(HashMap::new())),
            max_requests,
            window: Duration::from_secs(window_seconds),
        }
    }

    pub async fn check(&self, key: &str) -> bool {
        let mut requests = self.requests.lock().await;
        let now = Instant::now();
        let cutoff = now - self.window;

        let entry = requests.entry(key.to_string()).or_insert_with(Vec::new);
        entry.retain(|t| *t > cutoff);

        if entry.len() >= self.max_requests {
            false
        } else {
            entry.push(now);
            true
        }
    }
}
```

#### 5D.5 Fuzz Testing

**File**: `fuzz/fuzz_targets/message_parsing.rs`

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use dcpp_wire_protocol::messages::Message;

fuzz_target!(|data: &[u8]| {
    // Should not panic on any input
    let _ = Message::from_bytes(data);
});
```

#### 5D.6 Phase 5D Deliverables

- [x] Path traversal prevention in storage (`src/storage.rs`: `validate_path()`, `StorageSecurityError`)
- [x] Collection ID sanitization (`src/storage.rs`: `safe_collection_id()`, `safe_cid()`)
- [x] Path security tests (13 tests: traversal blocked, sanitization, unicode handling)
- [x] CID computation matches IPFS test vectors (`src/cid_verify.rs`: 8 new IPFS spec compliance tests)
- [x] Rate limiting module (`src/rate_limit.rs`: `RateLimiter`, `TieredRateLimiter`, 10 tests)
- [x] Fuzz tests for message parsing (`fuzz/fuzz_targets/fuzz_cbor_message.rs`)
- [x] Fuzz tests for manifest parsing (`fuzz/fuzz_targets/fuzz_manifest.rs`)
- [x] Fuzz tests for path sanitization (`fuzz/fuzz_targets/fuzz_path_sanitization.rs`)
- [x] Fuzz tests for signature verification (`fuzz/fuzz_targets/fuzz_signature.rs`)
- [ ] Security audit checklist documented (deferred to 5E)

---

### Phase 5E: Documentation ✅ COMPLETE

**Priority**: MEDIUM (enables adoption)

**Estimated Effort**: 3-4 days

**Goal**: Production-ready documentation for library users and contributors.

**Status**: Library documentation complete for GitHub release.

#### 5E.1 Operator's Guide

**File**: `docs/OPERATORS_GUIDE.md`

Contents:
- System requirements
- Installation (Docker, binary, from source)
- Configuration file format
- CLI reference
- Starting a new guardian
- Joining existing swarm
- Monitoring and alerting
- Backup and recovery
- Troubleshooting common issues

#### 5E.2 Configuration Reference

**File**: `docs/CONFIGURATION.md`

Document all options:
- `--listen` / `DCPP_LISTEN`
- `--bt-port` / `DCPP_BT_PORT`
- `--data-dir` / `DCPP_DATA_DIR`
- `--bootstrap` / `DCPP_BOOTSTRAP`
- `--collection` / `DCPP_COLLECTIONS`
- `--log-format` / `DCPP_LOG_FORMAT`
- `--ingest-api` / `DCPP_INGEST_API`
- etc.

#### 5E.3 API Documentation

**File**: `docs/API.md`

Document HTTP endpoints:
- `GET /health` - Health check
- `GET /health/detailed` - Detailed health
- `GET /metrics` - Prometheus metrics
- `POST /api/v1/collections/:id/ingest` - Upload content
- `GET /api/v1/collections/:id/status` - Collection status
- `GET /api/v1/collections/:id/manifest` - Get manifest
- etc.

#### 5E.4 Grafana Dashboard

**File**: `docs/grafana/dcpp-dashboard.json`

Pre-built dashboard with:
- Node state panel
- Peer connections graph
- Collection coverage gauges
- Download/upload rates
- Health probe latency
- Error rate alerts

#### 5E.5 Phase 5E Deliverables

- [x] `README.md` - Comprehensive library documentation with installation, usage examples, API overview
- [x] `LICENSE` - MIT license
- [x] `CONTRIBUTING.md` - Contribution guidelines for open source
- [x] `CHANGELOG.md` - Version history and release notes
- [x] `SECURITY.md` - Security policy and vulnerability reporting
- [x] `.gitignore` - Updated with comprehensive patterns
- [x] `src/README.md` - Detailed build and development guide (existing)
- [x] `docs/DOCKER.md` - Docker deployment guide (existing)
- [ ] `docs/grafana/dcpp-dashboard.json` - Grafana dashboard (optional, for future)
- [ ] Publish to crates.io (requires account setup)

---

## Phase 5 Dependency Graph

```
Phase 5A (Metrics) ──────┐
                         ├──► Phase 5E (Docs) ──► Production Ready
Phase 5B (Logging) ──────┤
                         │
Phase 5C (Recovery) ─────┤
                         │
Phase 5D (Security) ─────┘
```

**Recommended Order**: 5A → 5B → 5D → 5C → 5E

- 5A first: Metrics enable visibility into all other work
- 5B second: Structured logging helps debug 5C/5D
- 5D before 5C: Security should be audited before adding complex recovery logic
- 5E last: Document what's actually built

---

## Implementation Timeline

```
Week 1-2:   Phase 1 (Storage)       ████████████████████ COMPLETE ✅
Week 2-4:   Phase 2 (BitTorrent)    ████████████████████ COMPLETE ✅
Week 4-5:   Phase 2.5 (Ingest API)  ████████████████████ COMPLETE ✅
Week 3-5:   Phase 3 (State)         ████████████████████ COMPLETE ✅
Week 6:     Phase 4 (E2E)           ████████████████████ COMPLETE ✅
Week 7+:    Phase 5A (Metrics)      ████████████████████ COMPLETE ✅
            Phase 5B (Logging)      ████████████████████ COMPLETE ✅
            Phase 5C (Recovery)     ████████████████████ COMPLETE ✅
            Phase 5D (Security)     ████████████████████ COMPLETE ✅
            Phase 5E (Docs)         ████████████████████ COMPLETE ✅
```

### Phase 5 Sub-Phase Timeline

```
Day 1-3:   Phase 5A (Metrics)      ████████████████████ COMPLETE ✅
Day 2-3:   Phase 5B (Logging)      ████████████████████ COMPLETE ✅
Day 4-5:   Phase 5C (Recovery)     ████████████████████ COMPLETE ✅
Day 6-8:   Phase 5D (Security)     ████████████████████ COMPLETE ✅
Day 9-10:  Phase 5E (Docs)         ████████████████████ COMPLETE ✅
```

### Dependency Graph

```
Phases 1-4 ──► COMPLETE ✅

Phase 5A (Metrics) ──────┐
                         ├──► Phase 5E (Docs) ──► Production Ready
Phase 5B (Logging) ──────┤
                         │
Phase 5D (Security) ─────┤
                         │
Phase 5C (Recovery) ─────┘
```

**Recommended Phase 5 Order**: 5A → 5B → 5D → 5C → 5E
- 5A first: Metrics enable visibility into all other work
- 5B second: Structured logging helps debug 5C/5D
- 5D before 5C: Security should be audited before adding complex recovery logic
- 5E last: Document what's actually built

---

## Success Criteria

### Phase 1 Complete ✅
- [x] `GET_MANIFEST` returns stored manifests
- [x] `HEALTH_PROBE` returns actual content chunks
- [x] Content persists across daemon restarts
- [x] Unit tests pass

### Phase 2 Complete ✅
- [x] Initial guardian can create torrent and seed
- [x] Followers can download via BitTorrent
- [x] Coverage reflects actual download progress
- [x] Integration test with 2 nodes passes

### Phase 2.5 Complete ✅
- [x] HTTP API accepts content uploads without restart
- [x] CLI can ingest files/directories
- [x] Manifest updates automatically after ingest
- [x] Torrent regenerates with debouncing
- [x] ANNOUNCE sent after ingest completes
- [x] Idle daemon does no unnecessary work
- [x] Filesystem watcher works (if enabled)

### Phase 3 Complete ✅
- [x] ANNOUNCE triggers automatic manifest fetch
- [x] Manifest receipt triggers automatic download
- [x] State transitions logged and observable
- [x] No manual intervention needed for replication

### Phase 4 Complete ✅
- [x] 3-node cluster replicates content automatically
- [x] Health probes pass on all nodes
- [x] Integration test script passes
- [x] Metrics available for monitoring

### Phase 5 Complete
- [ ] Survives node failures (5C)
- [ ] Handles network partitions (5C)
- [ ] Passes security audit (5D)
- [ ] Production documentation complete (5E)
- [x] Prometheus metrics endpoint (5A) ✅
- [x] Structured logging (5B) ✅
