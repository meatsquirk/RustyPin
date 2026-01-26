# Test Plan: Cross-Network Bootstrap and Happy Path Validation

**Version:** 1.0
**Date:** 2025-01-24
**Status:** Draft
**Authors:** Auto-generated from HappyPathCOAs.md requirements

---

## 1. Overview

This test plan validates cross-network bootstrap reachability and the complete happy-path flow for the DCPP (Distributed Content Preservation Protocol) system. It ensures that nodes can discover each other, exchange content manifests, and complete BitTorrent downloads across network boundaries using **real implementations only** (no stubs or mocks).

### 1.1 Scope

- Validate bootstrap reachability across network boundaries (LAN, WAN, Docker)
- Confirm DHT provider discovery with real Kademlia implementation
- Confirm GossipSub ANNOUNCE propagation in network mode
- Ensure no stub/mock modes are used during acceptance runs
- Verify behavior in local Docker and WAN-style setups
- Validate Rust <-> Python interoperability with real backends

### 1.2 Out of Scope

- Performance/load testing (covered in `load_tests.py`)
- Security testing (covered in `security_audit.py`)
- Fault injection testing
- Relay/hole-punching (deferred until libp2p-relay integration)

---

## 2. Prerequisites

### 2.1 Infrastructure Requirements

| Component | Requirement | Verification |
|-----------|-------------|--------------|
| Docker | Docker Engine 20.10+ | `docker --version` |
| Docker Compose | v2.0+ | `docker compose version` |
| Network | Docker bridge network `172.28.0.0/16` | `docker network ls` |
| Content | Test content seeded | `docker compose --profile setup up content-seeder` |

### 2.2 Node Configuration Requirements

| Requirement | Rust Node | Python Node | Verification |
|-------------|-----------|-------------|--------------|
| DHT Mode | Real Kademlia (libp2p 0.54) | Real py-libp2p KadDHT | Logs show "DHT mode: network" |
| GossipSub Mode | Real network mode | Real network mode (`DCPP_GOSSIPSUB_MODE=network`) | Logs show topic subscriptions |
| BitTorrent Backend | Real librqbit | Real torf (BEP 52) | No "Mock backend" in logs |
| Bootstrap multiaddrs | `/ip4/.../tcp/4001/p2p/<peer_id>` | `/ip4/.../tcp/4001/p2p/<peer_id>` | Multiaddr includes peer ID |
| Protocol ID | `/dcpp/1.0.0` | `/dcpp/1.0.0` | HELLO message exchange |

### 2.3 Environment Variables

```bash
# Required for Python nodes
DCPP_STUB_MODE=0
DCPP_GOSSIPSUB_MODE=network
DCPP_BT_ALLOW_LOCAL=0  # Require real torf

# Required for testing (shorter intervals)
DCPP_DHT_REANNOUNCE_INTERVAL=10  # 10 seconds for test, 3600 prod

# For WAN testing
DCPP_EXTERNAL_ADDR=/ip4/<public_ip>/tcp/4001
```

---

## 3. Configuration Matrix

### 3.1 Test Environments

| Environment | Description | Network Topology | External Addrs |
|-------------|-------------|------------------|----------------|
| **Local Docker** | Docker Compose cluster on single host | `172.28.0.0/16` bridge | Container IPs |
| **WAN Static** | Public IP with port forward | Internet routable | `--external-addr-source static` |
| **WAN HTTP** | Auto-detect public IP | Internet routable | `--external-addr-source http` |
| **WAN Env** | External addr from environment | Internet routable | `--external-addr-source env` |

### 3.2 Node Configurations

| Config ID | Transport | DHT | GossipSub | BitTorrent | External Addr |
|-----------|-----------|-----|-----------|------------|---------------|
| RUST-BOOTSTRAP | libp2p | Real | Network | Real (librqbit) | None (is bootstrap) |
| RUST-CLIENT | libp2p | Real | Network | Real (librqbit) | Configured |
| PYTHON-CLIENT | libp2p | Real | Network | Real (torf) | Configured |

---

## 4. Test Cases

### 4.1 TC-001: Config Parsing and Advertise Address Selection

**Priority:** P1 (Critical)
**Preconditions:** Node binary built with `--features full`

**Steps:**
1. Configure Rust node with:
   ```bash
   --external-addr-source static \
   --external-addr /ip4/203.0.113.10/tcp/4001
   ```
2. Start node
3. Capture startup logs

**Expected Results:**
- Logs contain: `External address (static): /ip4/203.0.113.10/tcp/4001/p2p/<peer_id>`
- Logs contain: `advertise_addrs` with configured address
- Node does NOT advertise internal container IP (e.g., `172.28.x.x`)

**Verification Commands:**
```bash
docker logs dcpp-rust-1 2>&1 | grep -E "External address|advertise"
```

---

### 4.2 TC-002: Bootstrap Dial Uses Public Multiaddr

**Priority:** P1 (Critical)
**Preconditions:** Bootstrap node running with external address configured

**Steps:**
1. Start bootstrap node (rust-node-1) with external address:
   ```bash
   --external-addr-source static \
   --external-addr /ip4/203.0.113.10/tcp/4001
   ```
2. Configure client node (rust-node-2) with bootstrap multiaddr pointing to external address:
   ```bash
   --bootstrap /ip4/203.0.113.10/tcp/4001/p2p/<bootstrap_peer_id>
   ```
3. Start client node from a different network (or simulated via Docker network isolation)
4. Observe connection logs

**Expected Results:**
- Client logs: `Dialing bootstrap peer: /ip4/203.0.113.10/tcp/4001/p2p/<peer_id>`
- Client logs: `Bootstrap peer connected` or similar success message
- Client transitions to `Ready` or `Syncing` state (not stuck in `Connecting` or `Degraded`)

**Verification Commands:**
```bash
docker logs dcpp-rust-2 2>&1 | grep -E "Dialing|Bootstrap|state|Ready|Syncing"
```

---

### 4.3 TC-003: DHT Provider Record Includes Advertised Address

**Priority:** P1 (Critical)
**Preconditions:** Bootstrap node providing on DHT

**Steps:**
1. Start guardian node with `--advertise-addr /ip4/203.0.113.10/tcp/4001`
2. Wait for DHT provider announcement (check logs for "Providing on DHT")
3. From second node, query DHT for providers of the collection
4. Parse returned provider record

**Expected Results:**
- Provider record contains external multiaddr `/ip4/203.0.113.10/tcp/4001/p2p/<peer_id>`
- Provider record does NOT contain internal IP `172.28.x.x`
- DHT key matches `sha256("dcpp/1.0:" + collection_id)` (per RFC Section 9.1)

**Verification Commands:**
```bash
# Check DHT providing logs
docker logs dcpp-rust-1 2>&1 | grep -E "Providing on DHT|external addr"

# Query from second node (requires dcpp_client or API)
docker exec dcpp-rust-2 dcpp_client dht-query eth:0xBC4CA0EdBddf83641A86e72B10E2B8bB8e57060E
```

---

### 4.4 TC-004: GossipSub ANNOUNCE Cross-Network

**Priority:** P1 (Critical)
**Preconditions:** Two nodes connected, both subscribed to collection topic

**Steps:**
1. Start guardian node (rust-node-1) with collection BAYC
2. Start remote node (python-node-1) subscribed to same collection
3. Wait for GossipSub mesh to form
4. Guardian publishes ANNOUNCE message
5. Capture logs from remote node

**Expected Results:**
- Guardian logs: `Publishing ANNOUNCE for eth:0xBC4CA0...`
- Remote node logs: `Received ANNOUNCE from <peer_id> for eth:0xBC4CA0...`
- Remote node logs: `ANNOUNCE triggers manifest fetch` or `Fetching manifest for collection`

**Verification Commands:**
```bash
# Guardian logs
docker logs dcpp-rust-1 2>&1 | grep -E "Publishing ANNOUNCE|GossipSub"

# Remote node logs
docker logs dcpp-python-1 2>&1 | grep -E "Received ANNOUNCE|manifest fetch"
```

---

### 4.5 TC-005: Manifest Exchange

**Priority:** P1 (Critical)
**Preconditions:** Remote node received ANNOUNCE

**Steps:**
1. Remote node receives ANNOUNCE from guardian
2. Remote node sends GET_MANIFEST request to guardian
3. Guardian responds with MANIFEST message
4. Remote node validates and stores manifest

**Expected Results:**
- Guardian logs: `Received GET_MANIFEST for eth:0xBC4CA0...`
- Guardian logs: `Sending MANIFEST response`
- Remote node logs: `Received MANIFEST from <peer_id>`
- Remote node logs: `Manifest validated, items: N`
- Remote node collection state transitions to `Syncing` or `DOWNLOADING`

**Verification Commands:**
```bash
docker logs dcpp-rust-1 2>&1 | grep -E "GET_MANIFEST|MANIFEST"
docker logs dcpp-python-1 2>&1 | grep -E "Manifest|Syncing|DOWNLOADING"
```

---

### 4.6 TC-006: BitTorrent Download Completion

**Priority:** P1 (Critical)
**Preconditions:** Remote node has valid manifest

**Steps:**
1. Remote node extracts torrent info from manifest
2. Remote node starts BitTorrent download
3. Download progresses (pieces downloaded)
4. Download completes

**Expected Results:**
- Logs: `Starting torrent download for <info_hash>`
- Logs: `Download progress: X%` (incrementing)
- Logs: `Download complete for eth:0xBC4CA0...`
- Collection state: `Complete`
- Node state: `Guarding` (if all collections complete)

**Verification Commands:**
```bash
docker logs dcpp-python-1 2>&1 | grep -E "torrent|Download|Complete|Guarding"
```

---

### 4.7 TC-007: Health Probe

**Priority:** P2 (High)
**Preconditions:** Both nodes have collection content

**Steps:**
1. Remote node sends HEALTH_PROBE to guardian with:
   - Collection ID
   - Random CID from manifest
   - Random offset (0 to file_size - 256)
   - Length: 256 bytes
2. Guardian reads bytes from storage
3. Guardian responds with HEALTH_RESPONSE
4. Remote node validates response

**Expected Results:**
- Guardian logs: `Received HEALTH_PROBE from <peer_id>`
- Guardian logs: `Sending HEALTH_RESPONSE`
- Remote node logs: `Health probe SUCCESS for <peer_id>`
- Remote node records successful probe in peer metrics

**Verification Commands:**
```bash
docker logs dcpp-rust-1 2>&1 | grep -E "HEALTH_PROBE|HEALTH_RESPONSE"
docker logs dcpp-python-1 2>&1 | grep -E "Health probe|SUCCESS"
```

---

### 4.8 TC-008: Re-announce Schedule and TTL

**Priority:** P2 (High)
**Preconditions:** Node providing on DHT

**Steps:**
1. Start node with `DCPP_DHT_REANNOUNCE_INTERVAL=10` (10 seconds for test)
2. Wait for initial DHT provide
3. Wait 10+ seconds
4. Verify re-announcement occurs

**Expected Results:**
- Logs at T+0: `Providing on DHT for: eth:0xBC4CA0...`
- Logs at T+10s: `Re-announcing DHT provider for: eth:0xBC4CA0...`
- TTL in provider record: 24 hours (86400 seconds) per RFC Section 9.1

**Verification Commands:**
```bash
# Watch logs for re-announce (run for 20+ seconds)
docker logs -f dcpp-rust-1 2>&1 | grep -E "Providing|Re-announc|DHT"
```

---

### 4.9 TC-009: Interop Rust <-> Python

**Priority:** P1 (Critical)
**Preconditions:** Both implementations compiled with real backends

**Steps:**
1. Start Rust bootstrap node (rust-node-1) with external address configured
2. Start Python client node (python-node-1) with bootstrap pointing to Rust node
3. Verify full happy path:
   - Bootstrap connection succeeds
   - DHT discovery works
   - GossipSub ANNOUNCE received
   - Manifest fetched
   - BitTorrent download completes

**Expected Results:**
- Python node logs: `Connected to bootstrap peer` (Rust node)
- Python node logs: `DHT: Found provider <rust_peer_id>`
- Python node logs: `Received ANNOUNCE from <rust_peer_id>`
- Python node logs: `Received MANIFEST from <rust_peer_id>`
- Python node logs: `Download complete`
- Python node state: `Guarding`

**Verification Commands:**
```bash
# Full interop check
docker logs dcpp-python-1 2>&1 | grep -E "Connected|DHT|ANNOUNCE|MANIFEST|Download|Guarding"
```

---

### 4.10 TC-010: No Stub Warnings

**Priority:** P0 (Blocker)
**Preconditions:** All nodes running

**Steps:**
1. Collect logs from all nodes
2. Search for stub/mock indicators

**Expected Results:**
- **MUST NOT contain:** `LOCAL CACHE mode`
- **MUST NOT contain:** `Mock backend`
- **MUST NOT contain:** `GossipSub Mode: LOCAL`
- **MUST NOT contain:** `py-libp2p Kademlia not wired`
- **MUST NOT contain:** `Using stub DHT`
- **MUST NOT contain:** `Using stub BitTorrent`
- **MUST NOT contain:** `DCPP_STUB_MODE=1`

**Verification Commands:**
```bash
# Check all containers
for container in dcpp-rust-1 dcpp-rust-2 dcpp-rust-3 dcpp-python-1 dcpp-python-2; do
  echo "=== $container ==="
  docker logs $container 2>&1 | grep -iE "LOCAL CACHE|Mock backend|GossipSub Mode: LOCAL|Kademlia not wired|stub|STUB_MODE"
done
```

**Failure Action:** If any stub warning found, test run is INVALID. Fix configuration and re-run.

---

## 5. Test Execution

### 5.1 Local Docker Execution

```bash
# Step 1: Clean previous state
docker compose down -v

# Step 2: Seed test content
docker compose --profile setup up content-seeder

# Step 3: Start cluster
docker compose up -d

# Step 4: Wait for nodes to stabilize
sleep 30

# Step 5: Run test script
./scripts/test-multinode.sh --verbose

# Step 6: Run Python E2E tests
cd pythonsrc
PYTHONPATH="." python -m pytest tests/test_real_e2e.py -v

# Step 7: Collect logs
for c in dcpp-rust-1 dcpp-rust-2 dcpp-rust-3 dcpp-python-1 dcpp-python-2; do
  docker logs $c > logs/$c.log 2>&1
done
```

### 5.2 WAN Execution (Public IP)

```bash
# On public server (e.g., 203.0.113.10)
dcpp_daemon \
  --transport libp2p \
  --listen 0.0.0.0:4001 \
  --external-addr-source static \
  --external-addr /ip4/203.0.113.10/tcp/4001 \
  --collection eth:0xBC4CA0EdBddf83641A86e72B10E2B8bB8e57060E

# Get peer ID from logs
PEER_ID=$(grep "Local Peer ID" server.log | awk '{print $NF}')

# On client machine (different network)
dcpp_daemon \
  --transport libp2p \
  --listen 0.0.0.0:4001 \
  --bootstrap /ip4/203.0.113.10/tcp/4001/p2p/$PEER_ID \
  --collection eth:0xBC4CA0EdBddf83641A86e72B10E2B8bB8e57060E
```

---

## 6. Acceptance Criteria

### 6.1 Pass Criteria

| Criterion | Required | Measured By |
|-----------|----------|-------------|
| All TC-001 through TC-009 pass in Docker | Yes | Test script exit code |
| At least one WAN configuration passes | Yes | Manual verification |
| TC-009 (Interop) passes with real backends | Yes | Python E2E test suite |
| TC-010 (No Stubs) passes on all nodes | Yes | Log grep returns empty |
| Happy path matches `HappyPathCOAs.md` | Yes | Scenario comparison |

### 6.2 Fail Criteria

- Any stub/mock warning in logs
- Interop test fails with serialization errors
- DHT provider records contain internal IPs
- GossipSub messages not crossing between Rust and Python
- BitTorrent download hangs or fails

---

## 7. Traceability Matrix

| Test Case | HappyPathCOAs Scenario | RFC Section |
|-----------|------------------------|-------------|
| TC-001 | - | 9.1 (DHT), Appendix C (multiaddr) |
| TC-002 | "Client node recovers from Degraded" | 9.3 (Bootstrap) |
| TC-003 | "DHT provider discovery finds guardians" | 9.1 (DHT) |
| TC-004 | "GossipSub ANNOUNCE flows across nodes" | 7.2 (GossipSub) |
| TC-005 | "Manifest exchange succeeds" | 6.3 (MANIFEST) |
| TC-006 | "BitTorrent download completes" | 8.1 (BitTorrent) |
| TC-007 | "Health probe verifies storage" | 6.7 (HEALTH_PROBE) |
| TC-008 | "DHT re-announce occurs on schedule" | 9.1 (TTL) |
| TC-009 | "Interop happy path Rust to Python" | All |
| TC-010 | "No stub warnings present in logs" | Background |

---

## 8. Appendix

### 8.1 Log Patterns to Capture

```
# State transitions
state.*Ready|state.*Syncing|state.*Guarding|state.*Degraded

# DHT operations
Providing on DHT|DHT.*provider|find_providers|get_providers

# GossipSub
Publishing ANNOUNCE|Received ANNOUNCE|GossipSub|topic

# BitTorrent
torrent|Download|Seeding|pieces|info_hash

# Health probes
HEALTH_PROBE|HEALTH_RESPONSE|probe.*SUCCESS|probe.*FAIL

# Errors
ERROR|WARN|panic|Failed|timeout
```

### 8.2 Docker Compose Overrides for WAN Testing

```yaml
# docker-compose.wan.yml
services:
  rust-node-1:
    command: >
      --transport libp2p
      --listen 0.0.0.0:4001
      --external-addr-source static
      --external-addr /ip4/${PUBLIC_IP}/tcp/4001
      --collection eth:0xBC4CA0EdBddf83641A86e72B10E2B8bB8e57060E
    ports:
      - "4001:4001"
```

### 8.3 Troubleshooting

| Symptom | Likely Cause | Resolution |
|---------|--------------|------------|
| "Kademlia not wired" in Python logs | py-libp2p DHT not initialized | Set `DCPP_STUB_MODE=0` |
| "GossipSub Mode: LOCAL" | GossipSub in stub mode | Set `DCPP_GOSSIPSUB_MODE=network` |
| Provider record has internal IP | External addr not configured | Add `--advertise-addr` or `--external-addr-source` |
| Interop fails on HELLO | Protocol version mismatch | Ensure both use `/dcpp/1.0.0` |
| BitTorrent hangs | torf not installed | Install with `pip install torf>=4.0.0` |

---

## 9. Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | 2025-01-24 | Auto-generated | Initial draft based on HappyPathCOAs.md |
