# DCPP Docker Multi-Node Setup

This guide explains how to run a local DCPP network using Docker for testing and development.

## Quick Start

```bash
# 1. Create test content
docker-compose --profile setup up content-seeder

# 2. Start the network (3 Rust nodes + 2 Python nodes)
docker-compose up -d

# 3. View logs
docker-compose logs -f

# 4. Run tests
./scripts/test-multinode.sh

# 5. Stop the network
docker-compose down
```

## Network Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     DCPP Test Network                            │
│                     (172.28.0.0/16)                              │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐              │
│  │ rust-node-1 │  │ rust-node-2 │  │ rust-node-3 │              │
│  │ 172.28.1.1  │  │ 172.28.1.2  │  │ 172.28.1.3  │              │
│  │ :4001→4001  │  │ :4001→4002  │  │ :4001→4003  │              │
│  │             │  │             │  │             │              │
│  │ Collections:│  │ Collections:│  │ Collections:│              │
│  │ - BAYC      │  │ - BAYC      │  │ - Punks     │              │
│  │ - Punks     │  │             │  │             │              │
│  │ (bootstrap) │  │             │  │             │              │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘              │
│         │                │                │                      │
│         └────────────────┼────────────────┘                      │
│                          │                                       │
│  ┌───────────────────────┼───────────────────────┐              │
│  │                       │                       │              │
│  │  ┌─────────────┐  ┌───┴───────┐              │              │
│  │  │python-node-1│  │python-node-2│              │              │
│  │  │ 172.28.2.1  │  │ 172.28.2.2  │              │              │
│  │  │ :4001→5001  │  │ :4001→5002  │              │              │
│  │  │             │  │             │              │              │
│  │  │ Collections:│  │ Collections:│              │              │
│  │  │ - BAYC      │  │ - Punks     │              │              │
│  │  └─────────────┘  └─────────────┘              │              │
│  │        Python Nodes (Cross-impl testing)       │              │
│  └────────────────────────────────────────────────┘              │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

## Services

| Service | IP Address | Host Ports | Description |
|---------|------------|------------|-------------|
| rust-node-1 | 172.28.1.1 | 4001, 6881, 8080 | Bootstrap node (Rust) |
| rust-node-2 | 172.28.1.2 | 4002, 6882, 8081 | Rust node |
| rust-node-3 | 172.28.1.3 | 4003, 6883, 8082 | Rust node |
| python-node-1 | 172.28.2.1 | 5001 | Python node |
| python-node-2 | 172.28.2.2 | 5002 | Python node |
| prometheus | 172.28.4.1 | 9090 | Metrics collection (profile: monitoring) |
| test-runner | 172.28.3.1 | - | Test execution (profile: test) |
| content-seeder | - | - | Creates test content (profile: setup) |

## Collections

Two test collections are pre-configured:

| Collection | Description | Nodes |
|------------|-------------|-------|
| `eth:0xBC4CA0EdBddf83641A86e72B10E2B8bB8e57060E` | Bored Ape Yacht Club | rust-1, rust-2, python-1 |
| `eth:0xb47e3cd837dDF8e4c57F05d70Ab865de6e193BBB` | CryptoPunks | rust-1, rust-3, python-2 |

## Usage

### Building Images

```bash
# Build Rust image
docker build -f Dockerfile.rust -t dcpp-rust .

# Build Python image
docker build -f Dockerfile.python -t dcpp-python .

# Build all via compose
docker-compose build
```

### Starting the Network

```bash
# Start all nodes in background
docker-compose up -d

# Start specific nodes
docker-compose up -d rust-node-1 rust-node-2

# Start with logs visible
docker-compose up

# Start with test runner
docker-compose --profile test up -d
```

### Viewing Logs

```bash
# All logs
docker-compose logs -f

# Specific node
docker-compose logs -f rust-node-1

# Python nodes only
docker-compose logs -f python-node-1 python-node-2
```

### Interacting with Nodes

```bash
# Using local client (if installed)
cargo run --bin dcpp_client -- --port 4001 hello
cargo run --bin dcpp_client -- --port 4001 get-peers eth:0xBC4CA0EdBddf83641A86e72B10E2B8bB8e57060E

# Using docker exec
docker exec dcpp-rust-1 dcpp_client --host 172.28.1.2 --port 4001 hello
docker exec dcpp-rust-1 dcpp_client --host 172.28.2.1 --port 4001 hello  # Cross-impl

# Python client
docker exec dcpp-python-1 python -m dcpp.client --port 4001 hello
```

### Running Tests

```bash
# Run all tests
./scripts/test-multinode.sh

# Run specific test
./scripts/test-multinode.sh hello
./scripts/test-multinode.sh peers
./scripts/test-multinode.sh health
./scripts/test-multinode.sh cross

# Verbose output
./scripts/test-multinode.sh --verbose
```

### Managing Content

```bash
# Create test content (run once)
docker-compose --profile setup up content-seeder

# View content
docker exec dcpp-rust-1 ls -la /content/

# Add custom content
docker cp ./my-nft-data dcpp-rust-1:/content/eth:0xMyCollection/
```

### Stopping the Network

```bash
# Stop all containers
docker-compose down

# Stop and remove volumes
docker-compose down -v

# Stop specific service
docker-compose stop rust-node-2
```

## Test Scenarios

### 1. Basic Connectivity

Test that all nodes can exchange HELLO messages:

```bash
./scripts/test-multinode.sh hello
```

### 2. Peer Discovery

Test that nodes can discover peers for collections:

```bash
./scripts/test-multinode.sh peers
```

### 3. Cross-Implementation

Test Rust-to-Python and Python-to-Rust communication:

```bash
./scripts/test-multinode.sh cross
```

### 4. Health Probing

Test health probe functionality:

```bash
./scripts/test-multinode.sh health
```

### 5. Manual Testing

```bash
# Connect to rust-node-1 and send commands
docker exec -it dcpp-rust-1 /bin/bash

# Inside container:
dcpp_client --host 172.28.1.2 --port 4001 hello
dcpp_client --host 172.28.2.1 --port 4001 get-peers eth:0xBC4CA0EdBddf83641A86e72B10E2B8bB8e57060E
```

## Troubleshooting

### Nodes Not Starting

```bash
# Check container status
docker-compose ps

# View startup logs
docker-compose logs rust-node-1

# Restart a node
docker-compose restart rust-node-1
```

### Network Issues

```bash
# Check network
docker network inspect distributedcontentpreservationprotocol_dcpp-network

# Test connectivity between containers
docker exec dcpp-rust-1 ping -c 3 172.28.2.1
```

### Cross-Implementation Connectivity

If Rust and Python nodes don't discover each other:

1. **Verify transport mode**: Python nodes should show "libp2p with Noise encryption" in logs.
   If using raw TCP (`--no-libp2p`), cross-impl won't work.

2. **Check listen addresses**: Containers must listen on `0.0.0.0`, not `127.0.0.1`:
   ```bash
   # Inside container, verify listening address
   netstat -tlnp | grep 4001
   ```

3. **Bootstrap multiaddr format**: For Kademlia routing to work, bootstrap addresses
   should include the peer ID when known:
   ```
   /ip4/172.28.1.1/tcp/4001/p2p/<peer_id>  # Best: immediate routing table seeding
   /ip4/172.28.1.1/tcp/4001                 # OK: discovered via identify protocol
   ```

4. **Python DHT limitations**: Python DHT is currently LOCAL-ONLY (no py-libp2p Kademlia).
   Cross-node provider discovery requires the Rust implementation or wiring py-libp2p.
   Check logs for "[DHT] Starting in LOCAL CACHE mode" warning.

5. **GossipSub mode**: Python GossipSub defaults to LOCAL mode. Set `DCPP_GOSSIPSUB_MODE=network`
   when py-libp2p pubsub is wired for cross-node message delivery.

### Build Failures

```bash
# Rebuild without cache
docker-compose build --no-cache

# Check Rust build
docker build -f Dockerfile.rust -t dcpp-rust . --progress=plain

# Check Python build
docker build -f Dockerfile.python -t dcpp-python . --progress=plain
```

### Port Conflicts

If ports 4001-4003 or 5001-5002 are in use:

```bash
# Check what's using the port
lsof -i :4001

# Modify ports in docker-compose.yml
ports:
  - "14001:4001"  # Use different host port
```

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `RUST_LOG` | Rust log level | `info,dcpp=debug` |
| `DCPP_NODE_ID` | Node identifier | Container hostname |
| `DCPP_BOOTSTRAP_PEERS` | Bootstrap peer addresses | (varies) |
| `DCPP_STUB_MODE` | Python: enable stubs | `0` |
| `PYTHONUNBUFFERED` | Python: unbuffered output | `1` |
| `DCPP_EXTERNAL_ADDR` | External address for NAT traversal | (none) |
| `DCPP_DHT_REANNOUNCE_INTERVAL` | DHT provider re-announce interval (seconds) | `3600` |
| `DCPP_GOSSIPSUB_MODE` | GossipSub mode: `stub`, `local`, `network` | `network` |
| `DCPP_BOOTSTRAP_PEER_ID` | Explicit peer ID for bootstrap node | (auto-discovered) |

## NAT Traversal & WAN Deployment

For deploying nodes behind NAT or on the public internet:

### External Address Configuration

Nodes behind NAT need to advertise their external address for other peers to connect:

```bash
# Option 1: Static external address
dcpp_daemon --external-addr-source static --external-addr /ip4/203.0.113.10/tcp/4001

# Option 2: Auto-detect via HTTP (queries ipify.org, icanhazip.com)
dcpp_daemon --external-addr-source http

# Option 3: From environment variable
export DCPP_EXTERNAL_ADDR=/ip4/203.0.113.10/tcp/4001
dcpp_daemon --external-addr-source env

# Option 4: Explicit advertise addresses (multiple allowed)
dcpp_daemon --advertise-addr /ip4/203.0.113.10/tcp/4001 --advertise-addr /ip6/2001:db8::1/tcp/4001
```

### Docker with Port Mapping

When running in Docker with port mapping:

```yaml
services:
  dcpp-node:
    environment:
      # Tell the node its public address
      - DCPP_EXTERNAL_ADDR=/ip4/YOUR_PUBLIC_IP/tcp/4001
    command: >
      --external-addr-source env
      --listen /ip4/0.0.0.0/tcp/4001
    ports:
      - "4001:4001"  # Ensure host port matches the advertised port
```

### Cloud/VPS Deployment

For cloud VMs with public IPs:

```bash
# Auto-detect public IP
dcpp_daemon --external-addr-source http --listen 0.0.0.0:4001

# Or use the VM's public IP directly
dcpp_daemon --external-addr-source static --external-addr /ip4/$(curl -s ipify.org)/tcp/4001
```

### Relay & Hole Punching (Future)

For nodes behind symmetric NAT:

```bash
# Enable relay client (requires relay server in network)
dcpp_daemon --enable-relay

# Enable hole punching (DCUtR protocol)
dcpp_daemon --enable-hole-punch
```

Note: Relay and hole punching require compatible peers and are not yet fully implemented.

## Volumes

| Volume | Purpose |
|--------|---------|
| `content-source` | Shared test content |
| `rust-node-X-data` | Per-node persistent storage |
| `python-node-X-data` | Per-node persistent storage |

## Profiles

| Profile | Services | Usage |
|---------|----------|-------|
| (default) | All nodes | `docker-compose up` |
| `setup` | content-seeder | `docker-compose --profile setup up content-seeder` |
| `test` | test-runner | `docker-compose --profile test up` |
| `monitoring` | prometheus | `docker-compose --profile monitoring up` |

## Development Workflow

1. **Make code changes** in `src/` or `pythonsrc/`

2. **Rebuild affected images**:
   ```bash
   docker-compose build rust-node-1
   # or
   docker-compose build python-node-1
   ```

3. **Restart nodes**:
   ```bash
   docker-compose up -d rust-node-1
   ```

4. **Test changes**:
   ```bash
   ./scripts/test-multinode.sh
   ```

5. **View logs**:
   ```bash
   docker-compose logs -f rust-node-1
   ```

## Monitoring

### Health Endpoints

Each Rust node exposes HTTP endpoints for monitoring:

```bash
# Health check
curl http://localhost:8080/health

# Detailed health (includes peer count, collections)
curl http://localhost:8080/health/detailed

# Prometheus metrics
curl http://localhost:8080/metrics
```

### Prometheus Metrics

Start the monitoring stack:

```bash
docker-compose --profile monitoring up -d
```

Access Prometheus UI at http://localhost:9090

Available metrics:
- `dcpp_node_state` - Current node state (0=Offline, 1=Connecting, 2=Ready, etc.)
- `dcpp_peers_connected` - Number of connected peers
- `dcpp_collection_coverage{collection_id="..."}` - Coverage percentage per collection
- `dcpp_bytes_downloaded_total` - Total bytes downloaded
- `dcpp_bytes_uploaded_total` - Total bytes uploaded
- `dcpp_messages_received_total{message_type="..."}` - Messages received by type
- `dcpp_messages_sent_total{message_type="..."}` - Messages sent by type
- `dcpp_health_probes_total{direction="...",result="..."}` - Health probes by direction and result
- `dcpp_health_probe_latency_seconds` - Health probe latency histogram
- `dcpp_ingest_jobs_total{status="..."}` - Ingest jobs by status
- `dcpp_errors_total{category="..."}` - Errors by category

### Structured Logging

Nodes output JSON-formatted logs for easy parsing. Note that startup/shutdown messages
and fatal errors are emitted as plaintext before/after the logging subsystem initializes.
Once the node is running, operational logs are JSON.

```bash
# View structured logs (skip non-JSON startup lines)
docker-compose logs -f rust-node-1 2>&1 | grep '^{' | jq '.'

# Filter by level
docker-compose logs rust-node-1 2>&1 | grep '^{' | jq 'select(.level == "ERROR")'

# Filter by message type
docker-compose logs rust-node-1 2>&1 | grep '^{' | jq 'select(.message | contains("HELLO"))'
```

### Ingest API

Upload content to a running node using multipart form data:

```bash
# Ingest content (multipart form with file and optional item_id)
curl -X POST http://localhost:8080/api/v1/collections/eth:0xBC4CA0/ingest \
  -F "file=@myfile.json" \
  -F "item_id=token_123"

# With custom metadata
curl -X POST http://localhost:8080/api/v1/collections/eth:0xBC4CA0/ingest \
  -F "file=@myfile.json" \
  -F "item_id=token_123" \
  -F 'metadata={"custom":"value"}'

# Check ingest job status (job_id returned from ingest response)
curl http://localhost:8080/api/v1/collections/eth:0xBC4CA0/ingest/status/{job_id}

# List all ingest jobs for a collection
curl http://localhost:8080/api/v1/collections/eth:0xBC4CA0/ingest/jobs

# Get collection manifest
curl http://localhost:8080/api/v1/collections/eth:0xBC4CA0/manifest
```

## Port Reference

| Service | Port | Protocol | Description |
|---------|------|----------|-------------|
| rust-node-1 | 4001 | TCP | libp2p / DCPP protocol |
| rust-node-1 | 6881 | TCP/UDP | BitTorrent |
| rust-node-1 | 8080 | HTTP | API (health, metrics, ingest) |
| rust-node-2 | 4002 | TCP | libp2p / DCPP protocol |
| rust-node-2 | 6882 | TCP/UDP | BitTorrent |
| rust-node-2 | 8081 | HTTP | API |
| rust-node-3 | 4003 | TCP | libp2p / DCPP protocol |
| rust-node-3 | 6883 | TCP/UDP | BitTorrent |
| rust-node-3 | 8082 | HTTP | API |
| python-node-1 | 5001 | TCP | DCPP protocol |
| python-node-2 | 5002 | TCP | DCPP protocol |
| prometheus | 9090 | HTTP | Prometheus UI (monitoring profile) |
