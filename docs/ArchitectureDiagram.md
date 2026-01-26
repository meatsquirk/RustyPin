# DCPP Architecture Diagram

This document provides a visual overview of the module layout, feature flag
boundaries, and the message-handling data flow.

## Module Dependencies + Feature Boundaries

```mermaid
flowchart TD
    subgraph Core["Core Modules (always on)"]
        Types["types"]
        Error["error"]
        Framing["framing"]
        Messages["messages"]
        Signing["signing"]
        Manifest["manifest / manifest_verify"]
        Sharding["sharding"]
        Peer["peer / connection"]
        Storage["storage"]
        CID["cid_verify"]
        State["state_machine"]
        Validation["validation"]
        RateLimit["rate_limit"]
    end

    subgraph Libp2pFeature["Feature: libp2p-host"]
        Libp2pReal["libp2p_real"]
        DHT["dht"]
    end

    subgraph BitTorrentFeature["Feature: bittorrent"]
        BitTorrent["bittorrent / bittorrent_real"]
    end

    subgraph IngestFeature["Feature: ingest-api"]
        Ingest["ingest (http_server, ingest_worker)"]
    end

    subgraph MetricsFeature["Feature: metrics"]
        Metrics["metrics"]
    end

    subgraph StructuredLoggingFeature["Feature: structured-logging"]
        StructuredLogging["tracing + tracing-subscriber"]
    end

    subgraph TestUtilsFeature["Feature: test-utils"]
        Libp2pHost["libp2p_host (test-only)"]
        E2E["e2e_tests"]
        Load["load_tests"]
    end

    Messages --> Signing
    Messages --> Manifest
    Manifest --> CID
    Storage --> CID
    State --> Messages
    State --> Peer
    State --> Storage
    State --> Manifest

    Libp2pReal --> Framing
    Libp2pReal --> Messages
    Libp2pReal --> DHT

    BitTorrent --> Storage
    BitTorrent --> Manifest

    Ingest --> Storage
    Ingest --> Manifest
    Ingest --> CID

    Metrics --> State
    Metrics --> Storage

    StructuredLogging --> State
    StructuredLogging --> Libp2pReal
    StructuredLogging --> Ingest
```

## Message Handling Data Flow

```mermaid
flowchart LR
    Net["Network I/O (libp2p_real or TCP)"] --> FrameIn["Profile1 decode (framing)"]
    FrameIn --> MsgDecode["Message::from_cbor (messages)"]
    MsgDecode --> Verify["Signature + validation"]
    Verify --> StateUpdate["state_machine + peer"]
    StateUpdate --> StorageOps["storage + manifest updates"]
    StorageOps --> Response["Message::to_cbor + Profile1 encode"]
    Response --> NetOut["Network I/O"]

    Verify --> Audit["security_audit (tests)"]
    StateUpdate --> DHTOps["dht (optional)"]
    StorageOps --> BitTorrent["bittorrent_real (optional)"]
```
