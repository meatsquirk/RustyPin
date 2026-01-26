//! DCPP Daemon - Network Node Implementation
//!
//! This binary provides the daemon entry point for running a DCPP node.
//! By default, it uses raw TCP for testing. Use `--transport libp2p` for
//! production deployments with Noise encryption and stream multiplexing.
//!
//! IMPLEMENTATION STATUS:
//! =======================
//! - [x] Message serialization/deserialization
//! - [x] Full envelope framing (Profile1)
//! - [x] Signature generation and verification
//! - [x] Peer ranking algorithm
//! - [x] Shard assignment algorithm
//! - [x] libp2p networking (with --transport libp2p)
//! - [x] Storage backend (manifest + content storage)
//! - [x] BitTorrent integration (Phase 2)
//! - [ ] Full state machine (GAP)
//!
//! Usage:
//!     cargo run --features full --bin dcpp_daemon -- --help
//!     cargo run --features full --bin dcpp_daemon -- --transport libp2p -c eth:0xBC4CA0

use dcpp_wire_protocol::{
    cid_verify::{compute_cid, Multicodec},
    framing::{DecodedFrame, FrameReader, FrameWriter, FramingProfile, Profile1},
    manifest::{Item, Manifest, TorrentInfo},
    messages::{
        AnnounceMessage, ChallengeResponse, CollectionAnnouncement, HelloMessage, ManifestMessage,
        Message, PeerInfo, PeersMessage,
    },
    peer::PeerTable,
    signing::{pubkey_from_peer_id, sign_announce, verify_announce, KeyPair},
    state_machine::{
        convert_host_event_to_state_event, HostEventInfo, LogLevel as SmLogLevel, NodeStateMachine,
        StateAction, StateEvent,
    },
    storage::FileSystemStorage,
    types::{
        unix_timestamp_secs, Capability, CollectionState, CollectionType, ErrorCode, MessageType,
        PROTOCOL_ID,
    },
    uci::{parse_uci, UCIScheme},
    validation::{filter_capabilities, MessageValidator},
    VERSION,
};

// BitTorrent integration imports
use dcpp_wire_protocol::bittorrent::{
    recommended_piece_length, DCPPTorrentManager, TorrentMetadata,
};
#[cfg(feature = "encryption")]
use dcpp_wire_protocol::encryption::{
    AesGcmEncryptor, EncryptionConfig, EncryptionScope, KeySource,
};

#[cfg(feature = "bittorrent")]
use dcpp_wire_protocol::bittorrent_real::real_backend::{RealBackendConfig, RealBitTorrentBackend};

#[cfg(not(feature = "bittorrent"))]
use dcpp_wire_protocol::bittorrent::MockBitTorrentBackend;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[cfg(feature = "libp2p-host")]
use dcpp_wire_protocol::libp2p_real::real_host::{HostEvent, RealHost, RealHostConfig};
#[cfg(feature = "libp2p-host")]
use libp2p::{Multiaddr, PeerId};
#[cfg(feature = "libp2p-host")]
use tokio::runtime::Runtime;

// =============================================================================
// Structured Logging Macros (Phase 5B)
// =============================================================================
//
// These macros provide structured logging when the structured-logging feature
// is enabled. They fall back to eprintln! otherwise for backward compatibility.
//
// Usage:
//   log_info!("message");
//   log_info!(peer_id = %peer_id, collection_id = %id, "Received message");
//   log_warn!(error = %e, "Operation failed");

/// Log an info message with optional structured fields
#[cfg(feature = "structured-logging")]
macro_rules! log_info {
    ($($arg:tt)*) => {
        tracing::info!($($arg)*)
    };
}

#[cfg(not(feature = "structured-logging"))]
macro_rules! log_info {
    ($msg:literal) => {
        eprintln!($msg)
    };
    ($($key:ident = $val:expr),+ , $msg:literal) => {
        eprintln!(
            "{} | {}",
            $msg,
            format_args!(concat!($(stringify!($key), "={:?} "),+), $($val),+)
        )
    };
    ($msg:literal, $($arg:expr),*) => {
        eprintln!($msg, $($arg),*)
    };
}

/// Log a warning message with optional structured fields
#[cfg(feature = "structured-logging")]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        tracing::warn!($($arg)*)
    };
}

#[cfg(not(feature = "structured-logging"))]
macro_rules! log_warn {
    ($msg:literal) => {
        eprintln!($msg)
    };
    ($($key:ident = $val:expr),+ , $msg:literal) => {
        eprintln!(
            "{} | {}",
            $msg,
            format_args!(concat!($(stringify!($key), "={:?} "),+), $($val),+)
        )
    };
    ($msg:literal, $($arg:expr),*) => {
        eprintln!($msg, $($arg),*)
    };
}

/// Log an error message with optional structured fields
#[cfg(feature = "structured-logging")]
macro_rules! log_error {
    ($($arg:tt)*) => {
        tracing::error!($($arg)*)
    };
}

#[cfg(not(feature = "structured-logging"))]
macro_rules! log_error {
    ($msg:literal) => {
        eprintln!($msg)
    };
    ($($key:ident = $val:expr),+ , $msg:literal) => {
        eprintln!(
            "{} | {}",
            $msg,
            format_args!(concat!($(stringify!($key), "={:?} "),+), $($val),+)
        )
    };
    ($msg:literal, $($arg:expr),*) => {
        eprintln!($msg, $($arg),*)
    };
}

/// Log a debug message with optional structured fields
#[cfg(feature = "structured-logging")]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        tracing::debug!($($arg)*)
    };
}

#[cfg(not(feature = "structured-logging"))]
macro_rules! log_debug {
    ($msg:literal) => {
        eprintln!($msg)
    };
    ($($key:ident = $val:expr),+ , $msg:literal) => {
        eprintln!(
            "{} | {}",
            $msg,
            format_args!(concat!($(stringify!($key), "={:?} "),+), $($val),+)
        )
    };
    ($msg:literal, $($arg:expr),*) => {
        eprintln!($msg, $($arg),*)
    };
}

/// Maximum allowed challenge length for HEALTH_PROBE responses.
/// Prevents DoS via malicious peers requesting huge memory allocations.
/// 1 MiB is generous for any reasonable content verification.
const MAX_CHALLENGE_LENGTH: u64 = 1024 * 1024; // 1 MiB

// =============================================================================
// Phase 5C: Graceful Shutdown Support
// =============================================================================

/// Global shutdown flag for graceful termination.
/// Set to true when SIGTERM or SIGINT is received.
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Check if shutdown has been requested.
fn is_shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

/// Request shutdown (called from signal handler).
fn request_shutdown() {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

/// Install signal handlers for graceful shutdown.
///
/// Handles SIGINT (Ctrl+C) and SIGTERM on Unix platforms.
/// Uses the ctrlc crate for cross-platform signal handling.
fn install_signal_handlers() {
    use std::sync::Once;
    static INIT: Once = Once::new();

    INIT.call_once(|| {
        // Install Ctrl+C (SIGINT) handler using ctrlc crate
        if let Err(e) = ctrlc::set_handler(move || {
            log_info!("Received shutdown signal (SIGINT/SIGTERM), initiating graceful shutdown...");
            request_shutdown();
        }) {
            log_warn!(
                "Failed to install signal handler: {}. Graceful shutdown may not work.",
                e
            );
        }

        // On Unix, also handle SIGTERM for service managers (systemd, etc.)
        #[cfg(unix)]
        {
            use std::sync::atomic::AtomicBool;
            static SIGTERM_HANDLER_INSTALLED: AtomicBool = AtomicBool::new(false);

            // ctrlc crate handles both SIGINT and SIGTERM on Unix by default,
            // so we don't need additional handling here.
            SIGTERM_HANDLER_INSTALLED.store(true, Ordering::SeqCst);
        }
    });
}

/// Manually trigger shutdown (for use in tests or interactive mode).
#[allow(dead_code)]
fn trigger_shutdown() {
    eprintln!("\n[INFO] Shutdown triggered, cleaning up...");
    request_shutdown();
}

/// Daemon configuration
#[derive(Debug, Clone)]
struct DaemonConfig {
    /// Listen addresses
    listen_addrs: Vec<String>,
    /// Collections to guard
    collections: Vec<String>,
    /// Enable guardian capability
    enable_guardian: bool,
    /// Enable seeder capability
    enable_seeder: bool,
    /// Enable private collection support
    enable_private: bool,
    /// Log level
    log_level: LogLevel,
    /// Log format: "text" (default) or "json" (structured)
    log_format: LogFormat,
    /// Transport mode (tcp or libp2p)
    transport: Transport,
    /// Bootstrap peer addresses (host:port format for TCP, multiaddr for libp2p)
    bootstrap_peers: Vec<String>,
    /// Enable DNS TXT bootstrap discovery
    enable_dns_discovery: bool,
    /// Custom DNS domain for bootstrap discovery
    dns_discovery_domain: Option<String>,
    /// Enable IPNS bootstrap discovery
    enable_ipns_discovery: bool,
    /// Custom IPNS name for bootstrap discovery
    ipns_discovery_name: Option<String>,
    /// Enable mDNS for local peer discovery
    enable_mdns: bool,
    /// Enable chain/DNS verification for manifests (default: disabled)
    ///
    /// When enabled, the daemon will attempt to verify manifests against
    /// external sources like DNS TXT records (dns: scheme) or blockchain
    /// state (chain: scheme). Requires appropriate resolver adapters.
    verify_chain: bool,
    /// Data directory for content storage
    data_dir: String,
    /// Encryption configuration (Phase 4)
    #[cfg(feature = "encryption")]
    encryption: EncryptionConfig,

    // --- External Address Configuration (NAT Traversal / WAN Deployment) ---
    /// Explicit multiaddrs to advertise to peers (for DHT provider records)
    advertise_addrs: Vec<String>,
    /// Source for computing external address: none, static, http, env
    external_addr_source: ExternalAddrSource,
    /// External address when external_addr_source=static
    external_addr: Option<String>,
    /// Enable libp2p relay client for NAT traversal
    enable_relay: bool,
    /// Enable libp2p hole punching for direct connections
    enable_hole_punch: bool,
    /// Timeout for bootstrap dial attempts (seconds)
    dial_timeout_secs: u64,

    // --- BitTorrent Configuration (Phase 2) ---
    /// BitTorrent listen port (0 = auto-select)
    bt_port: u16,
    /// BitTorrent DHT bootstrap nodes
    bt_dht_bootstrap: Vec<String>,
    /// Enable BitTorrent DHT
    bt_enable_dht: bool,
    /// Enable BitTorrent peer exchange (PEX)
    bt_enable_pex: bool,
    /// Maximum upload rate in bytes/sec (0 = unlimited)
    bt_max_upload_rate: u64,
    /// Maximum download rate in bytes/sec (0 = unlimited)
    bt_max_download_rate: u64,
    /// Path to content directory for initial guardian mode
    /// When set, the daemon will create a torrent from this directory
    initial_content_dir: Option<PathBuf>,

    // --- Ingest API Configuration (Phase 3) ---
    /// Enable HTTP ingest API
    #[cfg(feature = "ingest-api")]
    ingest_api_addr: Option<String>,
    /// Maximum file size for ingest (bytes)
    #[cfg(feature = "ingest-api")]
    ingest_max_file_size: u64,
    /// Optional API key for ingest authentication
    #[cfg(feature = "ingest-api")]
    ingest_api_key: Option<String>,
    /// Torrent regeneration debounce time (seconds)
    #[cfg(feature = "ingest-api")]
    ingest_regen_debounce: u64,
    /// Watch directories for auto-ingest (path -> collection_id)
    #[cfg(feature = "watch")]
    watch_dirs: Vec<(PathBuf, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLevel {
    Debug,
    Info,
    #[allow(dead_code)]
    Warn,
    #[allow(dead_code)]
    Error,
}

/// Log output format (Phase 5B)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum LogFormat {
    /// Human-readable text format (default)
    #[default]
    Text,
    /// JSON structured format for log aggregation
    Json,
    /// Pretty colored format for terminal viewing
    Pretty,
}

/// Transport mode for the daemon
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Transport {
    /// Raw TCP (for testing only)
    #[default]
    Tcp,
    /// libp2p with Noise encryption (production)
    Libp2p,
}

/// Source for computing external/advertised address
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ExternalAddrSource {
    /// Use listen address as-is (default, local/dev mode)
    #[default]
    None,
    /// Use configured external_addr
    Static,
    /// Fetch public IP from HTTP service
    Http,
    /// Read from DCPP_EXTERNAL_ADDR environment variable
    Env,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            listen_addrs: vec!["0.0.0.0:4001".into()],
            collections: vec![],
            enable_guardian: true,
            enable_seeder: true,
            enable_private: true,
            log_level: LogLevel::Info,
            log_format: LogFormat::Text,
            transport: Transport::Tcp,
            bootstrap_peers: vec![],
            // RFC 9.3: DNS/IPNS discovery enabled by default
            enable_dns_discovery: true,
            dns_discovery_domain: None,
            enable_ipns_discovery: true,
            ipns_discovery_name: None,
            enable_mdns: false,
            // Chain/DNS verification disabled by default (requires adapters)
            verify_chain: false,
            // Default data directory for content storage
            data_dir: "/data/dcpp".into(),
            // Encryption defaults (Phase 4)
            #[cfg(feature = "encryption")]
            encryption: EncryptionConfig::default(),

            // BitTorrent defaults (RFC Section 12)
            bt_port: 6881,
            bt_dht_bootstrap: vec![
                "router.bittorrent.com:6881".to_string(),
                "dht.transmissionbt.com:6881".to_string(),
                "router.utorrent.com:6881".to_string(),
            ],
            bt_enable_dht: true,
            bt_enable_pex: true,
            bt_max_upload_rate: 0,   // Unlimited
            bt_max_download_rate: 0, // Unlimited
            initial_content_dir: None,

            // Ingest API defaults (Phase 3)
            #[cfg(feature = "ingest-api")]
            ingest_api_addr: Some("0.0.0.0:8080".to_string()), // Enabled by default
            #[cfg(feature = "ingest-api")]
            ingest_max_file_size: 100 * 1024 * 1024, // 100 MB
            #[cfg(feature = "ingest-api")]
            ingest_api_key: None,
            #[cfg(feature = "ingest-api")]
            ingest_regen_debounce: 30,
            #[cfg(feature = "watch")]
            watch_dirs: vec![],

            // External address defaults (NAT traversal / WAN deployment)
            advertise_addrs: vec![],
            external_addr_source: ExternalAddrSource::None,
            external_addr: None,
            enable_relay: false,
            enable_hole_punch: false,
            dial_timeout_secs: 30,
        }
    }
}

// NodeState and CollectionState are now imported from dcpp_wire_protocol::types

/// Shared daemon state
struct DaemonState {
    config: DaemonConfig,
    key_pair: KeyPair,
    peer_tables: HashMap<String, PeerTable>,
    announce_seq: u64,
    /// Message validator for replay protection and request correlation
    validator: MessageValidator,
    /// Storage backend for content and manifests
    storage: Arc<FileSystemStorage>,
    /// State machine for automatic state transitions and actions (Phase 3)
    /// This is the single source of truth for node_state and collection_states
    state_machine: NodeStateMachine,

    // --- BitTorrent Integration (Phase 2) ---
    /// BitTorrent manager for content transfer
    #[cfg(feature = "bittorrent")]
    torrent_manager: DCPPTorrentManager<RealBitTorrentBackend>,

    #[cfg(not(feature = "bittorrent"))]
    torrent_manager: DCPPTorrentManager<MockBitTorrentBackend>,

    /// Coverage values for ANNOUNCE messages (from torrent progress)
    /// Maps collection_id -> coverage (0.0 to 1.0)
    announced_coverage: HashMap<String, f64>,

    /// Collections verified after download completion.
    verified_collections: HashSet<String>,
}

impl DaemonState {
    fn new(config: DaemonConfig) -> Result<Self, String> {
        let key_pair = KeyPair::generate();
        let mut peer_tables = HashMap::new();

        for collection_id in &config.collections {
            peer_tables.insert(collection_id.clone(), PeerTable::new(collection_id));
        }

        // Initialize storage backend
        let storage_path = PathBuf::from(&config.data_dir);
        let storage = FileSystemStorage::new(&storage_path)
            .map_err(|e| format!("Failed to initialize storage at {:?}: {}", storage_path, e))?;
        #[cfg(feature = "encryption")]
        let storage = {
            let mut storage = storage;
            if config.encryption.enabled {
                if config.encryption.at_rest {
                    match config.encryption.scope {
                        EncryptionScope::AtRest | EncryptionScope::Ingest => {
                            let key = config
                                .encryption
                                .load_key()
                                .map_err(|e| format!("Failed to load encryption key: {}", e))?;
                            let encryptor = AesGcmEncryptor::new(&key);
                            storage = storage.with_encryptor(encryptor);
                            log_info!("At-rest encryption enabled (AES-256-GCM)");
                        }
                        EncryptionScope::Wire => {
                            return Err("Wire encryption not yet supported; use at-rest or ingest"
                                .to_string());
                        }
                    }
                } else {
                    log_warn!("Encryption enabled but at-rest disabled; data stored in plaintext");
                }
            }
            storage
        };

        // Create collection directories in storage
        for collection_id in &config.collections {
            if let Err(e) = storage.create_collection(collection_id, None) {
                log_warn!(
                    "Failed to create collection directory for {}: {}",
                    collection_id,
                    e
                );
            }
        }

        // Initialize BitTorrent backend (Phase 2)
        let download_dir = storage_path.join("torrents");
        std::fs::create_dir_all(&download_dir)
            .map_err(|e| format!("Failed to create torrent download directory: {}", e))?;

        #[cfg(feature = "bittorrent")]
        let torrent_manager = {
            log_info!("Initializing BitTorrent backend (librqbit)");
            let bt_config = RealBackendConfig {
                download_dir: download_dir.clone(),
                listen_port: config.bt_port,
                enable_dht: config.bt_enable_dht,
                enable_pex: config.bt_enable_pex,
                max_concurrent_downloads: 10,
                max_upload_rate: config.bt_max_upload_rate,
                max_download_rate: config.bt_max_download_rate,
            };
            let backend = RealBitTorrentBackend::new(bt_config)
                .map_err(|e| format!("Failed to initialize BitTorrent backend: {}", e))?;
            DCPPTorrentManager::new(backend, download_dir)
        };

        #[cfg(not(feature = "bittorrent"))]
        let torrent_manager = {
            log_warn!("BitTorrent feature not enabled. Using mock backend. Rebuild with: cargo build --features bittorrent. Mock backend does NOT support actual BitTorrent transfers.");
            let backend = MockBitTorrentBackend::new();
            DCPPTorrentManager::new(backend, download_dir)
        };

        // Initialize coverage tracking for collections
        let announced_coverage: HashMap<String, f64> = config
            .collections
            .iter()
            .map(|id| (id.clone(), 0.0))
            .collect();

        // Initialize state machine and register collection interests (Phase 3)
        let mut state_machine = NodeStateMachine::new();
        for collection_id in &config.collections {
            state_machine.register_interest(collection_id);
        }

        Ok(Self {
            config,
            key_pair,
            peer_tables,
            announce_seq: unix_timestamp_secs(),
            validator: MessageValidator::new(),
            storage: Arc::new(storage),
            state_machine,
            torrent_manager,
            announced_coverage,
            verified_collections: HashSet::new(),
        })
    }

    fn capabilities(&self) -> Vec<Capability> {
        let mut caps = vec![];
        if self.config.enable_guardian {
            caps.push(Capability::Guardian);
        }
        if self.config.enable_seeder {
            caps.push(Capability::Seeder);
        }
        if self.config.enable_private {
            caps.push(Capability::Private);
        }
        caps
    }

    fn next_announce_seq(&mut self) -> u64 {
        self.announce_seq += 1;
        self.announce_seq
    }

    /// Process a state event and execute resulting actions (Phase 3)
    fn process_state_event(&mut self, event: StateEvent) {
        let actions = self.state_machine.process_event(event);
        for action in actions {
            self.execute_state_action(action);
        }
    }

    /// Execute a state machine action (Phase 3)
    fn execute_state_action(&mut self, action: StateAction) {
        match action {
            StateAction::SendAnnounce { collections } => {
                // Note: Actual publish happens on the next periodic announce tick (every 10 min).
                // This action signals intent; immediate publish would require async host access.
                // For libp2p mode, the announce_interval handles publishing.
                // For TCP mode, announces are sent when peers connect.
                if collections.is_empty() {
                    log_debug!("State action: SendAnnounce triggered (no collections)");
                } else {
                    log_info!(
                        "State action: SendAnnounce triggered for {} collection(s) - \
                         will publish on next announce interval",
                        collections.len()
                    );
                }
            }

            StateAction::FetchManifest {
                collection_id,
                peer_id: _,
            } => {
                log_debug!("State action: FetchManifest for {}", collection_id);
                // Actual fetch is handled by the message handler
            }

            StateAction::StartDownload { manifest } => {
                log_debug!("State action: StartDownload for {}", manifest.collection_id);
                // Actual download is handled elsewhere
            }

            StateAction::UpdateCoverage {
                collection_id,
                coverage,
            } => {
                self.announced_coverage.insert(collection_id, coverage);
            }

            StateAction::RecordProbeResult {
                collection_id,
                peer_id,
                success,
                rtt_ms,
            } => {
                if let Some(table) = self.peer_tables.get_mut(&collection_id) {
                    if success {
                        table.record_probe_success(&peer_id, rtt_ms.unwrap_or(0));
                    } else {
                        table.record_probe_failure(&peer_id);
                    }
                }
            }

            StateAction::Log { level, message } => match level {
                SmLogLevel::Debug => log_debug!("{}", message),
                SmLogLevel::Info => log_info!("{}", message),
                SmLogLevel::Warn => log_warn!("{}", message),
                SmLogLevel::Error => log_error!("{}", message),
            },

            StateAction::EmitMetric {
                name,
                value,
                labels,
            } => {
                // Integrate with prometheus metrics (Phase 5A)
                #[cfg(feature = "metrics")]
                {
                    match name.as_str() {
                        "node_state" => {
                            // Map state name to NodeState enum
                            let node_state = match labels.get("state").map(|s| s.as_str()) {
                                Some("Offline") => dcpp_wire_protocol::types::NodeState::Offline,
                                Some("Connecting") => {
                                    dcpp_wire_protocol::types::NodeState::Connecting
                                }
                                Some("Ready") => dcpp_wire_protocol::types::NodeState::Ready,
                                Some("Syncing") => dcpp_wire_protocol::types::NodeState::Syncing,
                                Some("Guarding") => dcpp_wire_protocol::types::NodeState::Guarding,
                                Some("Degraded") => dcpp_wire_protocol::types::NodeState::Degraded,
                                Some("Seeding") => dcpp_wire_protocol::types::NodeState::Seeding,
                                _ => dcpp_wire_protocol::types::NodeState::Offline,
                            };
                            dcpp_wire_protocol::metrics::set_node_state(&node_state);
                        }
                        "collection_state" => {
                            if let Some(coll_id) = labels.get("collection_id") {
                                let coll_state = match labels.get("state").map(|s| s.as_str()) {
                                    Some("Unknown") => {
                                        dcpp_wire_protocol::types::CollectionState::Unknown
                                    }
                                    Some("Interested") => {
                                        dcpp_wire_protocol::types::CollectionState::Interested
                                    }
                                    Some("Syncing") => {
                                        dcpp_wire_protocol::types::CollectionState::Syncing
                                    }
                                    Some("Complete") => {
                                        dcpp_wire_protocol::types::CollectionState::Complete
                                    }
                                    Some("Partial") => {
                                        dcpp_wire_protocol::types::CollectionState::Partial
                                    }
                                    Some("Stale") => {
                                        dcpp_wire_protocol::types::CollectionState::Stale
                                    }
                                    _ => dcpp_wire_protocol::types::CollectionState::Unknown,
                                };
                                dcpp_wire_protocol::metrics::set_collection_state(
                                    coll_id,
                                    &coll_state,
                                );
                            }
                        }
                        "state_duration_seconds" => {
                            // State duration metrics are informational, logged but not exposed
                            log_debug!("Metric: {} = {} {:?}", name, value, labels);
                        }
                        _ => {
                            log_debug!("Metric: {} = {} {:?}", name, value, labels);
                        }
                    }
                }
                #[cfg(not(feature = "metrics"))]
                {
                    let _ = (&name, &value, &labels);
                }
            }
        }
    }
}

// ============================================================================
// Phase 2: BitTorrent Integration Functions
// ============================================================================

/// Become the initial guardian for a collection (Phase 2.3)
///
/// This function:
/// 1. Creates a torrent from the content directory
/// 2. Creates a manifest with torrent info
/// 3. Stores the manifest
/// 4. Starts seeding
/// 5. Updates collection state to Complete
fn become_initial_guardian(
    state: &Arc<Mutex<DaemonState>>,
    collection_id: &str,
    content_dir: &std::path::Path,
    collection_name: &str,
) -> Result<TorrentMetadata, String> {
    log_info!("Becoming initial guardian for {}", collection_id);

    // 1. Calculate total size and optimal piece length
    let total_size = calculate_directory_size(content_dir)
        .map_err(|e| format!("Failed to calculate directory size: {}", e))?;
    let piece_length = recommended_piece_length(total_size);
    log_info!(
        "Collection size: {} bytes, piece length: {} bytes",
        total_size,
        piece_length
    );

    // 2. Create torrent
    let metadata = {
        let state_guard = state.lock().unwrap();
        state_guard
            .torrent_manager
            .create_torrent(content_dir, piece_length, collection_id)
            .map_err(|e| format!("Failed to create torrent: {}", e))?
    };

    log_info!(
        "Created torrent with info_hash: {}",
        hex::encode(metadata.info_hash)
    );
    log_info!("Magnet URI: {}", metadata.magnet_uri);

    // 3. Create manifest with torrent info
    let torrent_info = TorrentInfo::new(
        hex::encode(metadata.info_hash),
        &metadata.magnet_uri,
        piece_length as u32,
    );

    let items = scan_content_directory(content_dir)
        .map_err(|e| format!("Failed to scan content directory: {}", e))?;

    let manifest = Manifest::new_public(
        collection_id,
        collection_name,
        CollectionType::Custom,
        torrent_info,
    )
    .with_items(items);

    // 4. Store manifest and update state
    {
        let mut state_guard = state.lock().unwrap();

        // Store manifest
        state_guard
            .storage
            .store_manifest(collection_id, &manifest)
            .map_err(|e| format!("Failed to store manifest: {}", e))?;
        log_info!("Stored manifest for {}", collection_id);

        // Add torrent and start seeding
        state_guard
            .torrent_manager
            .add_torrent_for_seeding(collection_id, metadata.clone(), content_dir)
            .map_err(|e| format!("Failed to add torrent for seeding: {}", e))?;
        log_info!("Started seeding torrent");

        // Update state via state machine
        state_guard
            .state_machine
            .set_collection_state(collection_id, CollectionState::Complete);
        state_guard
            .announced_coverage
            .insert(collection_id.to_string(), 1.0);
    }

    log_info!("Successfully became initial guardian for {}", collection_id);
    Ok(metadata)
}

/// Calculate total size of a directory
fn calculate_directory_size(dir: &std::path::Path) -> std::io::Result<u64> {
    let mut total = 0u64;

    fn visit_dir(dir: &std::path::Path, total: &mut u64) -> std::io::Result<()> {
        if dir.is_dir() {
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_dir() {
                    visit_dir(&path, total)?;
                } else {
                    *total += entry.metadata()?.len();
                }
            }
        }
        Ok(())
    }

    visit_dir(dir, &mut total)?;
    Ok(total)
}

/// Scan content directory and create Item entries
fn scan_content_directory(dir: &std::path::Path) -> std::io::Result<Vec<Item>> {
    let mut items = Vec::new();

    fn visit_and_collect(
        dir: &std::path::Path,
        base_dir: &std::path::Path,
        items: &mut Vec<Item>,
    ) -> std::io::Result<()> {
        if dir.is_dir() {
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_dir() {
                    visit_and_collect(&path, base_dir, items)?;
                } else if path.is_file() {
                    let content = std::fs::read(&path)?;
                    let cid = compute_cid(&content, Multicodec::Raw);
                    let size = content.len() as u64;
                    let name = path
                        .strip_prefix(base_dir)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .to_string();

                    // Guess media type from extension
                    let media_type = guess_media_type(&path);

                    // Use CID as item_id (common practice)
                    let item = Item::new(&cid, &name, &cid, size, &media_type);
                    items.push(item);
                }
            }
        }
        Ok(())
    }

    visit_and_collect(dir, dir, &mut items)?;
    log_info!("Scanned {} items from content directory", items.len());
    Ok(items)
}

/// Guess media type from file extension
fn guess_media_type(path: &std::path::Path) -> String {
    match path.extension().and_then(|e| e.to_str()) {
        Some("jpg") | Some("jpeg") => "image/jpeg".to_string(),
        Some("png") => "image/png".to_string(),
        Some("gif") => "image/gif".to_string(),
        Some("webp") => "image/webp".to_string(),
        Some("svg") => "image/svg+xml".to_string(),
        Some("mp4") => "video/mp4".to_string(),
        Some("webm") => "video/webm".to_string(),
        Some("mp3") => "audio/mpeg".to_string(),
        Some("ogg") => "audio/ogg".to_string(),
        Some("wav") => "audio/wav".to_string(),
        Some("json") => "application/json".to_string(),
        Some("html") | Some("htm") => "text/html".to_string(),
        Some("css") => "text/css".to_string(),
        Some("js") => "application/javascript".to_string(),
        Some("txt") => "text/plain".to_string(),
        Some("pdf") => "application/pdf".to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

/// Start downloading a collection after receiving its manifest (Phase 2.4)
fn start_collection_download(
    state: &Arc<Mutex<DaemonState>>,
    manifest: &Manifest,
) -> Result<[u8; 32], String> {
    log_info!(
        "Starting download for collection {}",
        manifest.collection_id
    );

    let mut state_guard = state.lock().unwrap();

    // 1. Verify we have torrent info
    let magnet_uri = &manifest.torrent.magnet;
    if magnet_uri.is_empty() {
        return Err("Manifest missing torrent magnet URI".to_string());
    }

    // 2. Add torrent via the manager
    let info_hash = state_guard
        .torrent_manager
        .add_collection(manifest)
        .map_err(|e| format!("Failed to add collection torrent: {}", e))?;

    log_info!("Added torrent with info_hash: {}", hex::encode(info_hash));

    // 3. Store manifest locally
    state_guard
        .storage
        .store_manifest(&manifest.collection_id, manifest)
        .map_err(|e| format!("Failed to store manifest: {}", e))?;

    // 4. Create or resume download state (Phase 5C)
    // Get total pieces from torrent stats
    let total_pieces = state_guard
        .torrent_manager
        .get_collection_stats(&manifest.collection_id)
        .map(|stats| stats.total_pieces)
        .unwrap_or(0);

    if total_pieces > 0 {
        if let Err(e) = state_guard.storage.create_or_resume_download(
            &manifest.collection_id,
            info_hash,
            total_pieces,
            Some(magnet_uri.clone()),
        ) {
            log_warn!("Failed to create download state: {}", e);
        }
    }

    // 5. Update collection state via state machine
    state_guard
        .verified_collections
        .remove(&manifest.collection_id);
    state_guard
        .state_machine
        .set_collection_state(&manifest.collection_id, CollectionState::Syncing);
    state_guard
        .announced_coverage
        .insert(manifest.collection_id.clone(), 0.0);

    log_info!("Collection {} now syncing", manifest.collection_id);

    Ok(info_hash)
}

/// Verify all pieces for a completed download and return any corrupt indices.
fn verify_completed_download(
    state: &mut DaemonState,
    collection_id: &str,
    total_pieces: u64,
) -> Vec<u64> {
    if let Err(e) = state.torrent_manager.refresh_metadata(collection_id) {
        log_warn!(
            "Failed to refresh torrent metadata for {}: {}",
            collection_id,
            e
        );
    }

    if let Err(e) = state.torrent_manager.compute_piece_hashes(collection_id) {
        log_warn!(
            "Failed to compute piece hashes for {}: {}",
            collection_id,
            e
        );
    }

    let mut corrupt = Vec::new();
    let mut logged = 0usize;
    const MAX_CORRUPT_LOGS: usize = 5;

    for piece_index in 0..total_pieces {
        let piece = match state
            .torrent_manager
            .get_piece_for_probe(collection_id, piece_index)
        {
            Ok(Some(data)) => data,
            Ok(None) => {
                if logged < MAX_CORRUPT_LOGS {
                    log_warn!(
                        "Missing piece data for {} index {} during verification",
                        collection_id,
                        piece_index
                    );
                    logged += 1;
                }
                corrupt.push(piece_index);
                continue;
            }
            Err(e) => {
                if logged < MAX_CORRUPT_LOGS {
                    log_warn!(
                        "Error reading piece {} for {}: {}",
                        piece_index,
                        collection_id,
                        e
                    );
                    logged += 1;
                }
                corrupt.push(piece_index);
                continue;
            }
        };

        match state
            .torrent_manager
            .verify_piece_for_probe(collection_id, piece_index, &piece)
        {
            Ok(true) => {}
            Ok(false) => {
                if logged < MAX_CORRUPT_LOGS {
                    log_warn!(
                        "Piece verification failed for {} index {}",
                        collection_id,
                        piece_index
                    );
                    logged += 1;
                }
                corrupt.push(piece_index);
            }
            Err(e) => {
                if logged < MAX_CORRUPT_LOGS {
                    log_warn!(
                        "Error verifying piece {} for {}: {}",
                        piece_index,
                        collection_id,
                        e
                    );
                    logged += 1;
                }
                corrupt.push(piece_index);
            }
        }
    }

    corrupt
}

/// Restart a collection download after detecting corruption.
fn restart_corrupt_download(state: &mut DaemonState, collection_id: &str) -> Result<(), String> {
    let manifest = state
        .storage
        .get_manifest(collection_id)
        .map_err(|e| format!("Failed to load manifest for {}: {}", collection_id, e))?
        .ok_or_else(|| format!("Manifest not found for {}", collection_id))?;

    if let Err(e) = state.torrent_manager.remove_collection(collection_id) {
        log_warn!("Failed to remove torrent for {}: {}", collection_id, e);
    }

    let download_dir = state.torrent_manager.collection_download_dir(collection_id);
    if download_dir.exists() {
        if let Err(e) = std::fs::remove_dir_all(&download_dir) {
            log_warn!(
                "Failed to remove download directory for {}: {}",
                collection_id,
                e
            );
        }
    }

    if let Err(e) = state.storage.clear_download_state(collection_id) {
        log_warn!(
            "Failed to clear download state for {}: {}",
            collection_id,
            e
        );
    }

    let info_hash = state
        .torrent_manager
        .add_collection(&manifest)
        .map_err(|e| format!("Failed to re-add torrent for {}: {}", collection_id, e))?;

    let total_pieces = state
        .torrent_manager
        .get_collection_stats(collection_id)
        .map(|stats| stats.total_pieces)
        .unwrap_or(0);

    if total_pieces > 0 {
        if let Err(e) = state.storage.create_or_resume_download(
            collection_id,
            info_hash,
            total_pieces,
            Some(manifest.torrent.magnet.clone()),
        ) {
            log_warn!(
                "Failed to recreate download state for {}: {}",
                collection_id,
                e
            );
        }
    }

    state.verified_collections.remove(collection_id);
    state
        .state_machine
        .set_collection_state(collection_id, CollectionState::Syncing);
    state
        .announced_coverage
        .insert(collection_id.to_string(), 0.0);

    Ok(())
}

/// Update torrent progress and collection states (Phase 2.5)
fn update_torrent_progress(state: &Arc<Mutex<DaemonState>>) {
    let mut state_guard = state.lock().unwrap();

    // Get list of syncing collections from state machine
    let syncing_collections: Vec<String> = state_guard
        .state_machine
        .all_collection_states()
        .iter()
        .filter(|(_, coll_state)| **coll_state == CollectionState::Syncing)
        .map(|(id, _)| id.clone())
        .collect();

    for collection_id in syncing_collections {
        if let Some(stats) = state_guard
            .torrent_manager
            .get_collection_stats(&collection_id)
        {
            let coverage = stats.completion();
            let prev_coverage = state_guard
                .announced_coverage
                .get(&collection_id)
                .copied()
                .unwrap_or(0.0);

            // Log significant progress (every 10%)
            if (coverage * 10.0).floor() > (prev_coverage * 10.0).floor() {
                log_info!(
                    "Collection {} progress: {:.1}% ({}/{} pieces)",
                    collection_id,
                    coverage * 100.0,
                    stats.have_pieces,
                    stats.total_pieces
                );
            }

            // Update coverage
            state_guard
                .announced_coverage
                .insert(collection_id.clone(), coverage);

            // Check for completion - verify integrity before marking complete
            if coverage >= 1.0 {
                if !state_guard.verified_collections.contains(&collection_id) {
                    log_info!(
                        "Verifying completed download for {} ({} pieces)",
                        collection_id,
                        stats.total_pieces
                    );
                    let corrupt = verify_completed_download(
                        &mut state_guard,
                        &collection_id,
                        stats.total_pieces,
                    );
                    if corrupt.is_empty() {
                        state_guard
                            .verified_collections
                            .insert(collection_id.clone());
                    } else {
                        log_warn!(
                            "Detected {} corrupt pieces for {}; restarting download",
                            corrupt.len(),
                            collection_id
                        );
                        if let Err(e) = restart_corrupt_download(&mut state_guard, &collection_id) {
                            log_warn!("Failed to restart download for {}: {}", collection_id, e);
                        }
                        continue;
                    }
                }

                if state_guard.verified_collections.contains(&collection_id) {
                    state_guard.process_state_event(StateEvent::DownloadComplete {
                        collection_id: collection_id.clone(),
                    });
                }
            }
        }
    }
}

/// Create a signed ANNOUNCE message with real coverage (Phase 2.6)
///
/// This function creates an ANNOUNCE message that includes:
/// - Real coverage values from torrent progress
/// - Computed manifest CID (from manifest CBOR bytes)
/// - Proper signing
fn create_announce(state: &Arc<Mutex<DaemonState>>) -> Result<AnnounceMessage, String> {
    let mut state_guard = state.lock().unwrap();

    // Build collection announcements with real coverage
    let collections: Vec<CollectionAnnouncement> = state_guard
        .config
        .collections
        .iter()
        .map(|collection_id| {
            // Get real coverage from torrent manager
            let coverage = state_guard
                .announced_coverage
                .get(collection_id)
                .copied()
                .unwrap_or(0.0);

            // Get manifest CID computed from manifest bytes (RFC Section 8.5)
            // The manifest_cid MUST be a CID of the canonical CBOR-encoded manifest
            let manifest_cid = state_guard
                .storage
                .get_manifest(collection_id)
                .ok()
                .flatten()
                .and_then(|m| {
                    // Serialize manifest to CBOR and compute CID
                    m.to_cbor()
                        .ok()
                        .map(|cbor_bytes| compute_cid(&cbor_bytes, Multicodec::Raw))
                })
                .unwrap_or_default();

            CollectionAnnouncement {
                id: collection_id.clone(),
                manifest_cid,
                coverage: coverage as f32,
                shard_ids: None,
            }
        })
        .collect();

    // Create announce message
    let seq = state_guard.next_announce_seq();
    let mut announce =
        AnnounceMessage::new(state_guard.key_pair.peer_id(), collections).with_seq(seq);

    // Sign the announcement
    sign_announce(&mut announce, &state_guard.key_pair)
        .map_err(|e| format!("Failed to sign ANNOUNCE: {}", e))?;

    Ok(announce)
}

// ============================================================================
// End Phase 2 Functions
// ============================================================================

/// Handle a single client connection
fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<DaemonState>>) -> std::io::Result<()> {
    let peer_addr = stream.peer_addr()?;
    log_info!("New connection from {}", peer_addr);

    // Always use Profile1 (full envelope) framing
    let mut reader = FrameReader::new(FramingProfile::Profile1);
    let writer = FrameWriter::new(FramingProfile::Profile1);

    // Set read timeout
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;

    // Read loop
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                log_info!("Connection closed by {}", peer_addr);
                break;
            }
            Ok(n) => {
                if let Err(e) = reader.extend(&buf[..n]) {
                    log_warn!("Buffer overflow from {}: {}", peer_addr, e);
                    break;
                }

                // Try to read complete frames (use try_read_frame_full to get request_id)
                while let Some(frame) = reader.try_read_frame_full().ok().flatten() {
                    let DecodedFrame {
                        message_type: msg_type,
                        request_id,
                        payload,
                    } = frame;
                    match handle_message(msg_type, &payload, &state) {
                        Ok(Some(response)) => {
                            let response_type = response.message_type();
                            let response_payload = response
                                .to_cbor()
                                .map_err(|e| std::io::Error::other(e.to_string()))?;
                            // RFC 5.1.2: Responses MUST echo the request's ID
                            let response_frame = writer
                                .encode_with_request_id(
                                    response_type,
                                    &response_payload,
                                    request_id,
                                )
                                .map_err(|e| std::io::Error::other(e.to_string()))?;
                            stream.write_all(&response_frame)?;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            log_warn!("Error handling message: {}", e);
                        }
                    }
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // Timeout, continue
                continue;
            }
            Err(e) => {
                log_warn!("Read error from {}: {}", peer_addr, e);
                break;
            }
        }
    }

    Ok(())
}

/// Handle a single message and optionally return a response
fn handle_message(
    msg_type: MessageType,
    payload: &[u8],
    state: &Arc<Mutex<DaemonState>>,
) -> Result<Option<Message>, String> {
    let message = Message::from_cbor(msg_type, payload)
        .map_err(|e| format!("Failed to decode message: {}", e))?;

    // Record received message metric (Phase 5A)
    #[cfg(feature = "metrics")]
    dcpp_wire_protocol::metrics::record_message_received(&format!("{:?}", msg_type).to_lowercase());

    match message {
        Message::Hello(hello) => {
            // RFC Section 6.2: Filter unknown capabilities for forward compatibility
            let known_capabilities = filter_capabilities(&hello.capabilities);
            let unknown_count = hello.capabilities.len() - known_capabilities.len();
            let peer_id_short = hex::encode(&hello.node_id[..8]);

            #[cfg(feature = "structured-logging")]
            tracing::info!(
                peer_id = %peer_id_short,
                capabilities = ?known_capabilities,
                unknown_capabilities = unknown_count,
                collections = ?hello.collections,
                message_type = "hello",
                "Received HELLO"
            );
            #[cfg(not(feature = "structured-logging"))]
            {
                log_info!("Received HELLO from {:?}", peer_id_short);
                log_debug!("  Known capabilities: {:?}", known_capabilities);
                if unknown_count > 0 {
                    log_debug!(
                        "  (Ignored {} unknown capabilities for forward compatibility)",
                        unknown_count
                    );
                }
                log_debug!("  Collections: {:?}", hello.collections);
            }

            // RFC Section 13.2: Validate timestamp (clock skew check)
            {
                let state_guard = state.lock().unwrap();
                let result = state_guard.validator.validate_timestamp(hello.timestamp);
                if !result.is_valid() {
                    #[cfg(feature = "structured-logging")]
                    tracing::warn!(peer_id = %peer_id_short, result = ?result, "HELLO timestamp validation failed");
                    #[cfg(not(feature = "structured-logging"))]
                    log_warn!("HELLO timestamp validation failed: {:?}", result);
                    return Ok(Some(Message::Error(dcpp_wire_protocol::ErrorMessage::new(
                        dcpp_wire_protocol::ErrorCode::ProtocolError,
                        "Message timestamp outside acceptable clock skew window",
                        MessageType::Hello,
                    ))));
                }
            }

            // Send our HELLO in response
            let state_guard = state.lock().unwrap();
            let response = HelloMessage::new(
                state_guard.key_pair.peer_id(),
                state_guard.capabilities(),
                state_guard.config.collections.clone(),
            )
            .with_user_agent(format!("dcpp-rs/{}", VERSION));

            Ok(Some(Message::Hello(response)))
        }

        Message::Announce(announce) => {
            let peer_id_short = hex::encode(&announce.node_id[..8]);
            let collection_count = announce.collections.len();

            #[cfg(feature = "structured-logging")]
            tracing::info!(
                peer_id = %peer_id_short,
                collection_count = collection_count,
                seq = announce.announce_seq,
                message_type = "announce",
                "Received ANNOUNCE"
            );
            #[cfg(not(feature = "structured-logging"))]
            {
                log_info!("Received ANNOUNCE from {:?}", peer_id_short);
                log_debug!("  Collections: {} announced", collection_count);
            }

            // RFC Section 13.2: Validate ANNOUNCE for replay protection
            {
                let mut state_guard = state.lock().unwrap();
                let result = state_guard.validator.validate_announce(
                    &announce.node_id,
                    announce.timestamp,
                    announce.expires_at,
                    announce.announce_seq,
                );

                if !result.is_valid() {
                    #[cfg(feature = "structured-logging")]
                    tracing::warn!(peer_id = %peer_id_short, result = ?result, "ANNOUNCE validation failed");
                    #[cfg(not(feature = "structured-logging"))]
                    log_warn!("ANNOUNCE validation failed: {:?}", result);
                    return Ok(Some(Message::Error(dcpp_wire_protocol::ErrorMessage::new(
                        result.to_error_code().unwrap_or(ErrorCode::InvalidRequest),
                        format!("ANNOUNCE validation failed: {:?}", result),
                        MessageType::Announce,
                    ))));
                }
            }

            // RFC Section 6.3: Verify ANNOUNCE signature
            // Extract public key from node_id (peer_id format)
            let public_key = match pubkey_from_peer_id(&announce.node_id) {
                Some(pk) => pk,
                None => {
                    log_warn!("ANNOUNCE has invalid node_id format (cannot extract public key)");
                    return Ok(Some(Message::Error(dcpp_wire_protocol::ErrorMessage::new(
                        ErrorCode::InvalidIdentity,
                        "Invalid node_id format - cannot extract public key",
                        MessageType::Announce,
                    ))));
                }
            };

            // Verify the signature
            match verify_announce(&announce, &public_key) {
                Ok(true) => {
                    log_debug!("  Signature verified successfully");
                }
                Ok(false) => {
                    log_warn!("ANNOUNCE signature verification failed - invalid signature");
                    return Ok(Some(Message::Error(dcpp_wire_protocol::ErrorMessage::new(
                        ErrorCode::InvalidSignature,
                        "ANNOUNCE signature verification failed",
                        MessageType::Announce,
                    ))));
                }
                Err(e) => {
                    log_warn!("ANNOUNCE signature verification error: {}", e);
                    return Ok(Some(Message::Error(dcpp_wire_protocol::ErrorMessage::new(
                        ErrorCode::InvalidSignature,
                        format!("Signature verification error: {}", e),
                        MessageType::Announce,
                    ))));
                }
            }

            // RFC Section 8.5: Manifest verification based on UCI scheme
            // Check if --verify-chain is enabled and handle chain/dns schemes
            {
                let state_guard = state.lock().unwrap();
                let verify_chain = state_guard.config.verify_chain;

                for collection in &announce.collections {
                    // Parse the collection ID to determine the verification scheme
                    if let Ok(uci) = parse_uci(&collection.id, None) {
                        match uci.scheme {
                            UCIScheme::Chain => {
                                if verify_chain {
                                    // RFC Section 4.3 Implementation Note: When verify_chain is enabled
                                    // but chain adapters are not available, we warn but still accept
                                    // per RFC: "ANNOUNCE handling SHOULD accept the manifest with a
                                    // warning rather than rejecting it outright."
                                    log_warn!(
                                        "--verify-chain enabled but chain verification adapter \
                                         not available for collection {}. Manifest verification skipped. \
                                         To enable chain verification, configure a blockchain \
                                         adapter for chain:{} (not yet implemented).",
                                        collection.id,
                                        uci.chain_id.as_deref().unwrap_or("unknown")
                                    );
                                }
                            }
                            UCIScheme::Dns => {
                                if verify_chain {
                                    // Same warning for DNS scheme
                                    let url = uci
                                        .dns_manifest_url()
                                        .unwrap_or_else(|| "unknown".to_string());
                                    log_warn!(
                                        "--verify-chain enabled but DNS verification adapter \
                                         not available for collection {}. Manifest verification skipped. \
                                         To enable DNS verification, configure an HTTP adapter \
                                         to fetch {}.",
                                        collection.id,
                                        url
                                    );
                                }
                            }
                            _ => {
                                // Other schemes (key, hash, uuid) have local verification
                                // that doesn't require external adapters
                            }
                        }
                    }
                }
            }

            // Update peer tables with the verified announcement and fire state events
            // Note: multiaddrs are not included in ANNOUNCE messages; they come from
            // HELLO messages or DHT provider records. For now, we use empty multiaddrs
            // and rely on the peer table to preserve existing multiaddrs if present.
            {
                let mut state_guard = state.lock().unwrap();
                for collection in &announce.collections {
                    if let Some(table) = state_guard.peer_tables.get_mut(&collection.id) {
                        // Check if we already have multiaddrs for this peer
                        let existing_multiaddrs = table
                            .get_peer(&announce.node_id)
                            .map(|p| p.multiaddrs.clone())
                            .unwrap_or_default();

                        // Update peer entry, preserving existing multiaddrs
                        table.upsert(
                            announce.node_id.clone(),
                            existing_multiaddrs,
                            collection.coverage,
                        );
                        log_debug!("  Updated peer table for collection {}", collection.id);
                    }

                    // Fire state event for collections we're interested in
                    // The state machine will decide if we need to fetch the manifest
                    state_guard.process_state_event(StateEvent::CollectionAnnounceReceived {
                        collection_id: collection.id.clone(),
                        manifest_cid: collection.manifest_cid.clone(),
                        source_peer: announce.node_id.clone(),
                        coverage: collection.coverage as f64,
                    });
                }
            }

            log_debug!("  ANNOUNCE accepted and peer tables updated");
            Ok(None) // No response to valid ANNOUNCE
        }

        Message::GetPeers(get_peers) => {
            log_info!("Received GET_PEERS for {}", get_peers.collection_id);

            let state_guard = state.lock().unwrap();
            let peers = if let Some(table) = state_guard.peer_tables.get(&get_peers.collection_id) {
                table
                    .get_top_peers(get_peers.max_peers as usize)
                    .into_iter()
                    .map(|p| PeerInfo::new(p.node_id.clone(), p.multiaddrs.clone(), p.coverage))
                    .collect()
            } else {
                vec![]
            };

            Ok(Some(Message::Peers(PeersMessage::new(
                get_peers.collection_id,
                peers,
            ))))
        }

        Message::GetManifest(get_manifest) => {
            log_info!("Received GET_MANIFEST for {}", get_manifest.collection_id);

            let state_guard = state.lock().unwrap();
            match state_guard
                .storage
                .get_manifest(&get_manifest.collection_id)
            {
                Ok(Some(manifest)) => {
                    log_info!(
                        "Returning manifest for {} (version {})",
                        get_manifest.collection_id,
                        manifest.version
                    );
                    Ok(Some(Message::Manifest(ManifestMessage::new(
                        get_manifest.collection_id.clone(),
                        manifest,
                    ))))
                }
                Ok(None) => {
                    log_info!("Manifest not found for {}", get_manifest.collection_id);
                    Ok(Some(Message::Error(
                        dcpp_wire_protocol::ErrorMessage::from_code(
                            ErrorCode::ManifestNotFound,
                            MessageType::GetManifest,
                        ),
                    )))
                }
                Err(e) => {
                    log_warn!(
                        "Storage error retrieving manifest for {}: {}",
                        get_manifest.collection_id,
                        e
                    );
                    Ok(Some(Message::Error(dcpp_wire_protocol::ErrorMessage::new(
                        ErrorCode::InternalError,
                        format!("Storage error: {}", e),
                        MessageType::GetManifest,
                    ))))
                }
            }
        }

        Message::Goodbye(goodbye) => {
            log_info!("Received GOODBYE: {:?}", goodbye.reason);
            if let Some(ref collections) = goodbye.collections {
                log_debug!("  Leaving collections: {:?}", collections);
            }
            Ok(None) // No response to GOODBYE
        }

        Message::HealthProbe(probe) => {
            log_info!(
                "Received HEALTH_PROBE for {} ({} challenges)",
                probe.collection_id,
                probe.challenges.len()
            );

            // Record received health probe metric (Phase 5A)
            #[cfg(feature = "metrics")]
            dcpp_wire_protocol::metrics::record_health_probe_received(true);

            let state_guard = state.lock().unwrap();
            let responses: Vec<ChallengeResponse> = probe
                .challenges
                .iter()
                .map(|c| {
                    let cid_short: String = c.cid.chars().take(16).collect();

                    // Reject oversized challenge lengths to prevent DoS
                    if u64::from(c.length) > MAX_CHALLENGE_LENGTH {
                        log_warn!(
                            "Challenge {}: length {} exceeds max {}",
                            cid_short,
                            c.length,
                            MAX_CHALLENGE_LENGTH
                        );
                        return ChallengeResponse::error(
                            &c.cid,
                            "Challenge length exceeds maximum",
                        );
                    }

                    // Reject zero-length challenges as invalid
                    if c.length == 0 {
                        log_warn!("Challenge {}: zero length is invalid", cid_short);
                        return ChallengeResponse::error(&c.cid, "Challenge length must be > 0");
                    }

                    match state_guard.storage.get_content_chunk(
                        &probe.collection_id,
                        &c.cid,
                        c.offset,
                        c.length,
                    ) {
                        Ok(Some(data)) => {
                            // Reject if we got empty data (offset past EOF) - this is an invalid challenge
                            if data.is_empty() {
                                log_debug!(
                                    "Challenge {} offset={} len={}: offset past EOF",
                                    cid_short,
                                    c.offset,
                                    c.length
                                );
                                return ChallengeResponse::error(
                                    &c.cid,
                                    "Offset past end of content",
                                );
                            }
                            log_debug!(
                                "Challenge {} offset={} len={}: {} bytes returned",
                                cid_short,
                                c.offset,
                                c.length,
                                data.len()
                            );
                            ChallengeResponse::success(&c.cid, data)
                        }
                        Ok(None) => {
                            log_debug!("Challenge {}: content not found", cid_short);
                            ChallengeResponse::error(&c.cid, "Content not found")
                        }
                        Err(e) => {
                            log_warn!("Challenge {} error: {}", cid_short, e);
                            ChallengeResponse::error(&c.cid, e.to_string())
                        }
                    }
                })
                .collect();

            Ok(Some(Message::HealthResponse(
                dcpp_wire_protocol::HealthResponseMessage::new(probe.nonce, responses),
            )))
        }

        // Phase 2: Handle incoming MANIFEST messages to start downloads
        Message::Manifest(manifest_msg) => {
            log_info!(
                "Received MANIFEST for {} (version {})",
                manifest_msg.collection_id,
                manifest_msg.manifest.version
            );

            // Check if we're interested in this collection
            let is_interested = {
                let state_guard = state.lock().unwrap();
                state_guard
                    .config
                    .collections
                    .contains(&manifest_msg.collection_id)
            };

            if !is_interested {
                log_debug!(
                    "Not interested in collection {}, ignoring manifest",
                    manifest_msg.collection_id
                );
                return Ok(None);
            }

            // Check if we already have this manifest version
            let should_download = {
                let state_guard = state.lock().unwrap();
                match state_guard
                    .storage
                    .get_manifest(&manifest_msg.collection_id)
                {
                    Ok(Some(existing)) => existing.version < manifest_msg.manifest.version,
                    Ok(None) => true, // Don't have it, download it
                    Err(_) => true,   // Error reading, try to download
                }
            };

            if should_download {
                log_info!(
                    "Starting download for collection {} from manifest",
                    manifest_msg.collection_id
                );

                // Fire ManifestReceived state event
                {
                    let mut state_guard = state.lock().unwrap();
                    state_guard.process_state_event(StateEvent::ManifestReceived {
                        collection_id: manifest_msg.collection_id.clone(),
                        manifest: Box::new(manifest_msg.manifest.clone()),
                    });
                }

                // Start the download (Phase 2.4)
                match start_collection_download(state, &manifest_msg.manifest) {
                    Ok(info_hash) => {
                        log_info!(
                            "Download started for {} (info_hash: {})",
                            manifest_msg.collection_id,
                            hex::encode(info_hash)
                        );
                    }
                    Err(e) => {
                        log_error!(
                            "Failed to start download for {}: {}",
                            manifest_msg.collection_id,
                            e
                        );
                    }
                }
            } else {
                log_debug!(
                    "Already have manifest version {} or newer for {}",
                    manifest_msg.manifest.version,
                    manifest_msg.collection_id
                );
            }

            Ok(None) // No response to MANIFEST
        }

        _ => {
            log_warn!("Unhandled message type: {:?}", msg_type);
            Ok(None)
        }
    }
}

/// Result of a bootstrap attempt to a single peer
#[derive(Debug)]
struct BootstrapResult {
    /// Remote node ID (from HELLO response)
    remote_node_id: Option<Vec<u8>>,
    /// Peers discovered for each collection
    discovered_peers: HashMap<String, Vec<PeerInfo>>,
    /// Error message if bootstrap failed
    error: Option<String>,
}

/// Send a message over a TCP stream using the specified framing profile
fn send_message_to_stream(
    stream: &mut TcpStream,
    writer: &FrameWriter,
    message: &Message,
) -> Result<(), String> {
    let msg_type = message.message_type();

    // Record sent message metric (Phase 5A)
    #[cfg(feature = "metrics")]
    dcpp_wire_protocol::metrics::record_message_sent(&format!("{:?}", msg_type).to_lowercase());

    let payload = message
        .to_cbor()
        .map_err(|e| format!("Failed to serialize message: {}", e))?;
    let frame = writer
        .encode(msg_type, &payload)
        .map_err(|e| format!("Failed to encode frame: {}", e))?;
    stream
        .write_all(&frame)
        .map_err(|e| format!("Failed to write to stream: {}", e))?;
    Ok(())
}

/// Receive a message from a TCP stream using the specified framing profile
fn receive_message_from_stream(
    stream: &mut TcpStream,
    reader: &mut FrameReader,
) -> Result<Message, String> {
    let mut buf = [0u8; 4096];

    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                return Err("Connection closed by remote".to_string());
            }
            Ok(n) => {
                reader
                    .extend(&buf[..n])
                    .map_err(|e| format!("Buffer overflow: {}", e))?;

                // Try to read a complete frame
                if let Some((msg_type, payload)) = reader
                    .try_read_frame()
                    .map_err(|e| format!("Frame error: {}", e))?
                {
                    let message = Message::from_cbor(msg_type, &payload)
                        .map_err(|e| format!("Failed to decode message: {}", e))?;
                    return Ok(message);
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                return Err("Timeout waiting for response".to_string());
            }
            Err(e) => {
                return Err(format!("Read error: {}", e));
            }
        }
    }
}

/// Bootstrap from a single peer: connect, exchange HELLO, and request peers for collections
fn bootstrap_from_peer(peer_addr: &str, state: &Arc<Mutex<DaemonState>>) -> BootstrapResult {
    let mut result = BootstrapResult {
        remote_node_id: None,
        discovered_peers: HashMap::new(),
        error: None,
    };

    log_info!("[BOOTSTRAP]Connecting to {}...", peer_addr);

    // Connect to peer
    let mut stream = match TcpStream::connect(peer_addr) {
        Ok(s) => s,
        Err(e) => {
            result.error = Some(format!("Failed to connect: {}", e));
            log_info!("[BOOTSTRAP]Failed to connect to {}: {}", peer_addr, e);
            return result;
        }
    };

    // Set timeouts
    if let Err(e) = stream.set_read_timeout(Some(Duration::from_secs(10))) {
        result.error = Some(format!("Failed to set read timeout: {}", e));
        return result;
    }
    if let Err(e) = stream.set_write_timeout(Some(Duration::from_secs(5))) {
        result.error = Some(format!("Failed to set write timeout: {}", e));
        return result;
    }

    log_info!("[BOOTSTRAP]Connected to {}", peer_addr);

    // Get config and create framing (always use Profile1)
    let (key_pair, capabilities, collections): (KeyPair, Vec<Capability>, Vec<String>) = {
        let s = state.lock().unwrap();
        (
            s.key_pair.clone(),
            s.capabilities(),
            s.config.collections.clone(),
        )
    };

    let writer = FrameWriter::new(FramingProfile::Profile1);
    let mut reader = FrameReader::new(FramingProfile::Profile1);

    // Send HELLO
    let hello: HelloMessage =
        HelloMessage::new(key_pair.peer_id(), capabilities, collections.clone())
            .with_user_agent(format!("dcpp-rs/{}", VERSION));

    log_info!("[BOOTSTRAP]Sending HELLO to {}...", peer_addr);
    if let Err(e) = send_message_to_stream(&mut stream, &writer, &Message::Hello(hello)) {
        result.error = Some(e);
        return result;
    }

    // Receive HELLO response
    match receive_message_from_stream(&mut stream, &mut reader) {
        Ok(Message::Hello(hello_response)) => {
            log_info!(
                "[BOOTSTRAP] Received HELLO from {} (node_id: {})",
                peer_addr,
                hex::encode(&hello_response.node_id[..8])
            );
            result.remote_node_id = Some(hello_response.node_id.clone());

            // Add this peer to our peer tables
            {
                let mut s = state.lock().unwrap();
                for collection_id in &hello_response.collections {
                    if let Some(table) = s.peer_tables.get_mut(collection_id) {
                        // Add with multiaddr based on the connection address
                        let multiaddr = format!(
                            "/ip4/{}/tcp/4001",
                            peer_addr.split(':').next().unwrap_or("0.0.0.0")
                        );
                        table.upsert(hello_response.node_id.clone(), vec![multiaddr], 0.0);
                        log_debug!(
                            "[BOOTSTRAP] Added {} to peer table for collection {}",
                            hex::encode(&hello_response.node_id[..8]),
                            collection_id
                        );
                    }
                }
            }
        }
        Ok(Message::Error(e)) => {
            result.error = Some(format!(
                "Remote returned error: {} (code {})",
                e.message, e.code
            ));
            log_info!("[BOOTSTRAP]Error from {}: {}", peer_addr, e.message);
            return result;
        }
        Ok(other) => {
            result.error = Some(format!("Unexpected response: {:?}", other.message_type()));
            return result;
        }
        Err(e) => {
            result.error = Some(e);
            return result;
        }
    }

    // Request peers for each collection we're interested in
    for collection_id in &collections {
        log_info!(
            "[BOOTSTRAP] Requesting peers for {} from {}...",
            collection_id,
            peer_addr
        );

        let get_peers = dcpp_wire_protocol::messages::GetPeersMessage::new(collection_id);
        if let Err(e) = send_message_to_stream(&mut stream, &writer, &Message::GetPeers(get_peers))
        {
            log_warn!("[BOOTSTRAP] Failed to send GET_PEERS: {}", e);
            continue;
        }

        match receive_message_from_stream(&mut stream, &mut reader) {
            Ok(Message::Peers(peers_response)) => {
                log_info!(
                    "[BOOTSTRAP] Received {} peers for {} from {}",
                    peers_response.peers.len(),
                    collection_id,
                    peer_addr
                );

                // Store discovered peers
                result
                    .discovered_peers
                    .insert(collection_id.clone(), peers_response.peers.clone());

                // Add peers to our peer table
                {
                    let mut s = state.lock().unwrap();
                    if let Some(table) = s.peer_tables.get_mut(collection_id) {
                        for peer in &peers_response.peers {
                            table.upsert(
                                peer.node_id.clone(),
                                peer.multiaddrs.clone(),
                                peer.coverage,
                            );
                        }
                        log_debug!(
                            "[BOOTSTRAP] Updated peer table for {}: {} total peers",
                            collection_id,
                            table.len()
                        );
                    }
                }
            }
            Ok(Message::Error(e)) => {
                log_warn!(
                    "[BOOTSTRAP] Error getting peers for {}: {}",
                    collection_id,
                    e.message
                );
            }
            Ok(other) => {
                log_warn!(
                    "[BOOTSTRAP] Unexpected response for GET_PEERS: {:?}",
                    other.message_type()
                );
            }
            Err(e) => {
                log_warn!(
                    "[BOOTSTRAP] Failed to receive peers for {}: {}",
                    collection_id,
                    e
                );
            }
        }
    }

    // Send GOODBYE before closing
    let goodbye = dcpp_wire_protocol::messages::GoodbyeMessage::shutdown();
    let _ = send_message_to_stream(&mut stream, &writer, &Message::Goodbye(goodbye));

    log_info!("[BOOTSTRAP]Completed bootstrap from {}", peer_addr);
    result
}

/// Run the bootstrap process in a background thread
fn run_bootstrap(state: Arc<Mutex<DaemonState>>) {
    use dcpp_wire_protocol::dht::BootstrapConfig;

    let (mut bootstrap_peers, enable_dns, dns_domain, enable_ipns, ipns_name) = {
        let s = state.lock().unwrap();
        (
            s.config.bootstrap_peers.clone(),
            s.config.enable_dns_discovery,
            s.config.dns_discovery_domain.clone(),
            s.config.enable_ipns_discovery,
            s.config.ipns_discovery_name.clone(),
        )
    };

    bootstrap_peers = bootstrap_peers
        .into_iter()
        .filter_map(|peer| normalize_bootstrap_peer_for_tcp(&peer))
        .collect();

    // If no CLI bootstrap peers, try DNS/IPNS discovery (RFC Section 9.3)
    if bootstrap_peers.is_empty() && (enable_dns || enable_ipns) {
        log_info!("[BOOTSTRAP]No bootstrap peers specified. Attempting DNS TXT/IPNS discovery...");

        let mut bootstrap_config = BootstrapConfig::default();

        if enable_dns {
            let domain = dns_domain
                .as_deref()
                .unwrap_or("_dcpp-bootstrap.dcpp.network");
            bootstrap_config = bootstrap_config.with_dns_discovery(domain);
        }

        if enable_ipns {
            let name = ipns_name
                .as_deref()
                .unwrap_or("/ipns/bootstrap.dcpp.network");
            bootstrap_config = bootstrap_config.with_ipns_fallback(name);
        }

        let discovered = bootstrap_config.discover_peers();
        if !discovered.is_empty() {
            log_info!(
                "[BOOTSTRAP]Discovered {} peer(s) via DNS/IPNS",
                discovered.len()
            );
            // Convert multiaddrs to host:port format for TCP connection
            for multiaddr in discovered {
                if let Some(addr) = parse_multiaddr_to_tcp(&multiaddr) {
                    bootstrap_peers.push(addr);
                }
            }
        }
    }

    if bootstrap_peers.is_empty() {
        log_info!("[BOOTSTRAP] No bootstrap peers available (CLI or discovery)");
        return;
    }

    log_info!(
        "[BOOTSTRAP] Starting bootstrap with {} peers: {:?}",
        bootstrap_peers.len(),
        bootstrap_peers
    );

    // Bootstrap from each configured peer
    let mut all_discovered_peers: HashMap<String, Vec<PeerInfo>> = HashMap::new();

    for peer_addr in &bootstrap_peers {
        let result = bootstrap_from_peer(peer_addr, &state);

        if result.error.is_none() {
            // Collect discovered peers for recursive bootstrap
            for (collection_id, peers) in result.discovered_peers {
                all_discovered_peers
                    .entry(collection_id)
                    .or_default()
                    .extend(peers);
            }
        }
    }

    // Recursive bootstrap: connect to discovered peers
    // Note: We limit this to avoid infinite recursion
    let max_recursive_peers = 5;
    let mut connected_addrs: std::collections::HashSet<String> =
        bootstrap_peers.iter().cloned().collect();

    for peers in all_discovered_peers.values() {
        for peer in peers.iter().take(max_recursive_peers) {
            // Extract address from multiaddrs
            for multiaddr in &peer.multiaddrs {
                // Parse multiaddr like "/ip4/192.168.1.10/tcp/4001"
                if let Some(addr) = parse_multiaddr_to_tcp(multiaddr) {
                    if !connected_addrs.contains(&addr) {
                        log_info!("[BOOTSTRAP]Recursive bootstrap to discovered peer {}", addr);
                        connected_addrs.insert(addr.clone());
                        let _ = bootstrap_from_peer(&addr, &state);
                    }
                }
            }
        }
    }

    // Print final peer table status and fire BootstrapComplete event
    {
        let mut s = state.lock().unwrap();
        let total_peers: usize = s.peer_tables.values().map(|t| t.len()).sum();
        log_info!("[BOOTSTRAP] Bootstrap complete. Peer table status:");
        for (collection_id, table) in &s.peer_tables {
            log_debug!("  {}: {} peers", collection_id, table.len());
        }

        // Fire BootstrapComplete event to transition to Ready or Degraded
        s.process_state_event(StateEvent::BootstrapComplete {
            peer_count: total_peers,
        });
    }
}

/// Parse a multiaddr string like "/ip4/192.168.1.10/tcp/4001" to "192.168.1.10:4001"
fn parse_multiaddr_to_tcp(multiaddr: &str) -> Option<String> {
    let parts: Vec<&str> = multiaddr.split('/').collect();
    let mut ip = None;
    let mut port = None;

    let mut i = 0;
    while i < parts.len() {
        match parts[i] {
            "ip4" | "ip6" => {
                if i + 1 < parts.len() {
                    ip = Some(parts[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "tcp" | "udp" => {
                if i + 1 < parts.len() {
                    port = Some(parts[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    match (ip, port) {
        (Some(ip), Some(port)) => Some(format!("{}:{}", ip, port)),
        _ => None,
    }
}

fn normalize_bootstrap_peer_for_tcp(peer: &str) -> Option<String> {
    if peer.starts_with('/') {
        if let Some(addr) = parse_multiaddr_to_tcp(peer) {
            return Some(addr);
        }
        log_warn!(
            "[BOOTSTRAP]Skipping invalid multiaddr for TCP bootstrap: {}",
            peer
        );
        return None;
    }

    Some(peer.to_string())
}

/// Parse command-line arguments
fn parse_args() -> DaemonConfig {
    let args: Vec<String> = std::env::args().collect();
    let mut config = DaemonConfig::default();
    #[cfg(feature = "encryption")]
    let mut pending_kms_region: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            "--version" | "-V" => {
                println!("dcpp-daemon {} ({})", VERSION, PROTOCOL_ID);
                std::process::exit(0);
            }
            "--listen" | "-l" => {
                i += 1;
                if i < args.len() {
                    config.listen_addrs = vec![args[i].clone()];
                }
            }
            "--collection" | "-c" => {
                i += 1;
                if i < args.len() {
                    config.collections.push(args[i].clone());
                }
            }
            "--bootstrap" | "-b" => {
                i += 1;
                if i < args.len() {
                    config.bootstrap_peers.push(args[i].clone());
                }
            }
            "--bootstrap-dns" => {
                config.enable_dns_discovery = true;
                // Check if next arg is a domain (not another flag)
                if i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    i += 1;
                    config.dns_discovery_domain = Some(args[i].clone());
                }
            }
            "--bootstrap-ipns" => {
                config.enable_ipns_discovery = true;
                // Check if next arg is an IPNS name (not another flag)
                if i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    i += 1;
                    config.ipns_discovery_name = Some(args[i].clone());
                }
            }
            "--mdns" => {
                config.enable_mdns = true;
            }
            "--no-bootstrap-discovery" => {
                config.enable_dns_discovery = false;
                config.enable_ipns_discovery = false;
            }
            "--verify-chain" => {
                config.verify_chain = true;
            }
            "--transport" | "-t" => {
                i += 1;
                if i < args.len() {
                    match args[i].to_lowercase().as_str() {
                        "tcp" => config.transport = Transport::Tcp,
                        "libp2p" => {
                            #[cfg(feature = "libp2p-host")]
                            {
                                config.transport = Transport::Libp2p;
                            }
                            #[cfg(not(feature = "libp2p-host"))]
                            {
                                eprintln!(
                                    "Error: libp2p transport requires --features libp2p-host"
                                );
                                eprintln!("Rebuild with: cargo build --features libp2p-host");
                                std::process::exit(1);
                            }
                        }
                        other => {
                            eprintln!("Unknown transport: {}. Use 'tcp' or 'libp2p'", other);
                            std::process::exit(1);
                        }
                    }
                }
            }
            "--data-dir" | "-d" => {
                i += 1;
                if i < args.len() {
                    config.data_dir = args[i].clone();
                }
            }
            "--debug" => {
                config.log_level = LogLevel::Debug;
            }
            // --- Logging Configuration (Phase 5B) ---
            "--log-format" => {
                i += 1;
                if i < args.len() {
                    match args[i].to_lowercase().as_str() {
                        "text" => config.log_format = LogFormat::Text,
                        "json" => config.log_format = LogFormat::Json,
                        "pretty" => config.log_format = LogFormat::Pretty,
                        other => {
                            eprintln!(
                                "Unknown log format: {}. Use 'text', 'json', or 'pretty'",
                                other
                            );
                            std::process::exit(1);
                        }
                    }
                }
            }
            // --- Encryption CLI Arguments (Phase 4) ---
            "--encryption" => {
                #[cfg(feature = "encryption")]
                {
                    config.encryption.enabled = true;
                }
                #[cfg(not(feature = "encryption"))]
                {
                    eprintln!("Error: encryption support requires --features encryption");
                    std::process::exit(1);
                }
            }
            "--encryption-scope" => {
                i += 1;
                if i < args.len() {
                    #[cfg(feature = "encryption")]
                    {
                        if let Ok(scope) = EncryptionScope::from_str(&args[i]) {
                            config.encryption.scope = scope;
                            config.encryption.enabled = true;
                        } else {
                            eprintln!(
                                "Unknown encryption scope: {}. Use 'at-rest', 'ingest', or 'wire'",
                                args[i]
                            );
                            std::process::exit(1);
                        }
                    }
                    #[cfg(not(feature = "encryption"))]
                    {
                        eprintln!("Error: encryption support requires --features encryption");
                        std::process::exit(1);
                    }
                }
            }
            "--encryption-at-rest" => {
                #[cfg(feature = "encryption")]
                {
                    config.encryption.at_rest = true;
                    config.encryption.enabled = true;
                }
                #[cfg(not(feature = "encryption"))]
                {
                    eprintln!("Error: encryption support requires --features encryption");
                    std::process::exit(1);
                }
            }
            "--no-encryption-at-rest" => {
                #[cfg(feature = "encryption")]
                {
                    config.encryption.at_rest = false;
                    config.encryption.enabled = true;
                }
                #[cfg(not(feature = "encryption"))]
                {
                    eprintln!("Error: encryption support requires --features encryption");
                    std::process::exit(1);
                }
            }
            "--encryption-key-env" => {
                i += 1;
                if i < args.len() {
                    #[cfg(feature = "encryption")]
                    {
                        config.encryption.enabled = true;
                        config.encryption.key_source = KeySource::Env {
                            var: args[i].clone(),
                        };
                        pending_kms_region = None;
                    }
                    #[cfg(not(feature = "encryption"))]
                    {
                        eprintln!("Error: encryption support requires --features encryption");
                        std::process::exit(1);
                    }
                }
            }
            "--encryption-key-file" => {
                i += 1;
                if i < args.len() {
                    #[cfg(feature = "encryption")]
                    {
                        config.encryption.enabled = true;
                        config.encryption.key_source = KeySource::File {
                            path: PathBuf::from(&args[i]),
                        };
                        pending_kms_region = None;
                    }
                    #[cfg(not(feature = "encryption"))]
                    {
                        eprintln!("Error: encryption support requires --features encryption");
                        std::process::exit(1);
                    }
                }
            }
            "--encryption-kms-region" => {
                i += 1;
                if i < args.len() {
                    #[cfg(feature = "encryption")]
                    {
                        config.encryption.enabled = true;
                        let region = args[i].clone();
                        match &mut config.encryption.key_source {
                            KeySource::AwsKms { region: slot, .. } => {
                                *slot = Some(region);
                            }
                            _ => {
                                pending_kms_region = Some(region);
                            }
                        }
                    }
                    #[cfg(not(feature = "encryption"))]
                    {
                        eprintln!("Error: encryption support requires --features encryption");
                        std::process::exit(1);
                    }
                }
            }
            "--encryption-kms-key" => {
                i += 1;
                if i < args.len() {
                    #[cfg(feature = "encryption")]
                    {
                        config.encryption.enabled = true;
                        let region = pending_kms_region.take();
                        config.encryption.key_source = KeySource::AwsKms {
                            region,
                            encrypted_key_b64: args[i].clone(),
                        };
                    }
                    #[cfg(not(feature = "encryption"))]
                    {
                        eprintln!("Error: encryption support requires --features encryption");
                        std::process::exit(1);
                    }
                }
            }
            // --- BitTorrent CLI Arguments (Phase 2) ---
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
                config.bt_enable_dht = false;
                config.bt_dht_bootstrap.clear();
            }
            "--bt-no-pex" => {
                config.bt_enable_pex = false;
            }
            "--bt-upload-limit" => {
                i += 1;
                if i < args.len() {
                    // Parse as KB/s and convert to bytes/sec
                    config.bt_max_upload_rate =
                        args[i].parse::<u64>().map(|kb| kb * 1024).unwrap_or(0);
                }
            }
            "--bt-download-limit" => {
                i += 1;
                if i < args.len() {
                    // Parse as KB/s and convert to bytes/sec
                    config.bt_max_download_rate =
                        args[i].parse::<u64>().map(|kb| kb * 1024).unwrap_or(0);
                }
            }
            "--initial-content" => {
                i += 1;
                if i < args.len() {
                    config.initial_content_dir = Some(PathBuf::from(&args[i]));
                }
            }
            // --- Ingest API CLI Arguments (Phase 3) ---
            #[cfg(feature = "ingest-api")]
            "--ingest-api" => {
                // Override default address if provided
                if i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    i += 1;
                    config.ingest_api_addr = Some(args[i].clone());
                }
                // Otherwise keep the default (0.0.0.0:8080)
            }
            #[cfg(feature = "ingest-api")]
            "--no-ingest-api" => {
                config.ingest_api_addr = None;
            }
            #[cfg(feature = "ingest-api")]
            "--ingest-max-size" => {
                i += 1;
                if i < args.len() {
                    // Parse as MB and convert to bytes
                    config.ingest_max_file_size = args[i]
                        .parse::<u64>()
                        .map(|mb| mb * 1024 * 1024)
                        .unwrap_or(100 * 1024 * 1024);
                }
            }
            #[cfg(feature = "ingest-api")]
            "--ingest-api-key" => {
                i += 1;
                if i < args.len() {
                    config.ingest_api_key = Some(args[i].clone());
                }
            }
            #[cfg(feature = "ingest-api")]
            "--ingest-debounce" => {
                i += 1;
                if i < args.len() {
                    config.ingest_regen_debounce = args[i].parse().unwrap_or(30);
                }
            }
            #[cfg(feature = "watch")]
            "--watch-dir" => {
                // Expects: --watch-dir PATH COLLECTION_ID
                if i + 2 < args.len() {
                    i += 1;
                    let path = PathBuf::from(&args[i]);
                    i += 1;
                    let collection_id = args[i].clone();
                    config.watch_dirs.push((path, collection_id));
                } else {
                    eprintln!("--watch-dir requires PATH and COLLECTION_ID arguments");
                    std::process::exit(1);
                }
            }
            // --- External Address Configuration (NAT Traversal / WAN Deployment) ---
            "--advertise-addr" => {
                i += 1;
                if i < args.len() {
                    config.advertise_addrs.push(args[i].clone());
                }
            }
            "--external-addr-source" => {
                i += 1;
                if i < args.len() {
                    match args[i].to_lowercase().as_str() {
                        "none" => config.external_addr_source = ExternalAddrSource::None,
                        "static" => config.external_addr_source = ExternalAddrSource::Static,
                        "http" => config.external_addr_source = ExternalAddrSource::Http,
                        "env" => config.external_addr_source = ExternalAddrSource::Env,
                        other => {
                            eprintln!("Unknown external-addr-source: {}. Use 'none', 'static', 'http', or 'env'", other);
                            std::process::exit(1);
                        }
                    }
                }
            }
            "--external-addr" => {
                i += 1;
                if i < args.len() {
                    config.external_addr = Some(args[i].clone());
                }
            }
            "--enable-relay" => {
                config.enable_relay = true;
            }
            "--enable-hole-punch" => {
                config.enable_hole_punch = true;
            }
            "--dial-timeout" => {
                i += 1;
                if i < args.len() {
                    config.dial_timeout_secs = args[i].parse().unwrap_or(30);
                }
            }
            _ => {
                eprintln!("Unknown argument: {}", args[i]);
                std::process::exit(1);
            }
        }
        i += 1;
    }

    #[cfg(feature = "encryption")]
    {
        if pending_kms_region.is_some() {
            eprintln!("--encryption-kms-region requires --encryption-kms-key");
            std::process::exit(1);
        }
    }

    config
}

/// Compute base external addresses (without /p2p/<peer_id> suffix).
///
/// These are passed to libp2p's add_external_address() which handles
/// peer ID suffixing automatically when advertising via Identify.
fn compute_external_addrs_base(config: &DaemonConfig) -> Vec<String> {
    let mut external_addrs: Vec<String> = Vec::new();

    // Start with explicitly configured advertise_addrs (strip any /p2p/ suffix)
    // and convert host:port format to multiaddr if needed
    for addr in &config.advertise_addrs {
        let base_addr = strip_peer_id_suffix(addr);
        let multiaddr_str = to_multiaddr_string(&base_addr);
        external_addrs.push(multiaddr_str);
    }

    // Compute external address based on source
    match config.external_addr_source {
        ExternalAddrSource::None => {
            // No external address discovery
        }
        ExternalAddrSource::Static => {
            if let Some(ref external) = config.external_addr {
                let base_addr = strip_peer_id_suffix(external);
                let multiaddr_str = to_multiaddr_string(&base_addr);
                external_addrs.push(multiaddr_str);
            }
        }
        ExternalAddrSource::Http => {
            // Fetch public IP from HTTP service
            if let Some(public_ip) = fetch_public_ip() {
                let port = extract_port_from_addr(&config.listen_addrs[0]);
                let addr = format!("/ip4/{}/tcp/{}", public_ip, port);
                external_addrs.push(addr);
            }
        }
        ExternalAddrSource::Env => {
            if let Ok(env_addr) = std::env::var("DCPP_EXTERNAL_ADDR") {
                let base_addr = strip_peer_id_suffix(&env_addr);
                let multiaddr_str = to_multiaddr_string(&base_addr);
                external_addrs.push(multiaddr_str);
            }
        }
    }

    external_addrs
}

/// Strip /p2p/<peer_id> suffix from a multiaddr string if present.
fn strip_peer_id_suffix(addr: &str) -> String {
    if let Some(idx) = addr.find("/p2p/") {
        addr[..idx].to_string()
    } else {
        addr.to_string()
    }
}

/// Convert an address to proper multiaddr format.
/// Handles both host:port (e.g., "0.0.0.0:4001") and multiaddr formats.
fn to_multiaddr_string(addr: &str) -> String {
    // Already in multiaddr format
    if addr.starts_with('/') {
        return addr.to_string();
    }

    // Parse host:port format
    if let Some(colon_pos) = addr.rfind(':') {
        let host = &addr[..colon_pos];
        let port = &addr[colon_pos + 1..];

        // Determine if IPv4 or IPv6
        if host.contains(':') || host.starts_with('[') {
            // IPv6: strip brackets if present
            let clean_host = host.trim_start_matches('[').trim_end_matches(']');
            format!("/ip6/{}/tcp/{}", clean_host, port)
        } else {
            format!("/ip4/{}/tcp/{}", host, port)
        }
    } else {
        // No port found, return as-is (shouldn't happen in practice)
        addr.to_string()
    }
}

/// Compute advertised addresses based on configuration.
///
/// This determines what multiaddrs are announced to peers and included
/// in DHT provider records. For nodes behind NAT, this should include
/// externally routable addresses.
fn compute_advertise_addrs(config: &DaemonConfig, local_peer_id: &str) -> Vec<String> {
    let mut advertise_addrs: Vec<String> = Vec::new();

    // Start with explicitly configured advertise_addrs
    if !config.advertise_addrs.is_empty() {
        advertise_addrs.extend(config.advertise_addrs.clone());
        log_info!(
            "Using {} explicitly configured advertise address(es)",
            config.advertise_addrs.len()
        );
    }

    // Compute external address based on source
    match config.external_addr_source {
        ExternalAddrSource::None => {
            // Use listen addresses as-is (default behavior)
        }
        ExternalAddrSource::Static => {
            if let Some(ref external) = config.external_addr {
                let mut addr = external.clone();
                // Ensure /p2p/<peer_id> suffix if we have a peer ID
                if !local_peer_id.is_empty() && !addr.contains("/p2p/") {
                    addr = format!("{}/p2p/{}", addr, local_peer_id);
                }
                advertise_addrs.push(addr.clone());
                log_info!("External address (static): {}", addr);
            } else {
                log_warn!("external_addr_source=static but no external_addr configured");
            }
        }
        ExternalAddrSource::Http => {
            // Fetch public IP from HTTP service
            if let Some(public_ip) = fetch_public_ip() {
                // Extract port from first listen address
                let port = extract_port_from_addr(&config.listen_addrs[0]);
                let mut addr = format!("/ip4/{}/tcp/{}", public_ip, port);
                if !local_peer_id.is_empty() {
                    addr = format!("{}/p2p/{}", addr, local_peer_id);
                }
                advertise_addrs.push(addr.clone());
                log_info!("External address (http): {}", addr);
            } else {
                log_warn!("Failed to fetch public IP via HTTP");
            }
        }
        ExternalAddrSource::Env => {
            if let Ok(env_addr) = std::env::var("DCPP_EXTERNAL_ADDR") {
                let mut addr = env_addr;
                if !local_peer_id.is_empty() && !addr.contains("/p2p/") {
                    addr = format!("{}/p2p/{}", addr, local_peer_id);
                }
                advertise_addrs.push(addr.clone());
                log_info!("External address (env): {}", addr);
            } else {
                log_warn!("external_addr_source=env but DCPP_EXTERNAL_ADDR not set");
            }
        }
    }

    // If no external addresses computed, use listen addresses
    if advertise_addrs.is_empty() {
        for listen_addr in &config.listen_addrs {
            // Convert host:port to proper multiaddr format if needed
            let mut addr = to_multiaddr_string(listen_addr);
            if !local_peer_id.is_empty() && !addr.contains("/p2p/") {
                addr = format!("{}/p2p/{}", addr, local_peer_id);
            }
            advertise_addrs.push(addr);
        }
        log_debug!("Using listen addresses as advertise addresses");
    }

    advertise_addrs
}

/// Fetch public IP from HTTP service (for external_addr_source=http)
#[cfg(feature = "bootstrap-discovery")]
fn fetch_public_ip() -> Option<String> {
    let services = [
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com",
    ];

    let client = match reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(_) => return None,
    };

    for service_url in &services {
        if let Ok(response) = client.get(*service_url).send() {
            if let Ok(ip) = response.text() {
                let ip = ip.trim().to_string();
                // Validate it looks like an IP
                if !ip.is_empty() && (ip.matches('.').count() == 3 || ip.contains(':')) {
                    log_debug!("Fetched public IP from {}: {}", service_url, ip);
                    return Some(ip);
                }
            }
        }
    }

    None
}

/// Fetch public IP stub when bootstrap-discovery feature is not enabled
#[cfg(not(feature = "bootstrap-discovery"))]
fn fetch_public_ip() -> Option<String> {
    log_warn!("HTTP IP discovery requires --features bootstrap-discovery");
    None
}

/// Extract TCP port from a multiaddr or host:port string
fn extract_port_from_addr(addr: &str) -> u16 {
    // Try multiaddr format first: /ip4/.../tcp/PORT
    if let Some(pos) = addr.find("/tcp/") {
        let port_str = &addr[pos + 5..];
        if let Some(end) = port_str.find('/') {
            if let Ok(port) = port_str[..end].parse() {
                return port;
            }
        } else if let Ok(port) = port_str.parse() {
            return port;
        }
    }

    // Try host:port format
    if let Some(pos) = addr.rfind(':') {
        if let Ok(port) = addr[pos + 1..].parse() {
            return port;
        }
    }

    4001 // Default DCPP port
}

/// Run the periodic maintenance loop.
///
/// Tasks (run at different intervals):
/// - Torrent progress (30 seconds) - update download progress for syncing collections
/// - Bootstrap refresh (1 hour) - if peer count < 5
/// - Health probing (24 hours) - send HEALTH_PROBE to top peers
/// - Peer cleanup (1 hour) - call table.cleanup_stale()
fn run_maintenance_loop(state: Arc<Mutex<DaemonState>>) {
    // Intervals
    const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30); // Check every 30 seconds
    const PEER_CLEANUP_INTERVAL: Duration = Duration::from_secs(3600); // 1 hour
    const HEALTH_PROBE_INTERVAL: Duration = Duration::from_secs(86400); // 24 hours
    const BOOTSTRAP_REFRESH_INTERVAL: Duration = Duration::from_secs(3600); // 1 hour
    const TORRENT_PROGRESS_INTERVAL: Duration = Duration::from_secs(30); // 30 seconds
    const MIN_PEERS_PER_COLLECTION: usize = 5;

    let mut last_peer_cleanup = std::time::Instant::now();
    let mut last_health_probe = std::time::Instant::now();
    let mut last_bootstrap_refresh = std::time::Instant::now();
    let mut last_torrent_progress = std::time::Instant::now();

    log_info!("[MAINTENANCE]Started maintenance loop");

    loop {
        thread::sleep(MAINTENANCE_INTERVAL);

        let now = std::time::Instant::now();

        // Torrent progress update (every 30 seconds) - Phase 2.5
        if now.duration_since(last_torrent_progress) >= TORRENT_PROGRESS_INTERVAL {
            update_torrent_progress(&state);
            last_torrent_progress = now;
        }

        // Peer cleanup (every hour)
        if now.duration_since(last_peer_cleanup) >= PEER_CLEANUP_INTERVAL {
            let mut s = state.lock().unwrap();
            let mut total_removed = 0;

            for (collection_id, table) in &mut s.peer_tables {
                let before = table.len();
                table.cleanup_stale();
                let after = table.len();
                let removed = before - after;
                if removed > 0 {
                    log_debug!(
                        "[MAINTENANCE] Cleaned up {} stale peer(s) from {}",
                        removed,
                        collection_id
                    );
                    total_removed += removed;
                }
            }

            if total_removed > 0 {
                log_info!("[MAINTENANCE]Total peers removed: {}", total_removed);
            }

            last_peer_cleanup = now;
        }

        // Bootstrap refresh (every hour, if peer count low)
        if now.duration_since(last_bootstrap_refresh) >= BOOTSTRAP_REFRESH_INTERVAL {
            let needs_refresh = {
                let s = state.lock().unwrap();
                s.peer_tables
                    .values()
                    .any(|table| table.len() < MIN_PEERS_PER_COLLECTION)
            };

            if needs_refresh {
                log_info!("[MAINTENANCE]Low peer count detected, refreshing bootstrap...");
                run_bootstrap(Arc::clone(&state));
            }

            last_bootstrap_refresh = now;
        }

        // Health probing (every 24 hours)
        if now.duration_since(last_health_probe) >= HEALTH_PROBE_INTERVAL {
            log_info!("[MAINTENANCE]Starting health probe round...");

            // Get list of peers to probe
            let peers_to_probe: Vec<(String, Vec<u8>, String)> = {
                let s = state.lock().unwrap();
                let mut peers = Vec::new();

                for (collection_id, table) in &s.peer_tables {
                    for peer in table.get_top_peers(10) {
                        if let Some(addr) = peer.multiaddrs.first() {
                            peers.push((collection_id.clone(), peer.node_id.clone(), addr.clone()));
                        }
                    }
                }

                peers
            };

            // Probe each peer
            for (collection_id, node_id, multiaddr) in peers_to_probe {
                if let Some(addr) = parse_multiaddr_to_tcp(&multiaddr) {
                    let (success, rtt_ms) = probe_peer(&addr, &collection_id);

                    // Record health probe metrics (Phase 5A)
                    #[cfg(feature = "metrics")]
                    {
                        dcpp_wire_protocol::metrics::record_health_probe_sent(success);
                        if success {
                            // Convert ms to seconds for histogram
                            dcpp_wire_protocol::metrics::record_health_probe_latency(
                                rtt_ms / 1000.0,
                            );
                        }
                    }

                    // Record result
                    let mut s = state.lock().unwrap();
                    if let Some(table) = s.peer_tables.get_mut(&collection_id) {
                        if success {
                            table.record_probe_success(&node_id, rtt_ms as u32);
                        } else {
                            table.record_probe_failure(&node_id);
                        }
                    }
                }
            }

            log_info!("[MAINTENANCE]Health probe round complete");
            last_health_probe = now;
        }
    }
}

/// Probe a peer with a HEALTH_PROBE message.
///
/// Returns (success, rtt_ms).
fn probe_peer(addr: &str, collection_id: &str) -> (bool, f64) {
    let start = std::time::Instant::now();

    // Try to connect
    let mut stream = match TcpStream::connect_timeout(
        &addr
            .parse()
            .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap()),
        Duration::from_secs(10),
    ) {
        Ok(s) => s,
        Err(_) => return (false, 0.0),
    };

    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let writer = FrameWriter::new(FramingProfile::Profile1);
    let mut reader = FrameReader::new(FramingProfile::Profile1);

    // Create HEALTH_PROBE message
    let probe = dcpp_wire_protocol::HealthProbeMessage::new(collection_id, vec![]);
    let msg = Message::HealthProbe(probe);
    let payload = match msg.to_cbor() {
        Ok(p) => p,
        Err(_) => return (false, 0.0),
    };

    // Send probe
    let frame = match writer.encode(MessageType::HealthProbe, &payload) {
        Ok(f) => f,
        Err(_) => return (false, 0.0),
    };

    if stream.write_all(&frame).is_err() {
        return (false, 0.0);
    }

    // Read response
    let mut buf = [0u8; 4096];
    match stream.read(&mut buf) {
        Ok(0) => return (false, 0.0),
        Ok(n) => {
            if reader.extend(&buf[..n]).is_err() {
                return (false, 0.0);
            }

            if let Ok(Some((msg_type, _))) = reader.try_read_frame() {
                if msg_type == MessageType::HealthResponse {
                    let rtt_ms = start.elapsed().as_secs_f64() * 1000.0;
                    return (true, rtt_ms);
                }
            }
        }
        Err(_) => return (false, 0.0),
    }

    (false, 0.0)
}

fn print_help() {
    println!("DCPP Daemon - Distributed Content Preservation Protocol");
    println!();
    println!("USAGE:");
    println!("    dcpp_daemon [OPTIONS]");
    println!();
    println!("OPTIONS:");
    println!("    -h, --help                  Print this help message");
    println!("    -V, --version               Print version information");
    println!("    -t, --transport <MODE>      Transport mode: 'tcp' (default) or 'libp2p'");
    println!("    -l, --listen <ADDR>         Listen address (default: 0.0.0.0:4001)");
    println!("    -c, --collection <ID>       Collection ID to guard (can be repeated)");
    println!("    -d, --data-dir <PATH>       Data directory for storage (default: /data/dcpp)");
    println!("    -b, --bootstrap <ADDR>      Bootstrap peer address (can be repeated)");
    println!("    --bootstrap-dns [DOMAIN]    Enable DNS TXT bootstrap discovery");
    println!("                                (default: _dcpp-bootstrap.dcpp.network)");
    println!("    --bootstrap-ipns [NAME]     Enable IPNS bootstrap discovery");
    println!("                                (default: /ipns/bootstrap.dcpp.network)");
    println!("    --mdns                      Enable local mDNS peer discovery");
    println!("    --no-bootstrap-discovery    Disable automatic DNS/IPNS discovery");
    println!("    --verify-chain              Enable chain/DNS manifest verification");
    println!("                                (verifies manifest UCIs against external sources)");
    println!("    --debug                     Enable debug logging");
    println!("    --log-format <FORMAT>       Log output format: 'text', 'json', or 'pretty'");
    println!("                                  text   - Simple text format (default)");
    println!("                                  json   - Structured JSON for log aggregation");
    println!("                                  pretty - Colored terminal output with icons");
    println!();
    println!("ENCRYPTION OPTIONS (requires --features encryption):");
    println!("    --encryption              Enable encryption (default scope: ingest)");
    println!("    --encryption-scope <SCOPE> Set scope: 'at-rest', 'ingest', or 'wire'");
    println!("    --encryption-at-rest       Enable at-rest encryption (default)");
    println!("    --no-encryption-at-rest    Disable at-rest encryption");
    println!("    --encryption-key-env <VAR> Use base64 key from env var");
    println!("    --encryption-key-file <PATH> Use base64 key from file");
    println!("    --encryption-kms-region <REGION> AWS region for KMS decrypt");
    println!("    --encryption-kms-key <B64> KMS ciphertext blob (requires --features aws-kms)");
    println!("    Defaults: DCPP_ENCRYPTION_KEY_B64 or DCPP_ENCRYPTION_KEY_FILE");
    println!("    Scope notes: ingest encrypts before storage; at-rest encrypts storage only");
    println!("                wire scope is reserved for future transport support");
    println!();
    println!("BITTORRENT OPTIONS (RFC Section 12):");
    println!("    --bt-port <PORT>            BitTorrent listen port (default: 6881, 0=auto)");
    println!("    --bt-dht-bootstrap <ADDR>   DHT bootstrap node (can be repeated)");
    println!("    --bt-no-dht                 Disable BitTorrent DHT");
    println!("    --bt-no-pex                 Disable BitTorrent peer exchange");
    println!("    --bt-upload-limit <KB/S>    Max upload rate in KB/s (default: unlimited)");
    println!("    --bt-download-limit <KB/S>  Max download rate in KB/s (default: unlimited)");
    println!("    --initial-content <PATH>    Content directory for initial guardian mode");
    println!("                                (creates torrent and starts seeding)");
    println!();
    println!("HTTP API OPTIONS (requires --features ingest-api):");
    println!("    --ingest-api [ADDR]         Set HTTP API address (default: 0.0.0.0:8080)");
    println!("    --no-ingest-api             Disable HTTP API");
    println!("    --ingest-max-size <MB>      Max file size in MB (default: 100)");
    println!("    --ingest-api-key <KEY>      Require API key for authentication");
    println!("    --ingest-debounce <SECS>    Torrent regen debounce time (default: 30)");
    println!("    --watch-dir <PATH> <ID>     Watch directory for auto-ingest (requires --features watch)");
    println!();
    println!("NAT TRAVERSAL OPTIONS:");
    println!("    --advertise-addr <ADDR>     External address to advertise (can be repeated)");
    println!("                                Format: /ip4/<IP>/tcp/<PORT> or full multiaddr");
    println!("    --external-addr-source <SRC>  How to discover external address:");
    println!("                                  none   - Don't auto-discover (default)");
    println!("                                  static - Use --external-addr value");
    println!("                                  http   - Query ipify.org/icanhazip.com");
    println!("                                  env    - Use DCPP_EXTERNAL_ADDR env var");
    println!("    --external-addr <ADDR>      Static external address (for source=static)");
    println!("    --enable-relay              Enable libp2p relay client (for NAT traversal)");
    println!("    --enable-hole-punch         Enable hole punching (DCUtR protocol)");
    println!("    --dial-timeout <SECS>       Connection timeout in seconds (default: 30)");
    println!();
    println!("TRANSPORT MODES:");
    println!("    tcp      Raw TCP connections (for testing only)");
    println!("    libp2p   Production mode with TCP+QUIC transports, Noise/TLS encryption,");
    println!("             Yamux multiplexing, Kademlia DHT, and GossipSub");
    println!();
    println!("FRAMING:");
    println!("    This daemon uses full envelope framing (Profile1) with:");
    println!("    - Magic bytes (0x44435050)");
    println!("    - Version (0x0100)");
    println!("    - CRC32C payload checksum");
    println!("    - Request ID for correlation");
    println!();
    println!("EXAMPLES:");
    println!("    # TCP mode (testing)");
    println!("    dcpp_daemon -l 0.0.0.0:4001 -c eth:0xBC4CA0");
    println!("    dcpp_daemon -c eth:0xBC4CA0 -b 192.168.1.10:4001");
    println!();
    println!("    # libp2p mode (production)");
    println!("    dcpp_daemon --transport libp2p -c eth:0xBC4CA0");
    println!("    dcpp_daemon -t libp2p -b /ip4/192.168.1.10/tcp/4001 -c eth:0xBC4CA0");
    println!();
    println!("    # DNS/IPNS bootstrap discovery");
    println!("    dcpp_daemon --bootstrap-dns -c eth:0xBC4CA0");
    println!("    dcpp_daemon --bootstrap-dns custom.domain.com -c eth:0xBC4CA0");
    println!();
    println!("    # Manifest verification");
    println!("    dcpp_daemon --verify-chain -c eth:0xBC4CA0  (enables DNS/chain verification)");
    println!();
    println!("    # BitTorrent options (Phase 2)");
    println!("    dcpp_daemon -c eth:0xBC4CA0 --bt-port 6882");
    println!("    dcpp_daemon -c eth:0xBC4CA0 --bt-upload-limit 1024  (limit to 1 MB/s)");
    println!("    dcpp_daemon -c uuid:my-collection --initial-content ./my-content/");
    println!();
    println!("    # Ingest API (Phase 3)");
    println!("    dcpp_daemon -c test:collection --ingest-api");
    println!("    dcpp_daemon -c test:collection --ingest-api 0.0.0.0:9090");
    println!("    dcpp_daemon -c test:collection --ingest-api --ingest-api-key mysecret");
    println!(
        "    dcpp_daemon -c test:collection --ingest-api --watch-dir ./incoming test:collection"
    );
    println!();
    println!("BOOTSTRAP:");
    println!("    The --bootstrap flag specifies peer addresses to connect to on startup.");
    println!("    The daemon will exchange HELLO messages and request peers for each");
    println!("    configured collection, building its initial peer table.");
    println!();
    println!("    In libp2p mode, bootstrap addresses can include peer IDs for immediate");
    println!("    Kademlia routing, or omit them to discover via the identify protocol:");
    println!("      /ip4/192.168.1.10/tcp/4001/p2p/QmPeerId  (with peer ID - added to DHT)");
    println!("      /ip4/192.168.1.10/tcp/4001              (without - discovered via identify)");
    println!("      /ip4/192.168.1.10/udp/4001/quic-v1      (QUIC transport)");
    println!();
    println!("    Per RFC Section 9.3, DNS TXT and IPNS discovery are ENABLED by default.");
    println!("    When no --bootstrap peers are provided, the daemon will automatically");
    println!("    attempt peer discovery via DNS TXT records and IPNS fallback.");
    println!();
    println!("    Use --no-bootstrap-discovery to disable automatic discovery.");
}

/// Run the daemon in libp2p mode with Noise encryption and DHT/GossipSub
#[cfg(feature = "libp2p-host")]
fn run_libp2p_daemon(config: DaemonConfig) {
    log_info!("======================================================");
    log_info!("DCPP Daemon - PRODUCTION (libp2p)");
    log_info!("Protocol: {}", PROTOCOL_ID);
    log_info!("Version: {}", VERSION);
    log_info!("======================================================");
    log_info!("Transport: libp2p with Noise encryption");

    // Create tokio runtime
    let rt = Runtime::new().expect("Failed to create tokio runtime");

    rt.block_on(async {
        // Parse listen address as multiaddr
        let listen_addr_str = &config.listen_addrs[0];
        let listen_multiaddr: Multiaddr = if listen_addr_str.starts_with('/') {
            // Already a multiaddr
            listen_addr_str.parse().unwrap_or_else(|e| {
                log_error!("Invalid multiaddr {}: {}", listen_addr_str, e);
                std::process::exit(1);
            })
        } else {
            // Convert host:port to multiaddr
            let parts: Vec<&str> = listen_addr_str.split(':').collect();
            if parts.len() == 2 {
                format!("/ip4/{}/tcp/{}", parts[0], parts[1])
                    .parse()
                    .unwrap_or_else(|e| {
                        log_error!("Invalid address {}: {}", listen_addr_str, e);
                        std::process::exit(1);
                    })
            } else {
                log_error!("Invalid address format: {}", listen_addr_str);
                std::process::exit(1);
            }
        };

        // Parse bootstrap peers - supports both with and without peer ID
        // Format with peer ID: /ip4/x.x.x.x/tcp/port/p2p/PeerId
        // Format without peer ID: /ip4/x.x.x.x/tcp/port
        let mut bootstrap_peers: Vec<(PeerId, Multiaddr)> = Vec::new();
        let mut dial_only_addrs: Vec<Multiaddr> = Vec::new();

        // If no CLI bootstrap peers, try DNS/IPNS discovery (RFC Section 9.3)
        let mut discovered_addrs: Vec<String> = Vec::new();
        if config.bootstrap_peers.is_empty() && (config.enable_dns_discovery || config.enable_ipns_discovery) {
            log_info!("No bootstrap peers specified. Attempting DNS TXT/IPNS discovery...");

            use dcpp_wire_protocol::dht::BootstrapConfig;
            let mut bootstrap_config = BootstrapConfig::default();

            if config.enable_dns_discovery {
                let domain = config.dns_discovery_domain.as_deref().unwrap_or("_dcpp-bootstrap.dcpp.network");
                bootstrap_config = bootstrap_config.with_dns_discovery(domain);
            }

            if config.enable_ipns_discovery {
                let name = config.ipns_discovery_name.as_deref().unwrap_or("/ipns/bootstrap.dcpp.network");
                bootstrap_config = bootstrap_config.with_ipns_fallback(name);
            }

            discovered_addrs = bootstrap_config.discover_peers_async().await;
            if !discovered_addrs.is_empty() {
                log_info!("Discovered {} peer(s) via DNS/IPNS", discovered_addrs.len());
            }
        }

        // Combine CLI bootstrap peers with discovered peers
        let all_peer_strs: Vec<String> = config.bootstrap_peers.iter().cloned()
            .chain(discovered_addrs)
            .collect();

        for peer_str in &all_peer_strs {
            if let Ok(addr) = peer_str.parse::<Multiaddr>() {
                // Try to extract peer_id from the multiaddr
                if let Some(libp2p::multiaddr::Protocol::P2p(peer_id)) = addr.iter().find(|p| matches!(p, libp2p::multiaddr::Protocol::P2p(_))) {
                    // Remove the /p2p/... part from the addr for dialing
                    let dial_addr: Multiaddr = addr
                        .iter()
                        .filter(|p| !matches!(p, libp2p::multiaddr::Protocol::P2p(_)))
                        .collect();
                    bootstrap_peers.push((peer_id, dial_addr));
                } else {
                    // No peer ID - we'll dial directly and discover peer ID via identify
                    dial_only_addrs.push(addr);
                }
            } else {
                log_warn!("Invalid bootstrap multiaddr: {}", peer_str);
            }
        }

        // Compute external addresses for NAT traversal (without peer ID suffix)
        let external_addr_strs = compute_external_addrs_base(&config);
        let mut external_addrs: Vec<Multiaddr> = Vec::new();
        for addr_str in &external_addr_strs {
            match addr_str.parse::<Multiaddr>() {
                Ok(addr) => {
                    log_info!("External address: {}", addr);
                    external_addrs.push(addr);
                }
                Err(e) => {
                    log_warn!("Invalid external address '{}': {}", addr_str, e);
                }
            }
        }

        // Create libp2p host config
        let host_config = RealHostConfig {
            listen_addrs: vec![listen_multiaddr.clone()],
            bootstrap_peers: bootstrap_peers.clone(),
            dht_server_mode: true,
            idle_timeout: Duration::from_secs(config.dial_timeout_secs.max(60)),
            external_addrs,
            enable_relay: config.enable_relay,
            enable_hole_punch: config.enable_hole_punch,
            enable_mdns: config.enable_mdns,
        };

        // Create the host
        let mut host = match RealHost::new(host_config) {
            Ok(h) => h,
            Err(e) => {
                log_error!("Failed to create libp2p host: {}", e);
                std::process::exit(1);
            }
        };

        let local_peer_id = host.local_peer_id();
        log_info!("Local Peer ID: {}", local_peer_id);

        // Verify external addresses are registered with the swarm
        // These addresses are used by libp2p's Kademlia for DHT provider records
        // and by Identify protocol for peer advertisement
        let registered_external_addrs = host.external_addresses();
        if !registered_external_addrs.is_empty() {
            log_info!(
                "External addresses registered for DHT provider records: {:?}",
                registered_external_addrs
            );
        }

        // Compute full advertise addresses (with peer ID suffix) for reference
        let advertise_addrs = compute_advertise_addrs(&config, &local_peer_id.to_string());
        if !advertise_addrs.is_empty() {
            log_info!("Full advertise addresses (for peer exchange): {:?}", advertise_addrs);
        }

        log_info!("Collections: {:?}", config.collections);
        if config.verify_chain {
            log_info!("Chain/DNS verification enabled (--verify-chain)");
            log_warn!("Note: Chain and DNS adapters are not yet implemented. Collections using chain: or dns: schemes will be accepted with warnings.");
        }

        // Start listening
        if let Err(e) = host
            .start_listening(std::slice::from_ref(&listen_multiaddr))
            .await
        {
            log_error!("Failed to start listening: {}", e);
            std::process::exit(1);
        }
        log_info!("Listening on {}", listen_multiaddr);

        // Subscribe to collection topics
        for collection_id in &config.collections {
            let topic = format!("/dcpp/1.0/collection/{}", collection_id);
            if let Err(e) = host.subscribe(&topic) {
                log_warn!("Failed to subscribe to {}: {}", topic, e);
            } else {
                log_info!("Subscribed to topic: {}", topic);
            }

            // Start providing on DHT (Section 9.1: key = sha256("dcpp/1.0:" + collection_id))
            // Provider records include peer ID + external addresses registered with swarm
            let dht_key = dcpp_wire_protocol::signing::derive_public_dht_key(collection_id);
            // Log the DHT key hash for spec compliance verification
            let dht_key_hex: String = dht_key.iter().map(|b| format!("{:02x}", b)).collect();
            if let Err(e) = host.start_providing(dht_key.clone()) {
                log_warn!("Failed to start providing for {}: {}", collection_id, e);
            } else {
                let ext_addr_count = host.external_addresses().len();
                log_info!(
                    "Providing on DHT for: {} (key: {}..., {} external addr(s) in provider record)",
                    collection_id,
                    &dht_key_hex[..16], // First 8 bytes (16 hex chars) for brevity
                    ext_addr_count
                );
            }
        }

        // Bootstrap with known peers (those with peer IDs)
        if !bootstrap_peers.is_empty() {
            log_info!("Bootstrapping DHT with {} peers", bootstrap_peers.len());
            if let Err(e) = host.bootstrap(&bootstrap_peers).await {
                log_warn!("DHT bootstrap failed: {}", e);
            }
        }

        // Dial peers without peer IDs (will discover via identify protocol)
        for addr in &dial_only_addrs {
            log_info!("Dialing bootstrap peer: {}", addr);
            if let Err(e) = host.swarm_dial(addr.clone()) {
                log_warn!("Failed to dial {}: {}", addr, e);
            }
        }

        // Create shared state for message handling
        let state = Arc::new(Mutex::new(DaemonState::new(config.clone()).unwrap_or_else(|e| {
            log_error!("[FATAL]Failed to initialize daemon state: {}", e);
            std::process::exit(1);
        })));

        // Phase 2: Initial guardian setup if content directory is provided
        if let Some(ref content_dir) = config.initial_content_dir {
            if let Some(collection_id) = config.collections.first() {
                log_info!("Initial guardian mode: creating torrent from {:?}", content_dir);

                let collection_name = collection_id
                    .split(':')
                    .next_back()
                    .unwrap_or(collection_id);

                match become_initial_guardian(&state, collection_id, content_dir, collection_name) {
                    Ok(metadata) => {
                        log_info!("Initial guardian setup complete");
                        log_info!("Torrent info_hash: {}", hex::encode(metadata.info_hash));
                        log_info!("Magnet URI: {}", metadata.magnet_uri);
                    }
                    Err(e) => {
                        log_error!("Failed to become initial guardian: {}", e);
                        log_warn!("Continuing without BitTorrent seeding");
                    }
                }
            } else {
                log_warn!("--initial-content requires at least one collection (-c)");
            }
        }

        // Phase 3: Start Ingest API if enabled (libp2p mode)
        #[cfg(feature = "ingest-api")]
        let _ingest_handle = if let Some(ref addr) = config.ingest_api_addr {
            use dcpp_wire_protocol::ingest::{start_ingest_api_simple, IngestApiConfig};

            let ingest_config = IngestApiConfig {
                listen_addr: addr.clone(),
                max_file_size: config.ingest_max_file_size,
                rate_limit_rpm: 100,
                api_key: config.ingest_api_key.clone(),
                regen_debounce_secs: config.ingest_regen_debounce,
            };

            let storage = {
                let s = state.lock().unwrap();
                s.storage.clone()
            };

            match start_ingest_api_simple(ingest_config, storage) {
                Ok(handle) => {
                    log_info!("Ingest API listening on {}", addr);
                    log_info!("Note: Torrent regeneration runs on debounce timer ({} seconds)", config.ingest_regen_debounce);
                    Some(handle)
                }
                Err(e) => {
                    log_error!("Failed to start Ingest API: {}", e);
                    None
                }
            }
        } else {
            None
        };

        // Fire NodeStarted event to transition from Offline to Connecting
        {
            let mut s = state.lock().unwrap();
            s.process_state_event(StateEvent::NodeStarted);
        }

        // Gate BootstrapComplete on real connectivity, not attempted peer count.
        // This prevents the "Ready in microseconds" issue where we transition
        // before any actual connections are established.
        let actual_connected_peers = host.connected_peers().len();
        let bootstrap_attempted = bootstrap_peers.len() + dial_only_addrs.len();

        // Log bootstrap status for debugging
        if bootstrap_attempted > 0 && actual_connected_peers == 0 {
            log_info!(
                "[BOOTSTRAP] Attempted to dial {} peer(s), but no connections established yet. \
                 Starting in Degraded state - will auto-recover to Ready/Syncing/Guarding \
                 (based on collection state) once peers connect.",
                bootstrap_attempted
            );
        } else if bootstrap_attempted == 0 {
            log_info!(
                "[BOOTSTRAP] No bootstrap peers configured - running as bootstrap node. \
                 Other nodes should bootstrap to this node's address."
            );
        }

        // Fire BootstrapComplete with actual connected peer count
        // For standalone mode (no bootstrap), use 1 to indicate intentional standalone
        // Note: If peer_count is 0, we'll enter Degraded state temporarily, but the
        // state machine will auto-recover to Ready when PeerConnected events arrive.
        let peer_count = if bootstrap_attempted == 0 {
            1 // Standalone/bootstrap node - intentionally no peers
        } else {
            actual_connected_peers
        };

        {
            let mut s = state.lock().unwrap();
            s.process_state_event(StateEvent::BootstrapComplete { peer_count });
            // Log the actual state after bootstrap
            let state_str = match s.state_machine.node_state() {
                dcpp_wire_protocol::types::NodeState::Ready => "Ready",
                dcpp_wire_protocol::types::NodeState::Degraded => "Degraded (will auto-recover when peers connect)",
                dcpp_wire_protocol::types::NodeState::Connecting => "Connecting",
                other => {
                    log_debug!("[BOOTSTRAP] Unexpected state after bootstrap: {:?}", other);
                    "Unknown"
                }
            };
            log_info!("[BOOTSTRAP] Initial state: {}", state_str);
        }

        if actual_connected_peers > 0 {
            log_info!(
                "[BOOTSTRAP] Bootstrap complete with {} connected peer(s)",
                actual_connected_peers
            );
        }

        log_info!("Daemon is ready, waiting for connections...");

        // Provider reannouncement interval (spec 9.1: RECOMMENDED every 1 hour)
        // Configurable via DCPP_DHT_REANNOUNCE_INTERVAL for testing (default: 3600 seconds)
        let reannounce_secs: u64 = std::env::var("DCPP_DHT_REANNOUNCE_INTERVAL")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3600);
        log_info!("DHT re-announce interval: {} seconds", reannounce_secs);
        let mut reannounce_interval = tokio::time::interval(Duration::from_secs(reannounce_secs));
        reannounce_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip the first immediate tick - we just announced at startup
        reannounce_interval.tick().await;

        // Torrent progress update interval (Phase 2.5) - every 30 seconds
        let mut torrent_progress_interval = tokio::time::interval(Duration::from_secs(30));
        torrent_progress_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // ANNOUNCE publishing interval (Phase 2.6) - default every 10 minutes
        // More frequent than DHT reannounce since coverage may change
        // Configurable via DCPP_ANNOUNCE_INTERVAL for testing (default: 600 seconds)
        let announce_secs: u64 = std::env::var("DCPP_ANNOUNCE_INTERVAL")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(600);
        log_info!("GossipSub ANNOUNCE interval: {} seconds", announce_secs);
        let mut announce_interval = tokio::time::interval(Duration::from_secs(announce_secs));
        announce_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Don't skip first tick - publish immediately at startup for faster interop

        // Event loop with periodic reannouncement
        loop {
            tokio::select! {
                _ = reannounce_interval.tick() => {
                    // Re-announce as provider for all collections (spec 9.1: re-announce every 1 hour)
                    for collection_id in &config.collections {
                        let dht_key = dcpp_wire_protocol::signing::derive_public_dht_key(collection_id);
                        let dht_key_hex: String = dht_key.iter().map(|b| format!("{:02x}", b)).collect();
                        if let Err(e) = host.start_providing(dht_key) {
                            log_warn!("Failed to re-announce providing for {}: {}", collection_id, e);
                        } else {
                            log_debug!(
                                "Re-announced providing on DHT for: {} (key: {}...)",
                                collection_id,
                                &dht_key_hex[..16]
                            );
                        }
                    }
                    log_info!("DHT provider re-announcement complete for {} collection(s)", config.collections.len());
                }
                _ = torrent_progress_interval.tick() => {
                    // Phase 2.5: Update torrent progress for syncing collections
                    update_torrent_progress(&state);
                }
                _ = announce_interval.tick() => {
                    // Phase 2.6: Publish ANNOUNCE with real coverage via GossipSub
                    // RFC 5.1: "All DCPP messages MUST use a common envelope format on all transports"
                    match create_announce(&state) {
                        Ok(announce) => {
                            // Wrap in Message::Announce to serialize
                            let msg = Message::Announce(announce);
                            match msg.to_cbor() {
                                Ok(cbor_data) => {
                                    // RFC 5.1: Wrap CBOR payload with Profile1 envelope
                                    // RFC 5.1.2: Generate request_id for tracing notifications
                                    match Profile1::encode(MessageType::Announce, &cbor_data) {
                                        Ok(framed_data) => {
                                            let request_id = u32::from_be_bytes([
                                                framed_data[8], framed_data[9],
                                                framed_data[10], framed_data[11],
                                            ]);
                                            for collection_id in &config.collections {
                                                let topic = format!("/dcpp/1.0/collection/{}", collection_id);
                                                if let Err(e) = host.publish(&topic, framed_data.clone()) {
                                                    log_warn!("Failed to publish ANNOUNCE to {}: {}", topic, e);
                                                } else {
                                                    // Get coverage for this collection
                                                    let coverage = {
                                                        let s = state.lock().unwrap();
                                                        s.announced_coverage.get(collection_id).copied().unwrap_or(0.0)
                                                    };
                                                    log_info!(
                                                        "Published ANNOUNCE to {} (coverage: {:.1}%, request_id: 0x{:08X})",
                                                        topic, coverage * 100.0, request_id
                                                    );
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            log_warn!("Failed to frame ANNOUNCE: {}", e);
                                        }
                                    }
                                }
                                Err(e) => {
                                    log_warn!("Failed to serialize ANNOUNCE: {}", e);
                                }
                            }
                        }
                        Err(e) => {
                            log_warn!("Failed to create ANNOUNCE: {}", e);
                        }
                    }
                }
                Some(event) = host.next_event() => {
                match event {
                    HostEvent::NetworkLost => {
                        log_warn!("Network connectivity lost (no active peers)");
                        let host_info = HostEventInfo::NetworkLost;
                        if let Some(state_event) = convert_host_event_to_state_event(&host_info) {
                            let mut s = state.lock().unwrap();
                            s.process_state_event(state_event);
                        }
                    }
                    HostEvent::NetworkRestored => {
                        log_info!("Network connectivity restored");
                        let host_info = HostEventInfo::NetworkRestored;
                        if let Some(state_event) = convert_host_event_to_state_event(&host_info) {
                            let mut s = state.lock().unwrap();
                            s.process_state_event(state_event);
                        }
                    }
                    HostEvent::PeerConnected(peer_id) => {
                        log_info!("Peer connected: {}", peer_id);
                        // Convert to HostEventInfo for state machine processing
                        let host_info = HostEventInfo::PeerConnected {
                            peer_id: peer_id.to_bytes(),
                        };
                        if let Some(state_event) = convert_host_event_to_state_event(&host_info) {
                            let mut s = state.lock().unwrap();
                            s.process_state_event(state_event);
                        }
                    }
                    HostEvent::PeerDisconnected(peer_id) => {
                        log_info!("Peer disconnected: {}", peer_id);
                        // Convert to state event and process
                        let host_info = HostEventInfo::PeerDisconnected {
                            peer_id: peer_id.to_bytes(),
                        };
                        if let Some(state_event) = convert_host_event_to_state_event(&host_info) {
                            let mut s = state.lock().unwrap();
                            s.process_state_event(state_event);
                        }
                    }
                    HostEvent::DCPPRequest {
                        peer,
                        channel,
                        dcpp_request_id,
                        message_type,
                        payload,
                    } => {
                        log_info!("DCPP request from {} [req_id={}]: {:?}", peer, dcpp_request_id, message_type);

                        // Handle the message using existing handler
                        match handle_message(message_type, &payload, &state) {
                            Ok(Some(response)) => {
                                let response_type = response.message_type();
                                match response.to_cbor() {
                                    Ok(response_payload) => {
                                        if let Err(e) = host.send_dcpp_response(
                                            channel,
                                            dcpp_request_id,
                                            response_type,
                                            response_payload,
                                        ) {
                                            log_warn!("Failed to send response: {}", e);
                                        }
                                    }
                                    Err(e) => {
                                        log_warn!("Failed to serialize response: {}", e);
                                    }
                                }
                            }
                            Ok(None) => {
                                // No response needed (e.g., for ANNOUNCE)
                            }
                            Err(e) => {
                                log_warn!("Error handling message: {}", e);
                            }
                        }
                    }
                    HostEvent::DCPPResponse {
                        peer,
                        dcpp_request_id,
                        message_type,
                        ..
                    } => {
                        log_debug!(
                            "DCPP response from {}: {:?} (req_id={})",
                            peer, message_type, dcpp_request_id
                        );
                    }
                    HostEvent::ProviderFound { key, provider } => {
                        log_info!(
                            "Found provider {} for key {}",
                            provider,
                            hex::encode(&key[..8.min(key.len())])
                        );
                    }
                    HostEvent::GossipMessage { topic, data, source } => {
                        log_debug!(
                            "GossipSub message on {}: {} bytes from {:?}",
                            topic,
                            data.len(),
                            source
                        );

                        // RFC 5.1: "All DCPP messages MUST use a common envelope format on all transports"
                        // Decode Profile1 envelope first, then parse CBOR payload
                        match Profile1::decode_full(&data) {
                            Ok(frame) => {
                                // RFC 5.1.2: Log request_id for tracing notifications
                                if frame.message_type != MessageType::Announce {
                                    log_warn!(
                                        "Unexpected message type {:?} on GossipSub (expected ANNOUNCE), request_id: 0x{:08X}",
                                        frame.message_type, frame.request_id
                                    );
                                    continue;
                                }

                                // Parse CBOR payload from envelope
                                if let Ok(Message::Announce(announce)) = Message::from_cbor(MessageType::Announce, &frame.payload) {
                                    log_info!(
                                        "Received ANNOUNCE via GossipSub from {:?} (request_id: 0x{:08X})",
                                        hex::encode(&announce.node_id[..8]), frame.request_id
                                    );
                                    // Handle announce (update peer tables, verify signature, etc.)
                                    let _ = handle_message(MessageType::Announce, &frame.payload, &state);
                                } else {
                                    log_warn!(
                                        "Failed to parse ANNOUNCE CBOR payload, request_id: 0x{:08X}",
                                        frame.request_id
                                    );
                                }
                            }
                            Err(e) => {
                                log_warn!("Failed to decode GossipSub message envelope: {}", e);
                            }
                        }
                    }
                    HostEvent::DCPPRequestFailed { peer, error, .. } => {
                        // Note: Request failures are NOT treated as peer disconnections.
                        // A failed request could be transient (timeout, protocol error, etc.)
                        // and doesn't mean the peer is actually gone. PeerDisconnected events
                        // from libp2p will handle actual disconnections.
                        log_warn!("DCPP request to {} failed: {}", peer, error);
                    }
                    HostEvent::RelayReservationAccepted { relay_peer_id } => {
                        log_info!("Relay reservation accepted by {}", relay_peer_id);
                    }
                    HostEvent::RelayCircuitEstablished { relay_peer_id } => {
                        log_info!("Relay circuit established via {}", relay_peer_id);
                    }
                    HostEvent::RelayInboundCircuit { src_peer_id } => {
                        log_debug!("Inbound relay circuit from {}", src_peer_id);
                    }
                    HostEvent::HolePunchSucceeded { remote_peer_id } => {
                        log_info!("Hole punch succeeded to {}", remote_peer_id);
                    }
                }
                }
            }
        }
    });
}

/// Run the daemon in raw TCP mode (for testing)
fn run_tcp_daemon(config: DaemonConfig) {
    log_info!("======================================================");
    log_info!("DCPP Daemon - TEST MODE (raw TCP)");
    log_info!("Protocol: {}", PROTOCOL_ID);
    log_info!("Version: {}", VERSION);
    log_info!("======================================================");
    log_info!("Transport: Raw TCP (use --transport libp2p for production)");

    let state = Arc::new(Mutex::new(DaemonState::new(config.clone()).unwrap_or_else(
        |e| {
            log_error!("[FATAL]Failed to initialize daemon state: {}", e);
            std::process::exit(1);
        },
    )));

    {
        let s = state.lock().unwrap();
        log_info!("Node ID: {}", hex::encode(&s.key_pair.peer_id()[..8]));
        log_info!("Capabilities: {:?}", s.capabilities());
        log_info!("Collections: {:?}", config.collections);
        log_info!("Data directory: {}", config.data_dir);
        log_info!("Framing: Full Envelope (Profile1)");
        if !config.bootstrap_peers.is_empty() {
            log_info!("Bootstrap peers: {:?}", config.bootstrap_peers);
        }
        if config.enable_dns_discovery {
            let domain = config
                .dns_discovery_domain
                .as_deref()
                .unwrap_or("_dcpp-bootstrap.dcpp.network");
            log_info!("DNS discovery enabled: {}", domain);
        }
        if config.enable_ipns_discovery {
            let name = config
                .ipns_discovery_name
                .as_deref()
                .unwrap_or("/ipns/bootstrap.dcpp.network");
            log_info!("IPNS discovery enabled: {}", name);
        }
        if config.verify_chain {
            log_info!("Chain/DNS verification enabled (--verify-chain)");
            log_warn!("Note: Chain and DNS adapters are not yet implemented. Collections using chain: or dns: schemes will be accepted with warnings.");
        }
    }

    let listen_addr = &config.listen_addrs[0];
    log_info!("Listening on {}", listen_addr);

    let listener = match TcpListener::bind(listen_addr) {
        Ok(l) => l,
        Err(e) => {
            log_error!("Failed to bind to {}: {}", listen_addr, e);
            std::process::exit(1);
        }
    };

    // Phase 2: Initial guardian setup if content directory is provided
    if let Some(ref content_dir) = config.initial_content_dir {
        if let Some(collection_id) = config.collections.first() {
            log_info!(
                "Initial guardian mode: creating torrent from {:?}",
                content_dir
            );

            let collection_name = collection_id
                .split(':')
                .next_back()
                .unwrap_or(collection_id);

            match become_initial_guardian(&state, collection_id, content_dir, collection_name) {
                Ok(metadata) => {
                    log_info!("Initial guardian setup complete");
                    log_info!("Torrent info_hash: {}", hex::encode(metadata.info_hash));
                    log_info!("Magnet URI: {}", metadata.magnet_uri);
                }
                Err(e) => {
                    log_error!("Failed to become initial guardian: {}", e);
                    log_warn!("Continuing without BitTorrent seeding");
                }
            }
        } else {
            log_warn!("--initial-content requires at least one collection (-c)");
        }
    }

    // Phase 3: Start Ingest API if enabled
    #[cfg(feature = "ingest-api")]
    let _ingest_handle = if let Some(ref addr) = config.ingest_api_addr {
        use dcpp_wire_protocol::ingest::{start_ingest_api_simple, IngestApiConfig};

        let ingest_config = IngestApiConfig {
            listen_addr: addr.clone(),
            max_file_size: config.ingest_max_file_size,
            rate_limit_rpm: 100,
            api_key: config.ingest_api_key.clone(),
            regen_debounce_secs: config.ingest_regen_debounce,
        };

        let storage = {
            let s = state.lock().unwrap();
            s.storage.clone()
        };

        match start_ingest_api_simple(ingest_config, storage) {
            Ok(handle) => {
                log_info!("Ingest API listening on {}", addr);
                log_info!(
                    "Note: Torrent regeneration runs on debounce timer ({} seconds)",
                    config.ingest_regen_debounce
                );
                Some(handle)
            }
            Err(e) => {
                log_error!("Failed to start Ingest API: {}", e);
                None
            }
        }
    } else {
        None
    };

    // Phase 3: Start filesystem watcher if configured
    #[cfg(feature = "watch")]
    let _watcher_handle = if !config.watch_dirs.is_empty() {
        use dcpp_wire_protocol::ingest::{FsWatcher, WatchConfig};

        // We need the worker sender from the ingest API
        #[cfg(feature = "ingest-api")]
        if let Some(ref handle) = _ingest_handle {
            let watch_configs: Vec<WatchConfig> = config
                .watch_dirs
                .iter()
                .map(|(path, collection_id)| {
                    WatchConfig::new(path.clone(), collection_id.clone())
                        .with_recursive(true)
                        .with_ingest_existing(true)
                })
                .collect();

            match FsWatcher::start(
                watch_configs.clone(),
                handle.registry.clone(),
                handle.worker_sender.clone(),
            ) {
                Ok(watcher) => {
                    for (path, collection_id) in &config.watch_dirs {
                        log_info!("Watching {:?} -> {}", path, collection_id);
                    }
                    Some(watcher)
                }
                Err(e) => {
                    log_error!("Failed to start filesystem watcher: {}", e);
                    None
                }
            }
        } else {
            log_warn!("--watch-dir requires --ingest-api to be enabled");
            None
        }

        #[cfg(not(feature = "ingest-api"))]
        {
            log_warn!("--watch-dir requires ingest-api feature");
            None
        }
    } else {
        None
    };

    // Fire NodeStarted event to transition from Offline to Connecting
    {
        let mut s = state.lock().unwrap();
        s.process_state_event(StateEvent::NodeStarted);
    }

    log_info!("Daemon is starting, waiting for connections...");

    // Start bootstrap in background thread if bootstrap peers or discovery is configured
    let should_bootstrap = !config.bootstrap_peers.is_empty()
        || config.enable_dns_discovery
        || config.enable_ipns_discovery;

    if should_bootstrap {
        let bootstrap_state = Arc::clone(&state);
        thread::spawn(move || {
            // Small delay to ensure listener is ready
            thread::sleep(Duration::from_millis(100));
            run_bootstrap(bootstrap_state);
        });
    } else {
        // No bootstrap configured - this is the bootstrap node or standalone mode
        // Fire BootstrapComplete with 0 peers to indicate standalone mode
        let mut s = state.lock().unwrap();
        // Use peer_count=1 to indicate standalone mode is intentional and OK
        // (0 would transition to Degraded which is semantically wrong for standalone)
        s.process_state_event(StateEvent::BootstrapComplete { peer_count: 1 });
        log_info!(
            "No bootstrap peers configured - running as bootstrap node or in standalone mode. \
             Other nodes should bootstrap to this node's address. \
             This is expected for the first node in a network."
        );
    }

    log_info!("To test, use the Rust client or Python client:");
    log_info!("  cargo run --bin dcpp_client -- hello");
    log_info!("  cargo run --bin dcpp_client -- get-peers eth:0xBC4CA0");

    // Phase 5C: Install signal handlers for graceful shutdown
    install_signal_handlers();
    log_info!("Graceful shutdown: send SIGTERM or SIGINT (Ctrl+C) to stop");

    // Start maintenance loop in background thread
    let maintenance_state = Arc::clone(&state);
    thread::spawn(move || {
        run_maintenance_loop(maintenance_state);
    });

    // Set listener to non-blocking for shutdown check
    listener
        .set_nonblocking(true)
        .expect("Failed to set listener to non-blocking");

    // Accept connections with shutdown check (Phase 5C)
    loop {
        // Check for shutdown request
        if is_shutdown_requested() {
            log_info!("Shutdown requested, stopping accept loop...");
            break;
        }

        match listener.accept() {
            Ok((stream, _addr)) => {
                let state = Arc::clone(&state);
                thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, state) {
                        log_warn!("Connection error: {}", e);
                    }
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // No pending connections, sleep briefly and check again
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                log_warn!("Accept error: {}", e);
            }
        }
    }

    // Phase 5C: Graceful shutdown cleanup
    log_info!("Performing graceful shutdown...");

    // Save any pending download states
    {
        let s = state.lock().unwrap();
        log_info!(
            "Saving download states for {} collections...",
            config.collections.len()
        );
        for collection_id in &config.collections {
            // If there's an active download, save its state
            if let Some(status) = s.torrent_manager.get_collection_status(collection_id) {
                if status != dcpp_wire_protocol::bittorrent::TorrentStatus::Seeding {
                    if let Some(stats) = s.torrent_manager.get_collection_stats(collection_id) {
                        // Get actual info_hash from torrent manager
                        if let Some(info_hash) =
                            s.torrent_manager.get_collection_info_hash(collection_id)
                        {
                            let download_state = dcpp_wire_protocol::storage::DownloadState::new(
                                collection_id,
                                info_hash,
                                stats.total_pieces,
                            );

                            if let Err(e) = s.storage.save_download_state(&download_state) {
                                log_warn!(
                                    "Failed to save download state for {}: {}",
                                    collection_id,
                                    e
                                );
                            } else {
                                log_info!(
                                    "Saved download state for {} ({:.1}% complete)",
                                    collection_id,
                                    stats.completion() * 100.0
                                );
                            }
                        } else {
                            log_warn!(
                                "Cannot save download state for {}: no info_hash available",
                                collection_id
                            );
                        }
                    }
                }
            }
        }
    }

    log_info!("Shutdown complete. Goodbye!");
}

/// Initialize logging based on format configuration (Phase 5B)
///
/// Supports two formats:
/// - Text: Human-readable format (default)
/// - JSON: Structured JSON format for log aggregation
///
/// When structured-logging feature is enabled, both formats use tracing-subscriber
/// to ensure tracing::info! etc. calls work consistently.
#[cfg(feature = "structured-logging")]
fn init_logging(format: LogFormat, level: LogLevel) {
    use tracing_subscriber::prelude::*;

    let level_str = match level {
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    };

    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new(format!("{},dcpp=debug", level_str))
    });

    match format {
        LogFormat::Text => {
            // Use tracing-subscriber with text format for human-readable output
            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_target(true)
                        .with_file(false)
                        .with_line_number(false),
                )
                .init();
        }
        LogFormat::Json => {
            // Use tracing-subscriber with JSON format for log aggregation
            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .json()
                        .with_current_span(true)
                        .with_span_list(true)
                        .with_file(true)
                        .with_line_number(true)
                        .with_target(true),
                )
                .init();
        }
        LogFormat::Pretty => {
            // Pretty colored format for terminal viewing
            use tracing_subscriber::fmt::format::FmtSpan;

            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_ansi(true)
                        .with_target(true)
                        .with_file(false)
                        .with_line_number(false)
                        .with_thread_ids(false)
                        .with_thread_names(false)
                        .with_span_events(FmtSpan::NONE)
                        .compact(),
                )
                .init();
        }
    }
}

/// Initialize logging based on format configuration (Phase 5B)
///
/// Without structured-logging feature, only text format is available.
#[cfg(not(feature = "structured-logging"))]
fn init_logging(format: LogFormat, level: LogLevel) {
    let default_filter = match level {
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    };

    match format {
        LogFormat::Text => {
            // Use env_logger for text format (backward compatible)
            env_logger::Builder::from_env(
                env_logger::Env::default().default_filter_or(default_filter),
            )
            .init();
        }
        LogFormat::Pretty => {
            // Pretty colored output using env_logger with custom format
            env_logger::Builder::from_env(
                env_logger::Env::default().default_filter_or(default_filter),
            )
            .format(|buf, record| {
                use std::io::Write;

                let level = record.level();
                // Icon based on level (no color to keep env_logger compatibility)
                let icon = match level {
                    log::Level::Error => "✖",
                    log::Level::Warn => "⚠",
                    log::Level::Info => "●",
                    log::Level::Debug => "◆",
                    log::Level::Trace => "◇",
                };

                // Get target (module path), truncate if too long
                let target = record.target();
                let target_display = if target.len() > 25 {
                    &target[target.len() - 25..]
                } else {
                    target
                };

                writeln!(
                    buf,
                    "{} {} {:5} [{:>25}] {}",
                    buf.timestamp_seconds(),
                    icon,
                    level,
                    target_display,
                    record.args()
                )
            })
            .init();
        }
        LogFormat::Json => {
            eprintln!("Error: JSON log format requires --features structured-logging");
            eprintln!("Rebuild with: cargo build --features structured-logging");
            std::process::exit(1);
        }
    }
}

fn main() {
    let config = parse_args();

    // Initialize logging based on format (Phase 5B)
    init_logging(config.log_format, config.log_level);

    // Dispatch based on transport mode
    match config.transport {
        Transport::Tcp => run_tcp_daemon(config),
        #[cfg(feature = "libp2p-host")]
        Transport::Libp2p => run_libp2p_daemon(config),
        #[cfg(not(feature = "libp2p-host"))]
        Transport::Libp2p => {
            eprintln!("Error: libp2p transport requires --features libp2p-host");
            eprintln!("Rebuild with: cargo build --features libp2p-host");
            std::process::exit(1);
        }
    }
}
