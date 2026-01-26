//! DCPP DHT Integration
//!
//! Implements Kademlia DHT discovery for DCPP (RFC Section 9).
//! Provides collection discovery and peer announcement via DHT provider records.
//!
//! # Real DHT Integration
//!
//! When using the `libp2p-host` feature, the `KademliaDHT` struct provides
//! a real DHT backend using libp2p's Kademlia implementation.
//!
//! ```ignore
//! use dcpp_wire_protocol::dht::KademliaDHT;
//!
//! let dht = KademliaDHT::new(command_sender);
//! dht.provide(key, multiaddrs)?;
//! let providers = dht.find_providers(key)?;
//! ```

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

#[cfg(feature = "libp2p-host")]
use std::time::Duration;

use crate::error::Result;
use crate::signing::{derive_private_dht_key, derive_public_dht_key};
use crate::types::unix_timestamp_secs;

/// DHT provider record for a collection.
#[derive(Debug, Clone)]
pub struct ProviderRecord {
    /// Node's peer ID
    pub node_id: Vec<u8>,
    /// Node's multiaddresses
    pub multiaddrs: Vec<String>,
    /// Collection ID this provides for
    pub collection_id: String,
    /// Timestamp when record was created
    pub timestamp: u64,
    /// Time-to-live in seconds
    pub ttl: u64,
}

impl ProviderRecord {
    /// Create a new provider record.
    pub fn new(node_id: Vec<u8>, multiaddrs: Vec<String>, collection_id: &str, ttl: u64) -> Self {
        let timestamp = unix_timestamp_secs();

        Self {
            node_id,
            multiaddrs,
            collection_id: collection_id.to_string(),
            timestamp,
            ttl,
        }
    }

    /// Check if the record has expired.
    pub fn is_expired(&self) -> bool {
        let now = unix_timestamp_secs();
        now > self.timestamp + self.ttl
    }

    /// Get remaining TTL in seconds.
    pub fn remaining_ttl(&self) -> u64 {
        let now = unix_timestamp_secs();
        let expiry = self.timestamp + self.ttl;
        expiry.saturating_sub(now)
    }
}

/// DHT configuration.
#[derive(Debug, Clone)]
pub struct DHTConfig {
    /// Bootstrap peers (multiaddr format)
    pub bootstrap_peers: Vec<String>,
    /// Reannounce interval in seconds
    pub reannounce_interval: u64,
    /// Provider record TTL in seconds
    pub provider_ttl: u64,
    /// Max providers to fetch per query
    pub max_providers: usize,
    /// Query timeout in seconds
    pub query_timeout: u64,
    /// Kademlia k parameter (bucket size)
    pub k_value: usize,
    /// Kademlia alpha parameter (concurrency)
    pub alpha_value: usize,
}

impl Default for DHTConfig {
    fn default() -> Self {
        Self {
            bootstrap_peers: vec![],
            reannounce_interval: 3600, // 1 hour
            provider_ttl: 86400,       // 24 hours
            max_providers: 20,
            query_timeout: 30,
            k_value: 20,
            alpha_value: 3,
        }
    }
}

/// DHT backend trait for different implementations.
pub trait DHTBackend: Send + Sync {
    /// Start the DHT.
    fn start(&self) -> Result<()>;

    /// Stop the DHT.
    fn stop(&self) -> Result<()>;

    /// Announce as a provider for a key.
    fn provide(&self, key: &[u8], multiaddrs: &[String]) -> Result<bool>;

    /// Find providers for a key.
    fn find_providers(&self, key: &[u8]) -> Result<Vec<ProviderRecord>>;

    /// Store a value in the DHT.
    fn put_value(&self, key: &[u8], value: &[u8]) -> Result<bool>;

    /// Retrieve a value from the DHT.
    fn get_value(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
}

/// Collection discovery service using DHT.
///
/// Handles:
/// - Announcing as a guardian for collections
/// - Finding guardians for collections
/// - Subscribing to collection updates
pub struct CollectionDiscovery<D: DHTBackend> {
    dht: Arc<D>,
    config: DHTConfig,
    announced_collections: RwLock<HashMap<String, u64>>,
}

impl<D: DHTBackend> CollectionDiscovery<D> {
    /// Create a new collection discovery service.
    pub fn new(dht: Arc<D>, _node_id: Vec<u8>, config: DHTConfig) -> Self {
        Self {
            dht,
            config,
            announced_collections: RwLock::new(HashMap::new()),
        }
    }

    /// Start the discovery service.
    pub fn start(&self) -> Result<()> {
        self.dht.start()
    }

    /// Stop the discovery service.
    pub fn stop(&self) -> Result<()> {
        self.dht.stop()
    }

    /// Announce as a guardian for a collection.
    pub fn announce_collection(
        &self,
        collection_id: &str,
        multiaddrs: &[String],
        collection_key: Option<&[u8]>,
    ) -> Result<bool> {
        // Derive DHT key
        let dht_key = if let Some(key) = collection_key {
            derive_private_dht_key(key)
        } else {
            derive_public_dht_key(collection_id)
        };

        let success = self.dht.provide(&dht_key, multiaddrs)?;

        if success {
            let mut announced = self.announced_collections.write().unwrap();
            let timestamp = unix_timestamp_secs();
            announced.insert(collection_id.to_string(), timestamp);
        }

        Ok(success)
    }

    /// Find guardians for a collection.
    pub fn find_guardians(
        &self,
        collection_id: &str,
        collection_key: Option<&[u8]>,
    ) -> Result<Vec<ProviderRecord>> {
        // Derive DHT key
        let dht_key = if let Some(key) = collection_key {
            derive_private_dht_key(key)
        } else {
            derive_public_dht_key(collection_id)
        };

        let providers = self.dht.find_providers(&dht_key)?;

        // Filter expired records
        Ok(providers.into_iter().filter(|p| !p.is_expired()).collect())
    }

    /// Get list of announced collections.
    pub fn announced_collections(&self) -> Vec<String> {
        self.announced_collections
            .read()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    }

    /// Check if reannouncement is needed for a collection.
    pub fn needs_reannounce(&self, collection_id: &str) -> bool {
        let announced = self.announced_collections.read().unwrap();
        if let Some(&last_announce) = announced.get(collection_id) {
            let now = unix_timestamp_secs();
            now - last_announce >= self.config.reannounce_interval
        } else {
            true
        }
    }
}

/// Local in-memory DHT for testing.
#[derive(Default)]
pub struct LocalDHT {
    providers: RwLock<HashMap<Vec<u8>, Vec<ProviderRecord>>>,
    values: RwLock<HashMap<Vec<u8>, Vec<u8>>>,
    started: RwLock<bool>,
}

impl LocalDHT {
    /// Create a new local DHT.
    pub fn new() -> Self {
        Self::default()
    }

    fn cleanup_expired_providers(&self, key: &[u8]) {
        let mut providers = self.providers.write().unwrap();
        if let Some(records) = providers.get_mut(key) {
            records.retain(|r| !r.is_expired());
            if records.is_empty() {
                providers.remove(key);
            }
        }
    }
}

impl DHTBackend for LocalDHT {
    fn start(&self) -> Result<()> {
        *self.started.write().unwrap() = true;
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        *self.started.write().unwrap() = false;
        Ok(())
    }

    fn provide(&self, key: &[u8], multiaddrs: &[String]) -> Result<bool> {
        if !*self.started.read().unwrap() {
            return Ok(false);
        }

        self.cleanup_expired_providers(key);

        let record = ProviderRecord::new(b"local".to_vec(), multiaddrs.to_vec(), "", 86400);

        let mut providers = self.providers.write().unwrap();
        let entry = providers.entry(key.to_vec()).or_default();

        // Remove existing record from same node
        entry.retain(|r| r.node_id != record.node_id);
        entry.push(record);

        Ok(true)
    }

    fn find_providers(&self, key: &[u8]) -> Result<Vec<ProviderRecord>> {
        if !*self.started.read().unwrap() {
            return Ok(vec![]);
        }

        let providers = self.providers.read().unwrap();
        Ok(providers
            .get(key)
            .map(|records| records.to_vec())
            .unwrap_or_default())
    }

    fn put_value(&self, key: &[u8], value: &[u8]) -> Result<bool> {
        if !*self.started.read().unwrap() {
            return Ok(false);
        }

        self.values
            .write()
            .unwrap()
            .insert(key.to_vec(), value.to_vec());
        Ok(true)
    }

    fn get_value(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if !*self.started.read().unwrap() {
            return Ok(None);
        }

        Ok(self.values.read().unwrap().get(key).cloned())
    }
}

/// Simulated network DHT for integration testing.
///
/// Multiple instances share state to simulate a network.
pub struct SimulatedNetworkDHT {
    node_id: Vec<u8>,
    multiaddrs: Vec<String>,
    started: RwLock<bool>,
    // Shared network state (in production, would use a proper shared state mechanism)
    network_providers: Arc<RwLock<HashMap<Vec<u8>, Vec<ProviderRecord>>>>,
    network_values: Arc<RwLock<HashMap<Vec<u8>, Vec<u8>>>>,
}

impl SimulatedNetworkDHT {
    /// Create a new simulated network DHT node.
    pub fn new(node_id: Vec<u8>, multiaddrs: Vec<String>) -> Self {
        Self {
            node_id,
            multiaddrs,
            started: RwLock::new(false),
            network_providers: Arc::new(RwLock::new(HashMap::new())),
            network_values: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Create a new simulated network DHT node with shared state.
    pub fn new_with_shared_state(
        node_id: Vec<u8>,
        multiaddrs: Vec<String>,
        network_providers: Arc<RwLock<HashMap<Vec<u8>, Vec<ProviderRecord>>>>,
        network_values: Arc<RwLock<HashMap<Vec<u8>, Vec<u8>>>>,
    ) -> Self {
        Self {
            node_id,
            multiaddrs,
            started: RwLock::new(false),
            network_providers,
            network_values,
        }
    }

    fn cleanup_expired_providers(&self, key: &[u8]) {
        let mut providers = self.network_providers.write().unwrap();
        if let Some(records) = providers.get_mut(key) {
            records.retain(|r| !r.is_expired());
            if records.is_empty() {
                providers.remove(key);
            }
        }
    }
}

impl DHTBackend for SimulatedNetworkDHT {
    fn start(&self) -> Result<()> {
        *self.started.write().unwrap() = true;
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        *self.started.write().unwrap() = false;
        Ok(())
    }

    fn provide(&self, key: &[u8], multiaddrs: &[String]) -> Result<bool> {
        if !*self.started.read().unwrap() {
            return Ok(false);
        }

        self.cleanup_expired_providers(key);

        let addrs = if multiaddrs.is_empty() {
            self.multiaddrs.clone()
        } else {
            multiaddrs.to_vec()
        };

        let record = ProviderRecord::new(self.node_id.clone(), addrs, "", 86400);

        let mut providers = self.network_providers.write().unwrap();
        let entry = providers.entry(key.to_vec()).or_default();

        // Remove existing record from same node
        entry.retain(|r| r.node_id != self.node_id);
        entry.push(record);

        Ok(true)
    }

    fn find_providers(&self, key: &[u8]) -> Result<Vec<ProviderRecord>> {
        if !*self.started.read().unwrap() {
            return Ok(vec![]);
        }

        let providers = self.network_providers.read().unwrap();
        Ok(providers
            .get(key)
            .map(|records| records.to_vec())
            .unwrap_or_default())
    }

    fn put_value(&self, key: &[u8], value: &[u8]) -> Result<bool> {
        if !*self.started.read().unwrap() {
            return Ok(false);
        }

        self.network_values
            .write()
            .unwrap()
            .insert(key.to_vec(), value.to_vec());
        Ok(true)
    }

    fn get_value(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if !*self.started.read().unwrap() {
            return Ok(None);
        }

        Ok(self.network_values.read().unwrap().get(key).cloned())
    }
}

/// Derive pubsub topic for collection announcements (RFC Section 9.2).
pub fn derive_pubsub_topic(collection_id: &str) -> String {
    format!("/dcpp/1.0/collection/{}", collection_id)
}

/// Derive pubsub topic for private collection announcements (RFC Section 9.2.1).
///
/// Format: /dcpp/1.0/private/{sha256("dcpp/1.0/private:" + collection_key).hex()}
pub fn derive_private_pubsub_topic(collection_key: &[u8]) -> String {
    use crate::signing::derive_private_dht_key;
    let topic_key = derive_private_dht_key(collection_key);
    format!("/dcpp/1.0/private/{}", hex::encode(topic_key))
}

// ============================================================================
// Real Kademlia DHT Backend (requires libp2p-host feature)
// ============================================================================

/// Commands that can be sent to the DHT event loop.
#[cfg(feature = "libp2p-host")]
#[derive(Debug)]
pub enum DHTCommand {
    /// Announce as a provider for a key.
    Provide {
        /// The key to provide (typically a content hash).
        key: Vec<u8>,
        /// Multiaddresses where this provider can be reached.
        multiaddrs: Vec<String>,
        /// Channel to send the result (true on success).
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    /// Find providers for a key.
    FindProviders {
        /// The key to search for providers.
        key: Vec<u8>,
        /// Channel to send the discovered provider records.
        reply: tokio::sync::oneshot::Sender<Vec<ProviderRecord>>,
    },
    /// Store a value in the DHT.
    PutValue {
        /// The key under which to store the value.
        key: Vec<u8>,
        /// The value to store.
        value: Vec<u8>,
        /// Channel to send the result (true on success).
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    /// Retrieve a value from the DHT.
    GetValue {
        /// The key to look up.
        key: Vec<u8>,
        /// Channel to send the retrieved value (None if not found).
        reply: tokio::sync::oneshot::Sender<Option<Vec<u8>>>,
    },
}

/// Real Kademlia DHT backend using libp2p.
///
/// This struct communicates with the libp2p event loop via async channels
/// to perform DHT operations.
///
/// # Architecture
///
/// ```text
/// ┌─────────────────┐     mpsc::Sender      ┌──────────────────┐
/// │  KademliaDHT    │ ───────────────────► │  RealHost        │
/// │  (DHTBackend)   │                       │  (event loop)    │
/// │                 │ ◄─────────────────── │                  │
/// └─────────────────┘   oneshot::Receiver   └──────────────────┘
/// ```
#[cfg(feature = "libp2p-host")]
pub struct KademliaDHT {
    /// Channel to send commands to the libp2p event loop
    command_tx: tokio::sync::mpsc::Sender<DHTCommand>,
    /// Tokio runtime handle for blocking operations
    runtime: tokio::runtime::Handle,
    /// Whether the DHT has been started
    started: RwLock<bool>,
    /// Timeout for DHT operations
    timeout: Duration,
}

#[cfg(feature = "libp2p-host")]
impl KademliaDHT {
    /// Create a new Kademlia DHT backend.
    ///
    /// # Arguments
    ///
    /// * `command_tx` - Channel sender to the libp2p event loop
    /// * `runtime` - Tokio runtime handle
    pub fn new(
        command_tx: tokio::sync::mpsc::Sender<DHTCommand>,
        runtime: tokio::runtime::Handle,
    ) -> Self {
        Self {
            command_tx,
            runtime,
            started: RwLock::new(false),
            timeout: Duration::from_secs(30),
        }
    }

    /// Set the timeout for DHT operations.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Get a reference to the command sender.
    pub fn command_sender(&self) -> &tokio::sync::mpsc::Sender<DHTCommand> {
        &self.command_tx
    }

    // ============================================================================
    // Async methods - use these from async code to avoid block_on issues
    // ============================================================================

    /// Async version of provide - safe to call from async context.
    pub async fn provide_async(&self, key: &[u8], multiaddrs: &[String]) -> Result<bool> {
        if !*self.started.read().unwrap() {
            return Ok(false);
        }

        let (tx, rx) = tokio::sync::oneshot::channel();
        let command = DHTCommand::Provide {
            key: key.to_vec(),
            multiaddrs: multiaddrs.to_vec(),
            reply: tx,
        };

        // Send command to event loop
        tokio::time::timeout(self.timeout, self.command_tx.send(command))
            .await
            .map_err(|_| crate::error::Error::Protocol("DHT provide timeout".to_string()))?
            .map_err(|_| crate::error::Error::Protocol("DHT command channel closed".to_string()))?;

        // Wait for response
        tokio::time::timeout(self.timeout, rx)
            .await
            .map_err(|_| crate::error::Error::Protocol("DHT provide response timeout".to_string()))?
            .map_err(|_| crate::error::Error::Protocol("DHT reply channel closed".to_string()))
    }

    /// Async version of find_providers - safe to call from async context.
    pub async fn find_providers_async(&self, key: &[u8]) -> Result<Vec<ProviderRecord>> {
        if !*self.started.read().unwrap() {
            return Ok(vec![]);
        }

        let (tx, rx) = tokio::sync::oneshot::channel();
        let command = DHTCommand::FindProviders {
            key: key.to_vec(),
            reply: tx,
        };

        // Send command to event loop
        tokio::time::timeout(self.timeout, self.command_tx.send(command))
            .await
            .map_err(|_| crate::error::Error::Protocol("DHT find_providers timeout".to_string()))?
            .map_err(|_| crate::error::Error::Protocol("DHT command channel closed".to_string()))?;

        // Wait for response
        tokio::time::timeout(self.timeout, rx)
            .await
            .map_err(|_| {
                crate::error::Error::Protocol("DHT find_providers response timeout".to_string())
            })?
            .map_err(|_| crate::error::Error::Protocol("DHT reply channel closed".to_string()))
    }

    /// Async version of put_value - safe to call from async context.
    pub async fn put_value_async(&self, key: &[u8], value: &[u8]) -> Result<bool> {
        if !*self.started.read().unwrap() {
            return Ok(false);
        }

        let (tx, rx) = tokio::sync::oneshot::channel();
        let command = DHTCommand::PutValue {
            key: key.to_vec(),
            value: value.to_vec(),
            reply: tx,
        };

        // Send command to event loop
        tokio::time::timeout(self.timeout, self.command_tx.send(command))
            .await
            .map_err(|_| crate::error::Error::Protocol("DHT put_value timeout".to_string()))?
            .map_err(|_| crate::error::Error::Protocol("DHT command channel closed".to_string()))?;

        // Wait for response
        tokio::time::timeout(self.timeout, rx)
            .await
            .map_err(|_| {
                crate::error::Error::Protocol("DHT put_value response timeout".to_string())
            })?
            .map_err(|_| crate::error::Error::Protocol("DHT reply channel closed".to_string()))
    }

    /// Async version of get_value - safe to call from async context.
    pub async fn get_value_async(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if !*self.started.read().unwrap() {
            return Ok(None);
        }

        let (tx, rx) = tokio::sync::oneshot::channel();
        let command = DHTCommand::GetValue {
            key: key.to_vec(),
            reply: tx,
        };

        // Send command to event loop
        tokio::time::timeout(self.timeout, self.command_tx.send(command))
            .await
            .map_err(|_| crate::error::Error::Protocol("DHT get_value timeout".to_string()))?
            .map_err(|_| crate::error::Error::Protocol("DHT command channel closed".to_string()))?;

        // Wait for response
        tokio::time::timeout(self.timeout, rx)
            .await
            .map_err(|_| {
                crate::error::Error::Protocol("DHT get_value response timeout".to_string())
            })?
            .map_err(|_| crate::error::Error::Protocol("DHT reply channel closed".to_string()))
    }
}

#[cfg(feature = "libp2p-host")]
impl DHTBackend for KademliaDHT {
    fn start(&self) -> Result<()> {
        *self.started.write().unwrap() = true;
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        *self.started.write().unwrap() = false;
        Ok(())
    }

    /// Provide a key with associated addresses.
    ///
    /// # Safety
    ///
    /// This method uses `block_in_place` when called from an async context,
    /// which is safe but may have performance implications. For best performance
    /// in async code, use `provide_async` instead.
    fn provide(&self, key: &[u8], multiaddrs: &[String]) -> Result<bool> {
        if !*self.started.read().unwrap() {
            return Ok(false);
        }

        // Use block_in_place when in async context to avoid panics
        // This tells tokio we're about to block and allows other tasks to run
        if tokio::runtime::Handle::try_current().is_ok() {
            return tokio::task::block_in_place(|| {
                self.runtime.block_on(self.provide_async(key, multiaddrs))
            });
        }

        // Not in async context, safe to use block_on directly
        self.runtime.block_on(self.provide_async(key, multiaddrs))
    }

    /// Find providers for a key.
    ///
    /// # Safety
    ///
    /// This method uses `block_in_place` when called from an async context,
    /// which is safe but may have performance implications. For best performance
    /// in async code, use `find_providers_async` instead.
    fn find_providers(&self, key: &[u8]) -> Result<Vec<ProviderRecord>> {
        if !*self.started.read().unwrap() {
            return Ok(vec![]);
        }

        // Use block_in_place when in async context to avoid panics
        if tokio::runtime::Handle::try_current().is_ok() {
            return tokio::task::block_in_place(|| {
                self.runtime.block_on(self.find_providers_async(key))
            });
        }

        // Not in async context, safe to use block_on directly
        self.runtime.block_on(self.find_providers_async(key))
    }

    /// Store a value in the DHT.
    ///
    /// # Safety
    ///
    /// This method uses `block_in_place` when called from an async context,
    /// which is safe but may have performance implications. For best performance
    /// in async code, use `put_value_async` instead.
    fn put_value(&self, key: &[u8], value: &[u8]) -> Result<bool> {
        if !*self.started.read().unwrap() {
            return Ok(false);
        }

        // Use block_in_place when in async context to avoid panics
        if tokio::runtime::Handle::try_current().is_ok() {
            return tokio::task::block_in_place(|| {
                self.runtime.block_on(self.put_value_async(key, value))
            });
        }

        // Not in async context, safe to use block_on directly
        self.runtime.block_on(self.put_value_async(key, value))
    }

    /// Retrieve a value from the DHT.
    ///
    /// # Safety
    ///
    /// This method uses `block_in_place` when called from an async context,
    /// which is safe but may have performance implications. For best performance
    /// in async code, use `get_value_async` instead.
    fn get_value(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if !*self.started.read().unwrap() {
            return Ok(None);
        }

        // Use block_in_place when in async context to avoid panics
        if tokio::runtime::Handle::try_current().is_ok() {
            return tokio::task::block_in_place(|| {
                self.runtime.block_on(self.get_value_async(key))
            });
        }

        // Not in async context, safe to use block_on directly
        self.runtime.block_on(self.get_value_async(key))
    }
}

/// Default DNS bootstrap domain (RFC Section 9.3)
pub const DEFAULT_DNS_BOOTSTRAP_DOMAIN: &str = "_dcpp-bootstrap.dcpp.network";

/// Default IPNS bootstrap name (RFC Section 9.3)
pub const DEFAULT_IPNS_BOOTSTRAP_NAME: &str = "/ipns/bootstrap.dcpp.network";

/// IPFS gateways for IPNS fallback
#[cfg(feature = "bootstrap-discovery")]
const IPFS_GATEWAYS: &[&str] = &[
    "https://ipfs.io",
    "https://dweb.link",
    "https://cloudflare-ipfs.com",
];

/// Bootstrap configuration for DHT.
#[derive(Debug, Clone, Default)]
pub struct BootstrapConfig {
    /// Static bootstrap peers (multiaddr format)
    pub static_peers: Vec<String>,
    /// DNS TXT record domain for dynamic discovery
    pub dns_discovery_domain: Option<String>,
    /// IPNS name for fallback discovery
    pub ipns_fallback: Option<String>,
    /// Whether to use mDNS for local network discovery
    pub enable_mdns: bool,
    /// Whether DNS discovery is enabled
    pub enable_dns_discovery: bool,
    /// Whether IPNS discovery is enabled
    pub enable_ipns_discovery: bool,
}

impl BootstrapConfig {
    /// Create a new bootstrap config with static peers.
    pub fn with_peers(peers: Vec<String>) -> Self {
        Self {
            static_peers: peers,
            dns_discovery_domain: None,
            ipns_fallback: None,
            enable_mdns: false,
            enable_dns_discovery: false,
            enable_ipns_discovery: false,
        }
    }

    /// Enable DNS-based discovery.
    pub fn with_dns_discovery(mut self, domain: &str) -> Self {
        self.dns_discovery_domain = Some(domain.to_string());
        self.enable_dns_discovery = true;
        self
    }

    /// Enable IPNS-based discovery.
    pub fn with_ipns_fallback(mut self, ipns_name: &str) -> Self {
        self.ipns_fallback = Some(ipns_name.to_string());
        self.enable_ipns_discovery = true;
        self
    }

    /// Enable mDNS for local network discovery.
    pub fn with_mdns(mut self) -> Self {
        self.enable_mdns = true;
        self
    }

    /// Load bootstrap peers from DNS TXT records (RFC Section 9.3).
    ///
    /// Format: `_dcpp-bootstrap.dcpp.network TXT "/ip4/1.2.3.4/tcp/4001"`
    ///
    /// Returns list of multiaddr strings parsed from TXT records.
    #[cfg(feature = "bootstrap-discovery")]
    pub fn load_dns_peers(&self) -> Vec<String> {
        use hickory_resolver::config::{ResolverConfig, ResolverOpts};
        use hickory_resolver::name_server::TokioConnectionProvider;
        use hickory_resolver::TokioResolver;
        use tokio::runtime::{Handle, Runtime};

        let domain = self
            .dns_discovery_domain
            .as_deref()
            .unwrap_or(DEFAULT_DNS_BOOTSTRAP_DOMAIN)
            .to_string();

        let lookup = async {
            let resolver = TokioResolver::builder_with_config(
                ResolverConfig::default(),
                TokioConnectionProvider::default(),
            )
            .with_options(ResolverOpts::default())
            .build();

            match resolver.txt_lookup(domain.clone()).await {
                Ok(response) => {
                    let mut peers = Vec::new();
                    for txt in response.iter() {
                        for data in txt.txt_data() {
                            if let Ok(s) = std::str::from_utf8(data) {
                                if let Some(multiaddr) = parse_txt_multiaddr(s) {
                                    peers.push(multiaddr);
                                }
                            }
                        }
                    }
                    if !peers.is_empty() {
                        eprintln!("[BOOTSTRAP] Found {} peer(s) via DNS TXT", peers.len());
                    }
                    peers
                }
                Err(e) => {
                    eprintln!("[BOOTSTRAP] DNS TXT lookup failed for {}: {}", domain, e);
                    vec![]
                }
            }
        };

        if let Ok(handle) = Handle::try_current() {
            tokio::task::block_in_place(|| handle.block_on(lookup))
        } else {
            match Runtime::new() {
                Ok(runtime) => runtime.block_on(lookup),
                Err(e) => {
                    eprintln!("[BOOTSTRAP] Failed to create DNS runtime: {}", e);
                    vec![]
                }
            }
        }
    }

    /// Async DNS TXT lookup for bootstrap peers (RFC Section 9.3).
    #[cfg(feature = "bootstrap-discovery")]
    pub async fn load_dns_peers_async(&self) -> Vec<String> {
        use hickory_resolver::config::{ResolverConfig, ResolverOpts};
        use hickory_resolver::name_server::TokioConnectionProvider;
        use hickory_resolver::TokioResolver;

        let domain = self
            .dns_discovery_domain
            .as_deref()
            .unwrap_or(DEFAULT_DNS_BOOTSTRAP_DOMAIN);

        let resolver = TokioResolver::builder_with_config(
            ResolverConfig::default(),
            TokioConnectionProvider::default(),
        )
        .with_options(ResolverOpts::default())
        .build();

        match resolver.txt_lookup(domain).await {
            Ok(response) => {
                let mut peers = Vec::new();
                for txt in response.iter() {
                    for data in txt.txt_data() {
                        if let Ok(s) = std::str::from_utf8(data) {
                            if let Some(multiaddr) = parse_txt_multiaddr(s) {
                                peers.push(multiaddr);
                            }
                        }
                    }
                }
                if !peers.is_empty() {
                    eprintln!("[BOOTSTRAP] Found {} peer(s) via DNS TXT", peers.len());
                }
                peers
            }
            Err(e) => {
                eprintln!("[BOOTSTRAP] DNS TXT lookup failed for {}: {}", domain, e);
                vec![]
            }
        }
    }

    /// Stub for DNS peers when feature not enabled.
    #[cfg(not(feature = "bootstrap-discovery"))]
    pub fn load_dns_peers(&self) -> Vec<String> {
        vec![]
    }

    /// Stub for async DNS peers when feature not enabled.
    #[cfg(not(feature = "bootstrap-discovery"))]
    pub async fn load_dns_peers_async(&self) -> Vec<String> {
        vec![]
    }

    /// Load bootstrap peers from IPNS (RFC Section 9.3).
    ///
    /// Tries:
    /// 1. Local IPFS daemon (ipfs name resolve + ipfs cat)
    /// 2. Public IPFS gateways as fallback
    ///
    /// Returns list of multiaddr strings from IPNS-resolved content.
    #[cfg(feature = "bootstrap-discovery")]
    pub fn load_ipns_peers(&self) -> Vec<String> {
        let ipns_name = self
            .ipns_fallback
            .as_deref()
            .unwrap_or(DEFAULT_IPNS_BOOTSTRAP_NAME);

        // Try local IPFS daemon first
        if let Some(peers) = try_local_ipfs(ipns_name) {
            if !peers.is_empty() {
                eprintln!("[BOOTSTRAP] Found {} peer(s) via local IPFS", peers.len());
                return peers;
            }
        }

        // Fallback to public gateways
        for gateway in IPFS_GATEWAYS {
            if let Some(peers) = try_ipfs_gateway(gateway, ipns_name) {
                if !peers.is_empty() {
                    eprintln!(
                        "[BOOTSTRAP] Found {} peer(s) via gateway {}",
                        peers.len(),
                        gateway
                    );
                    return peers;
                }
            }
        }

        eprintln!("[BOOTSTRAP] IPNS discovery failed for {}", ipns_name);
        vec![]
    }

    /// Stub for IPNS peers when feature not enabled.
    #[cfg(not(feature = "bootstrap-discovery"))]
    pub fn load_ipns_peers(&self) -> Vec<String> {
        vec![]
    }

    /// Discover all bootstrap peers from enabled sources.
    ///
    /// Checks sources in order:
    /// 1. DNS TXT (if enabled)
    /// 2. IPNS (if enabled and DNS yielded no results)
    pub fn discover_peers(&self) -> Vec<String> {
        let mut peers = Vec::new();

        // Try DNS first (if enabled)
        if self.enable_dns_discovery {
            peers.extend(self.load_dns_peers());
        }

        // Try IPNS if DNS yielded no results (if enabled)
        if peers.is_empty() && self.enable_ipns_discovery {
            peers.extend(self.load_ipns_peers());
        }

        peers
    }

    /// Async discovery for use inside async runtimes.
    pub async fn discover_peers_async(&self) -> Vec<String> {
        let mut peers = Vec::new();

        if self.enable_dns_discovery {
            peers.extend(self.load_dns_peers_async().await);
        }

        if peers.is_empty() && self.enable_ipns_discovery {
            // IPNS discovery is blocking; keep behavior consistent for now.
            peers.extend(self.load_ipns_peers());
        }

        peers
    }
}

/// Parse a multiaddr from a TXT record value.
///
/// Accepts formats:
/// - "/ip4/1.2.3.4/tcp/4001"
/// - "addr=/ip4/1.2.3.4/tcp/4001"
/// - "/ip4/1.2.3.4/tcp/4001/p2p/QmPeerId"
#[cfg(feature = "bootstrap-discovery")]
fn parse_txt_multiaddr(txt: &str) -> Option<String> {
    let txt = txt.trim();

    // Handle "addr=" prefix
    let txt = if let Some(stripped) = txt.strip_prefix("addr=") {
        stripped
    } else {
        txt
    };

    // Validate it looks like a multiaddr
    if txt.starts_with("/ip4/") || txt.starts_with("/ip6/") || txt.starts_with("/dns") {
        // Basic validation: should have /tcp/ or /udp/
        if txt.contains("/tcp/") || txt.contains("/udp/") {
            return Some(txt.to_string());
        }
    }

    None
}

/// Try to resolve IPNS via local IPFS daemon.
#[cfg(feature = "bootstrap-discovery")]
fn try_local_ipfs(ipns_name: &str) -> Option<Vec<String>> {
    use std::process::Command;

    // Try to resolve IPNS name
    let output = Command::new("ipfs")
        .args(["name", "resolve", ipns_name])
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let cid = String::from_utf8(output.stdout).ok()?.trim().to_string();
    if cid.is_empty() {
        return None;
    }

    // Fetch content
    let cat_output = Command::new("ipfs").args(["cat", &cid]).output().ok()?;

    if !cat_output.status.success() {
        return None;
    }

    let content = String::from_utf8(cat_output.stdout).ok()?;
    Some(parse_bootstrap_content(&content))
}

/// Try to fetch IPNS content via public gateway.
#[cfg(feature = "bootstrap-discovery")]
fn try_ipfs_gateway(gateway: &str, ipns_name: &str) -> Option<Vec<String>> {
    let url = format!("{}{}", gateway, ipns_name);

    let response = reqwest::blocking::Client::new()
        .get(&url)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .ok()?;

    if !response.status().is_success() {
        return None;
    }

    let content = response.text().ok()?;
    Some(parse_bootstrap_content(&content))
}

/// Parse bootstrap peer list from content.
///
/// Accepts formats:
/// - One multiaddr per line
/// - JSON array of multiaddrs
/// - JSON object with "peers" array
#[cfg(feature = "bootstrap-discovery")]
fn parse_bootstrap_content(content: &str) -> Vec<String> {
    let content = content.trim();
    let mut peers = Vec::new();

    // Try JSON first
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(content) {
        if let Some(arr) = value.as_array() {
            // JSON array of multiaddrs
            for item in arr {
                if let Some(s) = item.as_str() {
                    if let Some(addr) = parse_txt_multiaddr(s) {
                        peers.push(addr);
                    }
                } else if let Some(obj) = item.as_object() {
                    if let Some(addr) = obj.get("addr").and_then(|v| v.as_str()) {
                        if let Some(ma) = parse_txt_multiaddr(addr) {
                            peers.push(ma);
                        }
                    }
                }
            }
        } else if let Some(obj) = value.as_object() {
            // JSON object with "peers" or "bootstrap" key
            let peer_list = obj
                .get("peers")
                .or_else(|| obj.get("bootstrap"))
                .and_then(|v| v.as_array());

            if let Some(arr) = peer_list {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if let Some(addr) = parse_txt_multiaddr(s) {
                            peers.push(addr);
                        }
                    } else if let Some(obj) = item.as_object() {
                        if let Some(addr) = obj.get("addr").and_then(|v| v.as_str()) {
                            if let Some(ma) = parse_txt_multiaddr(addr) {
                                peers.push(ma);
                            }
                        }
                    }
                }
            }
        }

        if !peers.is_empty() {
            return peers;
        }
    }

    // Fallback: parse as line-separated multiaddrs
    for line in content.lines() {
        let line = line.trim();
        if !line.is_empty() && !line.starts_with('#') {
            if let Some(addr) = parse_txt_multiaddr(line) {
                peers.push(addr);
            }
        }
    }

    peers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_provider_record_expiry() {
        let record = ProviderRecord::new(
            b"node1".to_vec(),
            vec!["/ip4/127.0.0.1/tcp/4001".to_string()],
            "eth:0xBC4CA0",
            86400,
        );

        assert!(!record.is_expired());
        assert!(record.remaining_ttl() > 0);
    }

    #[test]
    fn test_local_dht() {
        let dht = LocalDHT::new();
        dht.start().unwrap();

        let key = b"test_key";
        let addrs = vec!["/ip4/127.0.0.1/tcp/4001".to_string()];

        // Provide
        assert!(dht.provide(key, &addrs).unwrap());

        // Find providers
        let providers = dht.find_providers(key).unwrap();
        assert_eq!(providers.len(), 1);

        // Put/get value
        assert!(dht.put_value(key, b"test_value").unwrap());
        let value = dht.get_value(key).unwrap();
        assert_eq!(value, Some(b"test_value".to_vec()));

        dht.stop().unwrap();
    }

    #[test]
    fn test_collection_discovery() {
        let dht = Arc::new(LocalDHT::new());
        let discovery = CollectionDiscovery::new(dht, b"node1".to_vec(), DHTConfig::default());

        discovery.start().unwrap();

        let collection_id = "eth:0xBC4CA0";
        let addrs = vec!["/ip4/127.0.0.1/tcp/4001".to_string()];

        // Announce
        assert!(discovery
            .announce_collection(collection_id, &addrs, None)
            .unwrap());

        // Check announced
        let announced = discovery.announced_collections();
        assert!(announced.contains(&collection_id.to_string()));

        // Find guardians
        let guardians = discovery.find_guardians(collection_id, None).unwrap();
        assert_eq!(guardians.len(), 1);

        discovery.stop().unwrap();
    }

    #[test]
    fn test_pubsub_topic_derivation() {
        let collection_id = "eth:0xBC4CA0";
        let topic = derive_pubsub_topic(collection_id);
        assert_eq!(topic, "/dcpp/1.0/collection/eth:0xBC4CA0");

        let private_topic = derive_private_pubsub_topic(b"secret_key");
        assert!(private_topic.starts_with("/dcpp/1.0/private/"));
    }
}
