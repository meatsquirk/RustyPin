//! DCPP Node State Machine
//!
//! Implements RFC Section 7 state management with automatic action triggers.
//!
//! This module provides a formal state machine for DCPP nodes, replacing
//! ad-hoc state management in the daemon. State transitions automatically
//! trigger appropriate actions.
//!
//! ## State Duration Tracking
//!
//! The state machine tracks how long the node spends in each state, enabling
//! metrics like:
//! - Time to first guardian state (Offline → Guarding)
//! - Time spent syncing per collection
//! - Network partition durations
//!
//! ## Host Event Conversion
//!
//! The `convert_host_event_to_state_event()` function maps libp2p host events
//! to state machine events, enabling integration with the async event loop.

use crate::manifest::Manifest;
use crate::types::{CollectionState, MessageType, NodeState};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Events that can trigger state transitions
#[derive(Debug, Clone)]
pub enum StateEvent {
    /// Node started and initialized
    NodeStarted,

    /// Connected to bootstrap peers
    BootstrapComplete {
        /// Number of peers successfully connected to
        peer_count: usize,
    },

    /// Received ANNOUNCE for a collection we're interested in
    CollectionAnnounceReceived {
        /// Collection ID
        collection_id: String,
        /// Manifest CID from announcement
        manifest_cid: String,
        /// Peer that sent the announcement
        source_peer: Vec<u8>,
        /// Advertised coverage
        coverage: f64,
    },

    /// Manifest fetched successfully
    ManifestReceived {
        /// Collection ID
        collection_id: String,
        /// The manifest
        manifest: Box<Manifest>,
    },

    /// Torrent download started
    DownloadStarted {
        /// Collection ID
        collection_id: String,
        /// BitTorrent info hash
        info_hash: [u8; 20],
    },

    /// Torrent download progress update
    DownloadProgress {
        /// Collection ID
        collection_id: String,
        /// Current coverage (0.0 to 1.0)
        coverage: f64,
        /// Number of pieces downloaded
        have_pieces: u64,
        /// Total pieces in torrent
        total_pieces: u64,
    },

    /// Torrent download completed
    DownloadComplete {
        /// Collection ID
        collection_id: String,
    },

    /// Health probe received response
    HealthProbeResult {
        /// Collection ID
        collection_id: String,
        /// Peer that responded
        peer_id: Vec<u8>,
        /// Whether probe was successful
        success: bool,
        /// Round-trip time in milliseconds
        rtt_ms: Option<f64>,
    },

    /// Peer disconnected
    PeerDisconnected {
        /// Peer ID that disconnected
        peer_id: Vec<u8>,
    },

    /// Storage error occurred
    StorageError {
        /// Collection ID affected
        collection_id: String,
        /// Error message
        error: String,
    },

    /// Network partition detected (can't reach any peers)
    NetworkPartition,

    /// Network recovered
    NetworkRecovered,

    /// Collection content updated (via ingest API)
    CollectionUpdated {
        /// Collection ID
        collection_id: String,
    },

    /// A peer connected - can trigger state recovery from Degraded/Connecting
    ///
    /// This event allows the node to transition out of Degraded state when
    /// peers connect after the initial bootstrap check. This fixes the issue
    /// where the state machine enters Degraded because bootstrap dials haven't
    /// completed, then never recovers when those dials succeed.
    PeerConnected {
        /// Peer ID that connected
        peer_id: Vec<u8>,
    },
}

/// Actions to execute after state transition
#[derive(Debug, Clone)]
pub enum StateAction {
    /// Send ANNOUNCE for collections
    SendAnnounce {
        /// Collections to announce
        collections: Vec<String>,
    },

    /// Fetch manifest from peer
    FetchManifest {
        /// Collection ID
        collection_id: String,
        /// Peer to fetch from
        peer_id: Vec<u8>,
    },

    /// Start torrent download
    StartDownload {
        /// Manifest containing torrent info
        manifest: Box<Manifest>,
    },

    /// Update announced coverage value
    UpdateCoverage {
        /// Collection ID
        collection_id: String,
        /// New coverage value (0.0 to 1.0)
        coverage: f64,
    },

    /// Record probe result for peer
    RecordProbeResult {
        /// Collection ID
        collection_id: String,
        /// Peer ID
        peer_id: Vec<u8>,
        /// Whether probe succeeded
        success: bool,
        /// RTT in milliseconds
        rtt_ms: Option<u32>,
    },

    /// Log a message
    Log {
        /// Log level
        level: LogLevel,
        /// Message to log
        message: String,
    },

    /// Emit metric
    EmitMetric {
        /// Metric name
        name: String,
        /// Metric value
        value: f64,
        /// Metric labels
        labels: HashMap<String, String>,
    },
}

/// Log levels for state machine actions
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// Debug level
    Debug,
    /// Info level
    Info,
    /// Warning level
    Warn,
    /// Error level
    Error,
}

/// State duration tracking for metrics
#[derive(Debug, Clone)]
pub struct StateDurations {
    /// Time when the current node state was entered
    pub node_state_entered_at: Instant,
    /// Accumulated duration in each node state
    pub node_state_durations: HashMap<NodeState, Duration>,
    /// Time when each collection state was entered
    pub collection_state_entered_at: HashMap<String, Instant>,
    /// Accumulated duration per collection per state
    pub collection_state_durations: HashMap<String, HashMap<CollectionState, Duration>>,
}

impl Default for StateDurations {
    fn default() -> Self {
        Self {
            node_state_entered_at: Instant::now(),
            node_state_durations: HashMap::new(),
            collection_state_entered_at: HashMap::new(),
            collection_state_durations: HashMap::new(),
        }
    }
}

impl StateDurations {
    /// Record transition from one node state to another.
    /// Returns the duration spent in the old state (this stint only, not cumulative).
    pub fn record_node_state_transition(
        &mut self,
        old_state: NodeState,
        new_state: NodeState,
    ) -> Duration {
        if old_state != new_state {
            let stint_duration = self.node_state_entered_at.elapsed();
            *self
                .node_state_durations
                .entry(old_state)
                .or_insert(Duration::ZERO) += stint_duration;
            self.node_state_entered_at = Instant::now();
            stint_duration
        } else {
            Duration::ZERO
        }
    }

    /// Record transition from one collection state to another.
    /// Returns the duration spent in the old state (this stint only, not cumulative).
    pub fn record_collection_state_transition(
        &mut self,
        collection_id: &str,
        old_state: CollectionState,
        new_state: CollectionState,
    ) -> Duration {
        if old_state != new_state {
            let stint_duration =
                if let Some(entered_at) = self.collection_state_entered_at.get(collection_id) {
                    let duration = entered_at.elapsed();
                    let coll_durations = self
                        .collection_state_durations
                        .entry(collection_id.to_string())
                        .or_default();
                    *coll_durations.entry(old_state).or_insert(Duration::ZERO) += duration;
                    duration
                } else {
                    Duration::ZERO
                };
            self.collection_state_entered_at
                .insert(collection_id.to_string(), Instant::now());
            stint_duration
        } else {
            Duration::ZERO
        }
    }

    /// Get total time spent in a node state
    pub fn time_in_node_state(&self, state: NodeState) -> Duration {
        self.node_state_durations
            .get(&state)
            .copied()
            .unwrap_or(Duration::ZERO)
    }

    /// Get total time spent in a collection state
    pub fn time_in_collection_state(
        &self,
        collection_id: &str,
        state: CollectionState,
    ) -> Duration {
        self.collection_state_durations
            .get(collection_id)
            .and_then(|m| m.get(&state))
            .copied()
            .unwrap_or(Duration::ZERO)
    }
}

/// Information extracted from a libp2p host event for state machine processing
///
/// This struct provides a transport-agnostic representation of host events
/// that can be converted to `StateEvent` variants.
#[derive(Debug, Clone)]
pub enum HostEventInfo {
    /// A peer connected to us
    PeerConnected {
        /// Peer ID (libp2p PeerId encoded as bytes)
        peer_id: Vec<u8>,
    },
    /// A peer disconnected from us
    PeerDisconnected {
        /// Peer ID
        peer_id: Vec<u8>,
    },
    /// Received a DCPP message that may trigger state changes
    MessageReceived {
        /// Peer that sent the message
        peer_id: Vec<u8>,
        /// DCPP message type
        message_type: MessageType,
        /// Collection ID if applicable
        collection_id: Option<String>,
        /// Manifest CID if this is an ANNOUNCE
        manifest_cid: Option<String>,
        /// Coverage if this is an ANNOUNCE
        coverage: Option<f64>,
    },
    /// DHT provider found for a collection we're interested in
    ProviderFound {
        /// Collection ID (derived from DHT key)
        collection_id: String,
        /// Provider peer ID
        provider_peer_id: Vec<u8>,
    },
    /// Network connectivity lost (no peers, DHT queries failing)
    NetworkLost,
    /// Network connectivity restored
    NetworkRestored,
}

/// Convert a host event to a state event if applicable
///
/// This function maps libp2p host events to state machine events, enabling
/// integration between the async event loop and the state machine.
///
/// Returns `None` if the host event doesn't correspond to a state transition.
///
/// # Example
///
/// ```ignore
/// use dcpp_wire_protocol::state_machine::{convert_host_event_to_state_event, HostEventInfo};
///
/// let host_event = HostEventInfo::PeerDisconnected {
///     peer_id: vec![1, 2, 3],
/// };
///
/// if let Some(state_event) = convert_host_event_to_state_event(&host_event) {
///     let actions = state_machine.process_event(state_event);
///     // Execute actions...
/// }
/// ```
pub fn convert_host_event_to_state_event(host_event: &HostEventInfo) -> Option<StateEvent> {
    match host_event {
        HostEventInfo::PeerDisconnected { peer_id } => Some(StateEvent::PeerDisconnected {
            peer_id: peer_id.clone(),
        }),

        HostEventInfo::MessageReceived {
            peer_id,
            message_type: MessageType::Announce,
            collection_id: Some(coll_id),
            manifest_cid: Some(manifest_cid),
            coverage,
        } => Some(StateEvent::CollectionAnnounceReceived {
            collection_id: coll_id.clone(),
            manifest_cid: manifest_cid.clone(),
            source_peer: peer_id.clone(),
            coverage: coverage.unwrap_or(0.0),
        }),

        HostEventInfo::NetworkLost => Some(StateEvent::NetworkPartition),

        HostEventInfo::NetworkRestored => Some(StateEvent::NetworkRecovered),

        // PeerConnected can trigger state recovery from Degraded/Connecting
        // This allows the node to transition to Ready when peers connect after
        // the initial bootstrap check completed with 0 peers
        HostEventInfo::PeerConnected { peer_id } => Some(StateEvent::PeerConnected {
            peer_id: peer_id.clone(),
        }),

        // ProviderFound is informational - the actual state change happens
        // when we receive an ANNOUNCE or MANIFEST from the provider
        HostEventInfo::ProviderFound { .. } => None,

        // Other message types don't trigger state changes directly
        _ => None,
    }
}

/// Node state machine
///
/// Tracks node state and collection states, processing events
/// and returning actions to execute.
///
/// ## State Duration Metrics
///
/// The state machine tracks duration in each state and emits metrics
/// on state transitions via `StateAction::EmitMetric`.
pub struct NodeStateMachine {
    current_state: NodeState,
    collection_states: HashMap<String, CollectionState>,
    pending_manifest_requests: HashMap<String, Vec<u8>>, // collection_id -> peer_id
    /// State duration tracking for metrics
    pub durations: StateDurations,
}

impl NodeStateMachine {
    /// Create a new state machine in the Offline state
    pub fn new() -> Self {
        Self {
            current_state: NodeState::Offline,
            collection_states: HashMap::new(),
            pending_manifest_requests: HashMap::new(),
            durations: StateDurations::default(),
        }
    }

    /// Helper to transition node state with duration tracking and metrics.
    /// Emits a metric with the duration of the stint we're leaving (not cumulative).
    fn transition_node_state(&mut self, new_state: NodeState, actions: &mut Vec<StateAction>) {
        if self.current_state != new_state {
            let old_state = self.current_state;
            // Record transition and get the stint duration (time spent in old_state)
            let stint_duration = self
                .durations
                .record_node_state_transition(old_state, new_state);
            self.current_state = new_state;

            // Emit stint duration metric (not cumulative)
            let mut labels = HashMap::new();
            labels.insert("from_state".to_string(), format!("{:?}", old_state));
            labels.insert("to_state".to_string(), format!("{:?}", new_state));

            actions.push(StateAction::EmitMetric {
                name: "dcpp_node_state_duration_seconds".to_string(),
                value: stint_duration.as_secs_f64(),
                labels,
            });
        }
    }

    /// Helper to transition collection state with duration tracking and metrics.
    /// Emits a metric with the duration of the stint we're leaving (not cumulative).
    fn transition_collection_state(
        &mut self,
        collection_id: &str,
        new_state: CollectionState,
        actions: &mut Vec<StateAction>,
    ) {
        let old_state = self
            .collection_states
            .get(collection_id)
            .copied()
            .unwrap_or(CollectionState::Unknown);

        if old_state != new_state {
            // Record transition and get the stint duration
            let stint_duration = self.durations.record_collection_state_transition(
                collection_id,
                old_state,
                new_state,
            );
            self.collection_states
                .insert(collection_id.to_string(), new_state);

            // Emit stint duration metric (not cumulative)
            let mut labels = HashMap::new();
            labels.insert("collection_id".to_string(), collection_id.to_string());
            labels.insert("from_state".to_string(), format!("{:?}", old_state));
            labels.insert("to_state".to_string(), format!("{:?}", new_state));

            actions.push(StateAction::EmitMetric {
                name: "dcpp_collection_state_duration_seconds".to_string(),
                value: stint_duration.as_secs_f64(),
                labels,
            });
        }
    }

    /// Register interest in a collection
    pub fn register_interest(&mut self, collection_id: &str) {
        self.collection_states
            .insert(collection_id.to_string(), CollectionState::Interested);
        // Start tracking duration for this collection
        self.durations
            .collection_state_entered_at
            .insert(collection_id.to_string(), Instant::now());
    }

    /// Process an event and return actions to execute
    pub fn process_event(&mut self, event: StateEvent) -> Vec<StateAction> {
        let mut actions = Vec::new();

        match event {
            StateEvent::NodeStarted => {
                self.transition_node_state(NodeState::Connecting, &mut actions);
                actions.push(StateAction::Log {
                    level: LogLevel::Info,
                    message: "Node starting, connecting to network".to_string(),
                });
            }

            StateEvent::BootstrapComplete { peer_count } => {
                if peer_count > 0 {
                    self.transition_node_state(NodeState::Ready, &mut actions);
                    let collections: Vec<String> = self.collection_states.keys().cloned().collect();
                    actions.push(StateAction::Log {
                        level: LogLevel::Info,
                        message: format!("Bootstrap complete with {} peers", peer_count),
                    });
                    actions.push(StateAction::SendAnnounce { collections });
                } else {
                    self.transition_node_state(NodeState::Degraded, &mut actions);
                    actions.push(StateAction::Log {
                        level: LogLevel::Warn,
                        message: "No bootstrap peers available, entering degraded mode".to_string(),
                    });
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
                        self.pending_manifest_requests
                            .insert(collection_id.clone(), source_peer.clone());
                        actions.push(StateAction::FetchManifest {
                            collection_id,
                            peer_id: source_peer,
                        });
                    }
                }
            }

            StateEvent::ManifestReceived {
                collection_id,
                manifest,
            } => {
                self.pending_manifest_requests.remove(&collection_id);

                self.transition_collection_state(
                    &collection_id,
                    CollectionState::Syncing,
                    &mut actions,
                );
                self.transition_node_state(NodeState::Syncing, &mut actions);

                actions.push(StateAction::Log {
                    level: LogLevel::Info,
                    message: format!("Received manifest for {}, starting download", collection_id),
                });
                actions.push(StateAction::StartDownload { manifest });
            }

            StateEvent::DownloadStarted { collection_id, .. } => {
                self.transition_collection_state(
                    &collection_id,
                    CollectionState::Syncing,
                    &mut actions,
                );
                self.transition_node_state(NodeState::Syncing, &mut actions);
                actions.push(StateAction::Log {
                    level: LogLevel::Info,
                    message: format!("Download started for {}", collection_id),
                });
            }

            StateEvent::DownloadProgress {
                collection_id,
                coverage,
                ..
            } => {
                actions.push(StateAction::UpdateCoverage {
                    collection_id,
                    coverage,
                });
            }

            StateEvent::DownloadComplete { collection_id } => {
                self.transition_collection_state(
                    &collection_id,
                    CollectionState::Complete,
                    &mut actions,
                );

                // Check if all collections are complete
                let all_complete = self
                    .collection_states
                    .values()
                    .all(|s| *s == CollectionState::Complete);

                if all_complete {
                    self.transition_node_state(NodeState::Guarding, &mut actions);
                }

                actions.push(StateAction::Log {
                    level: LogLevel::Info,
                    message: format!("Download complete for {}", collection_id),
                });
                actions.push(StateAction::UpdateCoverage {
                    collection_id,
                    coverage: 1.0,
                });
            }

            StateEvent::HealthProbeResult {
                collection_id,
                peer_id,
                success,
                rtt_ms,
            } => {
                actions.push(StateAction::RecordProbeResult {
                    collection_id,
                    peer_id,
                    success,
                    rtt_ms: rtt_ms.map(|r| r as u32),
                });
            }

            StateEvent::PeerDisconnected { peer_id } => {
                // Remove any pending manifest requests from this peer
                self.pending_manifest_requests.retain(|_, p| *p != peer_id);
                actions.push(StateAction::Log {
                    level: LogLevel::Debug,
                    message: format!("Peer disconnected: {:?}", peer_id),
                });
            }

            StateEvent::StorageError {
                collection_id,
                error,
            } => {
                self.transition_collection_state(
                    &collection_id,
                    CollectionState::Partial,
                    &mut actions,
                );
                actions.push(StateAction::Log {
                    level: LogLevel::Error,
                    message: format!("Storage error for {}: {}", collection_id, error),
                });
            }

            StateEvent::NetworkPartition => {
                self.transition_node_state(NodeState::Degraded, &mut actions);
                actions.push(StateAction::Log {
                    level: LogLevel::Warn,
                    message: "Network partition detected, entering degraded mode".to_string(),
                });
            }

            StateEvent::NetworkRecovered => {
                // Determine appropriate state based on collection states
                let has_syncing = self
                    .collection_states
                    .values()
                    .any(|s| *s == CollectionState::Syncing);
                let all_complete = self
                    .collection_states
                    .values()
                    .all(|s| *s == CollectionState::Complete);

                let new_state = if all_complete && !self.collection_states.is_empty() {
                    NodeState::Guarding
                } else if has_syncing {
                    NodeState::Syncing
                } else {
                    NodeState::Ready
                };

                self.transition_node_state(new_state, &mut actions);
                actions.push(StateAction::Log {
                    level: LogLevel::Info,
                    message: "Network recovered".to_string(),
                });
            }

            StateEvent::CollectionUpdated { collection_id } => {
                // Content updated via ingest - announce the update
                actions.push(StateAction::Log {
                    level: LogLevel::Info,
                    message: format!("Collection {} updated, announcing", collection_id),
                });
                actions.push(StateAction::SendAnnounce {
                    collections: vec![collection_id],
                });
            }

            StateEvent::PeerConnected { peer_id } => {
                // Handle peer connection - can trigger state recovery from Degraded/Connecting
                // This fixes the premature Degraded state issue where bootstrap dials haven't
                // completed when the initial BootstrapComplete is fired
                let old_state = self.current_state;
                match old_state {
                    NodeState::Connecting | NodeState::Degraded => {
                        // Peer connected while we were waiting or degraded - recover to appropriate state
                        let has_syncing = self
                            .collection_states
                            .values()
                            .any(|s| *s == CollectionState::Syncing);
                        let all_complete = self
                            .collection_states
                            .values()
                            .all(|s| *s == CollectionState::Complete);

                        let new_state = if all_complete && !self.collection_states.is_empty() {
                            NodeState::Guarding
                        } else if has_syncing {
                            NodeState::Syncing
                        } else {
                            NodeState::Ready
                        };

                        self.transition_node_state(new_state, &mut actions);
                        actions.push(StateAction::Log {
                            level: LogLevel::Info,
                            message: format!(
                                "Peer connected ({} bytes peer ID), recovered from {:?} to {:?}",
                                peer_id.len(),
                                old_state,
                                new_state
                            ),
                        });

                        // Signal intent to announce now that we have connectivity.
                        // Note: The actual publish is deferred to the next announce interval
                        // in the daemon event loop; this action signals the intent.
                        let collections: Vec<String> =
                            self.collection_states.keys().cloned().collect();
                        if !collections.is_empty() {
                            actions.push(StateAction::SendAnnounce { collections });
                        }
                    }
                    _ => {
                        // Already in a valid connected state, just log
                        actions.push(StateAction::Log {
                            level: LogLevel::Debug,
                            message: format!("Peer connected ({} bytes peer ID)", peer_id.len()),
                        });
                    }
                }
            }
        }

        actions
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

    /// Set collection state directly (for initialization from existing data)
    ///
    /// Note: This bypasses the normal state machine flow and does not emit metrics.
    /// Use this only for initialization from persisted state.
    pub fn set_collection_state(&mut self, collection_id: &str, state: CollectionState) {
        self.collection_states
            .insert(collection_id.to_string(), state);
        // Start tracking duration for this collection
        self.durations
            .collection_state_entered_at
            .insert(collection_id.to_string(), Instant::now());
    }

    /// Get accumulated durations for metrics reporting
    pub fn get_durations(&self) -> &StateDurations {
        &self.durations
    }

    /// Check if we have a pending manifest request for a collection
    pub fn has_pending_manifest_request(&self, collection_id: &str) -> bool {
        self.pending_manifest_requests.contains_key(collection_id)
    }
}

impl Default for NodeStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

// Allow setting current_state directly in tests
#[cfg(test)]
impl NodeStateMachine {
    /// Set current node state directly (for testing only)
    pub fn set_current_state(&mut self, state: NodeState) {
        self.current_state = state;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_started_transitions_to_connecting() {
        let mut sm = NodeStateMachine::new();
        assert_eq!(sm.node_state(), NodeState::Offline);

        let actions = sm.process_event(StateEvent::NodeStarted);
        assert_eq!(sm.node_state(), NodeState::Connecting);
        // Actions: EmitMetric (state duration) + Log
        assert!(!actions.is_empty());
        // Should have a Log action
        let has_log = actions.iter().any(|a| {
            matches!(
                a,
                StateAction::Log {
                    level: LogLevel::Info,
                    ..
                }
            )
        });
        assert!(has_log);
        // Should have a metric for the state transition
        let has_metric = actions.iter().any(|a| matches!(a, StateAction::EmitMetric { name, .. } if name == "dcpp_node_state_duration_seconds"));
        assert!(has_metric);
    }

    #[test]
    fn test_bootstrap_complete_with_peers_transitions_to_ready() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");
        sm.process_event(StateEvent::NodeStarted);

        let actions = sm.process_event(StateEvent::BootstrapComplete { peer_count: 5 });
        assert_eq!(sm.node_state(), NodeState::Ready);
        // Actions: EmitMetric (state duration) + Log + SendAnnounce
        assert!(actions.len() >= 2);

        // Should include SendAnnounce action
        let has_announce = actions
            .iter()
            .any(|a| matches!(a, StateAction::SendAnnounce { .. }));
        assert!(has_announce);
        // Should have a Log action
        let has_log = actions.iter().any(|a| {
            matches!(
                a,
                StateAction::Log {
                    level: LogLevel::Info,
                    ..
                }
            )
        });
        assert!(has_log);
    }

    #[test]
    fn test_bootstrap_complete_with_zero_peers_transitions_to_degraded() {
        let mut sm = NodeStateMachine::new();
        sm.process_event(StateEvent::NodeStarted);

        let actions = sm.process_event(StateEvent::BootstrapComplete { peer_count: 0 });
        assert_eq!(sm.node_state(), NodeState::Degraded);
        // Actions: EmitMetric (state duration) + Log (warn)
        assert!(!actions.is_empty());
        let has_warn = actions.iter().any(|a| {
            matches!(
                a,
                StateAction::Log {
                    level: LogLevel::Warn,
                    ..
                }
            )
        });
        assert!(has_warn);
    }

    #[test]
    fn test_collection_announce_triggers_manifest_fetch() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");
        sm.process_event(StateEvent::NodeStarted);
        sm.process_event(StateEvent::BootstrapComplete { peer_count: 3 });

        let actions = sm.process_event(StateEvent::CollectionAnnounceReceived {
            collection_id: "test:collection".to_string(),
            manifest_cid: "QmTest123".to_string(),
            source_peer: vec![1, 2, 3],
            coverage: 0.95,
        });

        assert_eq!(actions.len(), 1);
        match &actions[0] {
            StateAction::FetchManifest {
                collection_id,
                peer_id,
            } => {
                assert_eq!(collection_id, "test:collection");
                assert_eq!(peer_id, &vec![1, 2, 3]);
            }
            _ => panic!("Expected FetchManifest action"),
        }
        assert!(sm.has_pending_manifest_request("test:collection"));
    }

    #[test]
    fn test_collection_announce_ignored_for_unknown_collection() {
        let mut sm = NodeStateMachine::new();
        sm.process_event(StateEvent::NodeStarted);
        sm.process_event(StateEvent::BootstrapComplete { peer_count: 3 });

        let actions = sm.process_event(StateEvent::CollectionAnnounceReceived {
            collection_id: "unknown:collection".to_string(),
            manifest_cid: "QmTest123".to_string(),
            source_peer: vec![1, 2, 3],
            coverage: 0.95,
        });

        assert!(actions.is_empty());
    }

    #[test]
    fn test_manifest_received_triggers_download() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");
        sm.process_event(StateEvent::NodeStarted);
        sm.process_event(StateEvent::BootstrapComplete { peer_count: 3 });
        sm.process_event(StateEvent::CollectionAnnounceReceived {
            collection_id: "test:collection".to_string(),
            manifest_cid: "QmTest123".to_string(),
            source_peer: vec![1, 2, 3],
            coverage: 0.95,
        });

        let manifest = Box::new(Manifest::new_public(
            "test:collection",
            "Test Collection",
            crate::types::CollectionType::Custom,
            crate::manifest::TorrentInfo::new("abc123", "magnet:?xt=test", 16384),
        ));

        let actions = sm.process_event(StateEvent::ManifestReceived {
            collection_id: "test:collection".to_string(),
            manifest,
        });

        assert_eq!(sm.node_state(), NodeState::Syncing);
        assert_eq!(
            sm.collection_state("test:collection"),
            Some(CollectionState::Syncing)
        );
        assert!(!sm.has_pending_manifest_request("test:collection"));

        // Should have Log and StartDownload actions
        let has_download = actions
            .iter()
            .any(|a| matches!(a, StateAction::StartDownload { .. }));
        assert!(has_download);
    }

    #[test]
    fn test_download_complete_transitions_to_guarding() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");
        sm.set_collection_state("test:collection", CollectionState::Syncing);
        sm.set_current_state(NodeState::Syncing);

        let actions = sm.process_event(StateEvent::DownloadComplete {
            collection_id: "test:collection".to_string(),
        });

        assert_eq!(sm.node_state(), NodeState::Guarding);
        assert_eq!(
            sm.collection_state("test:collection"),
            Some(CollectionState::Complete)
        );

        // Should have coverage update action
        let has_coverage = actions
            .iter()
            .any(|a| matches!(a, StateAction::UpdateCoverage { coverage, .. } if *coverage == 1.0));
        assert!(has_coverage);
    }

    #[test]
    fn test_network_partition_transitions_to_degraded() {
        let mut sm = NodeStateMachine::new();
        sm.process_event(StateEvent::NodeStarted);
        sm.process_event(StateEvent::BootstrapComplete { peer_count: 3 });
        assert_eq!(sm.node_state(), NodeState::Ready);

        sm.process_event(StateEvent::NetworkPartition);
        assert_eq!(sm.node_state(), NodeState::Degraded);
    }

    #[test]
    fn test_network_recovered_restores_appropriate_state() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");
        sm.set_collection_state("test:collection", CollectionState::Complete);
        sm.set_current_state(NodeState::Degraded);

        sm.process_event(StateEvent::NetworkRecovered);
        assert_eq!(sm.node_state(), NodeState::Guarding);

        // Test recovery to Syncing
        sm.set_collection_state("test:collection", CollectionState::Syncing);
        sm.set_current_state(NodeState::Degraded);
        sm.process_event(StateEvent::NetworkRecovered);
        assert_eq!(sm.node_state(), NodeState::Syncing);

        // Test recovery to Ready
        sm.set_collection_state("test:collection", CollectionState::Interested);
        sm.set_current_state(NodeState::Degraded);
        sm.process_event(StateEvent::NetworkRecovered);
        assert_eq!(sm.node_state(), NodeState::Ready);
    }

    #[test]
    fn test_download_progress_updates_coverage() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");

        let actions = sm.process_event(StateEvent::DownloadProgress {
            collection_id: "test:collection".to_string(),
            coverage: 0.75,
            have_pieces: 750,
            total_pieces: 1000,
        });

        assert_eq!(actions.len(), 1);
        match &actions[0] {
            StateAction::UpdateCoverage {
                collection_id,
                coverage,
            } => {
                assert_eq!(collection_id, "test:collection");
                assert!((coverage - 0.75).abs() < 0.001);
            }
            _ => panic!("Expected UpdateCoverage action"),
        }
    }

    #[test]
    fn test_health_probe_result_creates_record_action() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");

        let actions = sm.process_event(StateEvent::HealthProbeResult {
            collection_id: "test:collection".to_string(),
            peer_id: vec![1, 2, 3],
            success: true,
            rtt_ms: Some(42.5),
        });

        assert_eq!(actions.len(), 1);
        match &actions[0] {
            StateAction::RecordProbeResult {
                collection_id,
                peer_id,
                success,
                rtt_ms,
            } => {
                assert_eq!(collection_id, "test:collection");
                assert_eq!(peer_id, &vec![1, 2, 3]);
                assert!(*success);
                assert_eq!(*rtt_ms, Some(42));
            }
            _ => panic!("Expected RecordProbeResult action"),
        }
    }

    #[test]
    fn test_storage_error_transitions_to_partial() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");
        sm.set_collection_state("test:collection", CollectionState::Syncing);

        sm.process_event(StateEvent::StorageError {
            collection_id: "test:collection".to_string(),
            error: "Disk full".to_string(),
        });

        assert_eq!(
            sm.collection_state("test:collection"),
            Some(CollectionState::Partial)
        );
    }

    #[test]
    fn test_peer_disconnected_clears_pending_requests() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");
        sm.process_event(StateEvent::NodeStarted);
        sm.process_event(StateEvent::BootstrapComplete { peer_count: 3 });

        // Simulate pending manifest request
        sm.process_event(StateEvent::CollectionAnnounceReceived {
            collection_id: "test:collection".to_string(),
            manifest_cid: "QmTest123".to_string(),
            source_peer: vec![1, 2, 3],
            coverage: 0.95,
        });
        assert!(sm.has_pending_manifest_request("test:collection"));

        // Peer disconnects
        sm.process_event(StateEvent::PeerDisconnected {
            peer_id: vec![1, 2, 3],
        });
        assert!(!sm.has_pending_manifest_request("test:collection"));
    }

    #[test]
    fn test_collection_updated_triggers_announce() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");
        sm.set_collection_state("test:collection", CollectionState::Complete);

        let actions = sm.process_event(StateEvent::CollectionUpdated {
            collection_id: "test:collection".to_string(),
        });

        assert_eq!(actions.len(), 2);
        let has_announce = actions.iter().any(|a| {
            matches!(a, StateAction::SendAnnounce { collections } if collections.contains(&"test:collection".to_string()))
        });
        assert!(has_announce);
    }

    #[test]
    fn test_multiple_collections_all_complete() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("collection1");
        sm.register_interest("collection2");
        sm.set_collection_state("collection1", CollectionState::Syncing);
        sm.set_collection_state("collection2", CollectionState::Syncing);
        sm.set_current_state(NodeState::Syncing);

        // Complete first collection - should stay Syncing
        sm.process_event(StateEvent::DownloadComplete {
            collection_id: "collection1".to_string(),
        });
        assert_eq!(sm.node_state(), NodeState::Syncing);

        // Complete second collection - should transition to Guarding
        sm.process_event(StateEvent::DownloadComplete {
            collection_id: "collection2".to_string(),
        });
        assert_eq!(sm.node_state(), NodeState::Guarding);
    }

    // =========================================================================
    // Integration Tests
    // =========================================================================

    #[test]
    fn test_full_offline_to_guarding_flow() {
        // Integration test: Full lifecycle from Offline → Guarding
        // Exercises the complete state machine flow as specified in RFC Section 7
        let mut sm = NodeStateMachine::new();

        // 1. Initial state: Offline
        assert_eq!(sm.node_state(), NodeState::Offline);

        // 2. Register collection interest
        sm.register_interest("test:collection");
        assert_eq!(
            sm.collection_state("test:collection"),
            Some(CollectionState::Interested)
        );

        // 3. Node starts → Connecting
        let actions = sm.process_event(StateEvent::NodeStarted);
        assert_eq!(sm.node_state(), NodeState::Connecting);
        assert!(actions.iter().any(|a| matches!(a, StateAction::Log { .. })));

        // 4. Bootstrap completes → Ready
        let actions = sm.process_event(StateEvent::BootstrapComplete { peer_count: 3 });
        assert_eq!(sm.node_state(), NodeState::Ready);
        // Should trigger SendAnnounce for our collections
        assert!(actions.iter().any(|a| matches!(a, StateAction::SendAnnounce { collections } if collections.contains(&"test:collection".to_string()))));

        // 5. Receive ANNOUNCE for our collection → FetchManifest
        let actions = sm.process_event(StateEvent::CollectionAnnounceReceived {
            collection_id: "test:collection".to_string(),
            manifest_cid: "QmManifest123".to_string(),
            source_peer: vec![1, 2, 3, 4],
            coverage: 1.0,
        });
        assert!(actions
            .iter()
            .any(|a| matches!(a, StateAction::FetchManifest { .. })));

        // 6. Receive Manifest → Syncing + StartDownload
        let manifest = Box::new(Manifest::new_public(
            "test:collection",
            "Test Collection",
            crate::types::CollectionType::Custom,
            crate::manifest::TorrentInfo::new("infohash123", "magnet:?xt=test", 16384),
        ));
        let actions = sm.process_event(StateEvent::ManifestReceived {
            collection_id: "test:collection".to_string(),
            manifest,
        });
        assert_eq!(sm.node_state(), NodeState::Syncing);
        assert_eq!(
            sm.collection_state("test:collection"),
            Some(CollectionState::Syncing)
        );
        assert!(actions
            .iter()
            .any(|a| matches!(a, StateAction::StartDownload { .. })));

        // 7. Download progress updates
        let actions = sm.process_event(StateEvent::DownloadProgress {
            collection_id: "test:collection".to_string(),
            coverage: 0.5,
            have_pieces: 500,
            total_pieces: 1000,
        });
        assert!(actions.iter().any(|a| matches!(a, StateAction::UpdateCoverage { coverage, .. } if (*coverage - 0.5).abs() < 0.01)));

        // 8. Download completes → Guarding
        let actions = sm.process_event(StateEvent::DownloadComplete {
            collection_id: "test:collection".to_string(),
        });
        assert_eq!(sm.node_state(), NodeState::Guarding);
        assert_eq!(
            sm.collection_state("test:collection"),
            Some(CollectionState::Complete)
        );
        // Should update coverage to 1.0
        assert!(actions.iter().any(|a| matches!(a, StateAction::UpdateCoverage { coverage, .. } if (*coverage - 1.0).abs() < 0.01)));

        // Verify we have metrics for the transitions
        let durations = sm.get_durations();
        // We should have recorded time in Offline, Connecting, Ready, Syncing states
        // (actual durations will be tiny in tests, but the tracking should work)
        assert!(durations
            .node_state_durations
            .contains_key(&NodeState::Offline));
        assert!(durations
            .node_state_durations
            .contains_key(&NodeState::Connecting));
    }

    // =========================================================================
    // Host Event Conversion Tests
    // =========================================================================

    #[test]
    fn test_host_event_conversion_peer_disconnected() {
        let event = HostEventInfo::PeerDisconnected {
            peer_id: vec![1, 2, 3, 4],
        };

        let state_event = convert_host_event_to_state_event(&event);
        assert!(state_event.is_some());

        match state_event.unwrap() {
            StateEvent::PeerDisconnected { peer_id } => {
                assert_eq!(peer_id, vec![1, 2, 3, 4]);
            }
            _ => panic!("Expected PeerDisconnected"),
        }
    }

    #[test]
    fn test_host_event_conversion_network_partition() {
        let event = HostEventInfo::NetworkLost;
        let state_event = convert_host_event_to_state_event(&event);
        assert!(matches!(state_event, Some(StateEvent::NetworkPartition)));

        let event = HostEventInfo::NetworkRestored;
        let state_event = convert_host_event_to_state_event(&event);
        assert!(matches!(state_event, Some(StateEvent::NetworkRecovered)));
    }

    #[test]
    fn test_host_event_conversion_announce() {
        let event = HostEventInfo::MessageReceived {
            peer_id: vec![1, 2, 3],
            message_type: crate::types::MessageType::Announce,
            collection_id: Some("test:collection".to_string()),
            manifest_cid: Some("QmTest".to_string()),
            coverage: Some(0.85),
        };

        let state_event = convert_host_event_to_state_event(&event);
        assert!(state_event.is_some());

        match state_event.unwrap() {
            StateEvent::CollectionAnnounceReceived {
                collection_id,
                manifest_cid,
                source_peer,
                coverage,
            } => {
                assert_eq!(collection_id, "test:collection");
                assert_eq!(manifest_cid, "QmTest");
                assert_eq!(source_peer, vec![1, 2, 3]);
                assert!((coverage - 0.85).abs() < 0.01);
            }
            _ => panic!("Expected CollectionAnnounceReceived"),
        }
    }

    #[test]
    fn test_host_event_conversion_peer_connected_returns_state_event() {
        // PeerConnected now maps to StateEvent::PeerConnected for state recovery
        let event = HostEventInfo::PeerConnected {
            peer_id: vec![1, 2, 3],
        };
        let state_event = convert_host_event_to_state_event(&event);
        assert!(state_event.is_some());

        match state_event.unwrap() {
            StateEvent::PeerConnected { peer_id } => {
                assert_eq!(peer_id, vec![1, 2, 3]);
            }
            _ => panic!("Expected PeerConnected"),
        }
    }

    #[test]
    fn test_peer_connected_recovers_from_degraded() {
        // Test that PeerConnected can recover the node from Degraded state
        let mut sm = NodeStateMachine::new();
        sm.process_event(StateEvent::NodeStarted);

        // Simulate bootstrap with 0 peers (enters Degraded)
        sm.process_event(StateEvent::BootstrapComplete { peer_count: 0 });
        assert_eq!(sm.node_state(), NodeState::Degraded);

        // Now a peer connects - should recover to Ready
        let actions = sm.process_event(StateEvent::PeerConnected {
            peer_id: vec![1, 2, 3, 4],
        });
        assert_eq!(sm.node_state(), NodeState::Ready);

        // Should have log action about the recovery
        let has_log = actions.iter().any(|a| {
            matches!(
                a,
                StateAction::Log {
                    level: LogLevel::Info,
                    ..
                }
            )
        });
        assert!(has_log);
    }

    #[test]
    fn test_peer_connected_recovers_from_connecting() {
        // Test that PeerConnected can recover the node from Connecting state
        // (in case BootstrapComplete was never fired or peer connects before it)
        let mut sm = NodeStateMachine::new();
        sm.process_event(StateEvent::NodeStarted);
        assert_eq!(sm.node_state(), NodeState::Connecting);

        // Peer connects while still in Connecting state
        let actions = sm.process_event(StateEvent::PeerConnected {
            peer_id: vec![1, 2, 3, 4],
        });
        assert_eq!(sm.node_state(), NodeState::Ready);

        // Should have log action
        let has_log = actions.iter().any(|a| {
            matches!(
                a,
                StateAction::Log {
                    level: LogLevel::Info,
                    ..
                }
            )
        });
        assert!(has_log);
    }

    #[test]
    fn test_peer_connected_recovers_to_guarding_if_collections_complete() {
        // Test that PeerConnected recovers to Guarding if all collections are complete
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");
        sm.set_collection_state("test:collection", CollectionState::Complete);
        sm.set_current_state(NodeState::Degraded);

        let actions = sm.process_event(StateEvent::PeerConnected {
            peer_id: vec![1, 2, 3, 4],
        });
        assert_eq!(sm.node_state(), NodeState::Guarding);

        // Should also trigger SendAnnounce for collections
        let has_announce = actions
            .iter()
            .any(|a| matches!(a, StateAction::SendAnnounce { .. }));
        assert!(has_announce);
    }

    #[test]
    fn test_peer_connected_noop_when_already_ready() {
        // Test that PeerConnected is a no-op when already in Ready state
        let mut sm = NodeStateMachine::new();
        sm.process_event(StateEvent::NodeStarted);
        sm.process_event(StateEvent::BootstrapComplete { peer_count: 3 });
        assert_eq!(sm.node_state(), NodeState::Ready);

        // Another peer connects - should stay Ready, just log at Debug level
        let actions = sm.process_event(StateEvent::PeerConnected {
            peer_id: vec![5, 6, 7, 8],
        });
        assert_eq!(sm.node_state(), NodeState::Ready);

        // Should only have debug log, no state transition metric
        let has_debug_log = actions.iter().any(|a| {
            matches!(
                a,
                StateAction::Log {
                    level: LogLevel::Debug,
                    ..
                }
            )
        });
        assert!(has_debug_log);

        // Should NOT have state transition metric since state didn't change
        let has_metric = actions
            .iter()
            .any(|a| matches!(a, StateAction::EmitMetric { name, .. } if name == "dcpp_node_state_duration_seconds"));
        assert!(!has_metric);
    }

    // =========================================================================
    // State Duration Metrics Tests
    // =========================================================================

    #[test]
    fn test_state_duration_tracking() {
        let mut sm = NodeStateMachine::new();

        // Process through a few states
        sm.process_event(StateEvent::NodeStarted);
        std::thread::sleep(std::time::Duration::from_millis(10));
        sm.process_event(StateEvent::BootstrapComplete { peer_count: 1 });

        let durations = sm.get_durations();

        // Should have recorded Offline duration (between new() and NodeStarted)
        assert!(durations
            .node_state_durations
            .contains_key(&NodeState::Offline));

        // Should have recorded Connecting duration (between NodeStarted and BootstrapComplete)
        assert!(durations
            .node_state_durations
            .contains_key(&NodeState::Connecting));

        // Durations should be non-negative
        for duration in durations.node_state_durations.values() {
            assert!(*duration >= std::time::Duration::ZERO);
        }
    }

    #[test]
    fn test_collection_state_duration_tracking() {
        let mut sm = NodeStateMachine::new();
        sm.register_interest("test:collection");
        sm.process_event(StateEvent::NodeStarted);
        sm.process_event(StateEvent::BootstrapComplete { peer_count: 1 });

        // Simulate manifest received
        let manifest = Box::new(Manifest::new_public(
            "test:collection",
            "Test",
            crate::types::CollectionType::Custom,
            crate::manifest::TorrentInfo::new("hash", "magnet:?xt=test", 16384),
        ));
        sm.process_event(StateEvent::ManifestReceived {
            collection_id: "test:collection".to_string(),
            manifest,
        });

        std::thread::sleep(std::time::Duration::from_millis(5));

        // Complete download
        sm.process_event(StateEvent::DownloadComplete {
            collection_id: "test:collection".to_string(),
        });

        let durations = sm.get_durations();

        // Should have tracked the Interested → Syncing transition
        let coll_durations = durations.collection_state_durations.get("test:collection");
        assert!(coll_durations.is_some());

        // Should have Interested duration recorded
        let coll_map = coll_durations.unwrap();
        assert!(coll_map.contains_key(&CollectionState::Interested));
    }

    #[test]
    fn test_state_transition_emits_metrics() {
        let mut sm = NodeStateMachine::new();

        let actions = sm.process_event(StateEvent::NodeStarted);

        // Should include an EmitMetric action for the state transition
        let metric_actions: Vec<_> = actions
            .iter()
            .filter(|a| matches!(a, StateAction::EmitMetric { name, .. } if name == "dcpp_node_state_duration_seconds"))
            .collect();

        assert!(
            !metric_actions.is_empty(),
            "Should emit state duration metric"
        );

        // Verify the metric has correct labels
        if let StateAction::EmitMetric { labels, .. } = &metric_actions[0] {
            assert!(labels.contains_key("from_state"));
            assert!(labels.contains_key("to_state"));
            assert_eq!(labels.get("from_state"), Some(&"Offline".to_string()));
            assert_eq!(labels.get("to_state"), Some(&"Connecting".to_string()));
        }
    }
}
