//! Prometheus metrics for DCPP daemon (Phase 5A)
//!
//! Provides Prometheus metrics for monitoring DCPP node health and performance.
//! Metrics are exposed at the `/metrics` endpoint in Prometheus text format.
//!
//! # Metrics
//!
//! ## Node Metrics
//! - `dcpp_node_state` - Current node state (0=Offline, 1=Connecting, 2=Ready, 3=Syncing, 4=Guarding, 5=Degraded, 6=Seeding)
//! - `dcpp_peers_connected` - Number of currently connected peers
//! - `dcpp_uptime_seconds` - Node uptime in seconds
//!
//! ## Collection Metrics
//! - `dcpp_collection_coverage` - Coverage percentage for each collection (0.0-1.0)
//! - `dcpp_collection_state` - State of each collection (0=Unknown, 1=Interested, 2=Syncing, 3=Complete, 4=Partial, 5=Stale)
//!   Note: Stale=5 extends the base spec to match the codebase's CollectionState enum
//! - `dcpp_collection_items_total` - Total items in each collection
//! - `dcpp_collection_size_bytes` - Total size of each collection in bytes
//!
//! ## Transfer Metrics
//! - `dcpp_bytes_downloaded_total` - Total bytes downloaded
//! - `dcpp_bytes_uploaded_total` - Total bytes uploaded
//!
//! ## Message Metrics
//! - `dcpp_messages_received_total` - DCPP messages received by type
//! - `dcpp_messages_sent_total` - DCPP messages sent by type
//!
//! ## Health Probe Metrics
//! - `dcpp_health_probes_total` - Health probes sent/received by result
//! - `dcpp_health_probe_latency_seconds` - Health probe round-trip latency histogram
//!
//! ## Ingest Metrics
//! - `dcpp_ingest_jobs_total` - Ingest jobs by status
//! - `dcpp_ingest_bytes_total` - Total bytes ingested
//!
//! ## Error Metrics
//! - `dcpp_errors_total` - Errors by category
//!
//! # Example
//!
//! ```ignore
//! use dcpp_wire_protocol::metrics;
//!
//! // Update node state
//! metrics::set_node_state(&NodeState::Guarding);
//!
//! // Record a message
//! metrics::record_message_received("announce");
//!
//! // Get metrics output
//! let output = metrics::render_metrics();
//! ```

use lazy_static::lazy_static;
use prometheus::{
    register_counter, register_counter_vec, register_gauge, register_gauge_vec, register_histogram,
    Counter, CounterVec, Encoder, Gauge, GaugeVec, Histogram, TextEncoder,
};
use std::time::Instant;

lazy_static! {
    // =========================================================================
    // Node Metrics
    // =========================================================================

    /// Current node state as a gauge.
    /// Values: 0=Offline, 1=Connecting, 2=Ready, 3=Syncing, 4=Guarding, 5=Degraded, 6=Seeding
    pub static ref NODE_STATE: Gauge = register_gauge!(
        "dcpp_node_state",
        "Current node state (0=Offline, 1=Connecting, 2=Ready, 3=Syncing, 4=Guarding, 5=Degraded, 6=Seeding)"
    ).expect("Failed to create dcpp_node_state gauge");

    /// Number of currently connected peers.
    pub static ref PEERS_CONNECTED: Gauge = register_gauge!(
        "dcpp_peers_connected",
        "Number of currently connected peers"
    ).expect("Failed to create dcpp_peers_connected gauge");

    /// Node uptime in seconds.
    pub static ref UPTIME_SECONDS: Gauge = register_gauge!(
        "dcpp_uptime_seconds",
        "Node uptime in seconds"
    ).expect("Failed to create dcpp_uptime_seconds gauge");

    /// Node start time for uptime calculation.
    static ref NODE_START_TIME: Instant = Instant::now();

    // =========================================================================
    // Collection Metrics
    // =========================================================================

    /// Coverage percentage for each collection (0.0-1.0).
    pub static ref COLLECTION_COVERAGE: GaugeVec = register_gauge_vec!(
        "dcpp_collection_coverage",
        "Coverage percentage for each collection (0.0-1.0)",
        &["collection_id"]
    ).expect("Failed to create dcpp_collection_coverage gauge");

    /// State of each collection.
    /// Values: 0=Unknown, 1=Interested, 2=Syncing, 3=Complete, 4=Partial, 5=Stale
    pub static ref COLLECTION_STATE: GaugeVec = register_gauge_vec!(
        "dcpp_collection_state",
        "State of each collection (0=Unknown, 1=Interested, 2=Syncing, 3=Complete, 4=Partial, 5=Stale)",
        &["collection_id"]
    ).expect("Failed to create dcpp_collection_state gauge");

    /// Total items in each collection.
    pub static ref COLLECTION_ITEMS_TOTAL: GaugeVec = register_gauge_vec!(
        "dcpp_collection_items_total",
        "Total items in each collection",
        &["collection_id"]
    ).expect("Failed to create dcpp_collection_items_total gauge");

    /// Total size of each collection in bytes.
    pub static ref COLLECTION_SIZE_BYTES: GaugeVec = register_gauge_vec!(
        "dcpp_collection_size_bytes",
        "Total size of each collection in bytes",
        &["collection_id"]
    ).expect("Failed to create dcpp_collection_size_bytes gauge");

    // =========================================================================
    // Transfer Metrics
    // =========================================================================

    /// Total bytes downloaded.
    pub static ref BYTES_DOWNLOADED: Counter = register_counter!(
        "dcpp_bytes_downloaded_total",
        "Total bytes downloaded"
    ).expect("Failed to create dcpp_bytes_downloaded_total counter");

    /// Total bytes uploaded.
    pub static ref BYTES_UPLOADED: Counter = register_counter!(
        "dcpp_bytes_uploaded_total",
        "Total bytes uploaded"
    ).expect("Failed to create dcpp_bytes_uploaded_total counter");

    // =========================================================================
    // Message Metrics
    // =========================================================================

    /// DCPP messages received by type.
    pub static ref MESSAGES_RECEIVED: CounterVec = register_counter_vec!(
        "dcpp_messages_received_total",
        "Total DCPP messages received by type",
        &["message_type"]
    ).expect("Failed to create dcpp_messages_received_total counter");

    /// DCPP messages sent by type.
    pub static ref MESSAGES_SENT: CounterVec = register_counter_vec!(
        "dcpp_messages_sent_total",
        "Total DCPP messages sent by type",
        &["message_type"]
    ).expect("Failed to create dcpp_messages_sent_total counter");

    // =========================================================================
    // Health Probe Metrics
    // =========================================================================

    /// Health probes sent/received by direction and result.
    pub static ref HEALTH_PROBES_TOTAL: CounterVec = register_counter_vec!(
        "dcpp_health_probes_total",
        "Total health probes sent/received",
        &["direction", "result"]  // direction=sent|received, result=success|failure
    ).expect("Failed to create dcpp_health_probes_total counter");

    /// Health probe round-trip latency in seconds.
    pub static ref HEALTH_PROBE_LATENCY: Histogram = register_histogram!(
        "dcpp_health_probe_latency_seconds",
        "Health probe round-trip latency in seconds",
        vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]
    ).expect("Failed to create dcpp_health_probe_latency_seconds histogram");

    // =========================================================================
    // Ingest Metrics
    // =========================================================================

    /// Ingest jobs by status.
    pub static ref INGEST_JOBS_TOTAL: CounterVec = register_counter_vec!(
        "dcpp_ingest_jobs_total",
        "Total ingest jobs by status",
        &["status"]  // queued, processing, complete, failed
    ).expect("Failed to create dcpp_ingest_jobs_total counter");

    /// Total bytes ingested.
    pub static ref INGEST_BYTES_TOTAL: Counter = register_counter!(
        "dcpp_ingest_bytes_total",
        "Total bytes ingested"
    ).expect("Failed to create dcpp_ingest_bytes_total counter");

    // =========================================================================
    // Error Metrics
    // =========================================================================

    /// Errors by category.
    pub static ref ERRORS_TOTAL: CounterVec = register_counter_vec!(
        "dcpp_errors_total",
        "Total errors by category",
        &["category"]  // storage, network, protocol, validation
    ).expect("Failed to create dcpp_errors_total counter");
}

// =============================================================================
// Helper Functions
// =============================================================================

/// Render all metrics in Prometheus text format.
///
/// Returns a string suitable for HTTP response body with Content-Type:
/// `text/plain; version=0.0.4; charset=utf-8`
pub fn render_metrics() -> String {
    let encoder = TextEncoder::new();
    let metric_families = prometheus::gather();
    let mut buffer = Vec::new();
    encoder
        .encode(&metric_families, &mut buffer)
        .expect("Failed to encode metrics");
    String::from_utf8(buffer).expect("Metrics should be valid UTF-8")
}

/// Update the node state metric.
///
/// Maps `NodeState` enum to numeric values for Prometheus gauge.
/// Values: 0=Offline, 1=Connecting, 2=Ready, 3=Syncing, 4=Guarding, 5=Degraded, 6=Seeding
pub fn set_node_state(state: &crate::types::NodeState) {
    use crate::types::NodeState;
    let value = match state {
        NodeState::Offline => 0.0,
        NodeState::Connecting => 1.0,
        NodeState::Ready => 2.0,
        NodeState::Syncing => 3.0,
        NodeState::Guarding => 4.0,
        NodeState::Degraded => 5.0,
        NodeState::Seeding => 6.0,
    };
    NODE_STATE.set(value);
}

/// Update the collection state metric.
///
/// Maps `CollectionState` enum to numeric values for Prometheus gauge.
/// Values: 0=Unknown, 1=Interested, 2=Syncing, 3=Complete, 4=Partial, 5=Stale
pub fn set_collection_state(collection_id: &str, state: &crate::types::CollectionState) {
    use crate::types::CollectionState;
    let value = match state {
        CollectionState::Unknown => 0.0,
        CollectionState::Interested => 1.0,
        CollectionState::Syncing => 2.0,
        CollectionState::Complete => 3.0,
        CollectionState::Partial => 4.0,
        CollectionState::Stale => 5.0,
    };
    COLLECTION_STATE
        .with_label_values(&[collection_id])
        .set(value);
}

/// Update collection coverage metric.
pub fn set_collection_coverage(collection_id: &str, coverage: f64) {
    COLLECTION_COVERAGE
        .with_label_values(&[collection_id])
        .set(coverage);
}

/// Update collection item count metric.
pub fn set_collection_items(collection_id: &str, count: u64) {
    COLLECTION_ITEMS_TOTAL
        .with_label_values(&[collection_id])
        .set(count as f64);
}

/// Update collection size metric.
pub fn set_collection_size(collection_id: &str, size_bytes: u64) {
    COLLECTION_SIZE_BYTES
        .with_label_values(&[collection_id])
        .set(size_bytes as f64);
}

/// Set the number of connected peers.
pub fn set_peers_connected(count: usize) {
    PEERS_CONNECTED.set(count as f64);
}

/// Record bytes downloaded.
pub fn record_bytes_downloaded(bytes: u64) {
    BYTES_DOWNLOADED.inc_by(bytes as f64);
}

/// Record bytes uploaded.
pub fn record_bytes_uploaded(bytes: u64) {
    BYTES_UPLOADED.inc_by(bytes as f64);
}

/// Record a received message by type.
pub fn record_message_received(message_type: &str) {
    MESSAGES_RECEIVED.with_label_values(&[message_type]).inc();
}

/// Record a sent message by type.
pub fn record_message_sent(message_type: &str) {
    MESSAGES_SENT.with_label_values(&[message_type]).inc();
}

/// Record a health probe sent.
pub fn record_health_probe_sent(success: bool) {
    let result = if success { "success" } else { "failure" };
    HEALTH_PROBES_TOTAL
        .with_label_values(&["sent", result])
        .inc();
}

/// Record a health probe received.
pub fn record_health_probe_received(success: bool) {
    let result = if success { "success" } else { "failure" };
    HEALTH_PROBES_TOTAL
        .with_label_values(&["received", result])
        .inc();
}

/// Record health probe latency.
pub fn record_health_probe_latency(latency_seconds: f64) {
    HEALTH_PROBE_LATENCY.observe(latency_seconds);
}

/// Record an ingest job by status.
pub fn record_ingest_job(status: &str) {
    INGEST_JOBS_TOTAL.with_label_values(&[status]).inc();
}

/// Record bytes ingested.
pub fn record_ingest_bytes(bytes: u64) {
    INGEST_BYTES_TOTAL.inc_by(bytes as f64);
}

/// Record an error by category.
pub fn record_error(category: &str) {
    ERRORS_TOTAL.with_label_values(&[category]).inc();
}

/// Get current uptime in seconds and update the uptime gauge.
pub fn get_uptime_seconds() -> f64 {
    let uptime = NODE_START_TIME.elapsed().as_secs_f64();
    UPTIME_SECONDS.set(uptime);
    uptime
}

/// Update the uptime gauge (call periodically from main loop).
pub fn update_uptime() {
    UPTIME_SECONDS.set(NODE_START_TIME.elapsed().as_secs_f64());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_metrics_returns_valid_string() {
        // Set a metric first to ensure something is rendered
        set_node_state(&crate::types::NodeState::Ready);

        let output = render_metrics();
        // Should contain at least one metric
        assert!(
            output.contains("dcpp_"),
            "Output should contain dcpp_ metrics: {}",
            output
        );
        // Should be valid Prometheus format (contains HELP and TYPE)
        assert!(
            output.contains("# HELP"),
            "Output should contain HELP: {}",
            output
        );
        assert!(
            output.contains("# TYPE"),
            "Output should contain TYPE: {}",
            output
        );
    }

    #[test]
    fn test_set_node_state() {
        use crate::types::NodeState;

        set_node_state(&NodeState::Offline);
        assert_eq!(NODE_STATE.get(), 0.0);

        set_node_state(&NodeState::Guarding);
        assert_eq!(NODE_STATE.get(), 4.0);
    }

    #[test]
    fn test_collection_metrics() {
        let coll_id = "test:collection";

        set_collection_coverage(coll_id, 0.75);
        set_collection_items(coll_id, 100);
        set_collection_size(coll_id, 1024 * 1024);

        // Metrics should be set (we can't easily read them back without parsing)
        let output = render_metrics();
        assert!(output.contains("dcpp_collection_coverage"));
        assert!(output.contains("dcpp_collection_items_total"));
        assert!(output.contains("dcpp_collection_size_bytes"));
    }

    #[test]
    fn test_message_counters() {
        record_message_received("announce");
        record_message_received("announce");
        record_message_sent("hello");

        let output = render_metrics();
        assert!(output.contains("dcpp_messages_received_total"));
        assert!(output.contains("dcpp_messages_sent_total"));
    }

    #[test]
    fn test_health_probe_metrics() {
        record_health_probe_sent(true);
        record_health_probe_sent(false);
        record_health_probe_received(true);
        record_health_probe_latency(0.05);

        let output = render_metrics();
        assert!(output.contains("dcpp_health_probes_total"));
        assert!(output.contains("dcpp_health_probe_latency_seconds"));
    }

    #[test]
    fn test_error_metrics() {
        record_error("storage");
        record_error("network");
        record_error("protocol");

        let output = render_metrics();
        assert!(output.contains("dcpp_errors_total"));
    }

    #[test]
    fn test_ingest_metrics() {
        record_ingest_job("queued");
        record_ingest_job("complete");
        record_ingest_bytes(1024);

        let output = render_metrics();
        assert!(output.contains("dcpp_ingest_jobs_total"));
        assert!(output.contains("dcpp_ingest_bytes_total"));
    }

    #[test]
    fn test_uptime() {
        let uptime = get_uptime_seconds();
        assert!(uptime >= 0.0);
        // Should be less than a minute in a test
        assert!(uptime < 60.0);

        // Check that the gauge was updated
        assert!(UPTIME_SECONDS.get() >= 0.0);

        // Test update_uptime
        update_uptime();
        assert!(UPTIME_SECONDS.get() >= 0.0);
    }
}
