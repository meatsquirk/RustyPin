//! Filesystem Watcher
//!
//! Optional feature for auto-ingesting files from watched directories.
//! Requires the `watch` feature to be enabled.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use super::ingest_worker::WorkerMessage;
use super::job_registry::JobRegistry;
use super::types::IngestJob;

/// Configuration for a watched directory.
#[derive(Debug, Clone)]
pub struct WatchConfig {
    /// Directory to watch.
    pub path: PathBuf,
    /// Target collection ID for ingested files.
    pub collection_id: String,
    /// Whether to watch recursively.
    pub recursive: bool,
    /// File extensions to include (empty = all).
    pub extensions: Vec<String>,
    /// Whether to ingest existing files on startup.
    pub ingest_existing: bool,
}

impl WatchConfig {
    /// Create a new watch configuration.
    pub fn new(path: impl Into<PathBuf>, collection_id: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            collection_id: collection_id.into(),
            recursive: true,
            extensions: vec![],
            ingest_existing: false,
        }
    }

    /// Set recursive mode.
    pub fn with_recursive(mut self, recursive: bool) -> Self {
        self.recursive = recursive;
        self
    }

    /// Set file extensions to watch.
    pub fn with_extensions(mut self, extensions: Vec<String>) -> Self {
        self.extensions = extensions;
        self
    }

    /// Enable ingesting existing files on startup.
    pub fn with_ingest_existing(mut self, ingest: bool) -> Self {
        self.ingest_existing = ingest;
        self
    }

    /// Check if a file should be ingested based on extension.
    fn should_ingest(&self, path: &Path) -> bool {
        if self.extensions.is_empty() {
            return true;
        }

        path.extension()
            .and_then(|e| e.to_str())
            .map(|ext| self.extensions.iter().any(|e| e.eq_ignore_ascii_case(ext)))
            .unwrap_or(false)
    }
}

/// Handle to the filesystem watcher thread.
pub struct FsWatcher {
    /// Shutdown signal.
    shutdown: Arc<Mutex<bool>>,
    /// Thread handle.
    handle: Option<JoinHandle<()>>,
}

impl FsWatcher {
    /// Start watching directories.
    pub fn start(
        configs: Vec<WatchConfig>,
        registry: JobRegistry,
        worker_sender: Sender<WorkerMessage>,
    ) -> Result<Self, String> {
        if configs.is_empty() {
            return Err("No watch configurations provided".to_string());
        }

        let shutdown = Arc::new(Mutex::new(false));
        let shutdown_clone = shutdown.clone();

        let handle = thread::spawn(move || {
            run_watcher(configs, registry, worker_sender, shutdown_clone);
        });

        Ok(Self {
            shutdown,
            handle: Some(handle),
        })
    }

    /// Shutdown the watcher gracefully.
    pub fn shutdown(mut self) {
        {
            let mut shutdown = self.shutdown.lock().unwrap();
            *shutdown = true;
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for FsWatcher {
    fn drop(&mut self) {
        {
            let mut shutdown = self.shutdown.lock().unwrap();
            *shutdown = true;
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Main watcher loop.
fn run_watcher(
    configs: Vec<WatchConfig>,
    registry: JobRegistry,
    worker_sender: Sender<WorkerMessage>,
    shutdown: Arc<Mutex<bool>>,
) {
    log::info!("[WATCH] Starting filesystem watcher");

    // Create channel for notify events
    let (tx, rx) = std::sync::mpsc::channel();

    // Create watcher
    let mut watcher: RecommendedWatcher = match Watcher::new(
        move |res: Result<Event, notify::Error>| {
            if let Ok(event) = res {
                let _ = tx.send(event);
            }
        },
        Config::default().with_poll_interval(Duration::from_secs(2)),
    ) {
        Ok(w) => w,
        Err(e) => {
            log::error!("[WATCH] Failed to create watcher: {}", e);
            return;
        }
    };

    // Add watches for each config
    for config in &configs {
        let mode = if config.recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };

        match watcher.watch(&config.path, mode) {
            Ok(_) => {
                log::info!(
                    "[WATCH] Watching {:?} -> {}",
                    config.path,
                    config.collection_id
                );
            }
            Err(e) => {
                log::error!("[WATCH] Failed to watch {:?}: {}", config.path, e);
            }
        }

        // Ingest existing files if configured
        if config.ingest_existing {
            ingest_existing_files(config, &registry, &worker_sender);
        }
    }

    // Event loop
    loop {
        // Check shutdown
        if *shutdown.lock().unwrap() {
            break;
        }

        // Wait for events with timeout
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(event) => {
                handle_event(&event, &configs, &registry, &worker_sender);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // Continue loop
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                log::warn!("[WATCH] Watcher channel disconnected");
                break;
            }
        }
    }

    log::info!("[WATCH] Filesystem watcher stopped");
}

/// Handle a filesystem event.
fn handle_event(
    event: &Event,
    configs: &[WatchConfig],
    registry: &JobRegistry,
    worker_sender: &Sender<WorkerMessage>,
) {
    // Only handle file creation and modification
    match event.kind {
        EventKind::Create(_) | EventKind::Modify(_) => {}
        _ => return,
    }

    for path in &event.paths {
        // Skip directories
        if path.is_dir() {
            continue;
        }

        // Find matching config
        let config = configs.iter().find(|c| path.starts_with(&c.path));
        let config = match config {
            Some(c) => c,
            None => continue,
        };

        // Check extension filter
        if !config.should_ingest(path) {
            continue;
        }

        // Read file content
        let content = match std::fs::read(path) {
            Ok(c) => c,
            Err(e) => {
                log::warn!("[WATCH] Failed to read {:?}: {}", path, e);
                continue;
            }
        };

        // Skip empty files
        if content.is_empty() {
            continue;
        }

        // Determine file name and mime type
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unnamed")
            .to_string();

        let mime_type = guess_mime_type(path);

        log::info!(
            "[WATCH] Ingesting {:?} -> {} ({})",
            path,
            config.collection_id,
            mime_type
        );

        // Create and submit job
        let job = IngestJob::new(config.collection_id.clone(), file_name, mime_type, content);

        let job_id = job.job_id.clone();
        registry.register(job);

        if let Err(e) = worker_sender.send(WorkerMessage::ProcessJob(job_id)) {
            log::error!("[WATCH] Failed to submit job: {}", e);
        }
    }
}

/// Ingest existing files in a directory.
fn ingest_existing_files(
    config: &WatchConfig,
    registry: &JobRegistry,
    worker_sender: &Sender<WorkerMessage>,
) {
    log::info!("[WATCH] Ingesting existing files in {:?}", config.path);

    // Note: walkdir is not a dependency, so we use std::fs instead
    fn visit_dir(
        dir: &Path,
        config: &WatchConfig,
        registry: &JobRegistry,
        worker_sender: &Sender<WorkerMessage>,
        recursive: bool,
    ) {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) => {
                log::warn!("[WATCH] Failed to read directory {:?}: {}", dir, e);
                return;
            }
        };

        for entry in entries.flatten() {
            let path = entry.path();

            if path.is_dir() {
                if recursive {
                    visit_dir(&path, config, registry, worker_sender, recursive);
                }
                continue;
            }

            if !config.should_ingest(&path) {
                continue;
            }

            let content = match std::fs::read(&path) {
                Ok(c) => c,
                Err(e) => {
                    log::warn!("[WATCH] Failed to read {:?}: {}", path, e);
                    continue;
                }
            };

            if content.is_empty() {
                continue;
            }

            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unnamed")
                .to_string();

            let mime_type = guess_mime_type(&path);

            let job = IngestJob::new(config.collection_id.clone(), file_name, mime_type, content);

            let job_id = job.job_id.clone();
            registry.register(job);

            if let Err(e) = worker_sender.send(WorkerMessage::ProcessJob(job_id)) {
                log::error!("[WATCH] Failed to submit job: {}", e);
            }
        }
    }

    visit_dir(
        &config.path,
        config,
        registry,
        worker_sender,
        config.recursive,
    );
}

/// Guess MIME type from file extension.
fn guess_mime_type(path: &Path) -> String {
    match path.extension().and_then(|e| e.to_str()) {
        Some("jpg") | Some("jpeg") => "image/jpeg".to_string(),
        Some("png") => "image/png".to_string(),
        Some("gif") => "image/gif".to_string(),
        Some("webp") => "image/webp".to_string(),
        Some("svg") => "image/svg+xml".to_string(),
        Some("mp4") => "video/mp4".to_string(),
        Some("webm") => "video/webm".to_string(),
        Some("mp3") => "audio/mpeg".to_string(),
        Some("wav") => "audio/wav".to_string(),
        Some("ogg") => "audio/ogg".to_string(),
        Some("pdf") => "application/pdf".to_string(),
        Some("json") => "application/json".to_string(),
        Some("xml") => "application/xml".to_string(),
        Some("txt") => "text/plain".to_string(),
        Some("html") | Some("htm") => "text/html".to_string(),
        Some("css") => "text/css".to_string(),
        Some("js") => "application/javascript".to_string(),
        Some("md") => "text/markdown".to_string(),
        Some("zip") => "application/zip".to_string(),
        Some("tar") => "application/x-tar".to_string(),
        Some("gz") => "application/gzip".to_string(),
        _ => "application/octet-stream".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_watch_config_creation() {
        let config = WatchConfig::new("/tmp/watch", "test:collection");

        assert_eq!(config.path, PathBuf::from("/tmp/watch"));
        assert_eq!(config.collection_id, "test:collection");
        assert!(config.recursive);
        assert!(config.extensions.is_empty());
        assert!(!config.ingest_existing);
    }

    #[test]
    fn test_watch_config_builders() {
        let config = WatchConfig::new("/tmp/watch", "test:collection")
            .with_recursive(false)
            .with_extensions(vec!["jpg".to_string(), "png".to_string()])
            .with_ingest_existing(true);

        assert!(!config.recursive);
        assert_eq!(config.extensions.len(), 2);
        assert!(config.ingest_existing);
    }

    #[test]
    fn test_should_ingest_no_filter() {
        let config = WatchConfig::new("/tmp", "test");

        assert!(config.should_ingest(Path::new("test.jpg")));
        assert!(config.should_ingest(Path::new("test.png")));
        assert!(config.should_ingest(Path::new("test.txt")));
        assert!(config.should_ingest(Path::new("test"))); // No extension
    }

    #[test]
    fn test_should_ingest_with_filter() {
        let config = WatchConfig::new("/tmp", "test")
            .with_extensions(vec!["jpg".to_string(), "png".to_string()]);

        assert!(config.should_ingest(Path::new("test.jpg")));
        assert!(config.should_ingest(Path::new("test.JPG"))); // Case insensitive
        assert!(config.should_ingest(Path::new("test.png")));
        assert!(!config.should_ingest(Path::new("test.gif")));
        assert!(!config.should_ingest(Path::new("test.txt")));
    }

    #[test]
    fn test_guess_mime_type() {
        assert_eq!(guess_mime_type(Path::new("test.jpg")), "image/jpeg");
        assert_eq!(guess_mime_type(Path::new("test.png")), "image/png");
        assert_eq!(guess_mime_type(Path::new("test.mp4")), "video/mp4");
        assert_eq!(guess_mime_type(Path::new("test.json")), "application/json");
        assert_eq!(
            guess_mime_type(Path::new("test.unknown")),
            "application/octet-stream"
        );
        assert_eq!(
            guess_mime_type(Path::new("noextension")),
            "application/octet-stream"
        );
    }
}
