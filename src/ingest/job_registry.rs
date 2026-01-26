//! Job Registry
//!
//! Thread-safe registry for tracking ingest job status.
//! Provides job lookup, status updates, and cleanup of old jobs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::types::{IngestJob, IngestResult, JobId, JobStatus, JobStatusResponse};
use crate::types::unix_timestamp_secs;

/// Maximum age for completed/failed jobs before cleanup (1 hour).
const JOB_RETENTION_SECS: u64 = 3600;

/// Registry for tracking ingest jobs.
#[derive(Clone)]
pub struct JobRegistry {
    inner: Arc<Mutex<JobRegistryInner>>,
}

struct JobRegistryInner {
    /// Map of job_id -> IngestJob
    jobs: HashMap<JobId, IngestJob>,
    /// Map of collection_id -> list of job_ids (for listing jobs by collection)
    collection_jobs: HashMap<String, Vec<JobId>>,
}

impl JobRegistry {
    /// Create a new job registry.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(JobRegistryInner {
                jobs: HashMap::new(),
                collection_jobs: HashMap::new(),
            })),
        }
    }

    /// Register a new job and return its ID.
    pub fn register(&self, job: IngestJob) -> JobId {
        let mut inner = self.inner.lock().unwrap();
        let job_id = job.job_id.clone();
        let collection_id = job.collection_id.clone();

        inner.jobs.insert(job_id.clone(), job);
        inner
            .collection_jobs
            .entry(collection_id)
            .or_default()
            .push(job_id.clone());

        job_id
    }

    /// Get job status by ID.
    pub fn get_status(&self, job_id: &str) -> Option<JobStatusResponse> {
        let inner = self.inner.lock().unwrap();
        inner.jobs.get(job_id).map(JobStatusResponse::from)
    }

    /// Get full job by ID.
    pub fn get_job(&self, job_id: &str) -> Option<IngestJob> {
        let inner = self.inner.lock().unwrap();
        inner.jobs.get(job_id).cloned()
    }

    /// Update job status to in_progress.
    pub fn mark_in_progress(&self, job_id: &str) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if let Some(job) = inner.jobs.get_mut(job_id) {
            job.mark_in_progress();
            true
        } else {
            false
        }
    }

    /// Update job status to completed with result.
    ///
    /// Also clears the content bytes from the job to release memory.
    pub fn mark_completed(&self, job_id: &str, result: IngestResult) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if let Some(job) = inner.jobs.get_mut(job_id) {
            job.mark_completed(result);
            // Release content memory since the job is complete
            job.clear_content();
            true
        } else {
            false
        }
    }

    /// Update job status to failed with error.
    ///
    /// Also clears the content bytes from the job to release memory.
    pub fn mark_failed(&self, job_id: &str, error: String) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if let Some(job) = inner.jobs.get_mut(job_id) {
            job.mark_failed(error);
            // Release content memory since the job failed
            job.clear_content();
            true
        } else {
            false
        }
    }

    /// List jobs for a collection.
    pub fn list_jobs(&self, collection_id: &str) -> Vec<JobStatusResponse> {
        let inner = self.inner.lock().unwrap();
        inner
            .collection_jobs
            .get(collection_id)
            .map(|job_ids| {
                job_ids
                    .iter()
                    .filter_map(|id| inner.jobs.get(id).map(JobStatusResponse::from))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// List pending jobs (for worker to pick up).
    pub fn pending_jobs(&self) -> Vec<JobId> {
        let inner = self.inner.lock().unwrap();
        inner
            .jobs
            .iter()
            .filter(|(_, job)| job.status == JobStatus::Pending)
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Get count of jobs by status.
    pub fn job_counts(&self) -> JobCounts {
        let inner = self.inner.lock().unwrap();
        let mut counts = JobCounts::default();

        for job in inner.jobs.values() {
            match job.status {
                JobStatus::Pending => counts.pending += 1,
                JobStatus::InProgress => counts.in_progress += 1,
                JobStatus::Completed => counts.completed += 1,
                JobStatus::Failed => counts.failed += 1,
            }
        }

        counts.total = inner.jobs.len();
        counts
    }

    /// Cleanup old completed/failed jobs.
    ///
    /// Returns the number of jobs removed.
    pub fn cleanup_old_jobs(&self) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let now = unix_timestamp_secs();

        let cutoff = now.saturating_sub(JOB_RETENTION_SECS);

        // Find jobs to remove
        let to_remove: Vec<JobId> = inner
            .jobs
            .iter()
            .filter(|(_, job)| {
                matches!(job.status, JobStatus::Completed | JobStatus::Failed)
                    && job.created_at < cutoff
            })
            .map(|(id, _)| id.clone())
            .collect();

        // Remove from jobs map
        for job_id in &to_remove {
            if let Some(job) = inner.jobs.remove(job_id) {
                // Remove from collection index
                if let Some(job_ids) = inner.collection_jobs.get_mut(&job.collection_id) {
                    job_ids.retain(|id| id != job_id);
                }
            }
        }

        to_remove.len()
    }

    /// Cleanup old jobs with custom retention period.
    pub fn cleanup_old_jobs_with_retention(&self, retention: Duration) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let now = unix_timestamp_secs();

        let cutoff = now.saturating_sub(retention.as_secs());

        let to_remove: Vec<JobId> = inner
            .jobs
            .iter()
            .filter(|(_, job)| {
                matches!(job.status, JobStatus::Completed | JobStatus::Failed)
                    && job.created_at < cutoff
            })
            .map(|(id, _)| id.clone())
            .collect();

        for job_id in &to_remove {
            if let Some(job) = inner.jobs.remove(job_id) {
                if let Some(job_ids) = inner.collection_jobs.get_mut(&job.collection_id) {
                    job_ids.retain(|id| id != job_id);
                }
            }
        }

        to_remove.len()
    }
}

impl Default for JobRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Summary counts of jobs by status.
#[derive(Debug, Default, Clone)]
pub struct JobCounts {
    /// Total jobs in registry.
    pub total: usize,
    /// Jobs waiting to be processed.
    pub pending: usize,
    /// Jobs currently being processed.
    pub in_progress: usize,
    /// Successfully completed jobs.
    pub completed: usize,
    /// Failed jobs.
    pub failed: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_job(collection_id: &str) -> IngestJob {
        IngestJob::new(
            collection_id.to_string(),
            "test.txt".to_string(),
            "text/plain".to_string(),
            b"test content".to_vec(),
        )
    }

    #[test]
    fn test_register_and_get() {
        let registry = JobRegistry::new();
        let job = create_test_job("test:collection");
        let job_id = job.job_id.clone();

        registry.register(job);

        let status = registry.get_status(&job_id).unwrap();
        assert_eq!(status.status, JobStatus::Pending);
    }

    #[test]
    fn test_status_transitions() {
        let registry = JobRegistry::new();
        let job = create_test_job("test:collection");
        let job_id = job.job_id.clone();

        registry.register(job);

        // Pending -> InProgress
        assert!(registry.mark_in_progress(&job_id));
        let status = registry.get_status(&job_id).unwrap();
        assert_eq!(status.status, JobStatus::InProgress);

        // InProgress -> Completed
        let result = IngestResult {
            cid: "bafytest".to_string(),
            size_bytes: 12,
            item_id: "item-1".to_string(),
            manifest_version: 1,
        };
        assert!(registry.mark_completed(&job_id, result));

        let status = registry.get_status(&job_id).unwrap();
        assert_eq!(status.status, JobStatus::Completed);
        assert!(status.result.is_some());
    }

    #[test]
    fn test_mark_failed() {
        let registry = JobRegistry::new();
        let job = create_test_job("test:collection");
        let job_id = job.job_id.clone();

        registry.register(job);
        registry.mark_in_progress(&job_id);
        registry.mark_failed(&job_id, "Processing error".to_string());

        let status = registry.get_status(&job_id).unwrap();
        assert_eq!(status.status, JobStatus::Failed);
        assert_eq!(status.error, Some("Processing error".to_string()));
    }

    #[test]
    fn test_list_jobs_by_collection() {
        let registry = JobRegistry::new();

        // Add jobs to different collections
        let job1 = create_test_job("collection:a");
        let job2 = create_test_job("collection:a");
        let job3 = create_test_job("collection:b");

        registry.register(job1);
        registry.register(job2);
        registry.register(job3);

        let jobs_a = registry.list_jobs("collection:a");
        assert_eq!(jobs_a.len(), 2);

        let jobs_b = registry.list_jobs("collection:b");
        assert_eq!(jobs_b.len(), 1);

        let jobs_c = registry.list_jobs("collection:c");
        assert!(jobs_c.is_empty());
    }

    #[test]
    fn test_pending_jobs() {
        let registry = JobRegistry::new();

        let job1 = create_test_job("test:1");
        let job2 = create_test_job("test:2");
        let job3 = create_test_job("test:3");

        let id1 = job1.job_id.clone();
        let id2 = job2.job_id.clone();

        registry.register(job1);
        registry.register(job2);
        registry.register(job3);

        // Mark one as in_progress, one as completed
        registry.mark_in_progress(&id1);
        registry.mark_completed(
            &id2,
            IngestResult {
                cid: "test".to_string(),
                size_bytes: 0,
                item_id: "i".to_string(),
                manifest_version: 1,
            },
        );

        let pending = registry.pending_jobs();
        assert_eq!(pending.len(), 1);
    }

    #[test]
    fn test_job_counts() {
        let registry = JobRegistry::new();

        let job1 = create_test_job("test:1");
        let job2 = create_test_job("test:2");
        let job3 = create_test_job("test:3");
        let job4 = create_test_job("test:4");

        let id1 = job1.job_id.clone();
        let id2 = job2.job_id.clone();
        let id3 = job3.job_id.clone();

        registry.register(job1);
        registry.register(job2);
        registry.register(job3);
        registry.register(job4);

        registry.mark_in_progress(&id1);
        registry.mark_completed(
            &id2,
            IngestResult {
                cid: "t".to_string(),
                size_bytes: 0,
                item_id: "i".to_string(),
                manifest_version: 1,
            },
        );
        registry.mark_in_progress(&id3);
        registry.mark_failed(&id3, "error".to_string());

        let counts = registry.job_counts();
        assert_eq!(counts.total, 4);
        assert_eq!(counts.pending, 1);
        assert_eq!(counts.in_progress, 1);
        assert_eq!(counts.completed, 1);
        assert_eq!(counts.failed, 1);
    }

    #[test]
    fn test_cleanup_old_jobs() {
        let registry = JobRegistry::new();

        // Create jobs with old timestamps
        let mut old_job = create_test_job("test:old");
        old_job.created_at = 0; // Very old timestamp
        old_job.status = JobStatus::Completed;

        let new_job = create_test_job("test:new");
        let new_id = new_job.job_id.clone();

        registry.register(old_job);
        registry.register(new_job);

        // Cleanup with immediate retention
        let removed = registry.cleanup_old_jobs_with_retention(Duration::from_secs(0));
        assert_eq!(removed, 1);

        // New job should still exist
        assert!(registry.get_status(&new_id).is_some());
    }

    #[test]
    fn test_nonexistent_job() {
        let registry = JobRegistry::new();

        assert!(registry.get_status("nonexistent").is_none());
        assert!(!registry.mark_in_progress("nonexistent"));
        assert!(!registry.mark_failed("nonexistent", "error".to_string()));
    }

    #[test]
    fn test_thread_safety() {
        use std::thread;

        let registry = JobRegistry::new();
        let registry_clone = registry.clone();

        let job = create_test_job("test:threaded");
        let job_id = job.job_id.clone();
        let job_id_clone = job_id.clone();

        registry.register(job);

        let handle = thread::spawn(move || {
            registry_clone.mark_in_progress(&job_id_clone);
        });

        handle.join().unwrap();

        let status = registry.get_status(&job_id).unwrap();
        assert_eq!(status.status, JobStatus::InProgress);
    }
}
