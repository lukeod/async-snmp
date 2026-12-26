//! Bounded per-client accounting of request attempts.
use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Counts attempts, including discovery, across clients sharing this tracker.
#[derive(Clone, Debug, Default)]
pub struct AttemptTracker(Arc<Mutex<AttemptSnapshot>>);

/// Cumulative attempts grouped by the reason the manager sent the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AttemptSnapshot {
    /// First attempts, discovery probes, and protocol-driven recovery.
    pub requests: AttemptTotals,
    /// Retransmissions following timeout.
    pub timeout_retries: AttemptTotals,
}

/// Aggregate completions and elapsed time for one class of request attempts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AttemptTotals {
    /// Attempts that entered the exchange, including admission and sends.
    pub started: u64,
    /// Attempts that returned a response, failed, or reached the request timeout.
    pub completed: u64,
    /// Attempts cancelled before a response, failure, or timeout.
    pub cancelled: u64,
    /// Total elapsed time of completed and cancelled attempts, excluding retry backoff.
    pub elapsed: Duration,
}

impl AttemptTracker {
    /// Read both groups together without interrupting in-flight exchanges.
    pub fn snapshot(&self) -> AttemptSnapshot {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn update(&self, retry: bool, f: impl FnOnce(&mut AttemptTotals)) {
        let mut totals = self.0.lock().unwrap_or_else(|e| e.into_inner());
        f(if retry {
            &mut totals.timeout_retries
        } else {
            &mut totals.requests
        })
    }
}
pub(super) async fn observe_until<F: Future>(
    tracker: Option<&AttemptTracker>,
    retry: bool,
    deadline: tokio::time::Instant,
    exchange: F,
) -> Option<F::Output> {
    let future = async {
        tokio::select! {
            biased;
            result = exchange => Some(result),
            () = tokio::time::sleep_until(deadline) => None,
        }
    };
    let Some(tracker) = tracker else {
        return future.await;
    };
    tracker.update(retry, |s| s.started = s.started.saturating_add(1));
    let mut attempt = Attempt {
        tracker,
        retry,
        started: Instant::now(),
        completed: false,
    };
    let value = future.await;
    attempt.completed = true;
    value
}
struct Attempt<'a> {
    tracker: &'a AttemptTracker,
    retry: bool,
    started: Instant,
    completed: bool,
}
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let elapsed = self.started.elapsed();
        self.tracker.update(self.retry, |s| {
            if self.completed {
                s.completed = s.completed.saturating_add(1);
            } else {
                s.cancelled = s.cancelled.saturating_add(1);
            }
            s.elapsed = s.elapsed.saturating_add(elapsed);
        });
    }
}
