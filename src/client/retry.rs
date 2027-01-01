//! Retry configuration for SNMP requests.
//!
//! Provides fixed-delay and exponential-backoff retry strategies.

use super::Client;
use crate::error::Error;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::Instant;

/// Maximum number of timeout retransmissions for one exchange.
///
/// SNMPv3 retransmissions use fresh message IDs. All IDs for one retry
/// window share one registration and response queue. With at most `C`
/// concurrent exchanges, a UDP endpoint retains at most `17 * C` IDs.
pub const MAX_RETRIES: u32 = 16;

pub(super) enum AttemptOutcome<R> {
    Response(R),
    Retry(Duration),
    TimedOut,
}

pub(super) struct AttemptSchedule {
    pub(super) attempt_deadline: Instant,
    pub(super) response_deadline: Instant,
    exchange_deadline: Option<Instant>,
    retry_delay: Option<Duration>,
}

impl<T: crate::ManagerPeer> Client<T> {
    /// Sample jitter once for both response retention and the retry timer.
    pub(super) fn attempt_schedule(
        &self,
        exchange_deadline: Option<Instant>,
        retry_index: Option<u32>,
    ) -> crate::Result<AttemptSchedule> {
        let config = &self.inner.config;
        let attempt = Instant::now()
            .checked_add(config.request_timeout)
            .ok_or_else(|| {
                Error::Config("request timeout exceeds the representable deadline".into()).boxed()
            })?;
        let attempt_deadline = exchange_deadline.map_or(attempt, |deadline| deadline.min(attempt));
        let retry_delay = retry_index.map(|index| config.retry.compute_delay(index));

        // Only a sent request can keep receiving during backoff. With no
        // explicit exchange limit, retain it through the next attempt, capped
        // by the computed discovery budget when applicable.
        let response_deadline = match (retry_delay, config.exchange_timeout, exchange_deadline) {
            (None, _, _) => attempt_deadline,
            (Some(_), Some(_), Some(deadline)) => deadline,
            (Some(delay), _, _) => {
                let retention = attempt_deadline
                    .checked_add(delay)
                    .and_then(|deadline| deadline.checked_add(config.request_timeout))
                    .ok_or_else(|| {
                        Error::Config(
                            "request retry schedule exceeds the representable deadline".into(),
                        )
                        .boxed()
                    })?;
                exchange_deadline.map_or(retention, |deadline| deadline.min(retention))
            }
        };
        Ok(AttemptSchedule {
            attempt_deadline,
            response_deadline,
            exchange_deadline,
            retry_delay,
        })
    }

    pub(super) async fn run_attempt<R>(
        &self,
        exchange: impl Future<Output = crate::Result<R>>,
        is_retry: bool,
        schedule: AttemptSchedule,
    ) -> crate::Result<AttemptOutcome<R>> {
        tokio::pin!(exchange);
        let observed = super::attempts::observe_until(
            self.inner.config.attempt_tracker.as_ref(),
            is_retry,
            schedule.attempt_deadline,
            &mut exchange,
        )
        .await;

        let backoff = async {
            match schedule.retry_delay {
                Some(delay) if schedule.wait_for_retry(delay).await => AttemptOutcome::Retry(delay),
                _ => AttemptOutcome::TimedOut,
            }
        };
        tokio::pin!(backoff);
        let result = match observed {
            Some(result) => result,
            None if schedule.retry_delay.is_none() => return Ok(AttemptOutcome::TimedOut),
            // A live receive checks its queue before reporting closure. A
            // separate shutdown waiter could discard the reader's last reply.
            None => tokio::select! {
                biased;
                result = &mut exchange => result,
                outcome = &mut backoff => return Ok(outcome),
            },
        };
        match result {
            // Once the transport has timed out, watch for shutdown ourselves
            // while resuming the same timer.
            Err(error) if matches!(*error, Error::Timeout(_)) => tokio::select! {
                biased;
                error = self.inner.transport.closed(), if schedule.retry_delay.is_some() => Err(error),
                outcome = &mut backoff => Ok(outcome),
            },
            result => result.map(AttemptOutcome::Response),
        }
    }
}

impl AttemptSchedule {
    async fn wait_for_retry(&self, delay: Duration) -> bool {
        let now = Instant::now();
        let deadline = self.exchange_deadline;
        if deadline.is_some_and(|deadline| now >= deadline) {
            return false;
        }
        if delay.is_zero() {
            tokio::task::yield_now().await;
        } else {
            // An early transport timeout starts backoff immediately. A late
            // poll counts time already spent past the attempt deadline.
            let retry_at = self
                .attempt_deadline
                .min(now)
                .checked_add(delay)
                .unwrap_or(self.response_deadline)
                .min(self.response_deadline);
            tracing::debug!(target: "async_snmp::client", { delay_ms = delay.as_millis() as u64 }, "backing off");
            tokio::time::sleep_until(retry_at).await;
        }
        deadline.is_none_or(|deadline| Instant::now() < deadline)
    }
}

/// Retry configuration for SNMP requests.
///
/// Controls how the client handles timeouts on UDP transports. TCP transports
/// ignore timeout retry configuration since the transport layer handles
/// reliability. SNMPv3 protocol correction is separate from timeout retry
/// policy: one authenticated time-window correction remains available with
/// [`Retry::none`] and on reliable transports.
///
/// While waiting to retry a sent datagram, the client keeps listening
/// for a valid reply. A reply accepted during backoff completes the
/// exchange without another send. A retransmission can still repeat a
/// SET if its reply was lost. Use [`Retry::none`] to disable timeout retries.
///
/// Each SNMPv3 timeout transmission uses a fresh outer msgID while retaining
/// the PDU request-id. A reply to any outstanding transmission may correlate.
/// A Response that passes security checks at the requested level but has
/// the wrong contextEngineID, contextName or PDU request-id retires its
/// msgID. Subsequent Responses and Reports for that ID are ignored. The
/// current timeout and retry policy still apply.
///
/// Stable request-id reuse matches deployed stacks but
/// deliberately deviates from RFC 3414 Section 11.1. A protocol correction
/// uses fresh message and PDU IDs and resets that acceptance window.
///
/// # Examples
///
/// ```rust
/// use async_snmp::Retry;
/// use std::time::Duration;
///
/// // No retries
/// let retry = Retry::none();
///
/// // Fixed delay between retries
/// let retry = Retry::fixed(3, Duration::from_millis(200))?;
///
/// // Exponential backoff with jitter (1s, 2s, 4s, 5s, 5s)
/// let retry = Retry::exponential(5)
///     .max_delay(Duration::from_secs(5))
///     .jitter(0.25)
///     .build()
///     .expect("valid retry configuration");
/// # Ok::<(), async_snmp::RetryConfigError>(())
/// ```
#[derive(Clone, Debug)]
pub struct Retry {
    /// Maximum number of retransmissions (0 = request sent once).
    retries: u32,
    /// Backoff strategy between retries
    backoff: Backoff,
}

/// Error returned when a retry configuration is invalid.
#[derive(Clone, Copy, Debug, PartialEq, thiserror::Error)]
pub enum RetryConfigError {
    /// The retransmission count exceeds [`MAX_RETRIES`].
    #[error("retries must not exceed {maximum} (got {requested})")]
    TooManyRetries { requested: u32, maximum: u32 },
    /// The jitter factor is not finite or lies outside the supported range.
    #[error("jitter must be finite and between 0.0 and 1.0 (got {0})")]
    InvalidJitter(f64),
}

/// Backoff strategy between retry attempts.
#[derive(Clone, Copy, Debug, Default)]
enum Backoff {
    /// No delay between retries (immediate retry on timeout).
    #[default]
    None,

    /// Fixed delay between each retry attempt.
    Fixed {
        /// Delay before each retry
        delay: Duration,
    },

    /// Exponential backoff: delay doubles after each attempt.
    ///
    /// With jitter enabled (recommended), the actual delay is randomized
    /// within a range to prevent synchronized retries from multiple clients.
    Exponential {
        /// Initial delay before first retry
        initial: Duration,
        /// Maximum delay cap
        max: Duration,
        /// Jitter factor (0.0-1.0). E.g., 0.25 means ±25% randomization.
        jitter: f64,
    },
}

impl Default for Retry {
    /// Default: 3 retries with 1-second fixed delay between attempts.
    fn default() -> Self {
        Self {
            retries: 3,
            backoff: Backoff::Fixed {
                delay: Duration::from_secs(1),
            },
        }
    }
}

impl Retry {
    /// No retries - request is sent once and fails on timeout.
    #[must_use]
    pub fn none() -> Self {
        Self {
            retries: 0,
            backoff: Backoff::None,
        }
    }

    /// Fixed delay between retries.
    ///
    /// # Arguments
    ///
    /// * `retries` - Maximum number of retransmissions
    /// * `delay` - Fixed delay before each retry
    pub fn fixed(retries: u32, delay: Duration) -> Result<Self, RetryConfigError> {
        Self::validate_retries(retries)?;
        Ok(Self {
            retries,
            backoff: Backoff::Fixed { delay },
        })
    }

    /// Start building an exponential backoff retry configuration.
    ///
    /// Returns a [`RetryBuilder`] for configuring the backoff parameters.
    ///
    /// # Arguments
    ///
    /// * `retries` - Maximum number of retransmissions
    ///
    /// # Example
    ///
    /// ```rust
    /// use async_snmp::Retry;
    /// use std::time::Duration;
    ///
    /// let retry = Retry::exponential(5)
    ///     .max_delay(Duration::from_secs(5))
    ///     .jitter(0.25)
    ///     .build()
    ///     .expect("valid retry configuration");
    /// ```
    #[must_use]
    pub fn exponential(retries: u32) -> RetryBuilder {
        RetryBuilder {
            retries,
            ..Default::default()
        }
    }

    /// Return the maximum number of timeout retransmissions.
    ///
    /// Zero means one initial transmission and no retransmission.
    #[must_use]
    pub fn retries(&self) -> u32 {
        self.retries
    }

    /// Compute the delay before the next retry attempt.
    ///
    /// Returns `Duration::ZERO` when no delay is configured.
    #[must_use]
    pub fn compute_delay(&self, attempt: u32) -> Duration {
        match &self.backoff {
            Backoff::None => Duration::ZERO,
            Backoff::Fixed { delay } => *delay,
            Backoff::Exponential {
                initial,
                max,
                jitter,
            } => {
                // Exponential: initial * 2^attempt, capped at max
                // Clamp attempt to prevent overflow (32 is more than enough)
                let shift = attempt.min(31);
                let multiplier = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
                let base = initial.saturating_mul(multiplier);
                let capped = base.min(*max);

                // Apply jitter. A valid jitter can still push Duration::MAX
                // beyond the representable range, so preserve the existing
                // saturating backoff behavior at the conversion boundary.
                let factor = jitter_factor(*jitter);
                Duration::try_from_secs_f64(capped.as_secs_f64() * factor)
                    .unwrap_or(Duration::MAX)
                    .min(*max)
            }
        }
    }

    pub(crate) fn maximum_delay(&self, attempt: u32) -> Duration {
        match &self.backoff {
            Backoff::None => Duration::ZERO,
            Backoff::Fixed { delay } => *delay,
            Backoff::Exponential {
                initial,
                max,
                jitter,
            } => {
                let multiplier = 1u32.checked_shl(attempt.min(31)).unwrap_or(u32::MAX);
                let capped = initial.saturating_mul(multiplier).min(*max);
                Duration::try_from_secs_f64(capped.as_secs_f64() * (1.0 + jitter))
                    .unwrap_or(Duration::MAX)
                    .min(*max)
            }
        }
    }

    pub(crate) fn maximum_total_delay(&self, retries: u32) -> Option<Duration> {
        match &self.backoff {
            Backoff::None => Some(Duration::ZERO),
            Backoff::Fixed { delay } => delay.checked_mul(retries),
            Backoff::Exponential { .. } => {
                let prefix = retries.min(32);
                let mut total = Duration::ZERO;
                for attempt in 0..prefix {
                    total = total.checked_add(self.maximum_delay(attempt))?;
                }
                let remaining = retries - prefix;
                total.checked_add(self.maximum_delay(31).checked_mul(remaining)?)
            }
        }
    }
}

/// Builder for exponential backoff retry configuration.
#[derive(Debug, Clone)]
pub struct RetryBuilder {
    retries: u32,
    initial: Duration,
    max: Duration,
    jitter: f64,
}

impl Default for RetryBuilder {
    fn default() -> Self {
        Self {
            retries: 3,
            initial: Duration::from_secs(1),
            max: Duration::from_secs(5),
            jitter: 0.25,
        }
    }
}

impl RetryBuilder {
    /// Set the initial delay before the first retry (default: 1 second).
    #[must_use]
    pub fn initial_delay(mut self, delay: Duration) -> Self {
        self.initial = delay;
        self
    }

    /// Set the maximum delay cap (default: 5 seconds).
    #[must_use]
    pub fn max_delay(mut self, delay: Duration) -> Self {
        self.max = delay;
        self
    }

    /// Set the jitter factor (default: 0.25, meaning ±25% randomization).
    ///
    /// Jitter helps prevent synchronized retries when multiple clients
    /// experience timeouts simultaneously.
    ///
    /// The value is validated by [`RetryBuilder::build`].
    #[must_use]
    pub fn jitter(mut self, jitter: f64) -> Self {
        self.jitter = jitter;
        self
    }

    /// Build the [`Retry`] configuration.
    ///
    /// # Errors
    ///
    /// Returns [`RetryConfigError::TooManyRetries`] when the configured count
    /// exceeds [`MAX_RETRIES`], or [`RetryConfigError::InvalidJitter`] when
    /// jitter is NaN, infinite, or outside `0.0..=1.0`.
    pub fn build(self) -> Result<Retry, RetryConfigError> {
        Retry::validate_retries(self.retries)?;
        Retry::validate_jitter(self.jitter)?;
        Ok(Retry {
            retries: self.retries,
            backoff: Backoff::Exponential {
                initial: self.initial,
                max: self.max,
                jitter: self.jitter,
            },
        })
    }
}

impl Retry {
    const fn validate_retries(retries: u32) -> Result<(), RetryConfigError> {
        if retries <= MAX_RETRIES {
            Ok(())
        } else {
            Err(RetryConfigError::TooManyRetries {
                requested: retries,
                maximum: MAX_RETRIES,
            })
        }
    }

    pub(crate) fn validate_jitter(jitter: f64) -> Result<(), RetryConfigError> {
        if jitter.is_finite() && (0.0..=1.0).contains(&jitter) {
            Ok(())
        } else {
            Err(RetryConfigError::InvalidJitter(jitter))
        }
    }
}

/// Global jitter sequence, initialized once per process from the OS random source.
static JITTER_COUNTER: LazyLock<AtomicU64> =
    LazyLock::new(|| AtomicU64::new(jitter_seed_with(getrandom::fill)));

fn jitter_seed_with(
    mut fill: impl FnMut(&mut [u8]) -> std::result::Result<(), getrandom::Error>,
) -> u64 {
    let mut seed = [0_u8; 8];
    if let Err(error) = fill(&mut seed) {
        tracing::warn!(target: "async_snmp::retry", %error, "OS random source unavailable; using deterministic retry jitter seed");
    }
    u64::from_ne_bytes(seed)
}

#[cfg(test)]
tokio::task_local! {
    pub(super) static TEST_JITTER_COUNTER: std::cell::Cell<u64>;
}

/// Compute a jitter factor in the range [1-jitter, 1+jitter].
///
/// Uses a multiplicative hash of an atomic counter to generate pseudo-random
/// values. This is sufficient for retry desynchronization without requiring
/// true randomness.
fn jitter_factor(jitter: f64) -> f64 {
    if jitter <= 0.0 {
        return 1.0;
    }
    #[cfg(test)]
    if let Ok(seed) = TEST_JITTER_COUNTER.try_with(|counter| counter.replace(counter.get() + 1)) {
        return jitter_factor_from_seed(jitter, seed);
    }
    let counter = JITTER_COUNTER.fetch_add(1, Ordering::Relaxed);
    jitter_factor_from_seed(jitter, counter)
}

/// Deterministic mixer boundary used by production with a process-random seed
/// and by tests with an injected seed.
#[allow(
    clippy::cast_precision_loss,
    reason = "u64->f64 cast is intentional part of hash-like algorithm"
)]
fn jitter_factor_from_seed(jitter: f64, seed: u64) -> f64 {
    // Multiplicative hash of the seeded counter (Knuth's method).
    let hash = seed.wrapping_mul(0x5851_f42d_4c95_7f2d);
    // Convert to [0, 1) range using upper bits (better distribution).
    let random = (hash >> 11) as f64 / ((1u64 << 53) as f64);
    1.0 + (random - 0.5) * 2.0 * jitter
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn pending_receive_can_deliver_a_final_reply_after_shutdown_during_backoff() {
        let (endpoint, _runner) = crate::UdpEndpoint::builder()
            .bind("127.0.0.1:0")
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let client = crate::ClientBuilder::new(crate::UsmConfig::new("monitor"))
            .request_timeout(Duration::from_millis(10))
            .retry(Retry::fixed(1, Duration::from_millis(100)).unwrap())
            .with_peer(endpoint.handle("127.0.0.1:161".parse().unwrap()).unwrap())
            .unwrap();
        let schedule = client.attempt_schedule(None, Some(0)).unwrap();
        let exchange = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            // Model a reader queuing its final reply and closing just after
            // the receive checked the queue. It sees the reply on its next poll.
            endpoint.control().request_shutdown();
            tokio::task::yield_now().await;
            Ok(23)
        };
        let outcome = client.run_attempt(exchange, false, schedule).await.unwrap();
        assert!(matches!(outcome, AttemptOutcome::Response(23)));
    }

    #[test]
    fn test_retry_none() {
        let retry = Retry::none();
        assert_eq!(retry.retries(), 0);
        assert_eq!(retry.compute_delay(0), Duration::ZERO);
    }

    #[test]
    fn maximum_delay_bounds_jittered_delays() {
        let retry = Retry::exponential(4)
            .initial_delay(Duration::from_millis(100))
            .max_delay(Duration::from_secs(2))
            .jitter(1.0)
            .build()
            .unwrap();
        for attempt in 0..4 {
            let maximum = retry.maximum_delay(attempt);
            for _ in 0..100 {
                assert!(retry.compute_delay(attempt) <= maximum);
            }
        }
    }

    #[test]
    fn maximum_total_delay_handles_maximum_retry_count_in_bounded_work() {
        let fixed = Retry::fixed(MAX_RETRIES, Duration::from_nanos(1)).unwrap();
        assert_eq!(
            fixed.maximum_total_delay(MAX_RETRIES),
            Some(Duration::from_nanos(u64::from(MAX_RETRIES)))
        );

        let exponential = Retry::exponential(MAX_RETRIES)
            .initial_delay(Duration::from_nanos(1))
            .max_delay(Duration::from_nanos(32))
            .jitter(1.0)
            .build()
            .unwrap();
        assert!(exponential.maximum_total_delay(MAX_RETRIES).is_some());
    }

    #[test]
    fn maximum_and_over_maximum_retry_counts_are_deterministic() {
        assert_eq!(
            Retry::fixed(MAX_RETRIES, Duration::ZERO).unwrap().retries(),
            MAX_RETRIES
        );
        assert_eq!(
            Retry::fixed(MAX_RETRIES + 1, Duration::ZERO).unwrap_err(),
            RetryConfigError::TooManyRetries {
                requested: MAX_RETRIES + 1,
                maximum: MAX_RETRIES,
            }
        );
        assert_eq!(
            Retry::exponential(MAX_RETRIES + 1).build().unwrap_err(),
            RetryConfigError::TooManyRetries {
                requested: MAX_RETRIES + 1,
                maximum: MAX_RETRIES,
            }
        );
    }

    #[test]
    fn test_retry_default() {
        let retry = Retry::default();
        assert_eq!(retry.retries(), 3);
        assert_eq!(retry.compute_delay(0), Duration::from_secs(1));
    }

    #[test]
    fn test_retry_fixed() {
        let retry = Retry::fixed(5, Duration::from_millis(200)).unwrap();
        assert_eq!(retry.retries(), 5);
        assert_eq!(retry.compute_delay(0), Duration::from_millis(200));
    }

    #[test]
    fn test_retry_exponential_builder() {
        let retry = Retry::exponential(4)
            .initial_delay(Duration::from_millis(50))
            .max_delay(Duration::from_millis(75))
            .jitter(0.0)
            .build()
            .unwrap();

        assert_eq!(retry.retries(), 4);
        assert_eq!(retry.compute_delay(0), Duration::from_millis(50));
        assert_eq!(retry.compute_delay(1), Duration::from_millis(75));
    }

    #[test]
    fn test_builder_rejects_invalid_jitter() {
        for jitter in [-0.1, 1.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(matches!(
                Retry::exponential(1).jitter(jitter).build(),
                Err(RetryConfigError::InvalidJitter(value)) if value.to_bits() == jitter.to_bits()
            ));
        }
    }

    #[test]
    fn test_builder_accepts_jitter_endpoints() {
        assert!(Retry::exponential(1).jitter(0.0).build().is_ok());
        assert!(Retry::exponential(1).jitter(1.0).build().is_ok());
    }

    #[test]
    fn test_compute_delay_none() {
        let retry = Retry::none();
        assert_eq!(retry.compute_delay(0), Duration::ZERO);
        assert_eq!(retry.compute_delay(5), Duration::ZERO);
    }

    #[test]
    fn test_compute_delay_default() {
        let retry = Retry::default();
        assert_eq!(retry.compute_delay(0), Duration::from_secs(1));
        assert_eq!(retry.compute_delay(5), Duration::from_secs(1));
    }

    #[test]
    fn test_compute_delay_fixed() {
        let retry = Retry::fixed(3, Duration::from_millis(100)).unwrap();
        assert_eq!(retry.compute_delay(0), Duration::from_millis(100));
        assert_eq!(retry.compute_delay(1), Duration::from_millis(100));
        assert_eq!(retry.compute_delay(10), Duration::from_millis(100));
    }

    #[test]
    fn test_compute_delay_exponential_no_jitter() {
        let retry = Retry::exponential(5)
            .initial_delay(Duration::from_millis(100))
            .max_delay(Duration::from_secs(10))
            .jitter(0.0)
            .build()
            .unwrap();

        assert_eq!(retry.compute_delay(0), Duration::from_millis(100));
        assert_eq!(retry.compute_delay(1), Duration::from_millis(200));
        assert_eq!(retry.compute_delay(2), Duration::from_millis(400));
        assert_eq!(retry.compute_delay(3), Duration::from_millis(800));
    }

    #[test]
    fn test_compute_delay_exponential_capped() {
        let retry = Retry::exponential(10)
            .initial_delay(Duration::from_millis(100))
            .max_delay(Duration::from_millis(500))
            .jitter(0.0)
            .build()
            .unwrap();

        assert_eq!(retry.compute_delay(0), Duration::from_millis(100));
        assert_eq!(retry.compute_delay(1), Duration::from_millis(200));
        assert_eq!(retry.compute_delay(2), Duration::from_millis(400));
        // Should be capped at 500ms
        assert_eq!(retry.compute_delay(3), Duration::from_millis(500));
        assert_eq!(retry.compute_delay(10), Duration::from_millis(500));
    }

    #[test]
    fn test_compute_delay_exponential_with_jitter() {
        let retry = Retry::exponential(3)
            .initial_delay(Duration::from_millis(100))
            .max_delay(Duration::from_secs(1))
            .jitter(0.25)
            .build()
            .unwrap();

        // With jitter, delay should be in [75ms, 125ms] for attempt 0
        // Run multiple times to verify it's in range
        for _ in 0..10 {
            let delay = retry.compute_delay(0);
            let millis = delay.as_millis();
            assert!((75..=125).contains(&millis), "delay was {millis}ms");
        }
    }

    #[test]
    fn test_compute_delay_jitter_respects_maximum_cap() {
        let max = Duration::from_millis(500);
        let retry = Retry::exponential(10)
            .initial_delay(max)
            .max_delay(max)
            .jitter(1.0)
            .build()
            .unwrap();

        for _ in 0..128 {
            assert!(retry.compute_delay(u32::MAX) <= max);
        }
    }

    #[test]
    fn test_jitter_sequence_initializes() {
        let counter = LazyLock::force(&JITTER_COUNTER);
        let _ = counter.load(Ordering::Relaxed);
    }

    #[test]
    fn test_injected_jitter_seed_is_deterministic() {
        let seed = 0x0123_4567_89ab_cdef;
        assert_eq!(
            jitter_factor_from_seed(0.5, seed).to_bits(),
            jitter_factor_from_seed(0.5, seed).to_bits()
        );
    }

    #[test]
    fn test_jitter_seed_falls_back_when_random_source_fails() {
        let seed = jitter_seed_with(|_| Err(getrandom::Error::UNEXPECTED));
        assert_eq!(seed, 0);
    }

    #[test]
    fn test_jitter_factor_range() {
        // Test that jitter_factor produces values in expected range
        for _ in 0..100 {
            let factor = jitter_factor(0.5);
            assert!((0.5..=1.5).contains(&factor), "factor was {factor}");
        }
    }

    #[test]
    fn test_jitter_factor_zero() {
        assert_eq!(jitter_factor(0.0), 1.0);
        assert_eq!(jitter_factor(-0.1), 1.0);
    }

    #[test]
    fn test_public_retry_configurations_compute_delays_without_panicking() {
        let configurations = [
            Retry::none(),
            Retry::default(),
            Retry::fixed(2, Duration::MAX).unwrap(),
            Retry::exponential(2)
                .initial_delay(Duration::MAX)
                .max_delay(Duration::MAX)
                .jitter(0.0)
                .build()
                .unwrap(),
            Retry::exponential(2)
                .initial_delay(Duration::MAX)
                .max_delay(Duration::MAX)
                .jitter(1.0)
                .build()
                .unwrap(),
        ];

        for retry in configurations {
            for attempt in [0, 1, u32::MAX] {
                let _ = retry.compute_delay(attempt);
            }
        }
    }
}
