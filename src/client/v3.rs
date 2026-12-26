//! SNMPv3 client processing.
//!
//! Implements engine discovery, message construction, USM processing, protocol
//! correction, and response validation for SNMPv3 clients.

use crate::error::{DecodeErrorKind, Error, RejectionReason, RejectionStage, Result};
use crate::format::hex;
use crate::message::{
    DecodeOutcome, RawMsgData, RawV3Message, ScopedPdu, SecurityLevel, V3Message,
    combine_staged_v3_anomalies, decode_scoped_pdu,
};
use crate::pdu::{Pdu, PduType};
use crate::transport::{Candidate, CorrelationWindow, RequestRegistration};
use crate::v3::encode::OutboundPdu;
use crate::v3::prepared::PreparedV3;
use crate::v3::{
    DiscoveredEngine, EngineCache, EngineState, ReportStatus, TimelinessPublicationOutcome,
    TimelinessStage, UsmSecurityParams, auth::verify_message, classify_report,
};
use crate::{MessageSize, ScopedContext, TransportKind, Version};
use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tracing::{Span, instrument};

use super::rejection::{CandidateContext, Rejections, ValidationFailure, ValidationResult};
use super::{Client, ClientEngine, DecodedResponse, ResponseMetadata};
use super::{
    DiscoveredState, DiscoveryCoordinator, DiscoveryFlight, DiscoveryKey, DiscoveryOutcome,
};

struct DiscoveryLeaderGuard {
    coordinator: Arc<DiscoveryCoordinator>,
    key: DiscoveryKey,
    flight: Arc<DiscoveryFlight>,
    completed: bool,
}

impl Drop for DiscoveryLeaderGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.coordinator.remove(&self.key, &self.flight);
        self.flight.complete.notify_waiters();
    }
}

#[derive(Clone, Copy)]
pub(super) enum RequestScope<'a> {
    Command,
    Inform(&'a ScopedContext),
}

struct EncodedV3Request {
    data: Bytes,
    request_id: i32,
    authoritative_engine_id: Bytes,
    generation: Arc<()>,
    cache_generation: u64,
    scope: ScopedContext,
}

impl EncodedV3Request {
    fn correlate_report(
        &self,
        usm: &UsmSecurityParams,
        pdu: &Pdu,
        received_level: SecurityLevel,
        expected_level: SecurityLevel,
        allow_unauthenticated_time_correction: bool,
    ) -> std::result::Result<ReportStatus, RejectionReason> {
        let status = classify_report(pdu).map_err(|_| RejectionReason::InvalidReport)?;
        if received_level.requires_auth() || !expected_level.requires_auth() {
            return Ok(status);
        }

        // Reports use the outer msgID for correlation (RFC 3412 §7.2 steps 10–11).
        // Also bind an unauthenticated Report for an authenticated request to
        // the original authority in case discovery has replaced the live engine.
        if usm.engine_id != self.authoritative_engine_id {
            return Err(RejectionReason::AuthoritativeEngineMismatch);
        }
        match status {
            ReportStatus::UnknownUserName { counter } => {
                Err(RejectionReason::UnverifiedUnknownUserName { counter })
            }
            ReportStatus::WrongDigest { counter } => {
                Err(RejectionReason::UnverifiedWrongDigest { counter })
            }
            ReportStatus::NotInTimeWindow { .. } if allow_unauthenticated_time_correction => {
                Ok(status)
            }
            _ => Err(RejectionReason::SecurityLevelMismatch),
        }
    }

    fn correlate_response(
        &self,
        window: &CorrelationWindow,
        msg_id: i32,
        usm: &UsmSecurityParams,
        scoped: &ScopedPdu,
        received_level: SecurityLevel,
        expected_level: SecurityLevel,
    ) -> std::result::Result<(), RejectionReason> {
        // RFC 3412 §7.2 step 12 also correlates ordinary Responses to the
        // request's USM authority, context and security level.
        if received_level != expected_level {
            return Err(RejectionReason::SecurityLevelMismatch);
        }
        if scoped.pdu.pdu_type() != PduType::Response {
            return Err(RejectionReason::UnexpectedPduType);
        }
        if let Some(reason) = self.response_identity_mismatch(usm, scoped) {
            // Step 12(b) discards this transmission's cached state after
            // a context mismatch at the requested level.
            if matches!(
                reason,
                RejectionReason::ContextEngineMismatch | RejectionReason::ContextNameMismatch
            ) {
                window.retire(msg_id);
            }
            return Err(reason);
        }
        if scoped.pdu.request_id != self.request_id {
            // Step 12(c) consumes the msgID before the application checks
            // the request-id (RFC 3413 §3.1).
            window.retire(msg_id);
            return Err(RejectionReason::UnexpectedRequestId);
        }
        Ok(())
    }

    fn response_identity_mismatch(
        &self,
        usm: &UsmSecurityParams,
        scoped: &ScopedPdu,
    ) -> Option<RejectionReason> {
        if usm.engine_id != self.authoritative_engine_id {
            Some(RejectionReason::AuthoritativeEngineMismatch)
        } else if scoped.context_engine_id != self.scope.engine_id() {
            Some(RejectionReason::ContextEngineMismatch)
        } else if scoped.context_name != self.scope.context_name() {
            Some(RejectionReason::ContextNameMismatch)
        } else {
            None
        }
    }
}

struct V3RequestWindow {
    authoritative_engine_id: Bytes,
    // Rediscovering the same authority keeps earlier msgIDs eligible for
    // delivery. Only requests sent in the new generation can lower its limit.
    generation: Arc<()>,
    // Independent clients can replace the shared mapping between retries.
    // Remember which cache generation each eligible msgID was sent under.
    attempts: smallvec::SmallVec<[(i32, u64); 4]>,
    transport_window: Arc<CorrelationWindow>,
}

impl V3RequestWindow {
    fn select<'a>(
        window: &'a mut Option<Self>,
        authoritative_engine_id: &Bytes,
        generation: &Arc<()>,
        msg_id: i32,
        cache_generation: u64,
        deadline: Option<tokio::time::Instant>,
    ) -> &'a mut Self {
        if window
            .as_ref()
            .is_some_and(|previous| previous.authoritative_engine_id != *authoritative_engine_id)
        {
            *window = None;
        }
        let window = window.get_or_insert_with(|| Self {
            authoritative_engine_id: authoritative_engine_id.clone(),
            generation: Arc::clone(generation),
            attempts: smallvec::SmallVec::new(),
            transport_window: CorrelationWindow::new(deadline),
        });
        if !Arc::ptr_eq(&window.generation, generation) {
            window.generation = Arc::clone(generation);
            window.attempts.clear();
        }
        window.attempts.push((msg_id, cache_generation));
        window
    }
}

struct PacketLocalEngineTime {
    engine_id: Bytes,
    boots: u32,
    time: u32,
}

struct ValidatedV3Response {
    info: crate::ReceivedMessageInfo,
    usm: UsmSecurityParams,
    received_level: SecurityLevel,
    scoped_pdu: ScopedPdu,
    report: Option<ReportStatus>,
    authenticated_generation: Option<Arc<()>>,
    peer_capacity: Option<(MessageSize, u64)>,
    decode_anomalies: Vec<crate::DecodeAnomaly>,
}

struct DiscoveryResponse {
    engine_state: EngineState,
    metadata: ResponseMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EngineTimelinessOutcome {
    Timely,
    Stale,
    IdentityConflict,
}

fn check_and_update_engine_timeliness(
    state: &mut EngineState,
    cache: Option<&EngineCache>,
    target: (TransportKind, SocketAddr),
    engine_id: &[u8],
    msg_boots: u32,
    msg_time: u32,
    stage: TimelinessStage,
) -> EngineTimelinessOutcome {
    if state.engine_id().as_ref() != engine_id {
        return EngineTimelinessOutcome::IdentityConflict;
    }

    if let Some(cache) = cache {
        match cache
            .check_and_update_timeliness(&target, state, engine_id, msg_boots, msg_time, stage)
        {
            TimelinessPublicationOutcome::Published(cached)
            | TimelinessPublicationOutcome::RestoredMapping(cached) => {
                state.merge_from(&cached);
            }
            TimelinessPublicationOutcome::Stale(cached) => {
                state.merge_from(&cached);
                return EngineTimelinessOutcome::Stale;
            }
            TimelinessPublicationOutcome::IdentityConflict { clock } => {
                if let Some(clock) = clock {
                    state.merge_from(&clock);
                }
                return EngineTimelinessOutcome::IdentityConflict;
            }
        }
    } else if !state.check_and_update_timeliness(msg_boots, msg_time) {
        return EngineTimelinessOutcome::Stale;
    }

    if let TimelinessStage::AcceptedResponse(Some((capacity, _))) = stage {
        state.limit_capacity(capacity);
    }
    EngineTimelinessOutcome::Timely
}

// V3-specific Client implementation
impl<T: crate::ManagerPeer> Client<T> {
    fn verify_provisioned_engine(&self, engine_id: &[u8]) -> Result<()> {
        if self
            .inner
            .config
            .usm_config()
            .and_then(crate::UsmConfig::localized_engine_id)
            .is_some_and(|expected| expected != engine_id)
        {
            return Err(Error::Config(
                "discovered authoritative engine differs from the provisioned USM key binding"
                    .into(),
            )
            .boxed());
        }
        Ok(())
    }

    fn cache_target(&self) -> (TransportKind, SocketAddr) {
        let kind = if self.inner.transport.is_reliable() {
            TransportKind::Tcp
        } else {
            TransportKind::Udp
        };
        (kind, self.peer_addr())
    }

    fn admit_cached_engine(&self, state: &EngineState) -> Result<()> {
        if state.off_target_discovery && !self.inner.transport.allows_off_target_responses() {
            return Err(Error::Config(
                "strict source policy rejects the cached engine ID learned from another peer. \
                 Call rediscover_engine() to replace the mapping if the change is expected"
                    .into(),
            )
            .boxed());
        }
        self.inner
            .config
            .remote_engine_id_policy
            .validate(state.engine_id())?;
        self.verify_provisioned_engine(state.engine_id())
    }

    /// Ensure engine ID is discovered for V3 operations.
    #[instrument(level = "debug", skip(self), fields(snmp.target = %self.peer_addr()))]
    pub(super) async fn ensure_engine_discovered(&self) -> Result<ResponseMetadata> {
        let timeout = self.discovery_timeout_budget()?;
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| Error::Config("engine discovery timeout overflow".into()).boxed())?;

        loop {
            // Fast path, repeated after a cancelled leader wakes its waiters.
            {
                let engine = self
                    .inner
                    .engine
                    .read()
                    .map_err(|_| Error::Config("engine lock poisoned".into()).boxed())?;
                if engine.is_some() {
                    return Ok(ResponseMetadata::default());
                }
            }

            if let Some(cache) = &self.inner.engine_cache
                && let Some(cached_state) = cache.get(self.cache_target())
                && self.admit_cached_engine(&cached_state).is_ok()
            {
                tracing::debug!(target: "async_snmp::client", "using cached engine state");
                self.install_discovered_state(cached_state, &ResponseMetadata::default())?;
                return Ok(ResponseMetadata::default());
            }

            // Share a flight only when its participants admit the same discovery Reports.
            let key = DiscoveryKey {
                target: EngineCache::canonical_target(self.cache_target()),
                allows_off_target_responses: self.inner.transport.allows_off_target_responses(),
                remote_engine_id_policy: self.inner.config.remote_engine_id_policy,
                expected_engine_id: self
                    .inner
                    .config
                    .usm_config()
                    .and_then(crate::UsmConfig::localized_engine_id)
                    .map(Bytes::copy_from_slice),
                decode_config: self.inner.config.decode_config,
            };
            let (flight, leader) = self.inner.discovery_coordinator.acquire(&key);

            if leader {
                let mut guard = DiscoveryLeaderGuard {
                    coordinator: Arc::clone(&self.inner.discovery_coordinator),
                    key,
                    flight: Arc::clone(&flight),
                    completed: false,
                };
                let mut rejections = Rejections::default();
                let timeout_result = || {
                    Err(Error::Timeout(crate::Timeout::new(
                        self.peer_addr(),
                        timeout,
                        flight.retries.load(Ordering::Relaxed),
                    ))
                    .boxed())
                };
                let result = if tokio::time::Instant::now() >= deadline {
                    timeout_result()
                } else {
                    tokio::select! {
                        biased;
                        () = tokio::time::sleep_until(deadline) => timeout_result(),
                        _guard = self.inner.discovery_lock.lock() => {
                            self.discover_engine_state_locked(deadline, &flight.retries, &mut rejections).await
                        }
                    }
                };
                let outcome = result.map_err(|error| Arc::from(rejections.attach(error)));
                flight.publish(outcome.clone());
                let participant_result = self.install_discovery_outcome(outcome);
                self.inner.discovery_coordinator.remove(&guard.key, &flight);
                guard.completed = true;
                flight.complete.notify_waiters();
                return participant_result;
            }

            let outcome = tokio::select! {
                biased;
                outcome = flight.wait_until(deadline) => outcome?,
                error = self.inner.transport.closed() => return Err(error),
            };
            if let Some(outcome) = outcome {
                return self.install_discovery_outcome(outcome);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(
                    Error::Timeout(crate::Timeout::new(self.peer_addr(), timeout, 0)).boxed(),
                );
            }
            // A cancelled leader clears the shared slot without publishing an
            // outcome. Re-enter so one surviving waiter takes over under the
            // original caller deadline.
        }
    }

    fn discovery_timeout_budget(&self) -> Result<std::time::Duration> {
        if let Some(timeout) = self.inner.config.exchange_timeout {
            return Ok(timeout);
        }
        let retries = self.discovery_max_attempts();
        let mut timeout = self
            .inner
            .config
            .request_timeout
            .checked_mul(retries)
            .and_then(|retry_timeouts| {
                retry_timeouts.checked_add(self.inner.config.request_timeout)
            })
            .ok_or_else(|| Error::Config("engine discovery timeout overflow".into()).boxed())?;
        if !self.inner.transport.is_reliable() {
            timeout = timeout
                .checked_add(
                    self.inner
                        .config
                        .retry
                        .maximum_total_delay(retries)
                        .ok_or_else(|| {
                            Error::Config("engine discovery timeout overflow".into()).boxed()
                        })?,
                )
                .ok_or_else(|| Error::Config("engine discovery timeout overflow".into()).boxed())?;
        }
        Ok(timeout)
    }

    fn discovery_max_attempts(&self) -> u32 {
        if self.inner.transport.is_reliable() {
            0
        } else {
            self.inner.config.retry.retries()
        }
    }

    /// Resolve the canonical ordinary-discovery state while the client-local
    /// discovery lock is held. Key derivation and live installation happen for
    /// each participant after this result has been published to the flight.
    async fn discover_engine_state_locked(
        &self,
        deadline: tokio::time::Instant,
        retries_performed: &AtomicU32,
        rejections: &mut Rejections,
    ) -> Result<DiscoveredState> {
        if let Some(state) = self
            .inner
            .engine
            .read()
            .map_err(|_| Error::Config("engine lock poisoned".into()).boxed())?
            .as_ref()
            .map(|engine| engine.state.clone())
        {
            return Ok(DiscoveredState {
                state,
                metadata: ResponseMetadata::default(),
            });
        }

        // Another exchange may have populated the cache before this flight
        // could start. A cache hit reuses engine state without response metadata.
        if let Some(cache) = &self.inner.engine_cache
            && let Some(state) = cache.get(self.cache_target())
            && self.admit_cached_engine(&state).is_ok()
        {
            return Ok(DiscoveredState {
                state,
                metadata: ResponseMetadata::default(),
            });
        }

        let discovery = self
            .discover_engine_response(deadline, retries_performed, rejections)
            .await?;
        let state = if let Some(cache) = &self.inner.engine_cache {
            cache.insert_state(self.cache_target(), discovery.engine_state)
        } else {
            discovery.engine_state
        };
        self.admit_cached_engine(&state)
            .map_err(|error| error.with_prior_response_metadata(&discovery.metadata))?;
        tracing::debug!(target: "async_snmp::client", { snmp.engine_id = %hex::Bytes(state.engine_id()), snmp.msg_max_size = state.msg_max_size().as_usize() }, "discovered engine identity");
        Ok(DiscoveredState {
            state,
            metadata: discovery.metadata,
        })
    }

    fn install_discovery_outcome(&self, outcome: DiscoveryOutcome) -> Result<ResponseMetadata> {
        let discovered = outcome.map_err(|source| Error::SharedOperation { source }.boxed())?;
        self.install_discovered_state(discovered.state, &discovered.metadata)?;
        Ok(discovered.metadata)
    }

    fn install_discovered_state(
        &self,
        state: EngineState,
        metadata: &ResponseMetadata,
    ) -> Result<()> {
        let mut engine = self
            .inner
            .engine
            .write()
            .map_err(|_| Error::Config("engine lock poisoned".into()).boxed())
            .map_err(|error| error.with_prior_response_metadata(metadata))?;

        // Preserve a generation established while this participant was
        // waiting on the shared discovery outcome. In particular, explicit
        // rediscovery wins if it acquired the live-engine lock first. Keep the
        // live-then-cache lock order used by authenticated publication and
        // explicit replacement.
        if engine.is_some() {
            return Ok(());
        }

        let install_result: Result<ClientEngine> = (|| {
            // A newer discovery may have won while this participant waited.
            // Only the discovering client publishes a mapping. Reinstalling
            // a cache hit or a shared result must not extend its TTL.
            let state = self
                .inner
                .engine_cache
                .as_ref()
                .and_then(|cache| cache.get(self.cache_target()))
                .unwrap_or(state);
            self.admit_cached_engine(&state)?;
            let security = self
                .inner
                .config
                .usm_config()
                .ok_or_else(|| Error::Config("V3 security not configured".into()).boxed())?;
            let derived_keys = security
                .derive_keys_inner(state.engine_id())
                .map_err(|error| Error::Config(error.to_string().into()).boxed())?;
            Ok(ClientEngine::new(state, derived_keys))
        })();
        *engine =
            Some(install_result.map_err(|error| error.with_prior_response_metadata(metadata))?);
        Ok(())
    }

    /// Discover and replace the established authoritative engine.
    ///
    /// This is the intentional recovery path when a device at the target
    /// address has been replaced or reconfigured with a new engine ID.
    /// Discovery never replaces an established identity during ordinary
    /// request processing. The current identity, localized keys, and shared
    /// cache mapping remain usable until a fresh discovery Report passes
    /// validation under the configured [decode policy](crate::DecodeConfig)
    /// and replacement keys have been derived. A failed or cancelled
    /// rediscovery therefore leaves the previous generation intact.
    ///
    /// A new strict-source client can also use this method when the target
    /// reports a different engine ID from an unexpired off-target cache entry.
    /// Ordinary discovery returns [`Error::Config`] before sending the command.
    /// Confirm the identity change before replacing the shared mapping.
    ///
    /// Client clones share a successful replacement because they share the
    /// same live engine state. Independently constructed clients retain their
    /// own established identity until explicitly rediscovered. For UDP,
    /// source-address policy is controlled by
    /// [`TargetClientBuilder::strict_source`](crate::TargetClientBuilder::strict_source) or
    /// by the supplied transport handle.
    ///
    /// Returns metadata from the accepted discovery Report, including any
    /// anomalies allowed by the decode policy.
    pub async fn rediscover_engine(&self) -> Result<ResponseMetadata> {
        if !self.is_v3() {
            return Err(Error::Config("engine discovery requires SNMPv3".into()).boxed());
        }

        let timeout = self.discovery_timeout_budget()?;
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| Error::Config("engine discovery timeout overflow".into()).boxed())?;
        let retries = AtomicU32::new(0);
        let mut rejections = Rejections::default();
        let timeout_error = || {
            Error::Timeout(crate::Timeout::new(
                self.peer_addr(),
                timeout,
                retries.load(Ordering::Relaxed),
            ))
            .boxed()
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(timeout_error());
        }
        let result = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => Err(timeout_error()),
            _guard = self.inner.discovery_lock.lock() => {
                self.rediscover_engine_locked(deadline, &retries, &mut rejections).await
            }
        };
        result.map_err(|error| rejections.attach(error))
    }

    /// Perform explicit replacement while `discovery_lock` is held.
    async fn rediscover_engine_locked(
        &self,
        deadline: tokio::time::Instant,
        retries_performed: &AtomicU32,
        rejections: &mut Rejections,
    ) -> Result<ResponseMetadata> {
        let discovery = self
            .discover_engine_response(deadline, retries_performed, rejections)
            .await?;
        let engine_state = discovery.engine_state;
        let metadata = discovery.metadata;
        tracing::debug!(target: "async_snmp::client", { snmp.engine_id = %hex::Bytes(engine_state.engine_id()), snmp.msg_max_size = engine_state.msg_max_size().as_usize() }, "discovered engine identity");

        let install_result: Result<()> = (|| {
            let security = self
                .inner
                .config
                .usm_config()
                .ok_or_else(|| Error::Config("V3 security not configured".into()).boxed())?;
            let derived_keys = security
                .derive_keys_inner(engine_state.engine_id())
                .map_err(|e| Error::Config(e.to_string().into()).boxed())?;
            let mut engine = self
                .inner
                .engine
                .write()
                .map_err(|_| Error::Config("engine lock poisoned".into()).boxed())?;
            let engine_state = if let Some(cache) = &self.inner.engine_cache {
                cache.replace_target(self.cache_target(), engine_state)
            } else {
                engine_state
            };
            *engine = Some(ClientEngine::new(engine_state, derived_keys));
            Ok(())
        })();
        install_result.map_err(|error| error.with_prior_response_metadata(&metadata))?;
        Ok(metadata)
    }

    fn v3_registration(
        &self,
        msg_id: i32,
        deadline: tokio::time::Instant,
        engine_id: Option<&Bytes>,
    ) -> RequestRegistration {
        let registration = RequestRegistration::v3(msg_id, deadline)
            .with_decode_config(self.inner.config.decode_config);
        if self.inner.transport.needs_classification_usm() {
            let security = self
                .inner
                .config
                .usm_config()
                .expect("V3 client requires USM");
            registration.with_classification_usm(security.clone(), engine_id.cloned())
        } else {
            registration
        }
    }

    async fn discover_engine_response(
        &self,
        deadline: tokio::time::Instant,
        retries_performed: &AtomicU32,
        rejections: &mut Rejections,
    ) -> Result<DiscoveryResponse> {
        tracing::debug!(target: "async_snmp::client", "performing engine discovery");
        let start = tokio::time::Instant::now();
        let exchange_deadline = Some(deadline);
        let retention_deadline = self.inner.config.exchange_timeout.map(|_| deadline);

        let max_attempts = if self.inner.transport.is_reliable() {
            0
        } else {
            self.inner.config.retry.retries()
        };

        let mut discovery_opt: Option<DiscoveryResponse> = None;
        let correlation_window = CorrelationWindow::new(Some(deadline));

        'discovery: for attempt in 0..=max_attempts {
            let msg_id = self.next_request_id();
            let discovery_msg = V3Message::discovery_request(
                msg_id,
                self.inner.transport.receive_limits().advertised(),
            )?;
            let discovery_data = discovery_msg.encode()?;
            self.enforce_outbound_size(discovery_data.len(), None)?;

            let attempt_deadline = self.transmission_deadline(exchange_deadline)?;
            let retry_delay =
                (attempt < max_attempts).then(|| self.inner.config.retry.compute_delay(attempt));
            let registration_deadline = match retry_delay {
                Some(delay) => self
                    .retry_retention_deadline(attempt_deadline, delay, retention_deadline)?
                    .min(deadline),
                None => attempt_deadline,
            };
            let registration = self
                .v3_registration(msg_id, attempt_deadline, None)
                .with_response_deadline(registration_deadline)
                .with_correlation_window(Arc::clone(&correlation_window));
            if tokio::time::Instant::now() >= attempt_deadline {
                break;
            }
            retries_performed.store(attempt, Ordering::Relaxed);
            if attempt > 0 {
                tracing::debug!(target: "async_snmp::client", "retrying engine discovery");
            }

            let discovery_exchange =
                self.inner
                    .transport
                    .request_with(discovery_data, registration, |packet| {
                        let (data, info, prepared) = packet.into_prepared();
                        let mut prepared = prepared.filter(|p| p.matches(&data));
                        // The discovery probe's PDU request ID is zero.
                        let mut context = CandidateContext::new(info, Some(0));
                        let result = self
                            .decode_candidate_envelope(
                                data,
                                info.peer_addr(),
                                prepared.as_deref_mut(),
                                &mut context.message_id,
                            )
                            .and_then(|decoded| {
                                self.validate_discovery_response(
                                    decoded,
                                    &correlation_window,
                                    info,
                                    prepared,
                                )
                            });
                        rejections.evaluate(context, result)
                    });
            tokio::pin!(discovery_exchange);
            let exchange_result = super::attempts::observe_until(
                self.inner.config.attempt_tracker.as_ref(),
                attempt > 0,
                attempt_deadline,
                &mut discovery_exchange,
            )
            .await;
            let exchange_result = match exchange_result {
                Some(result) => result,
                None => {
                    let Some(delay) = retry_delay else {
                        break 'discovery;
                    };
                    if !delay.is_zero() {
                        tracing::debug!(target: "async_snmp::client", { delay_ms = delay.as_millis() as u64 }, "backing off");
                    }
                    tokio::select! {
                        biased;
                        result = &mut discovery_exchange => result,
                        retry = super::retry::wait_for_retry(delay, exchange_deadline) => {
                            if !retry {
                                break 'discovery;
                            }
                            continue 'discovery;
                        }
                    }
                }
            };
            match exchange_result {
                Ok(discovery) => {
                    discovery_opt = Some(discovery);
                    break 'discovery;
                }
                Err(e) if matches!(*e, Error::Timeout(_)) => {
                    let Some(delay) = retry_delay else {
                        break 'discovery;
                    };
                    if !delay.is_zero() {
                        tracing::debug!(target: "async_snmp::client", { delay_ms = delay.as_millis() as u64 }, "backing off");
                    }
                    if !self.wait_for_retry(delay, exchange_deadline).await? {
                        break 'discovery;
                    }
                }
                Err(e) => return Err(e),
            }
        }

        discovery_opt.ok_or_else(|| {
            Error::Timeout(crate::Timeout::new(
                self.peer_addr(),
                start.elapsed(),
                retries_performed.load(Ordering::Relaxed),
            ))
            .boxed()
        })
    }

    fn validate_discovery_response(
        &self,
        decoded: crate::message::DecodeOutcome<RawV3Message>,
        window: &CorrelationWindow,
        info: crate::ReceivedMessageInfo,
        mut prepared: Option<Box<crate::v3::prepared::PreparedV3>>,
    ) -> ValidationResult<DiscoveryResponse> {
        let source = info.peer_addr();
        let reject = |reason| ValidationFailure::Reject(RejectionStage::Discovery, reason);
        let response = decoded.value;

        // Discovery is deliberately unauthenticated. Authenticated or private
        // messages are not an alternative discovery response shape. RFC 3412
        // requires a received Report's reportableFlag to be treated as zero,
        // so that bit does not affect acceptance.
        if response.security_level() != SecurityLevel::NoAuthNoPriv {
            return Err(reject(RejectionReason::SecurityLevelMismatch));
        }

        // Decode and validate the candidate before parsing the plaintext PDU,
        // preserving USM-before-scoped-PDU processing order. Boots/time are
        // syntactically decoded but discarded as unauthenticated input.
        let usm = match prepared.as_mut() {
            Some(p) => p.decode_usm(&response, source, self.inner.config.decode_config),
            None => UsmSecurityParams::decode_with_context(
                response.security_params.clone(),
                response.security_params_offset,
                source,
                self.inner.config.decode_config,
            ),
        }
        .map_err(|error| ValidationFailure::decode(RejectionStage::UsmParameters, error))?;
        let decode_anomalies = combine_staged_v3_anomalies(decoded.anomalies, usm.anomalies);
        let usm = usm.value;
        let authority = self
            .inner
            .config
            .remote_engine_id_policy
            .admit_slice(&usm.engine_id)
            .map_err(|_| reject(RejectionReason::InvalidEngineId))?;
        let discovered =
            DiscoveredEngine::from_engine_id(authority, response.global_data.msg_max_size);
        if !usm.username.is_empty() || !usm.auth_params.is_empty() || !usm.priv_params.is_empty() {
            return Err(reject(RejectionReason::InvalidSecurityParameters));
        }

        let RawMsgData::Plaintext {
            data: bytes,
            offset,
        } = &response.msg_data
        else {
            return Err(reject(RejectionReason::InvalidSecurityParameters));
        };
        let scoped = decode_scoped_pdu(
            bytes.clone(),
            *offset,
            source,
            None,
            self.inner.config.decode_config,
        )
        .map_err(|error| ValidationFailure::decode(RejectionStage::ScopedPdu, error))?;
        let decode_anomalies = combine_staged_v3_anomalies(decode_anomalies, scoped.anomalies);
        let scoped_pdu = scoped.value;

        // Bind the Internal-class Report to a transmitted discovery msgID only
        // after Security Model processing and scoped-PDU parsing.
        if !window.contains(response.global_data.msg_id) {
            return Err(reject(RejectionReason::UnexpectedMessageId));
        }

        // RFC 3414 section 4 learns the authoritative engine ID from USM.
        // Some agents echo the probe's empty contextEngineID in the Report.
        if !scoped_pdu.context_name.is_empty() {
            return Err(reject(RejectionReason::ContextNameMismatch));
        }

        if !matches!(
            classify_report(&scoped_pdu.pdu),
            Ok(ReportStatus::UnknownEngineId { .. })
        ) {
            return Err(reject(RejectionReason::InvalidReport));
        }

        self.verify_provisioned_engine(&usm.engine_id)
            .map_err(|_| reject(RejectionReason::AuthoritativeEngineMismatch))?;
        let mut engine_state = EngineState::from_discovery(discovered);
        engine_state.off_target_discovery = !info.peer_matches(self.peer_addr());
        Ok(DiscoveryResponse {
            engine_state,
            metadata: ResponseMetadata::from_received(info, &scoped_pdu.pdu, decode_anomalies),
        })
    }

    fn refresh_engine_from_cache(&self) -> Result<()> {
        let Some(cache) = &self.inner.engine_cache else {
            return Ok(());
        };
        let mut engine = self
            .inner
            .engine
            .write()
            .map_err(|_| Error::Config("engine lock poisoned".into()).boxed())?;
        if let Some(engine) = engine.as_mut() {
            cache.refresh_live_state(self.cache_target(), &mut engine.state);
        }
        Ok(())
    }

    /// Build and encode a V3 message with authentication and/or encryption.
    ///
    /// The `msg_id` parameter is separate from `pdu.request_id` per RFC 3412
    /// Section 6.2: retransmissions SHOULD use a new msgID for each attempt.
    fn build_v3_message<'a>(
        &self,
        pdu: impl Into<OutboundPdu<'a>>,
        msg_id: i32,
        engine_time_override: Option<&PacketLocalEngineTime>,
        scope: RequestScope<'_>,
    ) -> Result<EncodedV3Request> {
        let security = self
            .inner
            .config
            .usm_config()
            .ok_or_else(|| Error::Config("V3 security not configured".into()).boxed())?;

        let des_salt_state = security
            .priv_protocol()
            .filter(|protocol| protocol.is_des_family())
            .and_then(|_| self.des_salt_state());
        let des_generating_engine_boots = match security.priv_protocol() {
            Some(crate::v3::PrivProtocol::Des | crate::v3::PrivProtocol::Des3) => Some(
                if let Some(local_engine) = &self.inner.config.local_engine {
                    local_engine.current_boots_time()?.0
                } else {
                    des_salt_state
                        .as_ref()
                        .ok_or_else(|| {
                            Error::Config(
                                "durable DES sender state is required for DES/3DES privacy".into(),
                            )
                            .boxed()
                        })?
                        .engine_boots()
                },
            ),
            _ => None,
        };

        self.refresh_engine_from_cache()?;
        let engine = self
            .inner
            .engine
            .read()
            .map_err(|_| Error::Config("engine lock poisoned".into()).boxed())?;
        let engine = engine
            .as_ref()
            .ok_or_else(|| Error::Config("engine not discovered".into()).boxed())?;

        let scope = match scope {
            RequestScope::Command => self
                .inner
                .config
                .command_context
                .resolve(engine.state.engine_id()),
            RequestScope::Inform(originator) => originator.clone(),
        };
        // Bind a correction to the generation that supplied it, even if
        // another client rediscovered the target between attempts.
        if let Some(correction) = engine_time_override
            && correction.engine_id != *engine.state.engine_id()
        {
            return Err(Error::MalformedResponse {
                target: self.peer_addr(),
            }
            .boxed());
        }
        // RFC 3414 §3.1 step 6. A shared authenticated clock can exist
        // even when this command or Inform uses noAuthNoPriv.
        let (engine_boots, engine_time) = if !security.security_level().requires_auth() {
            (0, 0)
        } else if let Some(correction) = engine_time_override {
            (correction.boots, correction.time)
        } else {
            engine.state.estimated_boots_time()
        };
        let pdu = pdu.into();
        let request_id = pdu.request_id();
        let data = crate::v3::encode::encode_v3_message_scoped(
            pdu,
            msg_id,
            engine.state.discovered().authority(),
            engine_boots,
            engine_time,
            security,
            &scope,
            Some(&engine.derived_keys),
            self.inner.salt_counter.as_deref(),
            des_salt_state.as_ref(),
            des_generating_engine_boots,
            true, // reportable=true for requests
            // RFC 3412 Section 6.3: msgMaxSize advertises THIS sender's own
            // receive capacity, not the remote's. `engine_state.msg_max_size()`
            // holds the remote's advertised limit (used to constrain our
            // outbound size), so advertise the local transport capacity here.
            self.inner.transport.receive_limits().advertised(),
        )?;
        self.enforce_outbound_size(data.len(), Some(engine.state.msg_max_size()))?;

        Ok(EncodedV3Request {
            authoritative_engine_id: engine.state.engine_id().clone(),
            generation: Arc::clone(&engine.generation),
            cache_generation: engine.state.cache_generation,
            data: Bytes::from(data),
            request_id,
            scope,
        })
    }

    /// Check USM identity, capability, and authentication at the received level.
    ///
    /// The cached localized keys are valid only for the configured security
    /// name and discovered authoritative engine. Bind the received parameters
    /// to that tuple before using the keys, then perform RFC 3414 Step 5
    /// capability checks before Step 6 HMAC verification.
    fn verify_response_security(
        &self,
        response_data: &[u8],
        response_usm: &UsmSecurityParams,
        received_level: SecurityLevel,
        prepared: Option<&PreparedV3>,
    ) -> ValidationResult<Arc<()>> {
        let reject = |reason| ValidationFailure::Reject(RejectionStage::Authentication, reason);
        let security = self
            .inner
            .config
            .usm_config()
            .ok_or_else(|| Error::Config("V3 security not configured".into()).boxed())?;

        self.inner
            .config
            .remote_engine_id_policy
            .validate(&response_usm.engine_id)
            .map_err(|_| reject(RejectionReason::InvalidEngineId))?;

        if response_usm.username != security.username() {
            return Err(reject(RejectionReason::SecurityNameMismatch));
        }

        let engine = self
            .inner
            .engine
            .read()
            .map_err(|_| Error::Config("engine lock poisoned".into()).boxed())?;
        let engine = engine
            .as_ref()
            .ok_or_else(|| Error::Config("engine not discovered".into()).boxed())?;
        if *engine.state.engine_id() != response_usm.engine_id {
            return Err(reject(RejectionReason::AuthoritativeEngineMismatch));
        }

        if received_level.requires_auth() {
            self.verify_response_hmac(engine, response_data, received_level, prepared)?;
        }

        Ok(Arc::clone(&engine.generation))
    }

    fn verify_response_hmac(
        &self,
        engine: &ClientEngine,
        response_data: &[u8],
        received_level: SecurityLevel,
        prepared: Option<&PreparedV3>,
    ) -> ValidationResult<()> {
        let reject = |reason| ValidationFailure::Reject(RejectionStage::Authentication, reason);
        let derived = &engine.derived_keys;
        let auth_key = derived
            .auth_key
            .as_ref()
            .ok_or_else(|| reject(RejectionReason::MissingAuthenticationKey))?;
        if received_level.requires_priv() && derived.priv_key.is_none() {
            return Err(reject(RejectionReason::MissingPrivacyKey));
        }

        if prepared
            .and_then(|p| p.crypto.as_ref())
            .is_some_and(|crypto| crypto.matches_keys(derived, engine.state.engine_id()))
        {
            return Ok(());
        }

        let (offset, len) = UsmSecurityParams::find_auth_params_offset(response_data)
            .ok_or_else(|| reject(RejectionReason::InvalidSecurityParameters))?;
        if !verify_message(auth_key, response_data, offset, len)
            .map_err(|e| Error::Config(e.to_string().into()).boxed())?
        {
            // RFC 3414 §3.2 step 6. Count only the receiving client's final
            // authentication failure. Shared dispatch may have tried the HMAC
            // earlier to classify an encrypted packet.
            if let Some(local) = &self.inner.config.local_engine {
                local.inner.usm_stats.count(crate::UsmFailure::WrongDigests);
            }
            return Err(reject(RejectionReason::HmacMismatch));
        }

        Ok(())
    }

    /// Only the generation that supplied the verified HMAC key may receive
    /// the clock update or complete its authenticated exchange.
    fn process_authenticated_time(
        &self,
        generation: &Arc<()>,
        usm: &UsmSecurityParams,
        stage: TimelinessStage,
    ) -> Result<EngineTimelinessOutcome> {
        let mut engine = self
            .inner
            .engine
            .write()
            .map_err(|_| Error::Config("engine lock poisoned".into()).boxed())?;
        let Some(engine) = engine
            .as_mut()
            .filter(|engine| Arc::ptr_eq(&engine.generation, generation))
        else {
            return Ok(EngineTimelinessOutcome::IdentityConflict);
        };

        Ok(check_and_update_engine_timeliness(
            &mut engine.state,
            self.inner.engine_cache.as_deref(),
            self.cache_target(),
            &usm.engine_id,
            usm.engine_boots,
            usm.engine_time,
            stage,
        ))
    }

    /// Decrypt an encrypted scoped PDU and parse it.
    fn decrypt_scoped_pdu(
        &self,
        ciphertext: &Bytes,
        usm_params: &UsmSecurityParams,
        source: SocketAddr,
        prepared: Option<&mut crate::v3::prepared::PreparedV3>,
        generation: &Arc<()>,
    ) -> ValidationResult<crate::message::DecodeOutcome<ScopedPdu>> {
        let engine = self
            .inner
            .engine
            .read()
            .map_err(|_| Error::Config("engine lock poisoned".into()).boxed())?;
        let engine = engine
            .as_ref()
            .filter(|engine| Arc::ptr_eq(&engine.generation, generation))
            .ok_or(ValidationFailure::Reject(
                RejectionStage::Decryption,
                RejectionReason::EngineIdentityConflict,
            ))?;
        let cached = prepared
            .and_then(|p| p.crypto.as_mut())
            .filter(|crypto| crypto.matches_keys(&engine.derived_keys, &usm_params.engine_id))
            .and_then(|crypto| crypto.plaintext.take());
        let priv_key = engine
            .derived_keys
            .priv_key
            .as_ref()
            .ok_or(ValidationFailure::Reject(
                RejectionStage::Decryption,
                RejectionReason::MissingPrivacyKey,
            ))?;
        let plaintext = cached
            .map_or_else(
                || {
                    priv_key.decrypt(
                        ciphertext,
                        usm_params.engine_boots,
                        usm_params.engine_time,
                        &usm_params.priv_params,
                    )
                },
                Ok,
            )
            .map_err(|_| {
                // RFC 3414 §3.2 step 8(a). Only the final decryption failure
                // counts, not a speculative attempt by shared dispatch.
                if let Some(local) = &self.inner.config.local_engine {
                    local
                        .inner
                        .usm_stats
                        .count(crate::UsmFailure::DecryptionErrors);
                }
                ValidationFailure::Reject(
                    RejectionStage::Decryption,
                    RejectionReason::DecryptionFailed,
                )
            })?;
        decode_scoped_pdu(
            plaintext,
            0,
            source,
            Some(priv_key.protocol()),
            self.inner.config.decode_config,
        )
        .map_err(|error| ValidationFailure::decode(RejectionStage::ScopedPdu, error))
    }

    fn decode_candidate_envelope(
        &self,
        data: Bytes,
        source: SocketAddr,
        prepared: Option<&mut PreparedV3>,
        message_id: &mut Option<i32>,
    ) -> ValidationResult<DecodeOutcome<RawV3Message>> {
        let maximum = self.inner.transport.receive_limits().accepted();
        let config = self.inner.config.decode_config;
        let decoded = self.receive_candidate(|| match prepared {
            Some(prepared) => prepared.decode_raw(data, maximum, source, config, message_id),
            None => {
                RawV3Message::decode_bounded_with_target(data, maximum, source, config, message_id)
            }
        });
        decoded.map_err(|error| match error.as_ref() {
            Error::Decode(error)
                if matches!(
                    error.kind,
                    DecodeErrorKind::UnknownVersion(version)
                        if Version::from_i32(version).is_some()
                ) =>
            {
                ValidationFailure::Reject(
                    RejectionStage::Envelope,
                    RejectionReason::VersionMismatch,
                )
            }
            _ => ValidationFailure::decode(RejectionStage::Envelope, error),
        })
    }

    fn validate_v3_candidate(
        &self,
        packet: crate::ReceivedPacket,
        window: &V3RequestWindow,
        request: &EncodedV3Request,
        expected_level: SecurityLevel,
        allow_unauthenticated_time_correction: bool,
        rejections: &mut Rejections,
    ) -> Result<Candidate<ValidatedV3Response>> {
        let (response_data, info, prepared) = packet.into_prepared();
        let source = info.peer_addr();
        let mut context = CandidateContext::new(info, Some(request.request_id));
        let mut prepared = prepared.filter(|p| p.matches(&response_data));
        let decoded = self.decode_candidate_envelope(
            response_data.clone(),
            source,
            prepared.as_deref_mut(),
            &mut context.message_id,
        );
        // Packets already queued when this msgID was retired are unmatched.
        // A malformed field after the ID can prevent full header decoding.
        // Use the transport's shallow lookup only to discard retired packets.
        let queued_id = context
            .message_id
            .or_else(|| crate::transport::diagnostic_ids(&response_data).1);
        if queued_id.is_some_and(|id| window.transport_window.is_retired(id)) {
            return Ok(Candidate::Reject);
        }
        let inspect = || {
            let decoded = decoded?;
            let trailing_bytes = decoded
                .anomalies
                .iter()
                .find_map(|anomaly| match anomaly {
                    crate::DecodeAnomaly::TrailingBytes {
                        original_length, ..
                    } => Some(*original_length),
                    _ => None,
                })
                .unwrap_or(0);
            let envelope_len = response_data.len() - trailing_bytes;
            let authenticated_message = response_data.slice(..envelope_len);
            let mut decode_anomalies = decoded.anomalies;
            let raw = decoded.value;
            let received_level = raw.security_level();
            let decode_usm = match prepared.as_mut() {
                Some(p) => p.decode_usm(&raw, source, self.inner.config.decode_config),
                None => UsmSecurityParams::decode_with_context(
                    raw.security_params.clone(),
                    raw.security_params_offset,
                    source,
                    self.inner.config.decode_config,
                ),
            };
            let usm = decode_usm
                .map_err(|error| ValidationFailure::decode(RejectionStage::UsmParameters, error))?;
            decode_anomalies = combine_staged_v3_anomalies(decode_anomalies, usm.anomalies);
            let usm = usm.value;

            let validated_generation = self.verify_response_security(
                &authenticated_message,
                &usm,
                received_level,
                prepared.as_deref(),
            )?;
            // A successful authentication covers both direct verification and
            // matching the prepared packet's cached authentication and keys.
            context.hmac_verified = received_level.requires_auth();

            // RFC 3414 §3.2 Step 7(b): publish the authenticated clock and
            // test the window before using plaintext (possibly cached by
            // shared dispatch) or reporting a decryption failure.
            if context.hmac_verified {
                let reason = match self.process_authenticated_time(
                    &validated_generation,
                    &usm,
                    TimelinessStage::Usm,
                )? {
                    EngineTimelinessOutcome::Timely => None,
                    EngineTimelinessOutcome::Stale => Some(RejectionReason::StaleEngineTime),
                    EngineTimelinessOutcome::IdentityConflict => {
                        Some(RejectionReason::EngineIdentityConflict)
                    }
                };
                if let Some(reason) = reason {
                    return Err(ValidationFailure::Reject(
                        RejectionStage::Timeliness,
                        reason,
                    ));
                }
            }

            // Reject extra fields on plaintext replies only after recording
            // authentication and time. For authPriv the privacy protocol
            // checks the salt length, including zero, during decryption.
            if !received_level.requires_priv()
                && usm.validate_fields_for_level(received_level).is_err()
            {
                return Err(ValidationFailure::Reject(
                    RejectionStage::Authentication,
                    RejectionReason::InvalidSecurityParameters,
                ));
            }

            let scoped_outcome = match &raw.msg_data {
                RawMsgData::Plaintext { data, offset } => decode_scoped_pdu(
                    data.clone(),
                    *offset,
                    source,
                    None,
                    self.inner.config.decode_config,
                )
                .map_err(|error| ValidationFailure::decode(RejectionStage::ScopedPdu, error))?,
                RawMsgData::Encrypted(ciphertext) => self.decrypt_scoped_pdu(
                    ciphertext,
                    &usm,
                    source,
                    prepared.as_deref_mut(),
                    &validated_generation,
                )?,
            };
            decode_anomalies =
                combine_staged_v3_anomalies(decode_anomalies, scoped_outcome.anomalies);
            let scoped_pdu = scoped_outcome.value;

            let reject = |reason| ValidationFailure::Reject(RejectionStage::Correlation, reason);
            if !window.transport_window.contains(raw.global_data.msg_id) {
                return Err(reject(RejectionReason::UnexpectedMessageId));
            }

            let report = if scoped_pdu.pdu.pdu_type() == PduType::Report {
                let status = request
                    .correlate_report(
                        &usm,
                        &scoped_pdu.pdu,
                        received_level,
                        expected_level,
                        allow_unauthenticated_time_correction,
                    )
                    .map_err(reject)?;
                Some(status)
            } else {
                request
                    .correlate_response(
                        &window.transport_window,
                        raw.global_data.msg_id,
                        &usm,
                        &scoped_pdu,
                        received_level,
                        expected_level,
                    )
                    .map_err(reject)?;
                None
            };

            let peer_capacity = if report.is_none()
                && info.peer_matches(self.peer_addr())
                && Arc::ptr_eq(&window.generation, &validated_generation)
            {
                window.attempts.iter().find_map(|&(id, generation)| {
                    (id == raw.global_data.msg_id)
                        .then_some((raw.global_data.msg_max_size, generation))
                })
            } else {
                None
            };
            Ok(ValidatedV3Response {
                peer_capacity,
                info,
                usm,
                received_level,
                scoped_pdu,
                report,
                authenticated_generation: received_level
                    .requires_auth()
                    .then_some(validated_generation),
                decode_anomalies,
            })
        };
        let result = inspect();
        rejections.evaluate(context, result)
    }

    /// Send a V3 request and handle the response.
    #[instrument(
        level = "debug",
        skip(self, pdu, scope),
        fields(
            snmp.target = %self.peer_addr(),
            snmp.request_id = tracing::field::Empty,
            snmp.message_id = tracing::field::Empty,
            snmp.security_level = ?self.inner.config.usm_config().map(crate::v3::UsmConfig::security_level),
            snmp.attempt = tracing::field::Empty,
            snmp.protocol_correction = tracing::field::Empty,
            snmp.elapsed_ms = tracing::field::Empty,
        )
    )]
    pub(super) async fn send_v3_and_recv(
        &self,
        pdu: Pdu,
        scope: RequestScope<'_>,
    ) -> Result<DecodedResponse> {
        let start = Instant::now();

        // Encode before discovery can perform I/O. The first transmission consumes
        // this buffer. Retries encode the current PDU, including any corrected ID.
        let mut prepared = Some(OutboundPdu::prepare_request(&pdu)?);

        let mut exchange_metadata = self.ensure_engine_discovered().await?;
        let exchange_deadline = self
            .start_exchange_deadline()
            .map_err(|error| error.with_prior_response_metadata(&exchange_metadata))?;

        let security = self
            .inner
            .config
            .usm_config()
            .ok_or_else(|| Error::Config("V3 security not configured".into()).boxed())
            .map_err(|error| error.with_prior_response_metadata(&exchange_metadata))?;
        let security_level = security.security_level();

        let max_timeout_retries = if self.inner.transport.is_reliable() {
            0
        } else {
            self.inner.config.retry.retries()
        };
        let mut timeout_retries = 0;
        let mut correction_used = false;
        let allow_unauthenticated_time_correction =
            self.inner.config.allow_unauthenticated_v3_time_correction;
        let mut packet_local_engine_time = None;
        let mut pdu = pdu;
        // Retransmissions retain prior msgIDs and transport admission for the
        // same authority. Corrections start a fresh exchange.
        let mut request_window = None;
        let mut rejections = Rejections::default();
        let mut retransmission_delay: Option<Duration> = None;
        let mut last_handoff = None;

        loop {
            if exchange_deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
                break;
            }
            let attempt_retries = timeout_retries + u32::from(retransmission_delay.is_some());

            // RFC 3412 Section 6.2: use fresh msgID for every transmission. Prior
            // attempts' msgIDs remain eligible unless retired. A
            // compatibility tuple is consumed by exactly one packet and is never
            // available to a timeout retransmission.
            let msg_id = self.next_request_id();
            let engine_time_override = packet_local_engine_time.take();
            let outgoing = prepared.take().unwrap_or(OutboundPdu::Structured(&pdu));
            let encoded =
                self.build_v3_message(outgoing, msg_id, engine_time_override.as_ref(), scope);
            let request = match encoded {
                Ok(request) => request,
                Err(error) => {
                    // A concurrent Response can lower the limit during backoff.
                    // The earlier SET may have taken effect, so preserve its timeout.
                    if retransmission_delay.is_some()
                        && pdu.pdu_type() == PduType::SetRequest
                        && matches!(*error, Error::OutboundMessageTooLarge { .. })
                    {
                        break;
                    }
                    return Err(error.with_prior_response_metadata(&exchange_metadata));
                }
            };

            let attempt_deadline = self
                .transmission_deadline(exchange_deadline)
                .map_err(|error| error.with_prior_response_metadata(&exchange_metadata))?;
            let can_timeout_retry =
                engine_time_override.is_none() && attempt_retries < max_timeout_retries;
            let retry_delay =
                can_timeout_retry.then(|| self.inner.config.retry.compute_delay(attempt_retries));
            let registration_deadline = match retry_delay {
                Some(delay) => self
                    .retry_retention_deadline(attempt_deadline, delay, exchange_deadline)
                    .map_err(|error| error.with_prior_response_metadata(&exchange_metadata))?,
                None => attempt_deadline,
            };
            let starts_correction = correction_used && request_window.is_none();
            let window = V3RequestWindow::select(
                &mut request_window,
                &request.authoritative_engine_id,
                &request.generation,
                msg_id,
                request.cache_generation,
                if can_timeout_retry {
                    exchange_deadline
                } else {
                    Some(attempt_deadline)
                },
            );
            let registration = self
                .v3_registration(
                    msg_id,
                    attempt_deadline,
                    Some(&request.authoritative_engine_id),
                )
                .for_operation(pdu.pdu_type())
                .with_response_deadline(registration_deadline)
                .with_correlation_window(Arc::clone(&window.transport_window));
            if tokio::time::Instant::now() >= attempt_deadline {
                break;
            }
            timeout_retries = attempt_retries;
            last_handoff = Some((pdu.request_id, msg_id));
            Span::current().record("snmp.attempt", attempt_retries);
            Span::current().record("snmp.protocol_correction", correction_used);
            Span::current().record("snmp.request_id", pdu.request_id);
            Span::current().record("snmp.message_id", msg_id);
            // Both correction branches close the original window. Keep its
            // evidence if the deadline prevents the corrected handoff.
            if starts_correction {
                rejections.clear();
            }
            let is_retry = retransmission_delay.is_some();
            if let Some(delay) = retransmission_delay.take() {
                tracing::debug!(target: "async_snmp::client", { timeout_retries, delay_ms = delay.as_millis() as u64 }, "retransmitting V3 request after timeout");
            }
            tracing::debug!(target: "async_snmp::client", { snmp.pdu_type = ?pdu.pdu_type(), snmp.varbind_count = pdu.varbinds.len(), snmp.msg_id = msg_id }, "sending V3 {} request", pdu.pdu_type());
            tracing::trace!(target: "async_snmp::client", { snmp.bytes = request.data.len() }, "sending V3 request");

            // Register, write and validate under one absolute exchange deadline;
            // reliable transports keep framing independent of this future.
            let exchange_result = {
                let request_exchange = self.inner.transport.request_with(
                    request.data.clone(),
                    registration,
                    |packet| {
                        self.validate_v3_candidate(
                            packet,
                            window,
                            &request,
                            security_level,
                            allow_unauthenticated_time_correction && !correction_used,
                            &mut rejections,
                        )
                    },
                );
                tokio::pin!(request_exchange);
                let exchange_result = super::attempts::observe_until(
                    self.inner.config.attempt_tracker.as_ref(),
                    is_retry,
                    attempt_deadline,
                    &mut request_exchange,
                )
                .await;
                match exchange_result {
                    Some(result) => result,
                    None => {
                        let Some(delay) = retry_delay else {
                            break;
                        };
                        tokio::select! {
                            biased;
                            result = &mut request_exchange => result,
                            retry = super::retry::wait_for_retry(delay, exchange_deadline) => {
                                if !retry {
                                    break;
                                }
                                retransmission_delay = Some(delay);
                                continue;
                            }
                        }
                    }
                }
            };
            match exchange_result {
                Ok(validated) => {
                    let response_usm = validated.usm;
                    let received_level = validated.received_level;
                    let scoped_pdu = validated.scoped_pdu;
                    let message_metadata = ResponseMetadata::from_received(
                        validated.info,
                        &scoped_pdu.pdu,
                        validated.decode_anomalies,
                    );

                    // Recheck the generation and time window at delivery.
                    // Refresh the target mapping only after correlation succeeds.
                    #[cfg(test)]
                    if validated.authenticated_generation.is_some() {
                        let hook = self
                            .inner
                            .authenticated_response_validated_hook
                            .read()
                            .expect("authenticated response hook lock poisoned")
                            .clone();
                        if let Some(hook) = hook {
                            hook();
                        }
                    }
                    if let Some(validated_generation) = validated.authenticated_generation {
                        let outcome = self
                            .process_authenticated_time(
                                &validated_generation,
                                &response_usm,
                                TimelinessStage::AcceptedResponse(validated.peer_capacity),
                            )
                            .map_err(|error| {
                                error.with_prior_response_metadata(&exchange_metadata)
                            })?;
                        match outcome {
                            EngineTimelinessOutcome::Timely => {}
                            EngineTimelinessOutcome::Stale => {
                                return Err(Error::Auth {
                                    target: self.peer_addr(),
                                }
                                .boxed()
                                .with_prior_response_metadata(&exchange_metadata));
                            }
                            EngineTimelinessOutcome::IdentityConflict => {
                                return Err(Error::MalformedResponse {
                                    target: self.peer_addr(),
                                }
                                .boxed()
                                .with_prior_response_metadata(&exchange_metadata));
                            }
                        }
                    }

                    if let Some(status) = validated.report {
                        exchange_metadata.append(message_metadata);

                        if matches!(status, ReportStatus::NotInTimeWindow { .. })
                            && received_level.requires_auth()
                            && !correction_used
                        {
                            // RFC 3414 Step 7(b) above has already established
                            // the authenticated tuple. One protocol correction
                            // is allowed independently of timeout retries and
                            // transport reliability. A corrected message is a
                            // new request and receives fresh message and PDU IDs.
                            correction_used = true;
                            pdu.set_request_id(self.next_request_id());
                            request_window = None;
                            tracing::debug!(target: "async_snmp::client", { snmp.report_status = %status }, "accepted SNMPv3 protocol correction Report");
                            continue;
                        }

                        if matches!(status, ReportStatus::NotInTimeWindow { .. })
                            && received_level == SecurityLevel::NoAuthNoPriv
                            && security_level.requires_auth()
                        {
                            // Compatibility for devices that violate RFC 3414
                            // Step 7(a) by returning this Report without HMAC.
                            // Identity, username, source policy, msgID, and exact
                            // Report shape and correction availability have all
                            // been checked. The untrusted tuple is consumed by
                            // one authenticated packet and is never installed
                            // into live or cache state.
                            correction_used = true;
                            packet_local_engine_time = Some(PacketLocalEngineTime {
                                engine_id: response_usm.engine_id.clone(),
                                boots: response_usm.engine_boots,
                                time: response_usm.engine_time,
                            });
                            pdu.set_request_id(self.next_request_id());
                            request_window = None;
                            tracing::debug!(target: "async_snmp::client", { snmp.report_status = %status }, "accepted packet-local SNMPv3 compatibility correction Report");
                            continue;
                        }

                        // Accepted Reports that cannot trigger correction
                        // become typed terminal protocol outcomes.
                        return Err(Error::Report {
                            target: self.peer_addr(),
                            status: Box::new(status),
                            metadata: Box::new(exchange_metadata),
                        }
                        .boxed());
                    }

                    // Authenticated delivery checked the generation and applied
                    // the capacity while publishing the clock. Keep unauthenticated
                    // evidence local to this client and its clones.
                    if !received_level.requires_auth() {
                        let mut engine = self
                            .inner
                            .engine
                            .write()
                            .map_err(|_| Error::Config("engine lock poisoned".into()).boxed())
                            .map_err(|error| {
                                error.with_prior_response_metadata(&exchange_metadata)
                            })?;
                        if let Some(ref engine) = *engine
                            && response_usm.engine_id != *engine.state.engine_id()
                        {
                            tracing::warn!(target: "async_snmp::client", {
                                peer = %self.peer_addr()
                            }, "engine ID mismatch in response");
                            return Err(Error::MalformedResponse {
                                target: self.peer_addr(),
                            }
                            .boxed()
                            .with_prior_response_metadata(&exchange_metadata));
                        }
                        if let Some(ref mut engine) = *engine
                            && Arc::ptr_eq(&engine.generation, &request.generation)
                            && let Some((capacity, _)) = validated.peer_capacity
                        {
                            engine.state.limit_capacity(capacity);
                        }
                    }

                    exchange_metadata.append(message_metadata);
                    Span::current().record("snmp.elapsed_ms", start.elapsed().as_millis() as u64);
                    return DecodedResponse {
                        pdu: scoped_pdu.pdu,
                        metadata: exchange_metadata,
                    }
                    .finish(self.peer_addr(), &pdu);
                }
                Err(e) if matches!(*e, Error::Timeout(_)) => {
                    let Some(delay) = retry_delay else {
                        break;
                    };
                    // Retain the PDU request-id across timeout retransmissions,
                    // matching deployed net-snmp and SNMP4J behavior. RFC 3414
                    // Section 11.1 literally requires distinct request-ids in all
                    // Request PDUs sent during a TimeWindow, so this is a deliberate
                    // interoperability deviation. A fresh msgID still distinguishes
                    // each transmission. Earlier msgIDs in this window remain eligible
                    // unless retired.
                    if !self
                        .wait_for_retry(delay, exchange_deadline)
                        .await
                        .map_err(|error| error.with_prior_response_metadata(&exchange_metadata))?
                    {
                        break;
                    }
                    retransmission_delay = Some(delay);
                }
                Err(e) => {
                    Span::current().record("snmp.elapsed_ms", start.elapsed().as_millis() as u64);
                    return Err(e.with_prior_response_metadata(&exchange_metadata));
                }
            }
        }

        // Accepted Reports take a protocol transition or return their typed
        // terminal outcome. Rejected Reports can appear in timeout evidence.
        let elapsed = start.elapsed();
        Span::current().record("snmp.elapsed_ms", elapsed.as_millis() as u64);
        let (request_id, message_id) = last_handoff.unzip();
        tracing::debug!(target: "async_snmp::client", { request_id, message_id, target = %self.peer_addr(), ?elapsed, retries = timeout_retries }, "request timed out");
        Err(rejections
            .timeout(self.peer_addr(), elapsed, timeout_retries)
            .with_prior_response_metadata(&exchange_metadata))
    }

    /// Ensure keys are derived against the local engine ID for V3 trap sending.
    pub(super) fn ensure_local_keys_derived(&self) -> Result<()> {
        // Fast path: already derived.
        {
            let keys =
                self.inner.local_derived_keys.read().map_err(|_| {
                    Error::Config("local_derived_keys lock poisoned".into()).boxed()
                })?;
            if keys.is_some() {
                return Ok(());
            }
        }

        let local_engine = self.local_engine_for_trap()?;

        let security = self
            .inner
            .config
            .usm_config()
            .ok_or_else(|| Error::Config("V3 security not configured".into()).boxed())?;

        let keys = security
            .derive_keys_inner(local_engine.engine_id())
            .map_err(|e| Error::Config(e.to_string().into()).boxed())?;

        let mut derived = self
            .inner
            .local_derived_keys
            .write()
            .map_err(|_| Error::Config("local_derived_keys lock poisoned".into()).boxed())?;
        *derived = Some(keys);

        Ok(())
    }

    fn local_engine_for_trap(&self) -> Result<&crate::LocalEngine> {
        self.inner
            .config
            .local_engine
            .as_ref()
            .filter(|engine| engine.authoritative_engine().is_some())
            .ok_or_else(|| {
                Error::Config(
                    "local authoritative engine state required for V3 trap sending".into(),
                )
                .boxed()
            })
    }

    /// Build and encode a V3 trap message using local engine ID.
    ///
    /// RFC 3414 Section 1.5.1 defines the trap sender as authoritative.
    /// The message uses the persisted local engine state and clears
    /// `reportableFlag` as specified by RFC 3412 Section 6.4.
    pub(super) fn build_v3_trap_message(&self, pdu: &Pdu, msg_id: i32) -> Result<Vec<u8>> {
        let security = self
            .inner
            .config
            .usm_config()
            .ok_or_else(|| Error::Config("V3 security not configured".into()).boxed())?;

        let local_engine = self.local_engine_for_trap()?;

        let derived = self
            .inner
            .local_derived_keys
            .read()
            .map_err(|_| Error::Config("local_derived_keys lock poisoned".into()).boxed())?;

        let (engine_boots, engine_time) = local_engine.current_boots_time()?;
        let des_salt_state = security
            .priv_protocol()
            .filter(|protocol| protocol.is_des_family())
            .and_then(|_| local_engine.des_salt_state());

        crate::v3::encode::encode_v3_message_scoped(
            pdu.into(),
            msg_id,
            &crate::RemoteEngineIdPolicy::Standard.admit(local_engine.inner.engine_id.clone())?,
            engine_boots,
            engine_time,
            security,
            &ScopedContext::local(
                local_engine,
                self.inner.config.notification_context_name.clone(),
            ),
            derived.as_ref(),
            self.inner.salt_counter.as_deref(),
            des_salt_state.as_ref(),
            Some(engine_boots),
            false, // reportable=false for traps
            self.inner.transport.receive_limits().advertised(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UsmConfig;
    use crate::client::ClientConfig;
    use crate::message::V3MessageData;
    use crate::oid;
    use crate::transport::RequestTransport;
    use crate::value::Value;
    use crate::varbind::VarBind;
    use bytes::Bytes;
    use std::future::ready;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::time::Duration;

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn prepared_client_reuses_crypto_and_rechecks_current_keys() {
        use crate::v3::prepared::{
            PreparedCrypto, PreparedV3,
            test_counts::{Counts, measure},
        };
        let engine_id = Bytes::from_static(b"prepared-client-engine");
        let security = UsmConfig::new("user")
            .auth_priv(
                crate::AuthProtocol::Sha256,
                b"client-authentication",
                crate::PrivProtocol::Aes128,
                b"client-privacy",
            )
            .unwrap();
        let keys = security.derive_keys(&engine_id).unwrap();
        for (decode_config, changed_keys, response_request_id) in [
            (crate::DecodeConfig::DEFAULT, false, 42),
            (crate::DecodeConfig::STRICT, false, 42),
            (crate::DecodeConfig::DEFAULT, false, 43),
            (crate::DecodeConfig::DEFAULT, true, 42),
        ] {
            let client = Client::new(
                TestTransport::new(),
                ClientConfig {
                    auth: crate::Auth::Usm(security.clone()),
                    decode_config,
                    ..ClientConfig::default()
                },
            )
            .unwrap();
            *client.inner.engine.write().unwrap() = Some(ClientEngine::new(
                EngineState::new(engine_id.clone(), 7, 1000),
                security.derive_keys(&engine_id).unwrap(),
            ));
            let request = client
                .build_v3_message(&Pdu::get_request(42, &[]), 9, None, RequestScope::Command)
                .unwrap();
            let wire: Bytes = crate::v3::encode::encode_v3_message(
                &Pdu::response(response_request_id, 0, 0, vec![]),
                9,
                &engine_id,
                7,
                1000,
                &security,
                Some(&keys),
                Some(&crate::v3::SaltCounter::new().unwrap()),
                None,
                None,
                false,
                crate::MessageSize::new(8192).unwrap(),
            )
            .unwrap()
            .into();
            if changed_keys {
                let changed = UsmConfig::new("user")
                    .auth_priv(
                        crate::AuthProtocol::Sha256,
                        b"different-authentication",
                        crate::PrivProtocol::Aes128,
                        b"client-privacy",
                    )
                    .unwrap();
                client
                    .inner
                    .engine
                    .write()
                    .unwrap()
                    .as_mut()
                    .unwrap()
                    .derived_keys = changed.derive_keys(&engine_id).unwrap();
            }
            let info = crate::ReceivedMessageInfo::udp(
                crate::EndpointId::new(),
                client.inner.transport.local_addr(),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 1161)),
                None,
                tokio::time::Instant::now(),
                wire.len(),
            );
            let mut rejections = Rejections::default();
            let (candidate, counts) = measure(|| {
                let raw = RawV3Message::decode_bounded_with_target(
                    wire.clone(),
                    8192,
                    info.peer_addr(),
                    crate::DecodeConfig::DEFAULT,
                    &mut None,
                )
                .unwrap();
                let usm = UsmSecurityParams::decode_with_context(
                    raw.value.security_params.clone(),
                    raw.value.security_params_offset,
                    info.peer_addr(),
                    crate::DecodeConfig::DEFAULT,
                )
                .unwrap();
                let (offset, length) = UsmSecurityParams::find_auth_params_offset(&wire).unwrap();
                assert!(
                    verify_message(keys.auth_key.as_ref().unwrap(), &wire, offset, length).unwrap()
                );
                let RawMsgData::Encrypted(ciphertext) = &raw.value.msg_data else {
                    unreachable!()
                };
                let plaintext = keys
                    .priv_key
                    .as_ref()
                    .unwrap()
                    .decrypt(
                        ciphertext,
                        usm.value.engine_boots,
                        usm.value.engine_time,
                        &usm.value.priv_params,
                    )
                    .unwrap();
                let mut prepared =
                    PreparedV3::new(wire.clone(), crate::DecodeConfig::DEFAULT, raw, usm);
                prepared.crypto = Some(PreparedCrypto {
                    identity: security.credential_identity(),
                    engine_id: engine_id.clone(),
                    keys: security.derive_keys(&engine_id).unwrap(),
                    plaintext: Some(plaintext),
                    prefix: None,
                });
                let mut packet = crate::ReceivedPacket::new(wire.clone(), info);
                packet.prepared = Some(Box::new(prepared));
                let mut window = None;
                let window = V3RequestWindow::select(
                    &mut window,
                    &engine_id,
                    &request.generation,
                    9,
                    request.cache_generation,
                    None,
                );
                window.transport_window.record_scripted(9);
                client
                    .validate_v3_candidate(
                        packet,
                        window,
                        &request,
                        SecurityLevel::AuthPriv,
                        false,
                        &mut rejections,
                    )
                    .unwrap()
            });
            let expected_rejection = if changed_keys {
                Some(RejectionReason::HmacMismatch)
            } else if response_request_id != 42 {
                Some(RejectionReason::UnexpectedRequestId)
            } else {
                None
            };
            assert_eq!(
                matches!(candidate, Candidate::Accept(_)),
                expected_rejection.is_none()
            );
            let error = rejections.timeout(client.peer_addr(), Duration::ZERO, 0);
            let Error::Timeout(timeout) = *error else {
                unreachable!("constructed timeout");
            };
            let rejection = timeout.rejections().map(|summary| summary.representative());
            assert_eq!(
                rejection.map(crate::Rejection::reason),
                expected_rejection.as_ref()
            );
            if let Some(rejection) = rejection {
                assert_eq!(rejection.hmac_verified(), !changed_keys);
                assert_eq!(rejection.peer(), info.peer_addr());
                assert_ne!(rejection.peer(), timeout.target());
            }
            assert_eq!(
                counts,
                Counts {
                    raw: if decode_config == crate::DecodeConfig::STRICT {
                        2
                    } else {
                        1
                    },
                    usm: if decode_config == crate::DecodeConfig::STRICT {
                        2
                    } else {
                        1
                    },
                    auth: if changed_keys { 2 } else { 1 },
                    decrypt: 1
                }
            );
        }
    }

    #[derive(Clone)]
    struct TestTransport {
        peer: SocketAddr,
        sends: Arc<AtomicUsize>,
    }

    impl TestTransport {
        fn new() -> Self {
            Self {
                peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
                sends: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn sends(&self) -> usize {
            self.sends.load(Ordering::Relaxed)
        }
    }

    impl RequestTransport for TestTransport {
        fn send(
            &self,
            _data: bytes::Bytes,
        ) -> impl std::future::Future<Output = Result<()>> + Send {
            self.sends.fetch_add(1, Ordering::Relaxed);
            ready(Ok(()))
        }

        fn request_with<T, F>(
            &self,
            _data: bytes::Bytes,
            _registration: RequestRegistration,
            _validate: F,
        ) -> impl std::future::Future<Output = Result<T>> + Send
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
        {
            self.sends.fetch_add(1, Ordering::Relaxed);
            ready(Err(Error::Config(
                "test transport does not receive data".into(),
            )
            .boxed()))
        }

        fn peer_addr(&self) -> SocketAddr {
            self.peer
        }

        fn local_addr(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }

        fn is_reliable(&self) -> bool {
            false
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::UDP_RECEIVE_LIMITS
        }

        fn send_capacity(&self) -> usize {
            usize::MAX
        }
    }

    #[tokio::test]
    async fn only_shared_udp_registrations_retain_classification_credentials() {
        use crate::transport::dispatch::{DispatchRoles, ListenerDispatch};

        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 161));
        let engine = Bytes::from_static(b"remote-engine");
        for shared in [false, true] {
            let (endpoint, _runner) = crate::UdpEndpoint::builder()
                .bind("127.0.0.1:0")
                .prepare()
                .await
                .unwrap()
                .into_parts();
            if shared {
                let roles = DispatchRoles::new(None, None, Default::default(), true, 1);
                endpoint.configure_dispatch(Arc::new(ListenerDispatch::mixed(roles)));
            }
            let peer = crate::BuiltinTransport::from(endpoint.handle(target).unwrap());
            let client = crate::ClientBuilder::new(UsmConfig::new("user"))
                .with_peer(peer)
                .unwrap();
            for authority in [None, Some(&engine)] {
                let registration =
                    client.v3_registration(1, tokio::time::Instant::now(), authority);
                if shared {
                    let security = registration.classification_security.unwrap();
                    assert_eq!(security.usm.username().as_ref(), b"user");
                    assert_eq!(security.engine_id.as_ref(), authority);
                } else {
                    assert!(registration.classification_security.is_none());
                }
            }
        }
    }

    #[tokio::test]
    async fn v3_client_rejects_malformed_requests_before_discovery() {
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            ..ClientConfig::default()
        };
        let client = Client::new(TestTransport::new(), config).expect("valid client config");
        let name = oid!(1, 3, 6, 1);
        let malformed = [
            Pdu {
                request_id: 7,
                body: crate::pdu::PduBody::GetBulk {
                    non_repeaters: crate::pdu::MAX_GET_BULK_VALUE + 1,
                    max_repetitions: 10,
                },
                varbinds: vec![VarBind::null(name.clone())],
            },
            Pdu::standard(
                crate::pdu::StandardPduType::GetRequest,
                7,
                1,
                0,
                vec![VarBind::null(name.clone())],
            ),
            Pdu::standard(
                crate::pdu::StandardPduType::GetRequest,
                7,
                0,
                0,
                vec![VarBind::new(name.clone(), Value::NoSuchObject)],
            ),
            Pdu::set_request(
                7,
                vec![VarBind::new(
                    name,
                    Value::Unknown {
                        tag: 0x48,
                        data: Bytes::from_static(b"raw"),
                    },
                )],
            ),
        ];

        for pdu in malformed {
            let original = pdu.clone();
            let error = client.send_request(pdu.clone()).await.unwrap_err();
            assert!(matches!(&*error, Error::InvalidMessage(_)));
            assert_eq!(pdu, original);
        }
    }

    #[tokio::test]
    async fn direct_config_requires_authoritative_state_before_sending_v3_trap() {
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("trapuser")),
            ..ClientConfig::default()
        };
        let client = Client::new(TestTransport::new(), config).expect("valid client config");

        let err = client
            .send_trap(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), 0, vec![])
            .await
            .unwrap_err();
        assert!(matches!(*err, Error::Config(_)));
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn authoritative_rollover_rejects_stale_des_state_for_requests_and_traps() {
        let security = UsmConfig::new("user")
            .auth_priv(
                crate::v3::AuthProtocol::Sha1,
                b"auth-password",
                crate::v3::PrivProtocol::Des,
                b"priv-password",
            )
            .unwrap();
        let des_state =
            crate::v3::DesSaltState::install(|_| Ok::<(), std::convert::Infallible>(())).unwrap();
        let authoritative = crate::v3::AuthoritativeEngine::for_test(&b"local-engine"[..], 1);
        let local_engine = crate::LocalEngine::new(authoritative.clone()).unwrap();
        local_engine
            .set_des_salt_state(Some(des_state.clone()))
            .unwrap();
        let config = ClientConfig {
            auth: crate::Auth::Usm(security.clone()),
            local_engine: Some(local_engine),
            ..ClientConfig::default()
        };
        let client = Client::new(TestTransport::new(), config).unwrap();
        authoritative.set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);
        let remote = EngineState::new(Bytes::from_static(b"remote-engine"), 77, 123);
        let remote_keys = security.derive_keys(remote.engine_id()).unwrap();
        *client.inner.engine.write().unwrap() = Some(ClientEngine::new(remote, remote_keys));
        let pdu = Pdu::get_request(7, &[oid!(1, 3, 6, 1)]);

        let request_error = client
            .build_v3_message(&pdu, 11, None, RequestScope::Command)
            .err()
            .expect("stale DES state must reject request encoding");
        assert!(matches!(
            *request_error,
            Error::Privacy(crate::v3::PrivacyError::DesEngineBootsMismatch {
                state_engine_boots: 1,
                generating_engine_boots: 2,
            })
        ));

        client.ensure_local_keys_derived().unwrap();
        let trap_error = client.build_v3_trap_message(&pdu, 12).unwrap_err();
        assert!(matches!(
            *trap_error,
            Error::Privacy(crate::v3::PrivacyError::DesEngineBootsMismatch {
                state_engine_boots: 1,
                generating_engine_boots: 2,
            })
        ));
        assert_eq!(des_state.reserve().unwrap().salt(), 1);
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn independently_built_clients_share_the_local_engine_aes_allocator() {
        let local = crate::LocalEngine::new(crate::AuthoritativeEngine::for_test(
            b"shared-client-aes".as_slice(),
            1,
        ))
        .unwrap();
        let security = UsmConfig::new("user")
            .auth_priv(
                crate::AuthProtocol::Sha256,
                b"authentication",
                crate::PrivProtocol::Aes128,
                b"privacy-password",
            )
            .unwrap();
        let build = || {
            let client = crate::ClientBuilder::new(security.clone())
                .local_engine(local.clone())
                .with_peer(TestTransport::new())
                .unwrap();
            let remote = EngineState::new(Bytes::from_static(b"remote-aes"), 77, 123);
            let keys = security.derive_keys(remote.engine_id()).unwrap();
            *client.inner.engine.write().unwrap() = Some(ClientEngine::new(remote, keys));
            client
        };
        let first = build();
        let second = build();
        let allocator = local.salt_counter().unwrap();
        for client in [&first, &second] {
            assert!(Arc::ptr_eq(
                client.inner.salt_counter.as_ref().unwrap(),
                &allocator,
            ));
            assert!(Arc::ptr_eq(
                &client.local_engine().unwrap().inner,
                &local.inner,
            ));
        }
        let request = Pdu::get_request(7, &[]);
        let mut salts = Vec::new();
        for client in [&first, &second, &first] {
            let encoded = client
                .build_v3_message(&request, 9, None, RequestScope::Command)
                .unwrap();
            let raw = RawV3Message::decode(encoded.data, crate::DecodeConfig::DEFAULT)
                .unwrap()
                .value;
            let usm = UsmSecurityParams::decode(raw.security_params, crate::DecodeConfig::DEFAULT)
                .unwrap()
                .value;
            salts.push(usm.priv_params);
        }
        assert!(salts.windows(2).all(|pair| pair[0] != pair[1]));
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn existing_client_snapshots_current_local_des_state_for_requests_and_traps() {
        use std::convert::Infallible;

        let authoritative =
            crate::AuthoritativeEngine::for_test(b"shared-client-des".as_slice(), 1);
        let local = crate::LocalEngine::new(authoritative.clone()).unwrap();
        let first_state = crate::DesSaltState::install(|_| Ok::<_, Infallible>(())).unwrap();
        local.set_des_salt_state(Some(first_state.clone())).unwrap();
        let security = UsmConfig::new("user")
            .auth_priv(
                crate::AuthProtocol::Sha1,
                b"authentication",
                crate::PrivProtocol::Des,
                b"privacy-password",
            )
            .unwrap();
        let client = crate::ClientBuilder::new(security.clone())
            .local_engine(local.clone())
            .with_peer(TestTransport::new())
            .unwrap();
        let remote = EngineState::new(Bytes::from_static(b"remote-des"), 77, 123);
        let remote_keys = security.derive_keys(remote.engine_id()).unwrap();
        *client.inner.engine.write().unwrap() = Some(ClientEngine::new(remote, remote_keys));
        client.ensure_local_keys_derived().unwrap();
        let request = Pdu::get_request(7, &[]);
        let notification = crate::NotificationPdu::trap_v2(
            crate::Version::V3,
            7,
            0,
            &oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1),
            vec![],
        )
        .unwrap();
        let decode = |wire| {
            let raw = RawV3Message::decode(wire, crate::DecodeConfig::DEFAULT)
                .unwrap()
                .value;
            UsmSecurityParams::decode(raw.security_params, crate::DecodeConfig::DEFAULT)
                .unwrap()
                .value
        };
        let encoded = client
            .build_v3_message(&request, 9, None, RequestScope::Command)
            .unwrap();
        let first = decode(encoded.data);
        assert_eq!(first.engine_boots, 77);
        assert_eq!(&first.priv_params[..4], &1u32.to_be_bytes());
        client
            .build_v3_trap_message(notification.as_raw(), 10)
            .unwrap();

        local.set_des_salt_state(None).unwrap();
        assert!(
            client
                .build_v3_message(&request, 11, None, RequestScope::Command)
                .is_err()
        );
        assert!(
            client
                .build_v3_trap_message(notification.as_raw(), 12)
                .is_err()
        );
        local.set_des_salt_state(Some(first_state.clone())).unwrap();
        client
            .build_v3_message(&request, 13, None, RequestScope::Command)
            .unwrap();

        authoritative.set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);
        assert!(matches!(
            *client
                .build_v3_message(&request, 14, None, RequestScope::Command)
                .err()
                .unwrap(),
            Error::Privacy(crate::v3::PrivacyError::DesEngineBootsMismatch {
                state_engine_boots: 1,
                generating_engine_boots: 2,
            })
        ));
        let replacement =
            crate::DesSaltState::restart(
                first_state.persisted_state(),
                |_| Ok::<_, Infallible>(()),
            )
            .unwrap();
        local.set_des_salt_state(Some(replacement)).unwrap();
        let encoded = client
            .build_v3_message(&request, 15, None, RequestScope::Command)
            .unwrap();
        let request_usm = decode(encoded.data);
        assert_eq!(request_usm.engine_boots, 77);
        assert_eq!(&request_usm.priv_params[..4], &2u32.to_be_bytes());
        let trap = client
            .build_v3_trap_message(notification.as_raw(), 16)
            .unwrap();
        let trap_usm = decode(Bytes::from(trap));
        assert_eq!(trap_usm.engine_boots, 2);
        assert_eq!(&trap_usm.priv_params[..4], &2u32.to_be_bytes());
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn stale_shared_des_state_is_rejected_at_client_construction() {
        use std::convert::Infallible;

        let authoritative = crate::AuthoritativeEngine::for_test(b"stale-client-des".as_slice(), 1);
        let local = crate::LocalEngine::new(authoritative.clone()).unwrap();
        let state = crate::DesSaltState::install(|_| Ok::<_, Infallible>(())).unwrap();
        local.set_des_salt_state(Some(state.clone())).unwrap();
        authoritative.set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);
        let security = UsmConfig::new("user")
            .auth_priv(
                crate::AuthProtocol::Sha1,
                b"authentication",
                crate::PrivProtocol::Des,
                b"privacy-password",
            )
            .unwrap();
        let error = crate::ClientBuilder::new(security)
            .local_engine(local.clone())
            .with_peer(TestTransport::new())
            .err()
            .expect("stale local DES epoch must fail client construction");
        assert!(matches!(
            *error,
            Error::Privacy(crate::v3::PrivacyError::DesEngineBootsMismatch {
                state_engine_boots: 1,
                generating_engine_boots: 2,
            })
        ));
        assert_eq!(local.health(), crate::LocalEngineHealth::Healthy);
        assert_eq!(state.reserve().unwrap().salt(), 1);
    }

    #[test]
    fn test_rejected_message_does_not_reinsert_missing_cache_entry() {
        let cache = EngineCache::new();
        let target = (
            TransportKind::Udp,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
        );
        let engine_id = Bytes::from_static(b"engine");
        let mut state = EngineState::new(engine_id.clone(), 5, 1000);

        let timely = check_and_update_engine_timeliness(
            &mut state,
            Some(&cache),
            target,
            &engine_id,
            4,
            5000,
            TimelinessStage::Usm,
        );

        assert_eq!(timely, EngineTimelinessOutcome::Stale);
        assert!(cache.get(target).is_none());
        assert!(cache.is_empty());
    }

    #[test]
    fn test_deferred_time_revalidation_rejects_concurrently_stale_response() {
        let cache = EngineCache::new();
        let target = (
            TransportKind::Udp,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
        );
        let engine_id = Bytes::from_static(b"engine");
        let mut state = cache.insert_state(target, EngineState::new(engine_id.clone(), 1, 1000));
        let generation = state.cache_generation;

        assert_eq!(
            check_and_update_engine_timeliness(
                &mut state,
                Some(&cache),
                target,
                &engine_id,
                1,
                1100,
                TimelinessStage::Usm,
            ),
            EngineTimelinessOutcome::Timely
        );

        assert!(matches!(
            check_and_update_engine_timeliness(
                &mut state,
                Some(&cache),
                target,
                &engine_id,
                1,
                1400,
                TimelinessStage::Usm,
            ),
            EngineTimelinessOutcome::Timely
        ));
        assert!(matches!(
            check_and_update_engine_timeliness(
                &mut state,
                Some(&cache),
                target,
                &engine_id,
                1,
                1100,
                TimelinessStage::AcceptedResponse(Some((
                    MessageSize::new(484).unwrap(),
                    generation,
                ))),
            ),
            EngineTimelinessOutcome::Stale
        ));
        assert_eq!(state.msg_max_size(), crate::UDP_RECEIVE_LIMITS.advertised());
        assert_eq!(
            cache.get(target).unwrap().msg_max_size(),
            state.msg_max_size()
        );
    }

    #[tokio::test]
    async fn installing_cached_discovery_preserves_age_for_leaders_and_waiters() {
        for locked_recheck in [false, true] {
            let cache = Arc::new(EngineCache::new().with_ttl(Duration::from_secs(60)));
            let transport = TestTransport::new();
            let config = ClientConfig {
                auth: crate::Auth::usm("user"),
                ..ClientConfig::default()
            };
            let first = Client::with_engine_cache(transport.clone(), config.clone(), cache.clone())
                .unwrap();
            let second =
                Client::with_engine_cache(transport.clone(), config, cache.clone()).unwrap();
            let target = first.cache_target();
            let mut leader = std::pin::pin!(first.ensure_engine_discovered());
            let mut waiter = std::pin::pin!(second.ensure_engine_discovered());
            let guard = first.inner.discovery_lock.lock().await;
            if locked_recheck {
                // Populate the cache after both participants miss the fast path.
                assert!(futures::poll!(&mut leader).is_pending());
                assert!(futures::poll!(&mut waiter).is_pending());
                assert_eq!(cache.discovery_coordinator.flight_count(), 1);
            }
            let now = std::time::Instant::now();
            cache.insert_state_at(
                target,
                EngineState::new(Bytes::from_static(b"engine"), 1, 1000),
                now - Duration::from_secs(30),
            );
            drop(guard);
            leader.await.unwrap();
            waiter.await.unwrap();
            assert_eq!(transport.sends(), 0);
            assert!(cache.get(target).is_some());
            assert!(
                cache
                    .get_at(&target, now + Duration::from_secs(40))
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn shared_clients_attempt_discovery_after_cache_recovery() {
        let cache = Arc::new(EngineCache::new());
        let target = (
            TransportKind::Udp,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
        );
        cache.insert_state(
            target,
            EngineState::new(Bytes::from_static(b"engine"), 1, 1000),
        );
        cache.poison_for_test();

        let transport = TestTransport::new();
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            ..ClientConfig::default()
        };
        let first = Client::with_engine_cache(transport.clone(), config.clone(), cache.clone())
            .expect("valid client config");
        let second = Client::with_engine_cache(transport.clone(), config, cache.clone())
            .expect("valid client config");
        let oid = oid!(1, 3, 6, 1);

        assert!(first.get(&oid).await.is_err());
        assert!(second.get(&oid).await.is_err());
        assert_eq!(transport.sends(), 2);
        assert_eq!(cache.recovery_count(), 1);
        assert!(cache.get(target).is_none());
    }

    #[test]
    fn test_build_v3_message_uses_configured_context_name() {
        let transport = TestTransport::new();
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            command_context: crate::CommandContext::authoritative("ctx"),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).expect("valid client config");

        {
            let security = client.inner.config.usm_config().unwrap();
            let state = EngineState::new(Bytes::from_static(b"engine"), 1, 42);
            let derived_keys = security.derive_keys_inner(state.engine_id()).unwrap();
            *client.inner.engine.write().expect("engine lock poisoned") =
                Some(ClientEngine::new(state, derived_keys));
        }

        let pdu = Pdu::get_request(123, &[oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)]);

        let encoded = client
            .build_v3_message(&pdu, 456, None, RequestScope::Command)
            .expect("v3 message should encode");
        let decoded = V3Message::decode(encoded.data, crate::DecodeConfig::default())
            .expect("v3 message should decode")
            .value;
        let scoped = match decoded.data {
            V3MessageData::Plaintext(scoped) => scoped,
            V3MessageData::Encrypted(_) => panic!("expected plaintext scoped PDU"),
        };

        assert_eq!(scoped.context_name.as_ref(), b"ctx");
    }

    #[test]
    fn inform_response_identity_keeps_the_receiver_authority_separate_from_scope() {
        let security = UsmConfig::new("user");
        let client = Client::new(
            TestTransport::new(),
            ClientConfig {
                auth: crate::Auth::Usm(security.clone()),
                ..ClientConfig::default()
            },
        )
        .unwrap();
        let scope = crate::ScopedContext::new("originator-engine", "context").unwrap();
        let inform = crate::NotificationPdu::inform(
            crate::Version::V3,
            123,
            42,
            &crate::notification::oids::cold_start(),
            vec![],
        )
        .unwrap()
        .into_raw();

        let encode = |authority: &'static [u8], msg_id| {
            let state = EngineState::new(Bytes::from_static(authority), 1, 42);
            let keys = security.derive_keys_inner(state.engine_id()).unwrap();
            *client.inner.engine.write().unwrap() = Some(ClientEngine::new(state, keys));
            client
                .build_v3_message(&inform, msg_id, None, RequestScope::Inform(&scope))
                .unwrap()
        };
        let first = encode(b"receiver-engine-a", 10);
        let second = encode(b"receiver-engine-b", 20);
        let second_wire = V3Message::decode(second.data.clone(), crate::DecodeConfig::DEFAULT)
            .unwrap()
            .value;
        let usm =
            UsmSecurityParams::decode(second_wire.security_params, crate::DecodeConfig::DEFAULT)
                .unwrap()
                .value;
        let V3MessageData::Plaintext(scoped) = second_wire.data else {
            panic!("expected plaintext Inform");
        };

        assert_eq!((usm.engine_boots(), usm.engine_time()), (0, 0));
        assert_eq!(first.scope.engine_id(), &scoped.context_engine_id);
        assert_eq!(first.scope.context_name(), &scoped.context_name);
        assert!(second.response_identity_mismatch(&usm, &scoped).is_none());
        assert_eq!(
            first.response_identity_mismatch(&usm, &scoped),
            Some(RejectionReason::AuthoritativeEngineMismatch)
        );
    }

    #[test]
    fn request_window_retains_aliases_only_for_the_same_authority() {
        let first_engine = Bytes::from_static(b"receiver-engine-a");
        let second_engine = Bytes::from_static(b"receiver-engine-b");
        let mut window = None;

        let generation = Arc::new(());
        let initial = V3RequestWindow::select(&mut window, &first_engine, &generation, 10, 1, None);
        initial.transport_window.record_scripted(10);
        let initial_transport = Arc::clone(&initial.transport_window);

        let same_authority =
            V3RequestWindow::select(&mut window, &first_engine, &generation, 11, 2, None);
        assert!(same_authority.transport_window.contains(10));
        assert!(Arc::ptr_eq(
            &same_authority.transport_window,
            &initial_transport
        ));

        assert_eq!(same_authority.attempts.as_slice(), &[(10, 1), (11, 2)]);
        let rediscovered =
            V3RequestWindow::select(&mut window, &first_engine, &Arc::new(()), 12, 3, None);
        assert!(rediscovered.transport_window.contains(10));
        assert_eq!(rediscovered.attempts.as_slice(), &[(12, 3)]);

        let new_authority =
            V3RequestWindow::select(&mut window, &second_engine, &Arc::new(()), 13, 4, None);
        assert!(!new_authority.transport_window.contains(10));
        assert!(!Arc::ptr_eq(
            &new_authority.transport_window,
            &initial_transport
        ));
    }

    #[test]
    fn test_packet_local_time_rejects_changed_engine_generation() {
        let transport = TestTransport::new();
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).expect("valid client config");

        {
            let security = client.inner.config.usm_config().unwrap();
            let state = EngineState::new(Bytes::from_static(b"engine-a"), 1, 42);
            let derived_keys = security.derive_keys_inner(state.engine_id()).unwrap();
            *client.inner.engine.write().expect("engine lock poisoned") =
                Some(ClientEngine::new(state, derived_keys));
        }

        let pdu = Pdu::get_request(123, &[oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)]);
        let packet_time = PacketLocalEngineTime {
            engine_id: Bytes::from_static(b"engine-b"),
            boots: 9,
            time: 99,
        };
        let err = client
            .build_v3_message(&pdu, 456, Some(&packet_time), RequestScope::Command)
            .err()
            .expect("changed engine generation must fail");

        assert!(matches!(
            err.exchange_source(),
            Error::MalformedResponse { .. }
        ));
    }

    /// RequestTransport that times out on the first recv call, then returns a valid
    /// discovery response on subsequent calls.
    #[derive(Clone)]
    struct RetryTestTransport {
        peer: SocketAddr,
        recv_count: Arc<AtomicU32>,
        engine_id: Bytes,
    }

    impl RetryTestTransport {
        fn new(engine_id: Bytes) -> Self {
            Self {
                peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
                recv_count: Arc::new(AtomicU32::new(0)),
                engine_id,
            }
        }
    }

    impl RetryTestTransport {
        fn recv(
            &self,
            registration: RequestRegistration,
        ) -> impl std::future::Future<Output = Result<(Bytes, SocketAddr)>> + Send {
            let request_id = registration.request_id();
            let count = self.recv_count.fetch_add(1, Ordering::Relaxed);
            let peer = self.peer;
            let engine_id = self.engine_id.clone();
            async move {
                if count == 0 {
                    // First call: simulate a timeout
                    Err(
                        Error::Timeout(crate::Timeout::new(peer, Duration::from_secs(5), 0))
                            .boxed(),
                    )
                } else {
                    Ok((build_discovery_response(&engine_id, request_id), peer))
                }
            }
        }
    }

    impl RequestTransport for RetryTestTransport {
        fn send(
            &self,
            _data: bytes::Bytes,
        ) -> impl std::future::Future<Output = Result<()>> + Send {
            ready(Ok(()))
        }

        fn request_with<T, F>(
            &self,
            data: bytes::Bytes,
            registration: RequestRegistration,
            validate: F,
        ) -> impl std::future::Future<Output = Result<T>> + Send
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
        {
            crate::transport::request_with_scripted(
                self,
                data,
                registration,
                move |registration| {
                    futures_util::stream::once(async move { self.recv(registration).await })
                },
                validate,
            )
        }

        fn peer_addr(&self) -> SocketAddr {
            self.peer
        }

        fn local_addr(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }

        fn is_reliable(&self) -> bool {
            false
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::UDP_RECEIVE_LIMITS
        }

        fn send_capacity(&self) -> usize {
            usize::MAX
        }
    }

    #[derive(Clone)]
    struct DiscoveryLimitTransport {
        peer: SocketAddr,
        engine_id: Bytes,
        remote_limit: crate::MessageSize,
        send_capacity: usize,
        sends: Arc<AtomicUsize>,
    }

    impl DiscoveryLimitTransport {
        fn recv(
            &self,
            registration: RequestRegistration,
        ) -> impl std::future::Future<Output = Result<(Bytes, SocketAddr)>> + Send {
            ready(Ok((
                build_discovery_response_with_size(
                    &self.engine_id,
                    registration.request_id(),
                    self.remote_limit,
                ),
                self.peer,
            )))
        }
    }

    impl RequestTransport for DiscoveryLimitTransport {
        async fn send(&self, data: Bytes) -> Result<()> {
            crate::message_size::enforce_outbound_size(data.len(), self.send_capacity())?;
            self.sends.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn request_with<T, F>(
            &self,
            data: bytes::Bytes,
            registration: RequestRegistration,
            validate: F,
        ) -> impl std::future::Future<Output = Result<T>> + Send
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
        {
            crate::transport::request_with_scripted(
                self,
                data,
                registration,
                move |registration| {
                    futures_util::stream::once(async move { self.recv(registration).await })
                },
                validate,
            )
        }

        fn peer_addr(&self) -> SocketAddr {
            self.peer
        }

        fn local_addr(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }

        fn is_reliable(&self) -> bool {
            true
        }

        fn send_capacity(&self) -> usize {
            self.send_capacity
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::UDP_RECEIVE_LIMITS
        }
    }

    /// Build a minimal valid discovery response with the given engine ID.
    fn build_discovery_response(engine_id: &[u8], msg_id: i32) -> Bytes {
        build_discovery_response_with_size(
            engine_id,
            msg_id,
            crate::MessageSize::new(65507).unwrap(),
        )
    }

    fn build_discovery_response_with_size(
        engine_id: &[u8],
        msg_id: i32,
        msg_max_size: crate::MessageSize,
    ) -> Bytes {
        use crate::message::{MsgFlags, MsgGlobalData, ScopedPdu, V3Message};
        use crate::pdu::Pdu;
        use crate::v3::OutboundUsm;
        use crate::value::Value;
        use crate::varbind::VarBind;

        let report_pdu = Pdu::standard(
            crate::pdu::StandardPduType::Report,
            1,
            0,
            0,
            vec![VarBind::new(
                crate::oid!(1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0),
                Value::Counter32(0),
            )],
        );

        let global = MsgGlobalData::new(
            msg_id,
            msg_max_size,
            MsgFlags::new(crate::message::SecurityLevel::NoAuthNoPriv, false),
        )
        .unwrap();
        let authority = crate::RemoteEngineIdPolicy::AllowShort
            .admit_slice(engine_id)
            .unwrap();
        let usm = OutboundUsm::new(&authority, 1, 100, Bytes::new(), Bytes::new(), Bytes::new());
        let scoped = ScopedPdu::new(authority.as_bytes().clone(), Bytes::new(), report_pdu);
        V3Message::encode_with_usm(
            global,
            usm,
            crate::message::EncodedScopedPdu::plaintext(&scoped).unwrap(),
        )
        .unwrap()
        .into()
    }

    #[derive(Clone)]
    struct GatedDiscoveryTransport {
        engine_id: &'static [u8],
        peer: SocketAddr,
        calls: Arc<AtomicUsize>,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Semaphore>,
    }

    impl RequestTransport for GatedDiscoveryTransport {
        async fn send(&self, _data: bytes::Bytes) -> Result<()> {
            Ok(())
        }

        async fn request_with<T, F>(
            &self,
            _data: bytes::Bytes,
            registration: RequestRegistration,
            mut validate: F,
        ) -> Result<T>
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
        {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.entered.notify_waiters();
            self.release
                .acquire()
                .await
                .expect("test release remains open")
                .forget();
            registration.register_scripted();
            let mut response =
                build_discovery_response(self.engine_id, registration.request_id()).to_vec();
            response.push(0xff);
            let response = Bytes::from(response);
            let info = crate::ReceivedMessageInfo::udp(
                crate::EndpointId::new(),
                self.local_addr(),
                self.peer,
                None,
                tokio::time::Instant::now(),
                response.len(),
            );
            match validate(crate::ReceivedPacket::new(response, info))? {
                Candidate::Accept(response) => Ok(response),
                Candidate::Reject => Err(Error::MalformedResponse { target: self.peer }.boxed()),
            }
        }

        fn peer_addr(&self) -> SocketAddr {
            self.peer
        }

        fn local_addr(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }

        fn is_reliable(&self) -> bool {
            true
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::UDP_RECEIVE_LIMITS
        }

        fn send_capacity(&self) -> usize {
            usize::MAX
        }
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[tokio::test]
    async fn discovery_isolates_incompatible_localized_engine_bindings() {
        for compatible_engine_id in [None, Some("shared-engine")] {
            let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 161));
            let cache = Arc::new(EngineCache::new());
            let release = Arc::new(tokio::sync::Semaphore::new(0));
            let transport = GatedDiscoveryTransport {
                engine_id: b"shared-engine",
                peer: target,
                calls: Arc::new(AtomicUsize::new(0)),
                entered: Arc::new(tokio::sync::Notify::new()),
                release: Arc::clone(&release),
            };
            let make_client = |engine_id| {
                let usm = UsmConfig::new("user");
                let usm = match engine_id {
                    None => usm,
                    Some(engine_id) => {
                        let keys = usm
                            .auth(crate::AuthProtocol::Sha256, "user-authentication")
                            .unwrap()
                            .provision_localized_keys(engine_id)
                            .unwrap();
                        UsmConfig::localized("user", keys)
                    }
                };
                let config = ClientConfig {
                    auth: crate::Auth::Usm(usm),
                    request_timeout: Duration::from_secs(1),
                    retry: crate::client::Retry::none(),
                    ..ClientConfig::default()
                };
                Client::with_engine_cache(transport.clone(), config, Arc::clone(&cache)).unwrap()
            };
            let pinned = make_client(Some("other-engine"));
            let compatible = make_client(compatible_engine_id);
            let pinned_result = pinned.ensure_engine_discovered();
            let compatible_result = compatible.ensure_engine_discovered();
            tokio::pin!(pinned_result, compatible_result);
            assert!(futures::poll!(pinned_result.as_mut()).is_pending());
            assert!(futures::poll!(compatible_result.as_mut()).is_pending());

            release.add_permits(2);
            pinned_result.await.unwrap_err();
            compatible_result.await.unwrap();
            assert!(pinned.inner.engine.read().unwrap().is_none());
            assert!(compatible.inner.engine.read().unwrap().is_some());
            assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
            assert_eq!(cache.discovery_coordinator.flight_count(), 0);
        }
    }

    #[tokio::test]
    async fn independent_clients_admit_short_engine_ids_under_their_own_policy() {
        use crate::RemoteEngineIdPolicy::{AllowShort, Standard};
        let peer = SocketAddr::from(([127, 0, 0, 1], 161));
        for (leader, waiter) in [(Standard, AllowShort), (AllowShort, Standard)] {
            let cache = Arc::new(EngineCache::new());
            let transport = GatedDiscoveryTransport {
                engine_id: b"abcd",
                peer,
                calls: Arc::default(),
                entered: Arc::default(),
                release: Arc::new(tokio::sync::Semaphore::new(0)),
            };
            let make_client = |policy| {
                let config = ClientConfig {
                    auth: crate::Auth::usm("user"),
                    remote_engine_id_policy: policy,
                    ..Default::default()
                };
                Client::with_engine_cache(transport.clone(), config, cache.clone()).unwrap()
            };
            let a = make_client(leader);
            let b = make_client(waiter);
            let first = a.ensure_engine_discovered();
            let second = b.ensure_engine_discovered();
            tokio::pin!(first, second);
            assert!(futures::poll!(first.as_mut()).is_pending());
            assert!(futures::poll!(second.as_mut()).is_pending());
            assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
            transport.release.add_permits(2);
            assert_eq!(first.await.is_ok(), leader == AllowShort);
            assert_eq!(second.await.is_ok(), waiter == AllowShort);
            let state = cache.get((TransportKind::Tcp, peer)).unwrap();
            assert_eq!(state.engine_id().as_ref(), b"abcd");
            assert!(state.authenticated_time().is_none());
            let strict = make_client(Standard);
            transport.release.add_permits(1);
            assert!(strict.ensure_engine_discovered().await.is_err());
            assert!(strict.inner.engine.read().unwrap().is_none());
            let warm = make_client(AllowShort);
            warm.ensure_engine_discovered().await.unwrap();
            assert_eq!(transport.calls.load(Ordering::Relaxed), 3);
            let request = warm
                .build_v3_message(&Pdu::get_request(24, &[]), 4, None, RequestScope::Command)
                .unwrap();
            let raw = RawV3Message::decode(request.data.clone(), crate::DecodeConfig::STRICT)
                .unwrap()
                .value;
            let params =
                UsmSecurityParams::decode(raw.security_params, crate::DecodeConfig::STRICT)
                    .unwrap()
                    .value;
            assert_eq!(params.engine_id().as_ref(), b"abcd");
            assert_eq!((params.engine_boots(), params.engine_time()), (0, 0));
            assert!(V3Message::decode(request.data, crate::DecodeConfig::DEFAULT).is_err());
            assert!(params.encode().is_err());
        }
    }

    #[tokio::test]
    async fn discovery_cache_conflict_cannot_install_a_short_engine_in_a_standard_client() {
        let peer = SocketAddr::from(([127, 0, 0, 1], 161));
        let cache = Arc::new(EngineCache::new());
        let transport = GatedDiscoveryTransport {
            engine_id: b"normal",
            peer,
            calls: Arc::default(),
            entered: Arc::default(),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        let client = Client::with_engine_cache(
            transport.clone(),
            ClientConfig {
                auth: crate::Auth::usm("user"),
                ..Default::default()
            },
            cache.clone(),
        )
        .unwrap();
        let discovery = client.ensure_engine_discovered();
        tokio::pin!(discovery);
        assert!(futures::poll!(discovery.as_mut()).is_pending());
        let authority = crate::RemoteEngineIdPolicy::AllowShort
            .admit("abcd")
            .unwrap();
        let discovered =
            DiscoveredEngine::from_engine_id(authority, crate::UDP_RECEIVE_LIMITS.advertised());
        cache
            .seed_authenticated((TransportKind::Tcp, peer), discovered, 4, 88)
            .unwrap();
        transport.release.add_permits(1);
        assert!(discovery.await.is_err());
        assert!(client.inner.engine.read().unwrap().is_none());
        let state = cache.get((TransportKind::Tcp, peer)).unwrap();
        assert_eq!(state.engine_id().as_ref(), b"abcd");
        assert_eq!(state.authenticated_time().unwrap().boots(), 4);
    }

    #[tokio::test]
    async fn independently_constructed_clients_share_cache_discovery() {
        let target = std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 161, 17, 3);
        let mut other_flow = target;
        other_flow.set_flowinfo(42);
        let mut other_link = target;
        other_link.set_scope_id(4);
        assert_shared_discovery(target.into(), other_flow.into(), other_link.into()).await;
    }

    #[tokio::test]
    async fn mapped_and_native_ipv4_clients_share_discovery() {
        let ip = Ipv4Addr::LOCALHOST;
        let mapped = SocketAddr::from((ip.to_ipv6_mapped(), 161));
        assert_shared_discovery(mapped, (ip, 161).into(), (ip, 162).into()).await;
    }

    async fn assert_shared_discovery(
        target: SocketAddr,
        equivalent: SocketAddr,
        distinct: SocketAddr,
    ) {
        let cache = Arc::new(EngineCache::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let transport = GatedDiscoveryTransport {
            engine_id: b"shared-engine",
            peer: target,
            calls: Arc::clone(&calls),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            request_timeout: Duration::from_secs(1),
            retry: crate::client::Retry::none(),
            ..ClientConfig::default()
        };
        let first = Client::with_engine_cache(transport.clone(), config.clone(), cache.clone())
            .expect("first client");
        let second = Client::with_engine_cache(
            GatedDiscoveryTransport {
                peer: equivalent,
                ..transport
            },
            config,
            cache.clone(),
        )
        .expect("second client");

        let leader_entered = entered.notified();
        let leader = tokio::spawn(async move { first.ensure_engine_discovered().await });
        leader_entered.await;
        let follower = tokio::spawn(async move { second.ensure_engine_discovered().await });
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        release.add_permits(1);

        let leader_metadata = leader.await.unwrap().unwrap();
        let follower_metadata = follower.await.unwrap().unwrap();
        assert_eq!(leader_metadata, follower_metadata);
        let [leader_record] = leader_metadata.received_messages.as_slice() else {
            panic!("one discovery input")
        };
        let [follower_record] = follower_metadata.received_messages.as_slice() else {
            panic!("one reused discovery input")
        };
        assert_eq!(
            leader_record.info.reception_id(),
            follower_record.info.reception_id()
        );
        assert_eq!(leader_record.pdu_type, PduType::Report);
        assert_eq!(
            leader_metadata
                .decode_anomalies()
                .cloned()
                .collect::<Vec<_>>(),
            [crate::DecodeAnomaly::TrailingBytes {
                original_length: 1,
                canonical_length: 0,
            }]
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            cache
                .get((TransportKind::Tcp, equivalent))
                .unwrap()
                .engine_id()
                .as_ref(),
            b"shared-engine"
        );
        assert!(cache.get((TransportKind::Tcp, distinct)).is_none());
        assert!(cache.remove((TransportKind::Tcp, target)).is_some());
        assert!(cache.is_empty());
        assert_eq!(cache.discovery_coordinator.flight_count(), 0);
    }

    #[tokio::test]
    async fn concurrent_discovery_respects_each_clients_decode_config() {
        use crate::DecodeConfig;

        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 161));
        for (first_config, second_config) in [
            (DecodeConfig::DEFAULT, DecodeConfig::STRICT),
            (DecodeConfig::STRICT, DecodeConfig::DEFAULT),
        ] {
            let cache = Arc::new(EngineCache::new());
            let calls = Arc::new(AtomicUsize::new(0));
            let make_transport = || GatedDiscoveryTransport {
                engine_id: b"shared-engine",
                peer,
                calls: calls.clone(),
                entered: Arc::new(tokio::sync::Notify::new()),
                release: Arc::new(tokio::sync::Semaphore::new(0)),
            };
            let make_client = |transport, decode_config| {
                Client::with_engine_cache(
                    transport,
                    ClientConfig {
                        auth: crate::Auth::usm("user"),
                        decode_config,
                        request_timeout: Duration::from_secs(1),
                        retry: crate::Retry::none(),
                        ..ClientConfig::default()
                    },
                    cache.clone(),
                )
                .unwrap()
            };
            let first_transport = make_transport();
            let second_transport = make_transport();
            let first = make_client(first_transport.clone(), first_config);
            let second = make_client(second_transport.clone(), second_config);

            let first_started = first_transport.entered.notified();
            let first_result = tokio::spawn(async move { first.ensure_engine_discovered().await });
            first_started.await;
            let second_result = second.ensure_engine_discovered();
            tokio::pin!(second_result);
            assert!(futures::poll!(second_result.as_mut()).is_pending());
            assert_eq!(calls.load(Ordering::Relaxed), 2);
            assert_eq!(cache.discovery_coordinator.flight_count(), 2);

            first_transport.release.add_permits(1);
            let first_result = first_result.await.unwrap();
            second_transport.release.add_permits(1);
            let second_result = second_result.await;
            for (config, result) in [(first_config, first_result), (second_config, second_result)] {
                if config.trailing_bytes {
                    let metadata = result.unwrap();
                    assert!(matches!(
                        metadata.decode_anomalies().next(),
                        Some(crate::DecodeAnomaly::TrailingBytes { .. })
                    ));
                } else {
                    let error = result.unwrap_err();
                    assert!(matches!(
                        error.exchange_source(),
                        Error::MalformedResponse { .. }
                    ));
                    assert!(error.response_metadata().is_none());
                }
            }

            let cached_client = make_client(make_transport(), DecodeConfig::STRICT);
            let metadata = cached_client.ensure_engine_discovered().await.unwrap();
            assert_eq!(metadata, ResponseMetadata::default());
            assert_eq!(calls.load(Ordering::Relaxed), 2);
            assert_eq!(cache.discovery_coordinator.flight_count(), 0);
        }
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[tokio::test]
    async fn shared_discovery_success_keeps_key_installation_failure_local() {
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 161));
        let cache = Arc::new(EngineCache::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let transport = GatedDiscoveryTransport {
            engine_id: b"shared-engine",
            peer: target,
            calls: calls.clone(),
            entered: Arc::new(tokio::sync::Notify::new()),
            release: release.clone(),
        };
        let keys = UsmConfig::new("user")
            .auth(crate::AuthProtocol::Sha256, "user-authentication")
            .unwrap()
            .provision_localized_keys("shared-engine")
            .unwrap();
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::localized("user", keys)),
            request_timeout: Duration::from_secs(1),
            retry: crate::Retry::none(),
            ..ClientConfig::default()
        };
        let leader =
            Client::with_engine_cache(transport.clone(), config.clone(), cache.clone()).unwrap();
        let waiter = Client::with_engine_cache(transport, config, cache.clone()).unwrap();
        let leader_result = leader.ensure_engine_discovered();
        let waiter_result = waiter.ensure_engine_discovered();
        tokio::pin!(leader_result, waiter_result);
        assert!(futures::poll!(leader_result.as_mut()).is_pending());
        assert!(futures::poll!(waiter_result.as_mut()).is_pending());

        release.add_permits(1);
        let metadata = leader_result.await.unwrap();
        // Simulate an explicit rediscovery replacing the cache mapping before the waiter installs.
        cache.replace_target(
            (TransportKind::Tcp, target),
            EngineState::new(Bytes::from_static(b"other-engine"), 1, 0),
        );
        let error = waiter_result.await.unwrap_err();
        let Error::Exchange { source, .. } = error.as_ref() else {
            panic!("expected a local installation error with discovery metadata, got {error:?}");
        };
        assert!(
            matches!(source.as_ref(), Error::Config(message) if message.contains("provisioned USM key binding"))
        );
        assert_eq!(error.response_metadata(), Some(&metadata));
        assert!(waiter.inner.engine.read().unwrap().is_none());
        assert!(leader.inner.engine.read().unwrap().is_some());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn waiter_deadline_does_not_cancel_shared_discovery_leader() {
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 161));
        let cache = Arc::new(EngineCache::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let transport = GatedDiscoveryTransport {
            engine_id: b"shared-engine",
            peer: target,
            calls: Arc::clone(&calls),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        };
        let leader_config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("leader")),
            request_timeout: Duration::from_secs(1),
            retry: crate::client::Retry::none(),
            ..ClientConfig::default()
        };
        let waiter_config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("waiter")),
            exchange_timeout: Some(Duration::from_millis(5)),
            ..leader_config.clone()
        };
        let leader_client =
            Client::with_engine_cache(transport.clone(), leader_config, cache.clone()).unwrap();
        let waiter_client =
            Client::with_engine_cache(transport, waiter_config, cache.clone()).unwrap();

        let leader_entered = entered.notified();
        let leader = tokio::spawn(async move { leader_client.ensure_engine_discovered().await });
        leader_entered.await;
        let waiter_error = waiter_client
            .ensure_engine_discovered()
            .await
            .expect_err("waiter deadline must expire");
        assert!(
            matches!(*waiter_error, Error::Timeout(timeout) if timeout.retries() == 0 && timeout.rejections().is_none())
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        release.add_permits(1);
        assert!(leader.await.unwrap().is_ok());
        assert!(cache.get((TransportKind::Tcp, target)).is_some());
        assert_eq!(cache.discovery_coordinator.flight_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_waiter_uses_publication_time_even_when_polled_late() {
        let budget = Duration::from_millis(10);
        for (publish_after_ms, notify) in [(5, true), (5, false), (10, true), (11, true)] {
            let transport = TestTransport::new();
            let peer = transport.peer_addr();
            let config = ClientConfig {
                auth: crate::Auth::Usm(UsmConfig::new("waiter")),
                exchange_timeout: Some(budget),
                retry: crate::Retry::none(),
                ..ClientConfig::default()
            };
            let client = Client::new(transport, config).unwrap();
            let (flight, leader) = client.inner.discovery_coordinator.acquire(&DiscoveryKey {
                target: client.cache_target(),
                allows_off_target_responses: false,
                expected_engine_id: None,
                remote_engine_id_policy: Default::default(),
                decode_config: client.decode_config(),
            });
            assert!(leader);
            let deadline = tokio::time::Instant::now() + budget;
            let waiter = client.ensure_engine_discovered();
            tokio::pin!(waiter);
            assert!(futures::poll!(waiter.as_mut()).is_pending());

            let mut summary = None;
            crate::RejectionSummary::record(
                &mut summary,
                crate::Rejection {
                    stage: RejectionStage::Discovery,
                    peer,
                    transport: crate::TransportKind::Udp,
                    hmac_verified: false,
                    reason: RejectionReason::InvalidReport,
                    request_id: Some(0),
                    message_id: Some(42),
                },
            );
            let mut shared_timeout = crate::Timeout::new(peer, Duration::from_millis(20), 2);
            shared_timeout.set_rejections(summary);
            let publish_after = Duration::from_millis(publish_after_ms);
            tokio::time::advance(publish_after).await;
            let source = Arc::new(Error::Timeout(shared_timeout.clone()));
            flight.publish(Err(Arc::clone(&source)));
            if notify {
                flight.complete.notify_waiters();
            }
            tokio::time::advance(Duration::from_millis(15) - publish_after).await;

            let error = waiter.await.unwrap_err();
            let Error::Timeout(timeout) = error.exchange_source() else {
                panic!("expected discovery timeout, got {error}");
            };
            // The first lookup and a waiter already blocked on both futures
            // use the same publication-time cutoff.
            let published = flight.wait_until(deadline).await.unwrap();
            if publish_after < budget {
                assert_eq!(timeout, &shared_timeout);
                assert!(matches!(published, Some(Err(value)) if Arc::ptr_eq(&value, &source)));
                assert!(
                    matches!(error.as_ref(), Error::SharedOperation { source: value } if Arc::ptr_eq(value, &source))
                );
            } else {
                assert_eq!(timeout, &crate::Timeout::new(peer, budget, 0));
                assert!(matches!(error.as_ref(), Error::Timeout(_)));
                assert!(published.is_none());
            }
        }
    }

    #[tokio::test]
    async fn different_resolved_peers_discover_concurrently() {
        let first_target = SocketAddr::from(([127, 0, 0, 1], 161));
        let second_target = SocketAddr::from(([127, 0, 0, 2], 161));
        let cache = Arc::new(EngineCache::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            request_timeout: Duration::from_secs(1),
            retry: crate::client::Retry::none(),
            ..ClientConfig::default()
        };
        let first = Client::with_engine_cache(
            GatedDiscoveryTransport {
                engine_id: b"shared-engine",
                peer: first_target,
                calls: Arc::clone(&calls),
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            },
            config.clone(),
            cache.clone(),
        )
        .unwrap();
        let second = Client::with_engine_cache(
            GatedDiscoveryTransport {
                engine_id: b"shared-engine",
                peer: second_target,
                calls: Arc::clone(&calls),
                entered,
                release: Arc::clone(&release),
            },
            config,
            cache.clone(),
        )
        .unwrap();

        let first = tokio::spawn(async move { first.ensure_engine_discovered().await });
        let second = tokio::spawn(async move { second.ensure_engine_discovered().await });
        while calls.load(Ordering::Relaxed) < 2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(cache.discovery_coordinator.flight_count(), 2);
        release.add_permits(2);

        assert!(first.await.unwrap().is_ok());
        assert!(second.await.unwrap().is_ok());
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.discovery_coordinator.flight_count(), 0);
    }

    #[test]
    fn ordinary_install_preserves_a_concurrently_established_generation() {
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            ..ClientConfig::default()
        };
        let client = Client::new(TestTransport::new(), config).unwrap();
        let replacement = EngineState::from_discovery(
            DiscoveredEngine::new(
                Bytes::from_static(b"replacement-engine"),
                crate::MessageSize::new(65_507).unwrap(),
            )
            .unwrap(),
        );
        let replacement_keys = client
            .inner
            .config
            .usm_config()
            .unwrap()
            .derive_keys_inner(replacement.engine_id())
            .unwrap();
        *client.inner.engine.write().unwrap() =
            Some(ClientEngine::new(replacement.clone(), replacement_keys));

        let stale_ordinary = EngineState::from_discovery(
            DiscoveredEngine::new(
                Bytes::from_static(b"ordinary-engine"),
                crate::MessageSize::new(65_507).unwrap(),
            )
            .unwrap(),
        );
        client
            .install_discovered_state(stale_ordinary, &ResponseMetadata::default())
            .unwrap();

        let engine = client.inner.engine.read().unwrap();
        assert_eq!(
            engine.as_ref().unwrap().state.engine_id(),
            replacement.engine_id()
        );
    }

    #[tokio::test]
    async fn test_discovery_retries_on_timeout() {
        let engine_id = b"test-engine";
        let transport = RetryTestTransport::new(Bytes::copy_from_slice(engine_id));
        let recv_count = transport.recv_count.clone();

        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            retry: crate::client::Retry::fixed(1, Duration::ZERO).unwrap(),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).expect("valid client config");

        client
            .ensure_engine_discovered()
            .await
            .expect("discovery should succeed after retry");

        // recv was called twice: once for the timeout, once for the success
        assert_eq!(recv_count.load(Ordering::Relaxed), 2);

        // Engine identity should be set without trusting discovery time.
        let engine = client.inner.engine.read().expect("engine lock poisoned");
        assert!(engine.is_some());
        let state = &engine.as_ref().unwrap().state;
        assert_eq!(state.engine_id().as_ref(), engine_id);
        assert!(state.authenticated_time().is_none());
    }

    #[tokio::test]
    async fn discovery_preserves_remote_limit_and_applies_effective_send_limit() {
        for (remote_limit, send_capacity) in [(crate::MESSAGE_SIZE_MINIMUM, 9000), (9000, 1400)] {
            let remote_limit = crate::MessageSize::new(remote_limit).unwrap();
            let sends = Arc::new(AtomicUsize::new(0));
            let transport = DiscoveryLimitTransport {
                peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
                engine_id: Bytes::from_static(b"limited-engine"),
                remote_limit,
                send_capacity,
                sends: Arc::clone(&sends),
            };
            let config = ClientConfig {
                auth: crate::Auth::Usm(UsmConfig::new("user")),
                retry: crate::client::Retry::none(),
                ..ClientConfig::default()
            };
            let client = Client::new(transport, config).expect("valid client config");
            let oversized = Pdu::set_request(
                7,
                vec![crate::VarBind::new(
                    oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
                    crate::Value::OctetString(Bytes::from(vec![0; 1500])),
                )],
            );

            let error = client.send_request(oversized).await.unwrap_err();
            assert!(matches!(
                error.exchange_source(),
                Error::OutboundMessageTooLarge { limit, .. }
                    if *limit == remote_limit.as_usize().min(send_capacity)
            ));
            assert_eq!(
                sends.load(Ordering::Relaxed),
                1,
                "only discovery may reach transport send"
            );
            let engine = client.inner.engine.read().unwrap();
            assert_eq!(engine.as_ref().unwrap().state.msg_max_size(), remote_limit);
        }
    }

    #[tokio::test]
    async fn test_discovery_fails_when_all_retries_timeout() {
        // RequestTransport that always times out
        #[derive(Clone)]
        struct AlwaysTimeoutTransport {
            peer: SocketAddr,
        }
        impl AlwaysTimeoutTransport {
            fn recv(
                &self,
                _registration: RequestRegistration,
            ) -> impl std::future::Future<Output = Result<(Bytes, SocketAddr)>> + Send {
                let peer = self.peer;
                async move {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Err(
                        Error::Timeout(crate::Timeout::new(peer, Duration::from_secs(5), 0))
                            .boxed(),
                    )
                }
            }
        }

        impl RequestTransport for AlwaysTimeoutTransport {
            fn send(
                &self,
                _data: bytes::Bytes,
            ) -> impl std::future::Future<Output = Result<()>> + Send {
                ready(Ok(()))
            }
            fn request_with<T, F>(
                &self,
                data: bytes::Bytes,
                registration: RequestRegistration,
                validate: F,
            ) -> impl std::future::Future<Output = Result<T>> + Send
            where
                T: Send,
                F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
            {
                crate::transport::request_with_scripted(
                    self,
                    data,
                    registration,
                    move |registration| {
                        futures_util::stream::once(async move { self.recv(registration).await })
                    },
                    validate,
                )
            }
            fn peer_addr(&self) -> SocketAddr {
                self.peer
            }
            fn local_addr(&self) -> SocketAddr {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            }
            fn is_reliable(&self) -> bool {
                false
            }

            fn receive_limits(&self) -> crate::ReceiveLimits {
                crate::UDP_RECEIVE_LIMITS
            }

            fn send_capacity(&self) -> usize {
                usize::MAX
            }
        }

        let transport = AlwaysTimeoutTransport {
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            retry: crate::client::Retry::fixed(2, Duration::ZERO).unwrap(),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).expect("valid client config");

        let error = client.ensure_engine_discovered().await.unwrap_err();
        match error.exchange_source() {
            Error::Timeout(timeout) => {
                let (elapsed, retries) = (timeout.elapsed(), timeout.retries());
                assert_eq!(retries, 2);
                assert!(elapsed >= Duration::from_millis(15));
                assert!(
                    elapsed < Duration::from_secs(5),
                    "discovery must replace per-attempt timeout metadata with total elapsed time"
                );
            }
            other => panic!("should return Timeout after all retries exhausted, got {other}"),
        }
    }

    #[tokio::test]
    async fn discovery_exchange_deadline_retains_rejection_and_performed_retries() {
        #[derive(Clone)]
        struct PendingDiscoveryTransport {
            peer: SocketAddr,
            calls: Arc<AtomicUsize>,
        }

        impl RequestTransport for PendingDiscoveryTransport {
            async fn send(&self, _data: bytes::Bytes) -> Result<()> {
                Ok(())
            }

            async fn request_with<T, F>(
                &self,
                data: bytes::Bytes,
                _registration: RequestRegistration,
                mut validate: F,
            ) -> Result<T>
            where
                T: Send,
                F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
            {
                self.calls.fetch_add(1, Ordering::Relaxed);
                let info = crate::ReceivedMessageInfo::udp(
                    crate::EndpointId::new(),
                    self.local_addr(),
                    self.peer,
                    None,
                    tokio::time::Instant::now(),
                    data.len(),
                );
                assert!(matches!(
                    validate(crate::ReceivedPacket::new(data, info))?,
                    Candidate::Reject
                ));
                std::future::pending().await
            }

            fn peer_addr(&self) -> SocketAddr {
                self.peer
            }

            fn local_addr(&self) -> SocketAddr {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            }

            fn is_reliable(&self) -> bool {
                false
            }

            fn receive_limits(&self) -> crate::ReceiveLimits {
                crate::UDP_RECEIVE_LIMITS
            }

            fn send_capacity(&self) -> usize {
                usize::MAX
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let transport = PendingDiscoveryTransport {
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
            calls: Arc::clone(&calls),
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            request_timeout: Duration::from_secs(1),
            exchange_timeout: Some(Duration::from_millis(10)),
            retry: crate::client::Retry::fixed(2, Duration::ZERO).unwrap(),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).unwrap();

        for outcome in [
            client.ensure_engine_discovered().await,
            client.rediscover_engine().await,
        ] {
            let error = outcome.unwrap_err();
            let Error::Timeout(timeout) = error.exchange_source() else {
                panic!("expected discovery timeout, got {error}");
            };
            assert_eq!(timeout.retries(), 0);
            let summary = timeout.rejections().expect("discovery candidate rejected");
            assert_eq!(summary.count(), 1);
            assert_eq!(
                summary.representative().reason(),
                &RejectionReason::InvalidEngineId
            );
        }
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[derive(Clone)]
    struct SingleFlightFailureTransport {
        peer: SocketAddr,
        calls: Arc<AtomicUsize>,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Semaphore>,
    }

    impl RequestTransport for SingleFlightFailureTransport {
        async fn send(&self, _data: bytes::Bytes) -> Result<()> {
            Ok(())
        }

        async fn request_with<T, F>(
            &self,
            data: bytes::Bytes,
            _registration: RequestRegistration,
            mut validate: F,
        ) -> Result<T>
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
        {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let info = crate::ReceivedMessageInfo::udp(
                crate::EndpointId::new(),
                self.local_addr(),
                self.peer,
                None,
                tokio::time::Instant::now(),
                data.len(),
            );
            assert!(matches!(
                validate(crate::ReceivedPacket::new(data, info))?,
                Candidate::Reject
            ));
            self.entered.notify_waiters();
            self.release
                .acquire()
                .await
                .expect("test release remains open")
                .forget();
            Err(
                Error::Timeout(crate::Timeout::new(self.peer, Duration::from_millis(50), 0))
                    .boxed(),
            )
        }

        fn peer_addr(&self) -> SocketAddr {
            self.peer
        }

        fn local_addr(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }

        fn is_reliable(&self) -> bool {
            false
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::UDP_RECEIVE_LIMITS
        }

        fn send_capacity(&self) -> usize {
            usize::MAX
        }
    }

    #[tokio::test]
    async fn failed_discovery_is_shared_by_concurrent_callers() {
        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let transport = SingleFlightFailureTransport {
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
            calls: calls.clone(),
            entered: entered.clone(),
            release: release.clone(),
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            request_timeout: Duration::from_secs(1),
            retry: crate::client::Retry::none(),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).unwrap();

        let first_entered = entered.notified();
        let first = tokio::spawn({
            let client = client.clone();
            async move { client.ensure_engine_discovered().await }
        });
        first_entered.await;
        let mut waiters = Vec::new();
        for _ in 0..15 {
            let client = client.clone();
            waiters.push(tokio::spawn(async move {
                client.ensure_engine_discovered().await
            }));
        }
        tokio::task::yield_now().await;
        release.add_permits(1);

        let first_error = first.await.unwrap().unwrap_err();
        let Error::Timeout(first_timeout) = first_error.exchange_source() else {
            panic!("expected discovery timeout, got {first_error}");
        };
        let summary = first_timeout
            .rejections()
            .expect("discovery candidate rejected");
        assert_eq!(summary.count(), 1);
        assert_eq!(summary.representative().stage(), RejectionStage::Discovery);
        assert_eq!(
            summary.representative().reason(),
            &RejectionReason::InvalidEngineId
        );
        for waiter in waiters {
            let error = waiter.await.unwrap().unwrap_err();
            assert!(
                matches!(error.exchange_source(), Error::Timeout(timeout) if timeout == first_timeout)
            );
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn cancelled_discovery_leader_is_taken_over_by_waiter() {
        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let transport = SingleFlightFailureTransport {
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
            calls: calls.clone(),
            entered: entered.clone(),
            release: release.clone(),
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            request_timeout: Duration::from_secs(1),
            retry: crate::client::Retry::none(),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).unwrap();

        let leader_entered = entered.notified();
        let leader = tokio::spawn({
            let client = client.clone();
            async move { client.ensure_engine_discovered().await }
        });
        leader_entered.await;
        let waiter = tokio::spawn({
            let client = client.clone();
            async move { client.ensure_engine_discovered().await }
        });
        tokio::task::yield_now().await;
        leader.abort();

        while calls.load(Ordering::Relaxed) < 2 {
            tokio::task::yield_now().await;
        }
        release.add_permits(1);
        let error = waiter.await.unwrap().unwrap_err();
        assert!(matches!(error.exchange_source(), Error::Timeout(_)));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn cancelled_cross_client_leader_is_taken_over_on_waiter_transport() {
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 161));
        let cache = Arc::new(EngineCache::new());
        let leader_calls = Arc::new(AtomicUsize::new(0));
        let waiter_calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let leader_transport = SingleFlightFailureTransport {
            peer: target,
            calls: Arc::clone(&leader_calls),
            entered: Arc::clone(&entered),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        let waiter_release = Arc::new(tokio::sync::Semaphore::new(0));
        let waiter_transport = SingleFlightFailureTransport {
            peer: target,
            calls: Arc::clone(&waiter_calls),
            entered: Arc::clone(&entered),
            release: Arc::clone(&waiter_release),
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            request_timeout: Duration::from_secs(1),
            retry: crate::client::Retry::none(),
            ..ClientConfig::default()
        };
        let leader_client =
            Client::with_engine_cache(leader_transport, config.clone(), cache.clone()).unwrap();
        let waiter_client =
            Client::with_engine_cache(waiter_transport, config, cache.clone()).unwrap();

        let leader_entered = entered.notified();
        let leader = tokio::spawn(async move { leader_client.ensure_engine_discovered().await });
        leader_entered.await;
        let waiter = tokio::spawn(async move { waiter_client.ensure_engine_discovered().await });
        tokio::task::yield_now().await;
        leader.abort();

        while waiter_calls.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }
        waiter_release.add_permits(1);
        let error = waiter.await.unwrap().unwrap_err();
        assert!(matches!(error.exchange_source(), Error::Timeout(_)));
        assert_eq!(leader_calls.load(Ordering::Relaxed), 1);
        assert_eq!(waiter_calls.load(Ordering::Relaxed), 1);
        assert_eq!(cache.discovery_coordinator.flight_count(), 0);
    }

    #[tokio::test]
    async fn expired_discovery_deadline_does_not_start_transport_io() {
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = SingleFlightFailureTransport {
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
            calls: calls.clone(),
            entered: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            request_timeout: Duration::ZERO,
            retry: crate::client::Retry::none(),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).unwrap();

        let error = client.ensure_engine_discovered().await.unwrap_err();
        assert!(
            matches!(error.exchange_source(), Error::Timeout(timeout) if timeout.retries() == 0)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[derive(Clone)]
    struct ImmediateTimeoutTransport {
        peer: SocketAddr,
        calls: Arc<AtomicUsize>,
        first_deadline: std::sync::OnceLock<tokio::time::Instant>,
    }

    impl RequestTransport for ImmediateTimeoutTransport {
        async fn send(&self, _data: bytes::Bytes) -> Result<()> {
            Ok(())
        }

        async fn request_with<T, F>(
            &self,
            _data: bytes::Bytes,
            registration: RequestRegistration,
            _validate: F,
        ) -> Result<T>
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
        {
            self.first_deadline
                .get_or_init(|| registration.response_deadline);
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err(Error::Timeout(crate::Timeout::new(self.peer, Duration::ZERO, 0)).boxed())
        }

        fn peer_addr(&self) -> SocketAddr {
            self.peer
        }

        fn local_addr(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }

        fn is_reliable(&self) -> bool {
            false
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::UDP_RECEIVE_LIMITS
        }

        fn send_capacity(&self) -> usize {
            usize::MAX
        }
    }

    #[tokio::test(start_paused = true)]
    async fn explicit_v3_timeouts_wait_for_the_delay_used_for_retention() {
        use crate::client::retry::TEST_JITTER_COUNTER;
        for cached in [false, true] {
            let transport = ImmediateTimeoutTransport {
                first_deadline: Default::default(),
                peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
                calls: Arc::default(),
            };
            let timeout = Duration::from_secs(1);
            let config = ClientConfig {
                auth: crate::Auth::Usm(UsmConfig::new("user")),
                request_timeout: timeout,
                retry: crate::client::Retry::exponential(1)
                    .initial_delay(timeout)
                    .jitter(0.25)
                    .build()
                    .unwrap(),
                ..ClientConfig::default()
            };
            let client = Client::new(transport, config).unwrap();
            if cached {
                let security = client.inner.config.usm_config().unwrap();
                let state = EngineState::new(Bytes::from_static(b"engine"), 1, 42);
                let keys = security.derive_keys_inner(state.engine_id()).unwrap();
                *client.inner.engine.write().unwrap() = Some(ClientEngine::new(state, keys));
            }

            // The uncached request times out during discovery. With a cached
            // engine the same transport times out during the GET itself.
            let start = tokio::time::Instant::now();
            let request = client.send_request(Pdu::get_request(123, &[oid!(1, 3, 6, 1)]));
            let error = TEST_JITTER_COUNTER
                .scope(0.into(), request)
                .await
                .unwrap_err();
            assert!(matches!(error.exchange_source(), Error::Timeout(_)));
            let transport = &client.inner.transport;
            assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
            let retention = *transport.first_deadline.get().unwrap() - start;
            // Immediate timeouts consume no simulated time. Allow a timer tick.
            let planned = retention - 2 * timeout;
            assert!(start.elapsed().abs_diff(planned) <= Duration::from_millis(1));
        }
    }

    #[tokio::test]
    async fn zero_backoff_discovery_retries_remain_cancellable() {
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = ImmediateTimeoutTransport {
            first_deadline: Default::default(),
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
            calls: calls.clone(),
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            request_timeout: Duration::from_secs(1),
            retry: crate::client::Retry::fixed(crate::MAX_RETRIES, Duration::ZERO).unwrap(),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).unwrap();

        let discovery = tokio::spawn(async move { client.ensure_engine_discovered().await });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        discovery.abort();
        assert!(
            calls.load(Ordering::Relaxed) < 10_000,
            "retry loop did not yield to cancellation"
        );
    }

    #[tokio::test]
    async fn zero_backoff_v3_exchange_retries_remain_cancellable() {
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = ImmediateTimeoutTransport {
            first_deadline: Default::default(),
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
            calls: calls.clone(),
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            request_timeout: Duration::from_secs(1),
            retry: crate::client::Retry::fixed(crate::MAX_RETRIES, Duration::ZERO).unwrap(),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).unwrap();
        {
            let security = client.inner.config.usm_config().unwrap();
            let state = EngineState::new(Bytes::from_static(b"engine"), 1, 42);
            let derived_keys = security.derive_keys_inner(state.engine_id()).unwrap();
            *client.inner.engine.write().expect("engine lock poisoned") =
                Some(ClientEngine::new(state, derived_keys));
        }

        let request = tokio::spawn(async move {
            client
                .send_request(Pdu::get_request(123, &[oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)]))
                .await
        });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        request.abort();
        assert!(
            calls.load(Ordering::Relaxed) < 10_000,
            "retry loop did not yield to cancellation"
        );
    }

    #[tokio::test]
    async fn v3_exchange_deadline_during_backoff_reports_no_unsent_retry() {
        let calls = Arc::new(AtomicUsize::new(0));
        let transport = ImmediateTimeoutTransport {
            first_deadline: Default::default(),
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
            calls: Arc::clone(&calls),
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            request_timeout: Duration::from_secs(1),
            exchange_timeout: Some(Duration::from_millis(10)),
            retry: crate::client::Retry::fixed(2, Duration::from_millis(100)).unwrap(),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).unwrap();
        {
            let security = client.inner.config.usm_config().unwrap();
            let state = EngineState::new(Bytes::from_static(b"engine"), 1, 42);
            let derived_keys = security.derive_keys_inner(state.engine_id()).unwrap();
            *client.inner.engine.write().expect("engine lock poisoned") =
                Some(ClientEngine::new(state, derived_keys));
        }

        let error = client
            .send_request(Pdu::get_request(123, &[oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)]))
            .await
            .unwrap_err();
        assert!(matches!(*error, Error::Timeout(timeout) if timeout.retries() == 0));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[derive(Clone)]
    struct StructuredFailureTransport {
        peer: SocketAddr,
        calls: Arc<AtomicUsize>,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Semaphore>,
        failure: fn(SocketAddr) -> Error,
    }

    impl RequestTransport for StructuredFailureTransport {
        async fn send(&self, _data: bytes::Bytes) -> Result<()> {
            Ok(())
        }

        async fn request_with<T, F>(
            &self,
            _data: bytes::Bytes,
            _registration: RequestRegistration,
            _validate: F,
        ) -> Result<T>
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
        {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.entered.notify_waiters();
            self.release
                .acquire()
                .await
                .expect("test release remains open")
                .forget();
            Err((self.failure)(self.peer).boxed())
        }

        fn peer_addr(&self) -> SocketAddr {
            self.peer
        }

        fn local_addr(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }

        fn is_reliable(&self) -> bool {
            false
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::UDP_RECEIVE_LIMITS
        }

        fn send_capacity(&self) -> usize {
            usize::MAX
        }
    }

    async fn share_discovery_failure(failure: fn(SocketAddr) -> Error) -> [Box<Error>; 2] {
        let cache = Arc::new(EngineCache::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let transport = StructuredFailureTransport {
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
            calls: calls.clone(),
            entered: entered.clone(),
            release: release.clone(),
            failure,
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(UsmConfig::new("user")),
            request_timeout: Duration::from_secs(1),
            retry: crate::client::Retry::none(),
            ..ClientConfig::default()
        };
        let leader_client =
            Client::with_engine_cache(transport.clone(), config.clone(), cache.clone()).unwrap();
        let waiter_client = Client::with_engine_cache(transport, config, cache.clone()).unwrap();

        let leader_entered = entered.notified();
        let leader = tokio::spawn(async move { leader_client.ensure_engine_discovered().await });
        leader_entered.await;
        let waiter = waiter_client.ensure_engine_discovered();
        tokio::pin!(waiter);
        assert!(futures::poll!(waiter.as_mut()).is_pending());
        release.add_permits(1);

        let leader_error = leader.await.unwrap().unwrap_err();
        let waiter_error = waiter.await.unwrap_err();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(cache.discovery_coordinator.flight_count(), 0);
        [leader_error, waiter_error]
    }

    #[tokio::test]
    async fn structured_discovery_failure_is_preserved_for_waiters() {
        for error in share_discovery_failure(|target| Error::Snmp {
            target,
            status: crate::ErrorStatus::GenErr,
            location: crate::SnmpErrorLocation::Unindexed,
            metadata: Box::default(),
        })
        .await
        {
            assert_eq!(error.kind(), crate::ErrorKind::Snmp);
            assert!(matches!(error.exchange_source(), Error::Snmp { .. }));
            assert!(error.response_metadata().is_some());
        }
    }

    #[tokio::test]
    async fn discovery_leader_and_waiter_share_original_os_error() {
        const OS_ERROR: i32 = 5;
        let [leader, waiter] = share_discovery_failure(|target| Error::Network {
            target,
            source: std::io::Error::from_raw_os_error(OS_ERROR),
        })
        .await;
        let shared = [&*leader, &*waiter].map(|error| {
            let Error::SharedOperation { source: shared } = error else {
                panic!("expected published operation error, got {error:?}");
            };
            let Error::Network { source, .. } = error.exchange_source() else {
                panic!("expected original network error, got {error:?}");
            };
            assert_eq!(source.raw_os_error(), Some(OS_ERROR));
            shared
        });
        assert!(Arc::ptr_eq(shared[0], shared[1]));
    }
}

#[cfg(all(test, any(feature = "crypto-rustcrypto", feature = "crypto-fips")))]
mod response_validation_tests {
    use super::*;
    use crate::UsmConfig;
    use crate::client::ClientConfig;
    use crate::message::{MsgFlags, MsgGlobalData, ScopedPdu, SecurityLevel, V3MessageData};
    use crate::oid;
    use crate::transport::RequestTransport;
    use crate::v3::auth::authenticate_message;
    use crate::v3::{AuthProtocol, EngineState, LocalizedKey};
    use bytes::Bytes;
    use std::future::ready;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    /// RequestTransport that answers every request with one canned response.
    #[derive(Clone)]
    struct CannedTransport {
        peer: SocketAddr,
        response: Bytes,
        max_size: u32,
        send_size: usize,
        sends: Arc<AtomicUsize>,
    }

    impl CannedTransport {
        fn new(response: Bytes) -> Self {
            Self {
                peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
                response,
                max_size: crate::MAX_UDP_PAYLOAD as u32,
                send_size: crate::MAX_UDP_PAYLOAD,
                sends: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl CannedTransport {
        fn recv(
            &self,
            _registration: RequestRegistration,
        ) -> impl std::future::Future<Output = Result<(Bytes, SocketAddr)>> + Send {
            ready(Ok((self.response.clone(), self.peer)))
        }
    }

    impl RequestTransport for CannedTransport {
        fn send(
            &self,
            _data: bytes::Bytes,
        ) -> impl std::future::Future<Output = Result<()>> + Send {
            self.sends.fetch_add(1, Ordering::Relaxed);
            ready(Ok(()))
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::ReceiveLimits::udp(self.max_size as usize).unwrap()
        }

        fn send_capacity(&self) -> usize {
            self.send_size
        }

        fn request_with<T, F>(
            &self,
            data: bytes::Bytes,
            registration: RequestRegistration,
            validate: F,
        ) -> impl std::future::Future<Output = Result<T>> + Send
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
        {
            crate::transport::request_with_scripted(
                self,
                data,
                registration,
                move |registration| {
                    futures_util::stream::once(async move { self.recv(registration).await })
                },
                validate,
            )
        }

        fn peer_addr(&self) -> SocketAddr {
            self.peer
        }

        fn local_addr(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }

        fn is_reliable(&self) -> bool {
            true
        }

        fn alloc_request_id(&self) -> i32 {
            // Canned responses in this module are intentionally built for ID 99.
            99
        }
    }

    #[derive(Clone)]
    struct DeferredUpdateTransport {
        peer: SocketAddr,
        response_number: Arc<AtomicU32>,
        next_request_id: Arc<AtomicI32>,
    }

    impl DeferredUpdateTransport {
        fn new() -> Self {
            Self {
                peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
                response_number: Arc::new(AtomicU32::new(0)),
                next_request_id: Arc::new(AtomicI32::new(100)),
            }
        }
    }

    impl RequestTransport for DeferredUpdateTransport {
        async fn send(&self, _data: bytes::Bytes) -> Result<()> {
            Ok(())
        }

        async fn request_with<U, F>(
            &self,
            data: bytes::Bytes,
            registration: RequestRegistration,
            mut validate: F,
        ) -> Result<U>
        where
            U: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<Candidate<U>> + Send,
        {
            registration.register_scripted();
            let response_number = self.response_number.fetch_add(1, Ordering::SeqCst);
            let response = build_deferred_update_response(&data, response_number);
            let info = crate::ReceivedMessageInfo::udp(
                crate::EndpointId::new(),
                self.local_addr(),
                self.peer,
                None,
                tokio::time::Instant::now(),
                response.len(),
            );
            match validate(crate::ReceivedPacket::new(response, info))? {
                Candidate::Accept(value) => Ok(value),
                Candidate::Reject => {
                    Err(Error::Timeout(crate::Timeout::new(self.peer, Duration::ZERO, 0)).boxed())
                }
            }
        }

        fn peer_addr(&self) -> SocketAddr {
            self.peer
        }

        fn local_addr(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }

        fn alloc_request_id(&self) -> i32 {
            self.next_request_id.fetch_add(1, Ordering::Relaxed)
        }

        fn is_reliable(&self) -> bool {
            false
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::UDP_RECEIVE_LIMITS
        }

        fn send_capacity(&self) -> usize {
            usize::MAX
        }
    }

    #[derive(Clone)]
    struct RediscoveryRaceTransport {
        peer: SocketAddr,
        next_request_id: Arc<AtomicI32>,
    }

    impl RediscoveryRaceTransport {
        fn new() -> Self {
            Self {
                peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
                next_request_id: Arc::new(AtomicI32::new(200)),
            }
        }
    }

    impl RequestTransport for RediscoveryRaceTransport {
        async fn send(&self, _data: bytes::Bytes) -> Result<()> {
            Ok(())
        }

        async fn request_with<U, F>(
            &self,
            data: bytes::Bytes,
            registration: RequestRegistration,
            mut validate: F,
        ) -> Result<U>
        where
            U: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<Candidate<U>> + Send,
        {
            registration.register_scripted();
            let request = V3Message::decode(
                Bytes::copy_from_slice(&data),
                crate::DecodeConfig::default(),
            )
            .unwrap()
            .value;
            let usm = UsmSecurityParams::decode(
                request.security_params.clone(),
                crate::DecodeConfig::default(),
            )
            .unwrap()
            .value;
            let response = if usm.engine_id.is_empty() {
                build_rediscovery_race_discovery_response(request)
            } else {
                build_rediscovery_race_authenticated_response(request)
            };
            let info = crate::ReceivedMessageInfo::udp(
                crate::EndpointId::new(),
                self.local_addr(),
                self.peer,
                None,
                tokio::time::Instant::now(),
                response.len(),
            );
            match validate(crate::ReceivedPacket::new(response, info))? {
                Candidate::Accept(value) => Ok(value),
                Candidate::Reject => {
                    Err(Error::Timeout(crate::Timeout::new(self.peer, Duration::ZERO, 0)).boxed())
                }
            }
        }

        fn peer_addr(&self) -> SocketAddr {
            self.peer
        }

        fn local_addr(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        }

        fn alloc_request_id(&self) -> i32 {
            self.next_request_id.fetch_add(1, Ordering::Relaxed)
        }

        fn is_reliable(&self) -> bool {
            true
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::UDP_RECEIVE_LIMITS
        }

        fn send_capacity(&self) -> usize {
            usize::MAX
        }
    }

    const ENGINE_ID: &[u8] = b"engine";
    const REPLACEMENT_ENGINE_ID: &[u8] = b"replacement-engine";

    /// Build a v3 response message under ENGINE_ID for user "user". With
    /// `auth_password` the message is authNoPriv and HMAC-signed; otherwise
    /// noAuthNoPriv.
    fn build_response(
        pdu_type: PduType,
        request_id: i32,
        engine_boots: u32,
        engine_time: u32,
        auth_password: Option<&[u8]>,
    ) -> Bytes {
        let security_level = if auth_password.is_some() {
            SecurityLevel::AuthNoPriv
        } else {
            SecurityLevel::NoAuthNoPriv
        };
        let global = MsgGlobalData::new(
            99,
            crate::MessageSize::new(65507).unwrap(),
            MsgFlags::new(security_level, pdu_type.is_confirmed()),
        )
        .unwrap();
        let mut usm = UsmSecurityParams::new(
            Bytes::from_static(ENGINE_ID),
            engine_boots,
            engine_time,
            Bytes::from_static(b"user"),
        )
        .unwrap();
        let auth_key = auth_password.map(|password| {
            LocalizedKey::from_password(AuthProtocol::Sha1, password, ENGINE_ID).unwrap()
        });
        if let Some(key) = &auth_key {
            usm = usm.with_auth_placeholder(key.mac_len()).unwrap();
        }
        let scoped = ScopedPdu::new(
            Bytes::from_static(ENGINE_ID),
            Bytes::new(),
            Pdu::standard(
                crate::pdu::StandardPduType::try_from(pdu_type).unwrap(),
                request_id,
                0,
                0,
                vec![],
            ),
        );
        let msg = V3Message::new(global, usm.encode().unwrap(), scoped).unwrap();
        match auth_key {
            Some(key) => {
                let mut bytes = msg.encode().unwrap().to_vec();
                let (offset, len) = UsmSecurityParams::find_auth_params_offset(&bytes).unwrap();
                authenticate_message(&key, &mut bytes, offset, len).unwrap();
                Bytes::from(bytes)
            }
            None => msg.encode().unwrap(),
        }
    }

    fn build_rediscovery_race_authenticated_response(request: V3Message) -> Bytes {
        let msg_id = request.global_data.msg_id;
        let scoped_request = match request.data {
            V3MessageData::Plaintext(scoped) => scoped,
            V3MessageData::Encrypted(_) => panic!("expected authNoPriv request"),
        };
        let global = MsgGlobalData::new(
            msg_id,
            crate::MessageSize::new(65507).unwrap(),
            MsgFlags::new(SecurityLevel::AuthNoPriv, false),
        )
        .unwrap();
        let auth_key =
            LocalizedKey::from_password(AuthProtocol::Sha1, b"authpass12345678", ENGINE_ID)
                .unwrap();
        let usm = UsmSecurityParams::new(
            Bytes::from_static(ENGINE_ID),
            1,
            1100,
            Bytes::from_static(b"user"),
        )
        .unwrap()
        .with_auth_placeholder(auth_key.mac_len())
        .unwrap();
        let scoped = ScopedPdu::new(
            scoped_request.context_engine_id,
            scoped_request.context_name,
            Pdu::response(scoped_request.pdu.request_id, 0, 0, vec![]),
        );
        let mut response = V3Message::new(global, usm.encode().unwrap(), scoped)
            .unwrap()
            .encode()
            .unwrap()
            .to_vec();
        let (offset, len) = UsmSecurityParams::find_auth_params_offset(&response).unwrap();
        authenticate_message(&auth_key, &mut response, offset, len).unwrap();
        Bytes::from(response)
    }

    fn build_rediscovery_race_discovery_response(request: V3Message) -> Bytes {
        let global = MsgGlobalData::new(
            request.global_data.msg_id,
            crate::MessageSize::new(65507).unwrap(),
            MsgFlags::new(SecurityLevel::NoAuthNoPriv, false),
        )
        .unwrap();
        let usm = UsmSecurityParams::new(
            Bytes::from_static(REPLACEMENT_ENGINE_ID),
            9,
            9000,
            Bytes::new(),
        )
        .unwrap();
        let report = Pdu::standard(
            crate::pdu::StandardPduType::Report,
            1,
            0,
            0,
            vec![crate::VarBind::new(
                crate::v3::report_oids::unknown_engine_ids(),
                crate::Value::Counter32(1),
            )],
        );
        let scoped = ScopedPdu::new(
            Bytes::from_static(REPLACEMENT_ENGINE_ID),
            Bytes::new(),
            report,
        );
        V3Message::new(global, usm.encode().unwrap(), scoped)
            .unwrap()
            .encode()
            .unwrap()
    }

    fn build_deferred_update_response(request_data: &[u8], response_number: u32) -> Bytes {
        let request = V3Message::decode(
            Bytes::copy_from_slice(request_data),
            crate::DecodeConfig::default(),
        )
        .unwrap()
        .value;
        let scoped_request = match request.data {
            V3MessageData::Plaintext(scoped) => scoped,
            V3MessageData::Encrypted(_) => panic!("expected authNoPriv request"),
        };
        // The correction Report and the potentially stale Response both
        // advertise less room than the concurrent, newer Response.
        let (level, capacity, engine_time, pdu) = match response_number {
            0 => (
                SecurityLevel::NoAuthNoPriv,
                484,
                1100,
                Pdu::standard(
                    crate::pdu::StandardPduType::Report,
                    0,
                    0,
                    0,
                    vec![crate::VarBind::new(
                        crate::v3::report_oids::not_in_time_windows(),
                        crate::Value::Counter32(1),
                    )],
                ),
            ),
            1 => (
                SecurityLevel::AuthNoPriv,
                900,
                1100,
                Pdu::response(scoped_request.pdu.request_id, 0, 0, vec![]),
            ),
            2 => (
                SecurityLevel::AuthNoPriv,
                1472,
                1400,
                Pdu::response(scoped_request.pdu.request_id, 0, 0, vec![]),
            ),
            _ => panic!("unexpected deferred-update response {response_number}"),
        };
        let global = MsgGlobalData::new(
            request.global_data.msg_id,
            MessageSize::new(capacity).unwrap(),
            MsgFlags::new(level, false),
        )
        .unwrap();
        let auth_key = (level == SecurityLevel::AuthNoPriv).then(|| {
            LocalizedKey::from_password(AuthProtocol::Sha1, b"authpass12345678", ENGINE_ID).unwrap()
        });
        let mut usm = UsmSecurityParams::new(
            Bytes::from_static(ENGINE_ID),
            1,
            engine_time,
            Bytes::from_static(b"user"),
        )
        .unwrap();
        if let Some(key) = &auth_key {
            usm = usm.with_auth_placeholder(key.mac_len()).unwrap();
        }
        let scoped = ScopedPdu::new(
            scoped_request.context_engine_id,
            scoped_request.context_name,
            pdu,
        );
        let mut response = V3Message::new(global, usm.encode().unwrap(), scoped)
            .unwrap()
            .encode()
            .unwrap()
            .to_vec();
        if let Some(key) = auth_key {
            let (offset, len) = UsmSecurityParams::find_auth_params_offset(&response).unwrap();
            authenticate_message(&key, &mut response, offset, len).unwrap();
        }
        Bytes::from(response)
    }

    /// Build a client over `response` with engine state (and derived keys,
    /// when authenticated) preset so no discovery round-trip runs.
    fn canned_client(
        response: Bytes,
        engine_boots: u32,
        engine_time: u32,
        security: UsmConfig,
    ) -> Client<CannedTransport> {
        let config = ClientConfig {
            auth: crate::Auth::Usm(security.clone()),
            ..ClientConfig::default()
        };
        let client =
            Client::new(CannedTransport::new(response), config).expect("valid client config");
        {
            let state = EngineState::new(Bytes::from_static(ENGINE_ID), engine_boots, engine_time);
            let derived_keys = security.derive_keys(ENGINE_ID).unwrap();
            *client.inner.engine.write().unwrap() = Some(ClientEngine::new(state, derived_keys));
        }
        client
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn v3_acceptance_rechecks_time_after_concurrent_advancement() {
        let transport = DeferredUpdateTransport::new();
        let security = UsmConfig::new("user")
            .auth(AuthProtocol::Sha1, "authpass12345678")
            .unwrap();
        let cache = Arc::new(EngineCache::new());
        let config = ClientConfig {
            auth: crate::Auth::Usm(security.clone()),
            retry: crate::client::Retry::none(),
            allow_unauthenticated_v3_time_correction: true,
            ..ClientConfig::default()
        };
        let client = Client::with_engine_cache(transport, config, cache.clone())
            .expect("valid client config");
        let state = EngineState::new(Bytes::from_static(ENGINE_ID), 1, 1000);
        let derived_keys = security.derive_keys(ENGINE_ID).unwrap();
        cache.insert_state(client.cache_target(), state.clone());
        *client.inner.engine.write().unwrap() = Some(ClientEngine::new(state, derived_keys));

        let (candidate_checked_tx, candidate_checked_rx) = std::sync::mpsc::channel();
        let (advancement_complete_tx, advancement_complete_rx) = std::sync::mpsc::channel();
        let advancement_complete_rx = std::sync::Mutex::new(advancement_complete_rx);
        let first_authenticated_response = AtomicBool::new(true);
        *client
            .inner
            .authenticated_response_validated_hook
            .write()
            .unwrap() = Some(Arc::new(move || {
            if !first_authenticated_response.swap(false, Ordering::SeqCst) {
                return;
            }
            candidate_checked_tx
                .send(())
                .expect("candidate-check waiter dropped");
            advancement_complete_rx
                .lock()
                .expect("advancement-complete lock poisoned")
                .recv_timeout(Duration::from_secs(5))
                .expect("concurrent advancement did not complete");
        }));

        let stale_client = client.clone();
        let stale_request = tokio::spawn(async move {
            stale_client
                .send_request(Pdu::get_request(1, &[oid!(1, 3, 6, 1, 1)]))
                .await
        });
        tokio::task::spawn_blocking(move || {
            candidate_checked_rx.recv_timeout(Duration::from_secs(5))
        })
        .await
        .expect("candidate-check waiter panicked")
        .expect("authenticated candidate validation did not complete");

        client
            .send_request(Pdu::get_request(2, &[oid!(1, 3, 6, 1, 1)]))
            .await
            .expect("concurrent response should advance trusted time");
        advancement_complete_tx
            .send(())
            .expect("advancement-complete waiter dropped");

        let err = stale_request.await.unwrap().unwrap_err();
        assert!(matches!(err.exchange_source(), Error::Auth { .. }));
        let [prior] = err
            .response_metadata()
            .unwrap()
            .received_messages
            .as_slice()
        else {
            panic!("retain the correction Report, excluding the concurrently stale Response")
        };
        assert_eq!(prior.pdu_type, PduType::Report);
        let engine = client.inner.engine.read().unwrap();
        let trusted = engine.as_ref().unwrap().state.authenticated_time().unwrap();
        assert_eq!(trusted.latest_received_time(), 1400);
        assert_eq!(engine.as_ref().unwrap().state.msg_max_size(), 1472);
        let cached = cache.get(client.cache_target()).unwrap();
        assert_eq!(
            cached.authenticated_time().unwrap().latest_received_time(),
            1400
        );
        assert_eq!(cached.msg_max_size(), 1472);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v3_accepted_authenticated_response_restores_mapping_cleared_after_validation() {
        let transport = DeferredUpdateTransport::new();
        let security = UsmConfig::new("user")
            .auth(AuthProtocol::Sha1, "authpass12345678")
            .unwrap();
        let cache = Arc::new(EngineCache::new());
        let config = ClientConfig {
            auth: crate::Auth::Usm(security.clone()),
            retry: crate::client::Retry::none(),
            allow_unauthenticated_v3_time_correction: true,
            ..ClientConfig::default()
        };
        let client = Client::with_engine_cache(transport, config, cache.clone())
            .expect("valid client config");
        let state = EngineState::new(Bytes::from_static(ENGINE_ID), 1, 1000);
        let derived_keys = security.derive_keys(ENGINE_ID).unwrap();
        cache.insert_state(client.cache_target(), state.clone());
        *client.inner.engine.write().unwrap() = Some(ClientEngine::new(state, derived_keys));

        let hook_cache = Arc::clone(&cache);
        *client
            .inner
            .authenticated_response_validated_hook
            .write()
            .unwrap() = Some(Arc::new(move || hook_cache.clear()));

        client
            .send_request(Pdu::get_request(1, &[oid!(1, 3, 6, 1, 1)]))
            .await
            .expect("authenticated response should restore the cleared mapping");

        let cached = cache.get(client.cache_target()).expect("restored mapping");
        assert_eq!(cached.engine_id(), ENGINE_ID);
        assert_eq!(cached.msg_max_size(), 900);
        assert_eq!(
            cached.authenticated_time().unwrap().latest_received_time(),
            1100
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn v3_rediscovery_between_clock_publication_and_delivery_preserves_new_generation() {
        let transport = RediscoveryRaceTransport::new();
        let security = UsmConfig::new("user")
            .auth(AuthProtocol::Sha1, "authpass12345678")
            .unwrap();
        let cache = Arc::new(EngineCache::new());
        let config = ClientConfig {
            auth: crate::Auth::Usm(security.clone()),
            retry: crate::client::Retry::none(),
            ..ClientConfig::default()
        };
        let client = Client::with_engine_cache(transport, config, cache.clone())
            .expect("valid client config");
        let state = EngineState::new(Bytes::from_static(ENGINE_ID), 1, 1000);
        let derived_keys = security.derive_keys(ENGINE_ID).unwrap();
        cache.insert_state(client.cache_target(), state.clone());
        *client.inner.engine.write().unwrap() = Some(ClientEngine::new(state, derived_keys));

        let response_validated = Arc::new(Barrier::new(2));
        let allow_delivery = Arc::new(Barrier::new(2));
        let hook_response_validated = Arc::clone(&response_validated);
        let hook_allow_delivery = Arc::clone(&allow_delivery);
        *client
            .inner
            .authenticated_response_validated_hook
            .write()
            .unwrap() = Some(Arc::new(move || {
            hook_response_validated.wait();
            hook_allow_delivery.wait();
        }));

        let stale_client = client.clone();
        let stale_request = tokio::spawn(async move {
            stale_client
                .send_request(Pdu::get_request(1, &[oid!(1, 3, 6, 1, 1)]))
                .await
        });
        tokio::task::spawn_blocking(move || response_validated.wait())
            .await
            .expect("response-validation barrier waiter panicked");

        let published_time = cache.get(client.cache_target()).and_then(|cached| {
            cached
                .authenticated_time()
                .map(|time| time.latest_received_time())
        });
        let rediscovery = client.rediscover_engine().await;
        tokio::task::spawn_blocking(move || allow_delivery.wait())
            .await
            .expect("delivery barrier waiter panicked");
        rediscovery.expect("rediscovery should install the replacement engine");
        assert_eq!(published_time, Some(1100));

        let err = stale_request.await.unwrap().unwrap_err();
        assert!(matches!(
            err.exchange_source(),
            Error::MalformedResponse { .. }
        ));
        assert!(
            err.response_metadata().is_none(),
            "identity-conflicted response is not accepted"
        );
        let engine = client.inner.engine.read().unwrap();
        let state = &engine.as_ref().unwrap().state;
        assert_eq!(state.engine_id(), REPLACEMENT_ENGINE_ID);
        assert!(state.authenticated_time().is_none());
        let cached = cache.get(client.cache_target()).unwrap();
        assert_eq!(cached.engine_id(), REPLACEMENT_ENGINE_ID);
        assert!(cached.authenticated_time().is_none());
    }

    /// RFC 3412 Section 6.3: an outgoing request advertises the manager's own
    /// receive capacity (the transport's `receive_capacity`), not the remote
    /// engine's cached advertised limit.
    #[tokio::test]
    async fn v3_advertises_local_receive_capacity_not_remote() {
        let security = UsmConfig::new("user")
            .auth(AuthProtocol::Sha1, "authpass12345678")
            .unwrap();
        let transport = CannedTransport {
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
            response: Bytes::new(),
            max_size: 1400,
            send_size: crate::MAX_UDP_PAYLOAD,
            sends: Arc::new(AtomicUsize::new(0)),
        };
        let config = ClientConfig {
            auth: crate::Auth::Usm(security.clone()),
            ..ClientConfig::default()
        };
        let client = Client::new(transport, config).expect("valid client config");
        {
            // Cached remote capacity differs from the local transport limit.
            let state = EngineState::with_msg_max_size(
                Bytes::from_static(ENGINE_ID),
                5,
                1000,
                crate::MessageSize::new(9000).unwrap(),
            );
            let derived_keys = security.derive_keys(ENGINE_ID).unwrap();
            *client.inner.engine.write().unwrap() = Some(ClientEngine::new(state, derived_keys));
        }

        let pdu = Pdu::get_request(123, &[oid!(1, 3, 6, 1, 1)]);
        let request = client
            .build_v3_message(&pdu, 1, None, RequestScope::Command)
            .unwrap();
        let msg = V3Message::decode(request.data, crate::DecodeConfig::default())
            .unwrap()
            .value;
        assert_eq!(
            msg.global_data.msg_max_size, 1400,
            "request must advertise the local transport capacity, not the remote's cached 9000"
        );
        assert_eq!(
            client.inner.transport.send_capacity(),
            crate::MAX_UDP_PAYLOAD
        );
        let error = client
            .enforce_outbound_size(9001, Some(crate::MessageSize::new(9000).unwrap()))
            .unwrap_err();
        assert!(matches!(
            *error,
            Error::OutboundMessageTooLarge {
                size: 9001,
                limit: 9000
            }
        ));
    }

    #[tokio::test]
    async fn v3_atomic_request_enforces_exact_remote_receive_boundary_before_send() {
        let security = UsmConfig::new("user");
        let response = build_response(PduType::Response, 123, 1, 1001, None);
        let client = canned_client(response, 1, 1000, security.clone());

        let pdu_with_encoded_size = |wanted: usize| {
            (0..1024).find_map(|length| {
                let pdu = Pdu::set_request(
                    123,
                    vec![crate::VarBind::new(
                        oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
                        crate::Value::OctetString(Bytes::from(vec![0; length])),
                    )],
                );
                let encoded = client
                    .build_v3_message(&pdu, 99, None, RequestScope::Command)
                    .unwrap();
                (encoded.data.len() == wanted).then_some(pdu)
            })
        };
        let exact_pdu = pdu_with_encoded_size(484).expect("construct exact-boundary request");
        let oversized_pdu =
            pdu_with_encoded_size(485).expect("construct one-byte-oversized request");

        let remote_capacity = crate::MessageSize::new(484).unwrap();
        let state =
            EngineState::with_msg_max_size(Bytes::from_static(ENGINE_ID), 1, 1000, remote_capacity);
        let derived_keys = security.derive_keys(ENGINE_ID).unwrap();
        *client.inner.engine.write().unwrap() = Some(ClientEngine::new(state, derived_keys));

        client.send_request(exact_pdu).await.unwrap();
        assert_eq!(client.inner.transport.sends.load(Ordering::Relaxed), 1);

        let error = client.send_request(oversized_pdu).await.unwrap_err();
        assert!(matches!(
            *error,
            Error::OutboundMessageTooLarge {
                size: 485,
                limit: 484
            }
        ));
        assert_eq!(
            client.inner.transport.sends.load(Ordering::Relaxed),
            1,
            "oversized request must be rejected before transport send"
        );
    }

    /// A received message claiming authentication on a client configured
    /// without authentication must be rejected for the missing capability,
    /// not processed unauthenticated (RFC 3412 Section 7.2 processes at the
    /// received level).
    #[tokio::test(start_paused = true)]
    async fn v3_noauth_client_rejects_received_auth_response() {
        let pdu = Pdu::get_request(123, &[oid!(1, 3, 6, 1, 1)]);
        let response = build_response(PduType::Response, 123, 1, 1001, Some(b"authpass12345678"));
        let client = canned_client(response, 1, 1000, UsmConfig::new("user"));

        let err = client.send_request(pdu).await.unwrap_err();
        assert!(
            matches!(*err, Error::Timeout(_)),
            "single-response transport must exhaust the rejected unverifiable candidate, got: {err}"
        );
    }

    /// RFC 3416 Section 4.2: an echoed request-type PDU with a matching
    /// request-id is not a Response and must be rejected.
    #[tokio::test(start_paused = true)]
    async fn v3_rejects_echoed_request_pdu() {
        let pdu = Pdu::get_request(123, &[oid!(1, 3, 6, 1, 1)]);
        let response = build_response(PduType::GetRequest, 123, 0, 0, None);
        let client = canned_client(response, 1, 1000, UsmConfig::new("user"));

        let err = client.send_request(pdu).await.unwrap_err();
        assert!(
            matches!(*err, Error::Timeout(_)),
            "expected Timeout after the rejected candidate, got: {err}"
        );
    }

    /// Control for the timeliness test: an authenticated response with a
    /// fresh engine time passes.
    #[tokio::test]
    async fn v3_accepts_timely_authenticated_response() {
        let security = UsmConfig::new("user")
            .auth(AuthProtocol::Sha1, "authpass12345678")
            .unwrap();
        let pdu = Pdu::get_request(123, &[oid!(1, 3, 6, 1, 1)]);
        let response = build_response(PduType::Response, 123, 1, 1200, Some(b"authpass12345678"));
        let client = canned_client(response, 1, 1000, security);

        let result = client.send_request(pdu).await;
        assert!(result.is_ok(), "expected Ok, got: {:?}", result.err());
    }

    #[tokio::test(start_paused = true)]
    async fn v3_latches_authenticated_max_boots_even_when_the_response_is_rejected() {
        let max = crate::v3::MAX_ENGINE_TIME;
        let security = UsmConfig::new("user")
            .auth(AuthProtocol::Sha1, "authpass12345678")
            .unwrap();
        for cache in [None, Some(Arc::new(EngineCache::new()))] {
            let reply = build_response(PduType::Response, 123, max, 10, Some(b"authpass12345678"));
            let client = Client::with_optional_engine_cache(
                CannedTransport::new(reply),
                ClientConfig {
                    auth: crate::Auth::Usm(security.clone()),
                    ..ClientConfig::default()
                },
                cache.clone(),
                true,
            )
            .unwrap();
            let state = EngineState::new(Bytes::from_static(ENGINE_ID), 1, 1000);
            let alias = (
                TransportKind::Udp,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 1161)),
            );
            if let Some(cache) = &cache {
                cache.insert_state(client.cache_target(), state.clone());
                cache.insert_state(alias, state.clone());
            }
            let keys = security.derive_keys(ENGINE_ID).unwrap();
            *client.inner.engine.write().unwrap() = Some(ClientEngine::new(state, keys));

            let error = client
                .send_request(Pdu::get_request(123, &[oid!(1, 3, 6, 1)]))
                .await
                .unwrap_err();
            assert!(matches!(*error, Error::Timeout(_)));
            let engine = client.inner.engine.read().unwrap();
            let clock = engine.as_ref().unwrap().state.authenticated_time().unwrap();
            assert_eq!((clock.boots(), clock.latest_received_time()), (max, 10));
            if let Some(cache) = &cache {
                let shared = cache.get(alias).unwrap();
                let clock = shared.authenticated_time().unwrap();
                assert_eq!((clock.boots(), clock.latest_received_time()), (max, 10));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn v3_clock_publication_precedes_pdu_request_id_correlation() {
        let security = UsmConfig::new("user")
            .auth(AuthProtocol::Sha1, "authpass12345678")
            .unwrap();
        let reply = build_response(PduType::Response, 124, 1, 1400, Some(b"authpass12345678"));
        let client = canned_client(reply, 1, 1000, security);

        let error = client
            .send_request(Pdu::get_request(123, &[oid!(1, 3, 6, 1)]))
            .await
            .unwrap_err();
        assert!(matches!(*error, Error::Timeout(_)));
        let engine = client.inner.engine.read().unwrap();
        let clock = engine.as_ref().unwrap().state.authenticated_time().unwrap();
        assert_eq!(clock.latest_received_time(), 1400);
    }

    #[tokio::test(start_paused = true)]
    async fn v3_auth_priv_updates_clock_even_if_scoped_pdu_cannot_be_decoded() {
        let security = UsmConfig::new("user")
            .auth_priv(
                AuthProtocol::Sha1,
                "authpass12345678",
                crate::PrivProtocol::Aes128,
                "privpass12345678",
            )
            .unwrap();
        let keys = security.derive_keys(ENGINE_ID).unwrap();
        let auth_key = keys.auth_key.as_ref().unwrap();
        let usm = UsmSecurityParams::new(ENGINE_ID, 1, 1400, "user")
            .unwrap()
            .with_auth_placeholder(auth_key.mac_len())
            .unwrap()
            .with_priv_params(&[0; 8][..])
            .unwrap();
        let mut wire = V3Message::new_with_opaque_encrypted_scoped_pdu(
            MsgGlobalData::new(
                99,
                crate::MessageSize::new(65507).unwrap(),
                MsgFlags::new(SecurityLevel::AuthPriv, false),
            )
            .unwrap(),
            usm.encode().unwrap(),
            Bytes::from_static(b"x"),
        )
        .unwrap()
        .encode()
        .unwrap()
        .to_vec();
        let (offset, len) = UsmSecurityParams::find_auth_params_offset(&wire).unwrap();
        authenticate_message(auth_key, &mut wire, offset, len).unwrap();

        let client = canned_client(wire.into(), 1, 1000, security);
        let error = client
            .send_request(Pdu::get_request(123, &[oid!(1, 3, 6, 1)]))
            .await
            .unwrap_err();
        assert!(matches!(*error, Error::Timeout(_)));
        let engine = client.inner.engine.read().unwrap();
        assert_eq!(
            engine
                .as_ref()
                .unwrap()
                .state
                .authenticated_time()
                .unwrap()
                .latest_received_time(),
            1400
        );
    }

    #[test]
    fn v3_verified_clock_survives_a_rebound_shared_target_mapping() {
        let engine_id = Bytes::from_static(ENGINE_ID);
        let mut state = EngineState::new(engine_id.clone(), 1, 1000);
        let cache = EngineCache::new();
        let target = (
            TransportKind::Udp,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
        );
        let alias = (
            TransportKind::Udp,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 1161)),
        );
        cache.insert_state(target, state.clone());
        cache.insert_state(alias, state.clone());
        let rebound = EngineState::new(Bytes::from_static(REPLACEMENT_ENGINE_ID), 1, 1200);
        cache.replace_target(target, rebound.clone());

        assert_eq!(
            check_and_update_engine_timeliness(
                &mut state,
                Some(&cache),
                target,
                &engine_id,
                1,
                1400,
                TimelinessStage::Usm,
            ),
            EngineTimelinessOutcome::IdentityConflict,
        );
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1400
        );
        assert_eq!(
            cache
                .get(alias)
                .unwrap()
                .authenticated_time()
                .unwrap()
                .latest_received_time(),
            1400
        );
        let mapped = cache.get(target).unwrap();
        assert_eq!(mapped.engine_id(), rebound.engine_id());
        assert_eq!(
            mapped.authenticated_time().unwrap().latest_received_time(),
            1200
        );
    }

    #[test]
    fn v3_verified_clock_cannot_publish_to_a_replaced_generation() {
        let security = UsmConfig::new("user")
            .auth(AuthProtocol::Sha1, "authpass12345678")
            .unwrap();
        let reply = build_response(PduType::Response, 123, 1, 1400, Some(b"authpass12345678"));
        let client = canned_client(reply.clone(), 1, 1000, security.clone());
        let decoded = V3Message::decode(reply.clone(), crate::DecodeConfig::DEFAULT)
            .unwrap()
            .value;
        let usm = UsmSecurityParams::decode(
            decoded.security_params().clone(),
            crate::DecodeConfig::DEFAULT,
        )
        .unwrap()
        .value;
        let old_generation = client
            .verify_response_security(&reply, &usm, SecurityLevel::AuthNoPriv, None)
            .unwrap();
        let replacement = EngineState::new(Bytes::from_static(ENGINE_ID), 1, 1200);
        let replacement_keys = security.derive_keys(ENGINE_ID).unwrap();
        *client.inner.engine.write().unwrap() =
            Some(ClientEngine::new(replacement, replacement_keys));

        assert_eq!(
            client
                .process_authenticated_time(&old_generation, &usm, TimelinessStage::Usm)
                .unwrap(),
            EngineTimelinessOutcome::IdentityConflict,
        );
        let engine = client.inner.engine.read().unwrap();
        let clock = engine.as_ref().unwrap().state.authenticated_time().unwrap();
        assert_eq!(clock.latest_received_time(), 1200);
    }

    /// RFC 3414 Section 3.2 Step 7b: an authenticated response whose engine
    /// time is more than 150 seconds behind the local notion is a replay and
    /// must be rejected.
    #[tokio::test(start_paused = true)]
    async fn v3_rejects_stale_authenticated_response() {
        let security = UsmConfig::new("user")
            .auth(AuthProtocol::Sha1, "authpass12345678")
            .unwrap();
        let pdu = Pdu::get_request(123, &[oid!(1, 3, 6, 1, 1)]);
        // Local notion is time 1000; 500 is beyond the 150-second window.
        let response = build_response(PduType::Response, 123, 1, 500, Some(b"authpass12345678"));
        let client = canned_client(response, 1, 1000, security);

        let err = client.send_request(pdu).await.unwrap_err();
        assert!(
            matches!(*err, Error::Timeout(_)),
            "single-response transport must exhaust the rejected stale candidate, got: {err}"
        );
    }
}
