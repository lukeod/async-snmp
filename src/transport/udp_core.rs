//! Core infrastructure for UDP response correlation.
//!
//! Provides a sharded pending request map with per-request wakeup.

use bytes::Bytes;
use smallvec::SmallVec;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;
use tokio::sync::{Notify, OwnedSemaphorePermit};
use tokio::time::Instant;

use super::{
    Candidate, CorrelationEnvelope, CorrelationRejection, MessageDisposition, RequestRegistration,
    ResponseIdentity, correlation_ids, diagnostic_ids, trace_correlation_rejection,
};
use crate::error::{Error, Result};

const SHARDS: usize = 64;
const MAX_PARKED_CANDIDATES: usize = 16;

/// Sharded pending request tracking with per-request wakeup.
///
/// Uses 64 shards to reduce lock contention under high load.
/// Each pending request has its own [`Notify`], so delivering a
/// response wakes only the task waiting for that specific request.
pub struct UdpCore {
    observation: super::observation::Observation,
    shards: Box<[Shard; SHARDS]>,
    stats: CoreStats,
    /// Set when the owning transport shuts down; waiters fail immediately.
    closed: AtomicBool,
    deduplicate_candidates: bool,
}

/// Counters for transport health monitoring.
struct CoreStats {
    /// Datagrams successfully correlated and queued for a pending request.
    correlated_datagrams: AtomicU64,
    /// Counted once per registration by `RegistrationOwner::note_expired`.
    expired_registrations: AtomicU64,
    /// Datagrams discarded because they were late, duplicate, unregistered,
    /// over queue capacity, or rejected by source/community correlation.
    discarded_datagrams: AtomicU64,
    /// Datagrams from which no request ID could be extracted.
    malformed_datagrams: AtomicU64,
}

/// UDP endpoint statistics.
///
/// These cumulative counters are shared by every transport, handle, client,
/// and control capability using the same UDP endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct UdpStats {
    /// Datagrams successfully correlated and queued for a pending request.
    pub correlated_datagrams: u64,
    /// Registrations whose send or response deadline expired at the transport.
    /// SNMPv3 retries share a registration, which counts at most once.
    /// If the client times out waiting for a reply while the registration
    /// still accepts responses, that attempt timeout leaves the count unchanged.
    ///
    /// To count retry attempts, use `tracker.snapshot().timeout_retries.started`
    /// with an [`AttemptTracker`](crate::AttemptTracker).
    pub expired_registrations: u64,
    /// Datagrams discarded because they were late, duplicate, unregistered,
    /// over queue capacity, or rejected by source/community correlation.
    pub discarded_datagrams: u64,
    /// Datagrams from which no request ID could be extracted.
    pub malformed_datagrams: u64,
}

struct Shard {
    pending: Mutex<HashMap<i32, PendingEntry>>,
}

struct RegistrationOwner {
    /// Timing remains available after periodic cleanup removes map entries.
    registered_at: Instant,
    // Only the end of the whole exchange permits ID reuse. The per-attempt
    // response deadline can move when a retry starts. Without an overall
    // deadline, the window retains its IDs until acceptance or drop.
    expires_at: Option<Instant>,
    expired: AtomicBool,
    notify: Notify,
    registration: RequestRegistration,
}

impl RegistrationOwner {
    fn expired_at(&self, now: Instant) -> bool {
        self.expires_at.is_some_and(|deadline| deadline <= now)
    }

    fn note_expired(&self, stats: &CoreStats) {
        if !self.expired.swap(true, Ordering::AcqRel) {
            stats.expired_registrations.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn elapsed(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.registered_at)
    }
}

struct ResponseCandidate {
    packet: crate::ReceivedPacket,
    // Retained through validation; accepted public values are caller-owned and
    // no longer count against transport buffering.
    _permit: Option<super::framing::BufferPermits>,
}

struct CandidateIdentity {
    request_id: i32,
    envelope: Option<CorrelationEnvelope>,
    checked: Option<ResponseIdentity>,
}

enum Delivery {
    Queued,
    Unmatched,
    Rejected(CorrelationRejection),
}

struct ResponseSlot {
    /// Current attempt's response deadline, including any retry backoff.
    deadline: Instant,
    responses: VecDeque<ResponseCandidate>,
    // Snapshot for dispatch, which holds a shard and cannot lock the window.
    retired_ids: Arc<[i32]>,
    owner: Arc<RegistrationOwner>,
    /// Configured target, used by conditional community rewrite policy.
    target_source: SocketAddr,
    /// When true, only responses from exactly the target are delivered.
    strict_source: bool,
}

impl ResponseSlot {
    // A retry can still use these IDs after the queue's retention deadline.
    fn discard_expired_responses(&mut self, now: Instant, stats: &CoreStats) {
        if self.deadline <= now && !self.responses.is_empty() {
            self.responses.clear();
            self.owner.note_expired(stats);
        }
    }
}

/// A shallow identity check bound to one input and immutable registration owner.
pub(crate) struct CandidateRegistration {
    primary: i32,
    request_id: i32,
    owner: Arc<RegistrationOwner>,
    wire: Bytes,
    reception_id: crate::ReceptionId,
    source: SocketAddr,
    envelope: CorrelationEnvelope,
    identity: ResponseIdentity,
}

impl CandidateRegistration {
    pub(crate) fn registration(&self) -> &RequestRegistration {
        &self.owner.registration
    }

    fn matches(&self, packet: &crate::ReceivedPacket) -> bool {
        self.reception_id == packet.info().reception_id()
            && self.source == packet.info().peer_addr()
            && self.wire.as_ptr() == packet.bytes().as_ptr()
            && self.wire.len() == packet.bytes().len()
    }
}

enum PendingEntry {
    Slot(ResponseSlot),
    /// Each retry's msgID points to the first transmission's queue.
    Alias {
        primary: i32,
        owner: Arc<RegistrationOwner>,
    },
}

impl PendingEntry {
    fn owner(&self) -> &Arc<RegistrationOwner> {
        match self {
            Self::Slot(slot) => &slot.owner,
            Self::Alias { owner, .. } => owner,
        }
    }
}

/// One SNMPv3 exchange on a single prepared peer. The client retains this
/// across attempts, including the gap between dropping and starting waits.
pub(crate) struct CorrelationWindow {
    expires_at: Option<Instant>,
    state: Mutex<WindowState>,
}

#[derive(Default)]
struct WindowState {
    binding: Option<WindowBinding>,
    ids: SmallVec<[i32; 4]>,
    retired_ids: Arc<[i32]>,
}

struct WindowBinding {
    core: Weak<UdpCore>,
    owner: Arc<RegistrationOwner>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl WindowBinding {
    fn add_retry(
        &self,
        core: &Arc<UdpCore>,
        request: &RequestRegistration,
        target: SocketAddr,
        strict: bool,
    ) -> Result<()> {
        if !self.core.ptr_eq(&Arc::downgrade(core)) {
            return Err(Error::Config("retry changed manager endpoint".into()).boxed());
        }
        let primary = self.owner.registration.request_id();
        // Release the queue's shard before locking the new ID's shard.
        {
            let mut pending = core.shard(primary).pending.lock().unwrap();
            let Some(PendingEntry::Slot(slot)) = pending
                .get_mut(&primary)
                .filter(|entry| Arc::ptr_eq(entry.owner(), &self.owner))
            else {
                let elapsed = self.owner.elapsed(Instant::now());
                return Err(Error::Timeout(crate::Timeout::new(target, elapsed, 0)).boxed());
            };
            if slot.target_source != target || slot.strict_source != strict {
                return Err(Error::Config("retry changed manager peer".into()).boxed());
            }
            // MessageManager has no periodic cleanup. Check the old deadline
            // before extending the queue's lifetime on every transport.
            slot.discard_expired_responses(Instant::now(), &core.stats);
            slot.deadline = request.response_deadline;
        }
        core.install(
            request.request_id(),
            PendingEntry::Alias {
                primary,
                owner: self.owner.clone(),
            },
            target,
        )
    }
}

impl CorrelationWindow {
    pub(crate) fn new(expires_at: Option<Instant>) -> Arc<Self> {
        Arc::new(Self {
            expires_at,
            state: Mutex::default(),
        })
    }

    pub(super) fn is_registered(&self) -> bool {
        self.state.lock().unwrap().binding.is_some()
    }

    fn finish(&self) {
        // Retire all IDs on acceptance even if the caller still holds the
        // window while processing a Report. Cancellation drops the same state.
        let state = std::mem::take(&mut *self.state.lock().unwrap());
        drop(state);
    }

    pub(crate) fn contains(&self, id: i32) -> bool {
        let state = self.state.lock().unwrap();
        state.ids.contains(&id) && !state.retired_ids.contains(&id)
    }

    pub(crate) fn is_retired(&self, id: i32) -> bool {
        self.state.lock().unwrap().retired_ids.contains(&id)
    }

    /// Stop matching one transmission. Keep all reservations until cleanup
    /// because the primary ID hosts the queue for existing and future retries.
    pub(crate) fn retire(&self, id: i32) {
        let mut state = self.state.lock().unwrap();
        if !state.ids.contains(&id) || state.retired_ids.contains(&id) {
            return;
        }
        state.retired_ids = state.retired_ids.iter().copied().chain([id]).collect();
        if let Some(binding) = &state.binding
            && let Some(core) = binding.core.upgrade()
        {
            let primary = binding.owner.registration.request_id();
            let mut pending = core.shard(primary).pending.lock().unwrap();
            if let Some(PendingEntry::Slot(slot)) = pending.get_mut(&primary)
                && Arc::ptr_eq(&slot.owner, &binding.owner)
            {
                slot.retired_ids = state.retired_ids.clone();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn record_scripted(&self, id: i32) {
        self.state.lock().unwrap().ids.push(id);
    }
}

impl std::fmt::Debug for CorrelationWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CorrelationWindow").finish_non_exhaustive()
    }
}

impl Drop for WindowState {
    fn drop(&mut self) {
        if let Some(binding) = &self.binding
            && let Some(core) = binding.core.upgrade()
        {
            for &id in &self.ids {
                core.remove_owned(id, &binding.owner);
            }
        }
    }
}

/// One attempt's wait. A window owns its entries and permit across retries.
pub(crate) struct UdpRegistration {
    core: Arc<UdpCore>,
    /// This transmission's wire ID. The owner holds the shared queue key.
    wire_id: i32,
    deadline: Instant,
    owner: Arc<RegistrationOwner>,
    correlation_window: Option<Arc<CorrelationWindow>>,
    _permit: Option<OwnedSemaphorePermit>,
    #[cfg(test)]
    after_empty_lookup: Option<fn(&UdpCore)>,
}

impl UdpRegistration {
    pub(super) fn diagnostic_ids(&self) -> (Option<i32>, Option<i32>) {
        match self.owner.registration.correlation {
            super::ResponseCorrelation::V3 => (None, Some(self.wire_id)),
            _ => (Some(self.wire_id), None),
        }
    }

    pub(crate) fn timeout_error(&self, target: SocketAddr) -> Box<Error> {
        let now = Instant::now();
        self.owner.note_expired(&self.core.stats);
        Error::Timeout(crate::Timeout::new(target, self.owner.elapsed(now), 0)).boxed()
    }

    /// Own this attempt until completion or cancellation. Dropping it releases
    /// the slot and permit unless a retry window owns them across attempts.
    pub(super) async fn wait_for_response_with<T, F>(
        self,
        target: SocketAddr,
        mut validate: F,
    ) -> Result<T>
    where
        F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>>,
    {
        let primary = self.owner.registration.request_id();
        let shard = self.core.shard(primary);
        let (request_id, message_id) = self.diagnostic_ids();

        loop {
            // Enforce the absolute deadline before offering even an already
            // parked candidate to the validator. In particular, a zero timeout
            // is an immediate timeout rather than a race with response delivery.
            let now = Instant::now();
            if now >= self.deadline {
                self.owner.note_expired(&self.core.stats);
                let elapsed = self.owner.elapsed(now);
                tracing::trace!(target: "async_snmp::transport", { request_id, message_id, %target, ?elapsed }, "transport timeout");
                return Err(Error::Timeout(crate::Timeout::new(target, elapsed, 0)).boxed());
            }

            // Take a parked candidate without removing the registration. This
            // allows validation to reject it while preserving the owner and
            // original deadline.
            let response = {
                let mut pending = shard.pending.lock().unwrap();
                if let Some(PendingEntry::Slot(slot)) = pending.get_mut(&primary)
                    && Arc::ptr_eq(&slot.owner, &self.owner)
                {
                    // Decide closure while holding the queue lock. Once we
                    // unlock, the reader can enqueue a final reply and close
                    // before we wait. Either event leaves a notify permit.
                    if slot.responses.is_empty() && self.core.closed.load(Ordering::Acquire) {
                        drop(pending);
                        tracing::trace!(target: "async_snmp::transport", { request_id, message_id, %target }, "transport shut down");
                        return Err(Error::Closed { target }.boxed());
                    }
                    slot.responses.pop_front()
                } else if self.core.closed.load(Ordering::Acquire) {
                    tracing::trace!(target: "async_snmp::transport", { request_id, message_id, %target }, "transport shut down (slot missing)");
                    return Err(Error::Closed { target }.boxed());
                } else {
                    let now = Instant::now();
                    self.owner.note_expired(&self.core.stats);
                    let elapsed = self.owner.elapsed(now);
                    tracing::trace!(target: "async_snmp::transport", { request_id, message_id, %target, ?elapsed }, "transport timeout (slot missing)");
                    return Err(Error::Timeout(crate::Timeout::new(target, elapsed, 0)).boxed());
                }
            };

            if let Some(ResponseCandidate { packet, _permit }) = response {
                let info = packet.info();
                let trace_data =
                    tracing::enabled!(target: "async_snmp::transport", tracing::Level::DEBUG)
                        .then(|| packet.bytes().clone());
                match validate(packet) {
                    Ok(Candidate::Accept(value)) => {
                        self.core
                            .observation
                            .disposition(info, MessageDisposition::CandidateValidated);
                        if let Some(window) = &self.correlation_window {
                            window.finish();
                        }
                        return Ok(value);
                    }
                    Ok(Candidate::Reject) => {
                        self.core
                            .observation
                            .disposition(info, MessageDisposition::CandidateRejected);
                        continue;
                    }
                    Err(error) => {
                        self.core
                            .observation
                            .disposition(info, MessageDisposition::ValidatorFailed);
                        if let Some(data) = trace_data {
                            let (request_id, message_id) = diagnostic_ids(&data);
                            tracing::debug!(target: "async_snmp::transport", stage = "validator", reason = %error.kind(), peer = %info.peer_addr(), transport = ?info.transport(), request_id, message_id, "response validator ended exchange");
                        }
                        return Err(error);
                    }
                }
            }

            #[cfg(test)]
            if let Some(hook) = self.after_empty_lookup {
                hook(&self.core);
            }

            tokio::select! {
                () = self.owner.notify.notified() => {}
                () = tokio::time::sleep_until(self.deadline) => {}
            }
        }
    }

    #[cfg(test)]
    async fn wait_for_response(self, target: SocketAddr) -> Result<(Bytes, SocketAddr)> {
        self.wait_for_response_with(target, |packet| {
            let (data, source) = packet.into_parts();
            Ok(Candidate::Accept((data, source.peer_addr())))
        })
        .await
    }
}

impl Drop for UdpRegistration {
    fn drop(&mut self) {
        if self.correlation_window.is_some() {
            return;
        }
        self.core.remove_owned(self.wire_id, &self.owner);
    }
}

impl UdpCore {
    pub(crate) fn with_observation(mut self, observation: super::observation::Observation) -> Self {
        self.observation = observation;
        self
    }
    /// Create a new `UdpCore` with empty shards.
    pub fn new() -> Self {
        Self::with_duplicate_filter(true)
    }

    pub(crate) fn for_stream() -> Self {
        Self::with_duplicate_filter(false)
    }

    fn with_duplicate_filter(deduplicate_candidates: bool) -> Self {
        let shards: Vec<Shard> = (0..SHARDS)
            .map(|_| Shard {
                pending: Mutex::new(HashMap::new()),
            })
            .collect();

        Self {
            observation: Default::default(),
            shards: shards
                .try_into()
                .unwrap_or_else(|_| unreachable!("Vec has exactly SHARDS elements")),
            stats: CoreStats {
                correlated_datagrams: AtomicU64::new(0),
                expired_registrations: AtomicU64::new(0),
                discarded_datagrams: AtomicU64::new(0),
                malformed_datagrams: AtomicU64::new(0),
            },
            closed: AtomicBool::new(false),
            deduplicate_candidates,
        }
    }

    /// Mark the core closed and wake all pending waiters.
    ///
    /// Called when the transport's recv loop exits. Waiters observe the
    /// closed flag and fail immediately instead of at their deadlines;
    /// any already-delivered response is still returned.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        for shard in self.shards.iter() {
            let owners: Vec<_> = shard
                .pending
                .lock()
                .unwrap()
                .values()
                .filter_map(|entry| match entry {
                    PendingEntry::Slot(slot) => Some(slot.owner.clone()),
                    PendingEntry::Alias { .. } => None,
                })
                .collect();
            for owner in owners {
                owner.notify.notify_one();
            }
        }
    }

    /// Get the shard for a given request ID.
    fn shard_index(request_id: i32) -> usize {
        request_id as usize % SHARDS
    }

    fn shard(&self, request_id: i32) -> &Shard {
        &self.shards[Self::shard_index(request_id)]
    }

    pub fn register(
        self: &Arc<Self>,
        registration: RequestRegistration,
        target_source: SocketAddr,
        strict_source: bool,
    ) -> Result<UdpRegistration> {
        self.register_admitted(registration, target_source, strict_source, None)
    }

    pub(super) fn register_admitted(
        self: &Arc<Self>,
        mut registration: RequestRegistration,
        target_source: SocketAddr,
        strict_source: bool,
        mut permit: Option<OwnedSemaphorePermit>,
    ) -> Result<UdpRegistration> {
        let strict_source = strict_source || registration.require_target_source;
        let id = registration.request_id();
        let deadline = registration.response_deadline;
        // The immutable owner can outlive the client while dispatch classifies
        // a frame. Never let it retain the window or its admission permit.
        let window = registration.correlation_window.take();
        let mut state = window.as_ref().map(|w| w.state.lock().unwrap());
        let owner = if let Some(state) = state.as_deref()
            && let Some(binding) = &state.binding
        {
            if state.ids.len() > crate::client::MAX_RETRIES as usize {
                return Err(Error::Config("too many SNMPv3 transmissions".into()).boxed());
            }
            binding.add_retry(self, &registration, target_source, strict_source)?;
            binding.owner.clone()
        } else {
            let owner = Arc::new(RegistrationOwner {
                registered_at: Instant::now(),
                expires_at: window.as_ref().map_or(Some(deadline), |w| w.expires_at),
                expired: AtomicBool::new(false),
                notify: Notify::new(),
                registration,
            });
            self.install(
                id,
                PendingEntry::Slot(ResponseSlot {
                    deadline,
                    responses: VecDeque::new(),
                    retired_ids: Arc::default(),
                    owner: owner.clone(),
                    target_source,
                    strict_source,
                }),
                target_source,
            )?;
            if let Some(state) = &mut state {
                state.binding = Some(WindowBinding {
                    core: Arc::downgrade(self),
                    owner: owner.clone(),
                    _permit: permit.take(),
                });
            }
            owner
        };
        if let Some(state) = &mut state {
            state.ids.push(id);
        }
        drop(state);
        Ok(UdpRegistration {
            core: self.clone(),
            wire_id: id,
            deadline,
            owner,
            correlation_window: window,
            _permit: permit,
            #[cfg(test)]
            after_empty_lookup: None,
        })
    }

    fn install(&self, id: i32, entry: PendingEntry, target: SocketAddr) -> Result<()> {
        let mut pending = self.shard(id).pending.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Closed { target }.boxed());
        }
        if let Some(existing) = pending.get(&id)
            && !existing.owner().expired_at(Instant::now())
        {
            return Err(Error::RequestIdInUse { request_id: id }.boxed());
        }
        let expired = pending.insert(id, entry);
        drop(pending);
        if let Some(expired) = expired {
            expired.owner().note_expired(&self.stats);
            expired.owner().notify.notify_one();
        }
        Ok(())
    }

    /// Deliver a response to its waiting request.
    ///
    /// Returns `true` if the slot existed and the response was stored,
    /// `false` if there was no matching pending request.
    #[cfg(test)]
    pub fn deliver(&self, request_id: i32, data: Bytes, source: SocketAddr) -> bool {
        let info = crate::ReceivedMessageInfo::udp(
            crate::EndpointId::new(),
            source,
            source,
            None,
            Instant::now(),
            data.len(),
        );
        self.deliver_with_envelope(
            request_id,
            None,
            ResponseCandidate {
                packet: crate::ReceivedPacket::new(data, info),
                _permit: None,
            },
        )
    }

    pub(crate) fn deliver_parsed(
        &self,
        request_id: i32,
        envelope: CorrelationEnvelope,
        data: Bytes,
        info: crate::ReceivedMessageInfo,
    ) -> bool {
        self.deliver_with_envelope(
            request_id,
            Some(envelope),
            ResponseCandidate {
                packet: crate::ReceivedPacket::new(data, info),
                _permit: None,
            },
        )
    }

    pub(crate) fn deliver_parsed_buffered(
        &self,
        request_id: i32,
        envelope: CorrelationEnvelope,
        packet: crate::ReceivedPacket,
        permit: super::framing::BufferPermits,
    ) -> bool {
        self.deliver_with_envelope(
            request_id,
            Some(envelope),
            ResponseCandidate {
                packet,
                _permit: Some(permit),
            },
        )
    }

    /// A classified input stays bound to its original queue across retries.
    pub(crate) fn deliver_candidate(
        &self,
        token: CandidateRegistration,
        packet: crate::ReceivedPacket,
        permit: super::framing::BufferPermits,
    ) -> bool {
        let info = packet.info();
        let envelope = token.envelope;
        let request_id = token.request_id;
        let delivered = if token.matches(&packet) {
            self.deliver_candidate_inner(token, packet, permit)
        } else {
            self.stats
                .discarded_datagrams
                .fetch_add(1, Ordering::Relaxed);
            Delivery::Unmatched
        };
        self.observe_delivery(info, Some(envelope), request_id, delivered)
    }

    fn deliver_candidate_inner(
        &self,
        token: CandidateRegistration,
        packet: crate::ReceivedPacket,
        permit: super::framing::BufferPermits,
    ) -> Delivery {
        let pending = self.shard(token.primary).pending.lock().unwrap();
        self.deliver_locked(
            pending,
            token.primary,
            Some(&token.owner),
            CandidateIdentity {
                request_id: token.request_id,
                envelope: Some(token.envelope),
                checked: Some(token.identity),
            },
            ResponseCandidate {
                packet,
                _permit: Some(permit),
            },
        )
    }

    fn deliver_with_envelope(
        &self,
        request_id: i32,
        envelope: Option<CorrelationEnvelope>,
        candidate: ResponseCandidate,
    ) -> bool {
        let pending = self.shard(request_id).pending.lock().unwrap();
        // Only a retry ID needs a second lookup. Check the original owner
        // again after releasing the alias shard in case the ID was reused.
        let (pending, primary, owner) =
            if let Some(PendingEntry::Alias { primary, owner }) = pending.get(&request_id) {
                let (primary, owner) = (*primary, owner.clone());
                drop(pending);
                (
                    self.shard(primary).pending.lock().unwrap(),
                    primary,
                    Some(owner),
                )
            } else {
                (pending, request_id, None)
            };
        let info = candidate.packet.info();
        let delivered = self.deliver_locked(
            pending,
            primary,
            owner.as_ref(),
            CandidateIdentity {
                request_id,
                envelope,
                checked: None,
            },
            candidate,
        );
        self.observe_delivery(info, envelope, request_id, delivered)
    }

    fn observe_delivery(
        &self,
        info: crate::ReceivedMessageInfo,
        envelope: Option<CorrelationEnvelope>,
        wire_id: i32,
        delivery: Delivery,
    ) -> bool {
        match delivery {
            Delivery::Queued => true,
            Delivery::Unmatched => {
                self.observation
                    .disposition(info, MessageDisposition::Unmatched);
                false
            }
            Delivery::Rejected(reason) => {
                self.observation
                    .disposition(info, MessageDisposition::CorrelationRejected(reason));
                trace_correlation_rejection(
                    info,
                    envelope.map(|e| e.version),
                    Some(wire_id),
                    reason,
                );
                false
            }
        }
    }

    fn deliver_locked(
        &self,
        mut pending: MutexGuard<'_, HashMap<i32, PendingEntry>>,
        target_id: i32,
        expected_owner: Option<&Arc<RegistrationOwner>>,
        identity: CandidateIdentity,
        candidate: ResponseCandidate,
    ) -> Delivery {
        let info = candidate.packet.info();
        let data = candidate.packet.bytes();
        let CandidateIdentity {
            request_id,
            envelope,
            checked: checked_identity,
        } = identity;
        let source = info.peer_addr();

        if let Some(PendingEntry::Slot(slot)) = pending.get_mut(&target_id)
            && expected_owner.is_none_or(|owner| Arc::ptr_eq(owner, &slot.owner))
            && !slot.retired_ids.contains(&request_id)
        {
            if slot.deadline <= Instant::now() {
                let owner = slot.owner.clone();
                drop(pending);
                owner.note_expired(&self.stats);
                owner.notify.notify_one();
                self.stats
                    .discarded_datagrams
                    .fetch_add(1, Ordering::Relaxed);
                return Delivery::Unmatched;
            }

            let source_is_target = info.peer_matches(slot.target_source);
            if checked_identity.is_none() && slot.strict_source && !source_is_target {
                // Leave the slot and original deadline intact.
                drop(pending);
                self.stats
                    .discarded_datagrams
                    .fetch_add(1, Ordering::Relaxed);
                return Delivery::Rejected(CorrelationRejection::SourceMismatch);
            }
            let identity = checked_identity.unwrap_or_else(|| {
                slot.owner.registration.evaluate_with_envelope(
                    data,
                    envelope,
                    source_is_target,
                    request_id,
                )
            });
            if let ResponseIdentity::Reject(reason) = identity {
                drop(pending);
                self.stats
                    .discarded_datagrams
                    .fetch_add(1, Ordering::Relaxed);
                return Delivery::Rejected(reason);
            }
            if (self.deduplicate_candidates
                && slot.responses.iter().any(|parked| {
                    parked.packet.info().peer_matches(source) && parked.packet.bytes() == data
                }))
                || slot.responses.len() >= MAX_PARKED_CANDIDATES
            {
                // Ignore exact duplicates and bound per-exchange memory if
                // candidates arrive faster than the waiting task can validate them.
                drop(pending);
                self.stats
                    .discarded_datagrams
                    .fetch_add(1, Ordering::Relaxed);
                return Delivery::Unmatched;
            }
            // Most requests get one reply. Allocate just that slot on first
            // delivery, then reuse the queue after rejection or grow for bursts.
            if slot.responses.capacity() == 0 {
                slot.responses.reserve_exact(1);
            }
            slot.responses.push_back(candidate);
            let owner = slot.owner.clone();
            self.observation
                .disposition(info, super::MessageDisposition::CandidateQueued);
            drop(pending);
            if identity == ResponseIdentity::AcceptedCommunityMismatch {
                let (request_id, message_id) =
                    correlation_ids(envelope.map(|envelope| envelope.version), Some(request_id));
                tracing::warn!(target: "async_snmp::transport", { request_id, message_id, peer = %source, transport = ?info.transport() }, "accepted rewritten response community");
            }
            owner.notify.notify_one();
            self.stats
                .correlated_datagrams
                .fetch_add(1, Ordering::Relaxed);
            return Delivery::Queued;
        }
        self.stats
            .discarded_datagrams
            .fetch_add(1, Ordering::Relaxed);
        Delivery::Unmatched
    }

    pub(crate) fn candidate_registration(
        &self,
        id: i32,
        data: &Bytes,
        envelope: CorrelationEnvelope,
        info: crate::ReceivedMessageInfo,
    ) -> std::result::Result<Option<CandidateRegistration>, CorrelationRejection> {
        // Most candidates use their primary ID and need only this one lookup.
        let (primary, owner) = {
            let pending = self.shard(id).pending.lock().unwrap();
            match pending.get(&id) {
                Some(PendingEntry::Slot(slot)) => {
                    return Self::candidate_for_slot(slot, id, data, envelope, info);
                }
                Some(PendingEntry::Alias { primary, owner }) => (*primary, owner.clone()),
                None => return Ok(None),
            }
        };
        let pending = self.shard(primary).pending.lock().unwrap();
        let Some(PendingEntry::Slot(slot)) = pending.get(&primary) else {
            return Ok(None);
        };
        if !Arc::ptr_eq(&owner, &slot.owner) {
            return Ok(None);
        }
        Self::candidate_for_slot(slot, id, data, envelope, info)
    }

    fn candidate_for_slot(
        slot: &ResponseSlot,
        id: i32,
        data: &Bytes,
        envelope: CorrelationEnvelope,
        info: crate::ReceivedMessageInfo,
    ) -> std::result::Result<Option<CandidateRegistration>, CorrelationRejection> {
        let source = info.peer_addr();
        if slot.deadline <= Instant::now() || slot.retired_ids.contains(&id) {
            return Ok(None);
        }
        let source_is_target = info.peer_matches(slot.target_source);
        if slot.strict_source && !source_is_target {
            return Err(CorrelationRejection::SourceMismatch);
        }
        let identity = slot.owner.registration.evaluate_with_envelope(
            data,
            Some(envelope),
            source_is_target,
            id,
        );
        if let ResponseIdentity::Reject(reason) = identity {
            return Err(reason);
        }
        Ok(Some(CandidateRegistration {
            primary: slot.owner.registration.request_id(),
            request_id: id,
            owner: slot.owner.clone(),
            wire: data.clone(),
            reception_id: info.reception_id(),
            source,
            envelope,
            identity,
        }))
    }

    /// Record a response discarded by dispatch before delivery.
    pub(crate) fn note_discarded(&self) {
        self.stats
            .discarded_datagrams
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a datagram from which no request ID could be extracted.
    pub(crate) fn note_malformed(&self) {
        self.stats
            .malformed_datagrams
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot current stats.
    pub fn stats(&self) -> UdpStats {
        UdpStats {
            correlated_datagrams: self.stats.correlated_datagrams.load(Ordering::Relaxed),
            expired_registrations: self.stats.expired_registrations.load(Ordering::Relaxed),
            discarded_datagrams: self.stats.discarded_datagrams.load(Ordering::Relaxed),
            malformed_datagrams: self.stats.malformed_datagrams.load(Ordering::Relaxed),
        }
    }

    fn remove_owned(&self, request_id: i32, owner: &Arc<RegistrationOwner>) {
        let mut pending = self.shard(request_id).pending.lock().unwrap();
        if pending
            .get(&request_id)
            .is_some_and(|entry| Arc::ptr_eq(entry.owner(), owner))
        {
            pending.remove(&request_id);
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_counts(&self) -> (usize, usize) {
        self.shards.iter().fold((0, 0), |(slots, aliases), shard| {
            shard.pending.lock().unwrap().values().fold(
                (slots, aliases),
                |(slots, aliases), entry| match entry {
                    PendingEntry::Slot(_) => (slots + 1, aliases),
                    PendingEntry::Alias { .. } => (slots, aliases + 1),
                },
            )
        })
    }

    /// Release expired responses even when the waiter has not resumed.
    /// Keep the IDs until their exchange ends.
    pub fn cleanup_expired(&self) {
        let now = Instant::now();
        let mut expired_owners = Vec::new();
        for shard in self.shards.iter() {
            let mut pending = shard.pending.lock().unwrap();
            pending.retain(|_, entry| {
                let keep = !entry.owner().expired_at(now);
                if !keep {
                    expired_owners.push(entry.owner().clone());
                } else if let PendingEntry::Slot(slot) = entry {
                    slot.discard_expired_responses(now, &self.stats);
                }
                keep
            });
        }
        for owner in expired_owners {
            owner.note_expired(&self.stats);
            owner.notify.notify_one();
        }
    }
}

impl Default for UdpCore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::super::CommunityResponsePolicy;
    use super::*;

    fn test_addr() -> SocketAddr {
        "127.0.0.1:161".parse().unwrap()
    }

    fn deadline_after(timeout: Duration) -> tokio::time::Instant {
        tokio::time::Instant::now() + timeout
    }

    fn register_v3(
        core: &Arc<UdpCore>,
        request_id: i32,
        timeout: Duration,
        strict: bool,
    ) -> UdpRegistration {
        core.register(
            RequestRegistration::test_unchecked(request_id, timeout),
            test_addr(),
            strict,
        )
        .unwrap()
    }

    #[test]
    fn closed_core_rejects_registration_without_pending_state() {
        let core = Arc::new(UdpCore::new());
        core.close();

        let result = core.register(
            RequestRegistration::test_unchecked(42, Duration::from_secs(30)),
            test_addr(),
            false,
        );
        let Err(error) = result else {
            panic!("closed core accepted a registration");
        };

        assert!(matches!(*error, Error::Closed { .. }));
        assert_eq!(core.pending_counts(), (0, 0));
    }

    fn community_packet(request_id: i32, community: &'static [u8]) -> Bytes {
        use crate::message::CommunityMessage;
        use crate::pdu::Pdu;

        CommunityMessage::v2c(
            Bytes::from_static(community),
            Pdu::response(request_id, 0, 0, Vec::new()),
        )
        .unwrap()
        .encode()
        .unwrap()
    }

    fn community_registration(request_id: i32, community: &'static [u8]) -> RequestRegistration {
        RequestRegistration::community(
            request_id,
            deadline_after(Duration::from_secs(30)),
            crate::CommunityVersion::V2c,
            Bytes::from_static(community),
            CommunityResponsePolicy::Exact,
        )
    }

    fn received_packet(data: Bytes, source: SocketAddr) -> crate::ReceivedPacket {
        let info = crate::ReceivedMessageInfo::udp(
            crate::EndpointId::new(),
            test_addr(),
            source,
            None,
            Instant::now(),
            data.len(),
        );
        crate::ReceivedPacket::new(data, info)
    }

    fn lookup_candidate(core: &UdpCore, packet: &crate::ReceivedPacket) -> CandidateRegistration {
        let envelope = CorrelationEnvelope::parse(packet.bytes()).unwrap();
        core.candidate_registration(
            envelope.request_id(packet.bytes()).unwrap(),
            packet.bytes(),
            envelope,
            packet.info(),
        )
        .unwrap()
        .unwrap()
    }

    fn deliver_candidate(
        core: &UdpCore,
        token: CandidateRegistration,
        packet: crate::ReceivedPacket,
    ) -> bool {
        let permit = Arc::new(tokio::sync::Semaphore::new(packet.bytes().len()))
            .try_acquire_many_owned(packet.bytes().len() as u32)
            .unwrap();
        core.deliver_candidate(token, packet, permit.into())
    }

    #[tokio::test]
    async fn candidate_token_shares_registration_and_retains_queue_checks() {
        let core = Arc::new(UdpCore::new());
        let registration = core
            .register(community_registration(30, b"public"), test_addr(), true)
            .unwrap();
        let bytes = community_packet(30, b"public");
        for attempt in 0..=MAX_PARKED_CANDIDATES {
            let packet = received_packet(bytes.clone(), test_addr());
            let token = lookup_candidate(&core, &packet);
            assert!(std::ptr::eq(
                token.registration(),
                &registration.owner.registration
            ));
            // Exact duplicate candidates are still rejected after token lookup.
            assert_eq!(deliver_candidate(&core, token, packet), attempt == 0);
        }
        let (accepted, source) = registration.wait_for_response(test_addr()).await.unwrap();
        assert_eq!(accepted, bytes);
        assert_eq!(source, test_addr());
        assert_eq!(core.stats().correlated_datagrams, 1);

        // The stream policy does not deduplicate, but still enforces queue capacity.
        let core = Arc::new(UdpCore::for_stream());
        let _registration = core
            .register(community_registration(30, b"public"), test_addr(), true)
            .unwrap();
        for attempt in 0..=MAX_PARKED_CANDIDATES {
            let packet = received_packet(bytes.clone(), test_addr());
            let token = lookup_candidate(&core, &packet);
            assert_eq!(
                deliver_candidate(&core, token, packet),
                attempt < MAX_PARKED_CANDIDATES
            );
        }
    }

    #[test]
    fn strict_ipv6_candidate_matches_peer_scope_and_port_across_flows() {
        let core = Arc::new(UdpCore::new());
        let peer = |port, flow, scope| {
            SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::1".parse().unwrap(),
                port,
                flow,
                scope,
            ))
        };
        let _registration = core
            .register(
                RequestRegistration::community(
                    30,
                    deadline_after(Duration::from_secs(5)),
                    crate::CommunityVersion::V2c,
                    "public",
                    CommunityResponsePolicy::AllowMismatchFromTarget,
                ),
                peer(161, 17, 3),
                true,
            )
            .unwrap();
        let wire = community_packet(30, b"rewritten");
        let envelope = CorrelationEnvelope::parse(&wire).unwrap();
        for source in [peer(161, 0, 4), peer(162, 0, 3)] {
            let packet = received_packet(wire.clone(), source);
            assert!(matches!(
                core.candidate_registration(30, &wire, envelope, packet.info()),
                Err(CorrelationRejection::SourceMismatch)
            ));
        }
        let packet = received_packet(wire, peer(161, 0, 3));
        let token = lookup_candidate(&core, &packet);
        assert!(deliver_candidate(&core, token, packet));
    }

    #[test]
    fn candidate_token_rejects_changed_input_or_receive_identity() {
        let core = Arc::new(UdpCore::new());
        let _registration = core
            .register(community_registration(30, b"public"), test_addr(), true)
            .unwrap();
        for changed_source in [false, true] {
            let packet = received_packet(community_packet(30, b"public"), test_addr());
            let token = lookup_candidate(&core, &packet);
            let changed = if changed_source {
                received_packet(packet.bytes().clone(), "127.0.0.2:161".parse().unwrap())
            } else {
                crate::ReceivedPacket::new(community_packet(30, b"wrong"), packet.info())
            };
            assert!(!deliver_candidate(&core, token, changed));
        }
        assert_eq!(core.stats().correlated_datagrams, 0);
    }

    #[test]
    fn candidate_token_rejects_cancellation_and_unrelated_id_reuse() {
        for reuse in [false, true] {
            let core = Arc::new(UdpCore::new());
            let registration = core
                .register(community_registration(30, b"public"), test_addr(), true)
                .unwrap();
            let packet = received_packet(community_packet(30, b"public"), test_addr());
            let token = lookup_candidate(&core, &packet);
            drop(registration);
            let _replacement = reuse.then(|| {
                core.register(community_registration(30, b"public"), test_addr(), true)
                    .unwrap()
            });
            assert!(!deliver_candidate(&core, token, packet));
            assert_eq!(core.stats().correlated_datagrams, 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn candidate_token_rechecks_deadline_after_classification() {
        let core = Arc::new(UdpCore::new());
        let _registration = core
            .register(community_registration(30, b"public"), test_addr(), true)
            .unwrap();
        let packet = received_packet(community_packet(30, b"public"), test_addr());
        let token = lookup_candidate(&core, &packet);
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(!deliver_candidate(&core, token, packet));
        assert_eq!(core.stats().expired_registrations, 1);
        assert_eq!(core.stats().correlated_datagrams, 0);
    }

    fn retry(
        core: &Arc<UdpCore>,
        window: &Arc<CorrelationWindow>,
        id: i32,
    ) -> Result<UdpRegistration> {
        core.register(
            RequestRegistration::v3(id, deadline_after(Duration::from_secs(30)))
                .with_correlation_window(window.clone()),
            test_addr(),
            true,
        )
    }

    fn v3_packet(id: u8) -> Bytes {
        Bytes::from(vec![
            0x30, 0x08, 0x02, 0x01, 0x03, 0x30, 0x03, 0x02, 0x01, id,
        ])
    }

    #[tokio::test]
    async fn retired_ids_stop_dispatch_and_keep_the_shared_retry_queue_until_cleanup() {
        let core = Arc::new(UdpCore::new());
        let window = CorrelationWindow::new(None);
        for id in [9, 10] {
            drop(retry(&core, &window, id).unwrap());
            let packet = received_packet(v3_packet(id as u8), test_addr());
            let token = lookup_candidate(&core, &packet);
            window.retire(id);
            assert!(!window.contains(id));
            let envelope = CorrelationEnvelope::parse(packet.bytes()).unwrap();
            assert!(
                core.candidate_registration(id, packet.bytes(), envelope, packet.info())
                    .unwrap()
                    .is_none()
            );
            assert!(!deliver_candidate(&core, token, packet));
            assert!(!core.deliver(id, v3_packet(id as u8), test_addr()));
        }
        let live = retry(&core, &window, 11).unwrap();
        assert!(core.deliver(11, v3_packet(11), test_addr()));
        assert_eq!(
            live.wait_for_response(test_addr()).await.unwrap().0,
            v3_packet(11)
        );
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn candidate_classified_before_retry_reaches_the_same_queue() {
        for incoming in [9, 10] {
            let core = Arc::new(UdpCore::new());
            let window = CorrelationWindow::new(None);
            drop(retry(&core, &window, 9).unwrap());
            drop(retry(&core, &window, 10).unwrap());
            let packet = received_packet(v3_packet(incoming), test_addr());
            let info = packet.info();
            let token = lookup_candidate(&core, &packet);
            let next = retry(&core, &window, 11).unwrap();
            assert!(deliver_candidate(&core, token, packet));
            let received = next
                .wait_for_response_with(test_addr(), |packet| Ok(Candidate::Accept(packet.info())))
                .await
                .unwrap();
            assert_eq!(received, info);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn single_attempt_releases_id_and_admission_when_wait_ends() {
        let core = Arc::new(UdpCore::new());
        let requests = Arc::new(tokio::sync::Semaphore::new(1));
        let target = test_addr();
        let register = || {
            let permit = requests.clone().try_acquire_owned().unwrap();
            core.register_admitted(
                community_registration(30, b"public"),
                target,
                true,
                Some(permit),
            )
            .unwrap()
        };

        let mut wait = Box::pin(register().wait_for_response(target));
        assert!(futures::poll!(wait.as_mut()).is_pending());
        assert_eq!(requests.available_permits(), 0);
        assert_eq!(core.pending_counts(), (1, 0));
        drop(wait);

        let next = register();
        let packet = community_packet(30, b"public");
        assert!(core.deliver(30, packet.clone(), target));
        let (accepted, _) = next.wait_for_response(target).await.unwrap();
        assert_eq!(accepted, packet);

        let next = register();
        assert!(core.deliver(30, packet, target));
        let error = next
            .wait_for_response_with::<(), _>(target, |_| {
                Err(Error::MalformedResponse { target }.boxed())
            })
            .await
            .unwrap_err();
        assert!(matches!(*error, Error::MalformedResponse { .. }));

        let error = register().wait_for_response(target).await.unwrap_err();
        assert!(matches!(*error, Error::Timeout(_)));
        assert_eq!(requests.available_permits(), 1);
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn timeout_reports_elapsed_from_registration() {
        let core = Arc::new(UdpCore::new());
        let timeout = Duration::from_millis(50);
        let registration = register_v3(&core, 1, timeout, false);

        let err = registration
            .wait_for_response(test_addr())
            .await
            .unwrap_err();
        match *err {
            Error::Timeout(timeout_error) => {
                let (elapsed, retries) = (timeout_error.elapsed(), timeout_error.retries());
                assert!(elapsed >= timeout);
                assert!(elapsed < Duration::from_secs(1));
                assert_eq!(retries, 0);
            }
            other => panic!("expected Timeout, got {other:?}"),
        }
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn window_queues_late_response_between_attempts() {
        let core = Arc::new(UdpCore::new());
        let window = CorrelationWindow::new(None);
        drop(retry(&core, &window, 10).unwrap());
        assert!(core.deliver(10, v3_packet(10), test_addr()));

        let second = retry(&core, &window, 11).unwrap();
        let (accepted, source) = second.wait_for_response(test_addr()).await.unwrap();
        assert_eq!(accepted, v3_packet(10));
        assert_eq!(source, test_addr());
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_releases_expired_response_buffers_while_window_stays_open() {
        let core = Arc::new(UdpCore::new());
        let window = CorrelationWindow::new(None);
        let first = retry(&core, &window, 10).unwrap();
        let packet = received_packet(v3_packet(10), test_addr());
        let token = lookup_candidate(&core, &packet);
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = budget.clone().try_acquire_owned().unwrap();
        assert!(core.deliver_candidate(token, packet, permit.into()));

        tokio::time::advance(Duration::from_secs(30)).await;
        core.cleanup_expired();
        assert_eq!(budget.available_permits(), 1);
        drop(first);

        let second = retry(&core, &window, 11).unwrap();
        assert!(core.deliver(10, v3_packet(10), test_addr()));
        second.wait_for_response(test_addr()).await.unwrap();
        assert_eq!(core.stats().expired_registrations, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn retry_does_not_revive_expired_responses_without_periodic_cleanup() {
        let core = Arc::new(UdpCore::new());
        let window = CorrelationWindow::new(None);
        let first = retry(&core, &window, 10).unwrap();
        assert!(core.deliver(10, v3_packet(10), test_addr()));
        tokio::time::advance(Duration::from_secs(31)).await;
        drop(first);

        let second = retry(&core, &window, 11).unwrap();
        assert!(core.deliver(11, v3_packet(11), test_addr()));
        let (accepted, _) = second.wait_for_response(test_addr()).await.unwrap();
        assert_eq!(accepted, v3_packet(11));
    }

    #[tokio::test(start_paused = true)]
    async fn retry_updates_response_deadline_and_counts_expiry_once() {
        let core = Arc::new(UdpCore::new());
        let window = CorrelationWindow::new(None);
        let first = retry(&core, &window, 10).unwrap();
        let error = first.wait_for_response(test_addr()).await.unwrap_err();
        assert!(matches!(*error, Error::Timeout(_)));
        let second = retry(&core, &window, 11).unwrap();
        tokio::time::advance(Duration::from_secs(20)).await;
        core.cleanup_expired();
        assert!(core.deliver(10, v3_packet(10), test_addr()));
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(!core.deliver(11, v3_packet(11), test_addr()));
        let error = second.wait_for_response(test_addr()).await.unwrap_err();
        assert!(matches!(*error, Error::Timeout(_)));
        assert_eq!(core.stats().expired_registrations, 1);
    }

    #[tokio::test]
    async fn distinct_candidates_are_queued_until_validation() {
        let core = Arc::new(UdpCore::new());
        let addr = test_addr();
        let registration = register_v3(&core, 7, Duration::from_secs(30), false);
        let first = Bytes::from_static(b"first");

        assert!(core.deliver(7, first.clone(), addr));
        assert!(core.deliver(7, Bytes::from_static(b"second"), addr));
        assert_eq!(core.stats().correlated_datagrams, 2);
        assert_eq!(core.stats().discarded_datagrams, 0);
        let (data, _) = registration.wait_for_response(addr).await.unwrap();
        assert_eq!(data, first);
    }

    #[tokio::test]
    async fn response_queued_between_empty_lookup_and_wait_survives_close() {
        let core = Arc::new(UdpCore::new());
        let mut registration = core
            .register(community_registration(7, b"public"), test_addr(), true)
            .unwrap();
        // Run the reader's final delivery and shutdown after the waiter
        // releases the shard lock, before it starts waiting for notification.
        registration.after_empty_lookup = Some(|core| {
            assert!(core.deliver(7, community_packet(7, b"public"), test_addr()));
            core.close();
        });

        let (data, _) = registration.wait_for_response(test_addr()).await.unwrap();
        assert_eq!(data, community_packet(7, b"public"));
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn validator_rejection_preserves_candidate_order_across_refill() {
        let core = Arc::new(UdpCore::new());
        let addr = test_addr();
        let registration = register_v3(&core, 8, Duration::from_secs(30), false);
        assert!(core.deliver(8, Bytes::from_static(b"first"), addr));

        let mut seen = Vec::new();
        let accepted = registration
            .wait_for_response_with(addr, |packet| {
                let (data, _) = packet.into_parts();
                if data.as_ref() == b"first" {
                    assert!(core.deliver(8, Bytes::from_static(b"second"), addr));
                    assert!(core.deliver(8, Bytes::from_static(b"accept"), addr));
                }
                if data.as_ref() == b"accept" {
                    return Ok(Candidate::Accept(data));
                }
                seen.push(data);
                Ok(Candidate::Reject)
            })
            .await
            .unwrap();
        assert_eq!(
            seen,
            [Bytes::from_static(b"first"), Bytes::from_static(b"second")]
        );
        assert_eq!(accepted.as_ref(), b"accept");
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn all_transmissions_share_one_bounded_queue() {
        let core = Arc::new(UdpCore::new());
        let window = CorrelationWindow::new(None);
        for id in 1..=MAX_PARKED_CANDIDATES as i32 {
            drop(retry(&core, &window, id).unwrap());
            assert!(core.deliver(id, v3_packet(id as u8), test_addr()));
        }
        let last = MAX_PARKED_CANDIDATES as i32 + 1;
        let attempt = retry(&core, &window, last).unwrap();
        assert!(!core.deliver(last, v3_packet(last as u8), test_addr()));
        let (first, _) = attempt.wait_for_response(test_addr()).await.unwrap();
        assert_eq!(first, v3_packet(1));
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn failed_retry_does_not_claim_or_remove_another_windows_id() {
        let core = Arc::new(UdpCore::new());
        let first = CorrelationWindow::new(None);
        let other = CorrelationWindow::new(None);
        drop(retry(&core, &first, 10).unwrap());
        drop(retry(&core, &first, 11).unwrap());
        let live = retry(&core, &other, 12).unwrap();
        for id in [10, 11] {
            let error = retry(&core, &other, id).err().unwrap();
            assert!(matches!(*error, Error::RequestIdInUse { request_id } if request_id == id));
            assert!(!other.contains(id));
        }
        let error = retry(&core, &first, 12).err().unwrap();
        assert!(matches!(*error, Error::RequestIdInUse { request_id: 12 }));
        assert!(!first.contains(12));
        drop(first);
        assert_eq!(core.pending_counts(), (1, 0));
        assert!(core.deliver(12, v3_packet(12), test_addr()));
        assert_eq!(
            live.wait_for_response(test_addr()).await.unwrap().0,
            v3_packet(12)
        );
    }

    #[test]
    fn concurrent_collisions_allow_exactly_one_owner() {
        let core = Arc::new(UdpCore::new());
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let spawn = || {
            let core = core.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let window = CorrelationWindow::new(None);
                barrier.wait();
                retry(&core, &window, 100)
            })
        };
        let left = spawn();
        let right = spawn();
        let left = left.join().unwrap();
        let right = right.join().unwrap();
        assert_ne!(left.is_ok(), right.is_ok());
        let error = left.err().or_else(|| right.err()).unwrap();
        assert!(matches!(*error, Error::RequestIdInUse { .. }));
    }

    #[tokio::test]
    async fn cleanup_preserves_timeout_metadata_and_counts_once() {
        let core = Arc::new(UdpCore::new());
        let registration = register_v3(&core, 40, Duration::ZERO, false);
        std::thread::sleep(Duration::from_millis(2));

        core.cleanup_expired();
        core.cleanup_expired();
        let error = registration
            .wait_for_response(test_addr())
            .await
            .unwrap_err();
        match *error {
            Error::Timeout(timeout_error) => {
                let (elapsed, retries) = (timeout_error.elapsed(), timeout_error.retries());
                assert!(elapsed >= Duration::from_millis(1));
                assert_eq!(retries, 0);
            }
            other => panic!("expected Timeout, got {other:?}"),
        }
        assert_eq!(core.stats().expired_registrations, 1);
    }

    #[test]
    fn retry_window_limits_the_number_of_registered_ids() {
        let core = Arc::new(UdpCore::new());
        let window = CorrelationWindow::new(None);
        for id in 0..=crate::client::MAX_RETRIES as i32 {
            drop(retry(&core, &window, id).unwrap());
        }
        let error = retry(&core, &window, 100).err().unwrap();
        assert!(matches!(*error, Error::Config(_)));
        assert!(!window.contains(100));
        drop(window);
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn zero_deadline_does_not_accept_a_parked_candidate() {
        let core = Arc::new(UdpCore::new());
        let target = test_addr();
        let registration = register_v3(&core, 51, Duration::ZERO, false);

        assert!(!core.deliver(51, Bytes::from_static(b"candidate"), target));
        let error = registration.wait_for_response(target).await.unwrap_err();
        assert!(matches!(*error, Error::Timeout(_)));
        let stats = core.stats();
        assert_eq!(stats.correlated_datagrams, 0);
        assert_eq!(stats.expired_registrations, 1);
        assert_eq!(stats.discarded_datagrams, 1);

        core.cleanup_expired();
        assert_eq!(core.stats().expired_registrations, 1);
    }

    #[tokio::test]
    async fn parked_candidate_is_not_validated_after_deadline() {
        let core = Arc::new(UdpCore::new());
        let target = test_addr();
        let registration = register_v3(&core, 52, Duration::from_millis(5), false);
        assert!(core.deliver(52, Bytes::from_static(b"candidate"), target));
        tokio::time::sleep(Duration::from_millis(10)).await;

        let mut validations = 0;
        let error = registration
            .wait_for_response_with(target, |packet| {
                let (data, source) = packet.into_parts();
                validations += 1;
                Ok(Candidate::Accept((data, source.peer_addr())))
            })
            .await
            .unwrap_err();
        assert!(matches!(*error, Error::Timeout(_)));
        assert_eq!(validations, 0);
        assert_eq!(core.stats().expired_registrations, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_expired_window_preserves_reused_primary_and_retry_ids() {
        let core = Arc::new(UdpCore::new());
        let expired = CorrelationWindow::new(Some(deadline_after(Duration::from_secs(30))));
        for id in [1, 2, 3] {
            drop(retry(&core, &expired, id).unwrap());
        }
        tokio::time::advance(Duration::from_secs(31)).await;
        let live = CorrelationWindow::new(None);
        for id in [2, 1] {
            drop(retry(&core, &live, id).unwrap());
        }
        drop(expired);
        core.cleanup_expired();
        assert_eq!(core.pending_counts(), (1, 1));
        assert_eq!(core.stats().expired_registrations, 1);
        for id in [1, 2] {
            assert!(core.deliver(id, v3_packet(id as u8), test_addr()));
        }
        drop(live);
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn community_rejection_is_non_consuming_and_preserves_deadline() {
        let core = Arc::new(UdpCore::new());
        let target = test_addr();
        let other = "127.0.0.2:161".parse().unwrap();
        let request_id = 500;
        let registration = core
            .register(
                RequestRegistration::community(
                    request_id,
                    deadline_after(Duration::from_secs(5)),
                    crate::CommunityVersion::V2c,
                    Bytes::from_static(b"public"),
                    CommunityResponsePolicy::Exact,
                ),
                target,
                false,
            )
            .unwrap();
        let (owner, original_deadline) = {
            let pending = core.shard(request_id).pending.lock().unwrap();
            let PendingEntry::Slot(slot) = pending.get(&request_id).unwrap() else {
                panic!("expected pending slot");
            };
            (slot.owner.clone(), slot.deadline)
        };

        assert!(!core.deliver(request_id, community_packet(request_id, b"wrong"), other,));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), owner.notify.notified())
                .await
                .is_err()
        );
        {
            let pending = core.shard(request_id).pending.lock().unwrap();
            let PendingEntry::Slot(slot) = pending.get(&request_id).unwrap() else {
                panic!("expected retained pending slot");
            };
            assert_eq!(slot.deadline, original_deadline);
            assert!(slot.responses.is_empty());
        }

        assert!(core.deliver(request_id, community_packet(request_id, b"public"), target,));
        let (accepted, _) = registration.wait_for_response(target).await.unwrap();
        assert_eq!(
            super::super::extract_community_identity(&accepted)
                .unwrap()
                .1,
            b"public"
        );
    }

    #[tokio::test]
    async fn strict_suffix_rejection_preserves_registration_and_deadline() {
        let (log, _guard) = crate::util::capture_traces();
        let (observer, mut events) = crate::TransportObserver::channel(8).unwrap();
        let core = Arc::new(
            UdpCore::new().with_observation(super::super::observation::Observation(Some(observer))),
        );
        let target = test_addr();
        let request_id = 500;
        let registration = core
            .register(
                RequestRegistration::community(
                    request_id,
                    deadline_after(Duration::from_secs(5)),
                    crate::CommunityVersion::V2c,
                    Bytes::from_static(b"public"),
                    CommunityResponsePolicy::Exact,
                )
                .with_decode_config(crate::DecodeConfig::STRICT),
                target,
                false,
            )
            .unwrap();
        let original_deadline = registration.deadline;
        let clean = community_packet(request_id, b"public");
        let mut suffixed = community_packet(request_id, b"public").to_vec();
        suffixed.extend_from_slice(b"suffix");

        let packet = received_packet(Bytes::from(suffixed), target);
        let info = packet.info();
        let envelope = CorrelationEnvelope::parse(packet.bytes()).unwrap();
        assert!(!core.deliver_parsed(request_id, envelope, packet.into_parts().0, info));
        assert!(
            matches!(events.try_recv().unwrap(), crate::ObservationEvent::Disposition {
            info: observed, disposition: MessageDisposition::CorrelationRejected(CorrelationRejection::TrailingBytes),
        } if observed == info)
        );
        assert!(events.try_recv().is_err());
        let output = std::fs::read_to_string(log.path()).unwrap();
        let trace: Vec<_> = output
            .lines()
            .filter(|line| line.contains("response correlation rejected"))
            .collect();
        let [trace] = trace.as_slice() else {
            panic!("expected one correlation event")
        };
        for field in ["DEBUG", "TrailingBytes", "transport=Udp", "request_id=500"] {
            assert!(trace.contains(field), "missing {field}: {trace}");
        }
        assert!(trace.contains(&target.to_string()));
        assert!(trace.contains(&format!("reception_id={}", info.reception_id())));
        {
            let pending = core.shard(request_id).pending.lock().unwrap();
            let PendingEntry::Slot(slot) = pending.get(&request_id).unwrap() else {
                panic!("expected retained pending slot");
            };
            assert!(Arc::ptr_eq(&slot.owner, &registration.owner));
            assert_eq!(slot.deadline, original_deadline);
            assert!(slot.responses.is_empty());
        }
        assert_eq!(core.stats().discarded_datagrams, 1);
        assert_eq!(core.stats().expired_registrations, 0);

        assert!(core.deliver(request_id, clean.clone(), target));
        let (accepted, source) = registration.wait_for_response(target).await.unwrap();
        assert_eq!(accepted, clean);
        assert_eq!(source, target);
        assert_eq!(core.stats().correlated_datagrams, 1);
        assert_eq!(core.stats().expired_registrations, 0);
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn accepted_community_rewrite_warns_with_actual_peer_and_request_id() {
        let (log, _guard) = crate::util::capture_traces();
        let core = Arc::new(UdpCore::new());
        let target = test_addr();
        let actual: SocketAddr = "127.0.0.1:2601".parse().unwrap();
        let registration = core
            .register(
                RequestRegistration::community(
                    70,
                    deadline_after(Duration::from_secs(1)),
                    crate::CommunityVersion::V2c,
                    "request-community-secret",
                    CommunityResponsePolicy::AllowMismatchFromAnySource,
                ),
                target,
                false,
            )
            .unwrap();
        let bytes = community_packet(70, b"response-community-secret");
        let packet = received_packet(bytes.clone(), actual);
        let envelope = CorrelationEnvelope::parse(&bytes).unwrap();
        assert!(core.deliver_parsed(70, envelope, bytes.clone(), packet.info()));
        assert!(!core.deliver_parsed(70, envelope, bytes, packet.info()));
        let (_, selected) = registration.wait_for_response(target).await.unwrap();
        assert_eq!(selected, actual);
        let output = std::fs::read_to_string(log.path()).unwrap();
        let warnings: Vec<_> = output
            .lines()
            .filter(|line| line.contains("accepted rewritten response community"))
            .collect();
        let [warning] = warnings.as_slice() else {
            panic!("expected one compatibility warning")
        };
        for field in [
            "WARN",
            "request_id=70",
            "transport=Udp",
            "peer=127.0.0.1:2601",
        ] {
            assert!(warning.contains(field), "missing {field}: {warning}");
        }
        assert!(!output.contains("request-community-secret"));
        assert!(!output.contains("response-community-secret"));
    }

    #[test]
    fn strict_source_rejection_keeps_owned_slot() {
        let core = Arc::new(UdpCore::new());
        let target = test_addr();
        let other = "127.0.0.2:161".parse().unwrap();
        let _registration = register_v3(&core, 2, Duration::from_secs(5), true);
        assert!(!core.deliver(2, Bytes::from_static(b"spoof"), other));
        assert!(core.deliver(2, Bytes::from_static(b"real"), target));
    }
}
