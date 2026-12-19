//! Core infrastructure for UDP response correlation.
//!
//! Provides a sharded pending request map with per-request wakeup.

use bytes::Bytes;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::{
    Candidate, CorrelationEnvelope, CorrelationRejection, CorrelationWindow, MessageDisposition,
    RequestRegistration, ResponseIdentity, correlation_ids, diagnostic_ids,
    trace_correlation_rejection,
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
    /// Requests that timed out without receiving a response.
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
    /// Requests that timed out without receiving a response.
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
    deadline: Instant,
    retries: u32,
    expired: AtomicBool,
    notify: Arc<Notify>,
    correlation_window_id: Option<u64>,
    registration: RequestRegistration,
}

impl RegistrationOwner {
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
    data: Bytes,
    info: crate::ReceivedMessageInfo,
    prepared: Option<Box<crate::v3::prepared::PreparedV3>>,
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
    responses: VecDeque<ResponseCandidate>,
    owner: Arc<RegistrationOwner>,
    /// Configured target, used by conditional community rewrite policy.
    target_source: SocketAddr,
    /// When true, only responses from exactly the target are delivered.
    strict_source: bool,
}

/// A shallow identity check bound to one input and immutable registration owner.
/// Classification may retain this snapshot without cloning its alias tree.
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
    /// Retransmission window alias: datagrams keyed by a prior attempt's
    /// msgID are delivered to the current attempt's slot.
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

/// Owns one UDP correlation registration.
///
/// Standalone registrations remove their entries on drop. Retry-window
/// registrations remain available for atomic handoff and are removed when the
/// exchange-lifetime [`CorrelationWindow`] is dropped.
pub(crate) struct UdpRegistration {
    core: Arc<UdpCore>,
    primary: i32,
    aliases: BTreeSet<i32>,
    owner: Arc<RegistrationOwner>,
    correlation_window: Option<Arc<CorrelationWindow>>,
    #[cfg(test)]
    after_empty_lookup: Option<fn(&UdpCore)>,
}

impl UdpRegistration {
    pub(crate) fn request_id(&self) -> i32 {
        self.primary
    }

    pub(crate) fn timeout_error(&self, target: SocketAddr) -> Box<Error> {
        let now = Instant::now();
        self.owner.note_expired(&self.core.stats);
        Error::Timeout(crate::Timeout::new(
            target,
            self.owner.elapsed(now),
            self.owner.retries,
        ))
        .boxed()
    }
}

impl Drop for UdpRegistration {
    fn drop(&mut self) {
        if self.correlation_window.is_some() {
            return;
        }
        self.core.remove_owned(self.primary, &self.owner);
        for alias in &self.aliases {
            self.core.remove_owned(*alias, &self.owner);
        }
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
            let notifies: Vec<_> = shard
                .pending
                .lock()
                .unwrap()
                .values()
                .filter_map(|entry| match entry {
                    PendingEntry::Slot(slot) => Some(slot.owner.notify.clone()),
                    PendingEntry::Alias { .. } => None,
                })
                .collect();
            for notify in notifies {
                notify.notify_one();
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

    /// Atomically reserve a primary request ID and all of its unique aliases.
    pub fn register(
        self: &Arc<Self>,
        registration: RequestRegistration,
        target_source: SocketAddr,
        strict_source: bool,
    ) -> Result<UdpRegistration> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Closed {
                target: target_source,
            }
            .boxed());
        }

        let primary = registration.request_id();
        let now = Instant::now();
        let deadline = registration.response_deadline;
        let aliases = registration.aliases().clone();
        let correlation_window = registration.correlation_window().cloned();
        let correlation_window_id = correlation_window.as_deref().map(CorrelationWindow::id);

        let mut ids = Vec::with_capacity(1 + aliases.len());
        ids.push(primary);
        ids.extend(aliases.iter().copied());

        // Hold every involved shard in ascending order so no observer can see
        // a partially installed alias set.
        let mut shard_indices: Vec<_> = ids.iter().map(|id| Self::shard_index(*id)).collect();
        shard_indices.sort_unstable();
        shard_indices.dedup();
        let mut guards: Vec<_> = shard_indices
            .iter()
            .map(|index| (*index, self.shards[*index].pending.lock().unwrap()))
            .collect();

        // Synchronize with `close()`: once it has marked the core closed, no
        // registration may be installed, even if this call began just before
        // cancellation and was waiting for a shard lock.
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::Closed {
                target: target_source,
            }
            .boxed());
        }

        let mut expired_owners = Vec::new();
        let mut collision = None;
        let mut replaced_owners = Vec::new();
        for id in &ids {
            let shard_index = Self::shard_index(*id);
            let guard_index = guards
                .binary_search_by_key(&shard_index, |(index, _)| *index)
                .unwrap();
            let pending = &mut guards[guard_index].1;
            if let Some(entry) = pending.get(id) {
                if entry.owner().deadline <= now {
                    let owner = entry.owner().clone();
                    pending.remove(id);
                    expired_owners.push(owner);
                } else if correlation_window_id.is_some()
                    && entry.owner().correlation_window_id == correlation_window_id
                {
                    if !replaced_owners
                        .iter()
                        .any(|owner| Arc::ptr_eq(owner, entry.owner()))
                    {
                        replaced_owners.push(entry.owner().clone());
                    }
                } else {
                    collision = Some(*id);
                    break;
                }
            }
        }

        if let Some(request_id) = collision {
            drop(guards);
            for owner in expired_owners {
                owner.note_expired(&self.stats);
                owner.notify.notify_one();
            }
            return Err(Error::RequestIdInUse { request_id }.boxed());
        }

        // A datagram may arrive after the prior attempt future is dropped but
        // before this handoff installs its successor. Move such candidates to
        // the new slot while all involved shards remain locked.
        let mut carried_responses = VecDeque::new();
        if correlation_window_id.is_some() {
            for id in &ids {
                let shard_index = Self::shard_index(*id);
                let guard_index = guards
                    .binary_search_by_key(&shard_index, |(index, _)| *index)
                    .unwrap();
                if let Some(PendingEntry::Slot(slot)) = guards[guard_index].1.get_mut(id)
                    && slot.owner.correlation_window_id == correlation_window_id
                {
                    while carried_responses.len() < MAX_PARKED_CANDIDATES {
                        let Some(response) = slot.responses.pop_front() else {
                            break;
                        };
                        carried_responses.push_back(response);
                    }
                }
            }
        }

        let mut registration = registration;
        registration.clear_correlation_window();
        let owner = Arc::new(RegistrationOwner {
            registered_at: now,
            deadline,
            retries: 0,
            expired: AtomicBool::new(false),
            notify: Arc::new(Notify::new()),
            correlation_window_id,
            registration,
        });
        let slot = ResponseSlot {
            responses: carried_responses,
            owner: owner.clone(),
            target_source,
            strict_source,
        };

        let primary_shard = Self::shard_index(primary);
        let primary_guard = guards
            .binary_search_by_key(&primary_shard, |(index, _)| *index)
            .unwrap();
        guards[primary_guard]
            .1
            .insert(primary, PendingEntry::Slot(slot));
        for alias in &aliases {
            let shard_index = Self::shard_index(*alias);
            let guard_index = guards
                .binary_search_by_key(&shard_index, |(index, _)| *index)
                .unwrap();
            guards[guard_index].1.insert(
                *alias,
                PendingEntry::Alias {
                    primary,
                    owner: owner.clone(),
                },
            );
        }
        drop(guards);

        for expired_owner in expired_owners {
            expired_owner.note_expired(&self.stats);
            expired_owner.notify.notify_one();
        }
        for replaced_owner in replaced_owners {
            replaced_owner.notify.notify_one();
        }
        if let Some(window) = &correlation_window {
            window.register_udp_core(self);
        }

        Ok(UdpRegistration {
            core: self.clone(),
            primary,
            aliases,
            owner,
            correlation_window,
            #[cfg(test)]
            after_empty_lookup: None,
        })
    }

    /// Remove every registration retained by an exchange-lifetime V3 window.
    pub(crate) fn remove_window(&self, window_id: u64) {
        let mut guards: Vec<_> = self
            .shards
            .iter()
            .map(|shard| shard.pending.lock().unwrap())
            .collect();
        let mut owners = Vec::new();
        for pending in &mut guards {
            pending.retain(|_, entry| {
                if entry.owner().correlation_window_id == Some(window_id) {
                    if !owners.iter().any(|owner| Arc::ptr_eq(owner, entry.owner())) {
                        owners.push(entry.owner().clone());
                    }
                    false
                } else {
                    true
                }
            });
        }
        drop(guards);
        for owner in owners {
            owner.notify.notify_one();
        }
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
                data,
                info,
                prepared: None,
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
                data,
                info,
                prepared: None,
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
        let (data, info, prepared) = packet.into_prepared();
        self.deliver_with_envelope(
            request_id,
            Some(envelope),
            ResponseCandidate {
                data,
                info,
                prepared,
                _permit: Some(permit),
            },
        )
    }

    /// Complete a shared dispatch lookup. The usual path takes just the final
    /// queue lock; only a retry handoff resolves and checks the identity again.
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
        mut token: CandidateRegistration,
        packet: crate::ReceivedPacket,
        permit: super::framing::BufferPermits,
    ) -> Delivery {
        let mut pending = self.shard(token.primary).pending.lock().unwrap();
        if !matches!(pending.get(&token.primary), Some(PendingEntry::Slot(slot)) if Arc::ptr_eq(&token.owner, &slot.owner))
        {
            // A delayed classified response may belong to a newer attempt in
            // this same exchange. A new unrelated owner cannot inherit proof
            // from the previous registration, even if it reuses the same ID.
            drop(pending);
            let current = self
                .candidate_registration(
                    token.request_id,
                    packet.bytes(),
                    token.envelope,
                    packet.info(),
                )
                .ok()
                .flatten();
            let Some(current) = current.filter(|current| {
                token.owner.correlation_window_id.is_some()
                    && token.owner.correlation_window_id == current.owner.correlation_window_id
            }) else {
                self.stats
                    .discarded_datagrams
                    .fetch_add(1, Ordering::Relaxed);
                return Delivery::Unmatched;
            };
            token = current;
            pending = self.shard(token.primary).pending.lock().unwrap();
        }
        let (data, info, prepared) = packet.into_prepared();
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
                data,
                info,
                prepared,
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
        let (target_id, owner) = {
            let pending = self.shard(request_id).pending.lock().unwrap();
            match pending.get(&request_id) {
                Some(PendingEntry::Slot(slot)) => (request_id, Some(slot.owner.clone())),
                Some(PendingEntry::Alias { primary, owner, .. }) => (*primary, Some(owner.clone())),
                None => (request_id, None),
            }
        };
        let info = candidate.info;
        let delivered = self.deliver_to(target_id, owner.as_ref(), request_id, envelope, candidate);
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
                    "discarded",
                    MessageDisposition::CorrelationRejected(reason),
                );
                false
            }
        }
    }

    fn deliver_to(
        &self,
        target_id: i32,
        expected_owner: Option<&Arc<RegistrationOwner>>,
        request_id: i32,
        envelope: Option<CorrelationEnvelope>,
        candidate: ResponseCandidate,
    ) -> Delivery {
        let pending = self.shard(target_id).pending.lock().unwrap();
        self.deliver_locked(
            pending,
            target_id,
            expected_owner,
            CandidateIdentity {
                request_id,
                envelope,
                checked: None,
            },
            candidate,
        )
    }

    fn deliver_locked(
        &self,
        mut pending: MutexGuard<'_, HashMap<i32, PendingEntry>>,
        target_id: i32,
        expected_owner: Option<&Arc<RegistrationOwner>>,
        identity: CandidateIdentity,
        candidate: ResponseCandidate,
    ) -> Delivery {
        let ResponseCandidate {
            data,
            info,
            prepared,
            _permit,
        } = candidate;
        let CandidateIdentity {
            request_id,
            envelope,
            checked: checked_identity,
        } = identity;
        let source = info.peer_addr();

        if let Some(PendingEntry::Slot(slot)) = pending.get_mut(&target_id)
            && expected_owner.is_none_or(|owner| Arc::ptr_eq(owner, &slot.owner))
        {
            if slot.owner.deadline <= Instant::now() {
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
                slot.owner
                    .registration
                    .evaluate_with_envelope(&data, envelope, source_is_target)
            });
            if let ResponseIdentity::Reject(reason) = identity {
                drop(pending);
                self.stats
                    .discarded_datagrams
                    .fetch_add(1, Ordering::Relaxed);
                return Delivery::Rejected(reason);
            }
            if (self.deduplicate_candidates
                && slot
                    .responses
                    .iter()
                    .any(|parked| parked.info.peer_matches(source) && parked.data == data))
                || slot.responses.len() >= MAX_PARKED_CANDIDATES
            {
                // Ignore exact duplicates and bound per-exchange memory if
                // candidates arrive faster than
                // the waiting task can validate them.
                drop(pending);
                self.stats
                    .discarded_datagrams
                    .fetch_add(1, Ordering::Relaxed);
                return Delivery::Unmatched;
            }
            slot.responses.push_back(ResponseCandidate {
                data,
                info,
                prepared,
                _permit,
            });
            let notify = slot.owner.notify.clone();
            self.observation
                .disposition(info, super::MessageDisposition::CandidateQueued);
            drop(pending);
            if identity == ResponseIdentity::AcceptedCommunityMismatch {
                let (request_id, message_id) =
                    correlation_ids(envelope.map(|envelope| envelope.version), Some(request_id));
                tracing::warn!(target: "async_snmp::transport", { request_id, message_id, peer = %source, transport = ?info.transport() }, "accepted rewritten response community");
            }
            notify.notify_one();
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
        if slot.owner.deadline <= Instant::now() {
            return Ok(None);
        }
        let source_is_target = info.peer_matches(slot.target_source);
        if slot.strict_source && !source_is_target {
            return Err(CorrelationRejection::SourceMismatch);
        }
        let identity =
            slot.owner
                .registration
                .evaluate_with_envelope(data, Some(envelope), source_is_target);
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

    /// Wait until a response candidate is accepted for the given request.
    pub async fn wait_for_response_with<T, F>(
        &self,
        registration: &UdpRegistration,
        target: SocketAddr,
        mut validate: F,
    ) -> Result<T>
    where
        F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>>,
    {
        let request_id = registration.primary;
        let shard = self.shard(request_id);

        loop {
            // Enforce the absolute deadline before offering even an already
            // parked candidate to the validator. In particular, a zero timeout
            // is an immediate timeout rather than a race with response delivery.
            let now = Instant::now();
            if now >= registration.owner.deadline {
                registration.owner.note_expired(&self.stats);
                let elapsed = registration.owner.elapsed(now);
                tracing::trace!(target: "async_snmp::transport", { request_id, %target, ?elapsed }, "transport timeout");
                return Err(Error::Timeout(crate::Timeout::new(
                    target,
                    elapsed,
                    registration.owner.retries,
                ))
                .boxed());
            }

            // Take a parked candidate without removing the registration. This
            // allows validation to reject it while preserving the owner and
            // original deadline.
            let response = {
                let mut pending = shard.pending.lock().unwrap();
                if let Some(PendingEntry::Slot(slot)) = pending.get_mut(&request_id)
                    && Arc::ptr_eq(&slot.owner, &registration.owner)
                {
                    // Decide closure while holding the queue lock. Once we
                    // unlock, the reader can enqueue a final reply and close
                    // before we wait. Either event leaves a notify permit.
                    if slot.responses.is_empty() && self.closed.load(Ordering::Acquire) {
                        drop(pending);
                        tracing::trace!(target: "async_snmp::transport", { request_id, %target }, "transport shut down");
                        return Err(Error::Closed { target }.boxed());
                    }
                    slot.responses.pop_front()
                } else if self.closed.load(Ordering::Acquire) {
                    tracing::trace!(target: "async_snmp::transport", { request_id, %target }, "transport shut down (slot missing)");
                    return Err(Error::Closed { target }.boxed());
                } else {
                    let now = Instant::now();
                    registration.owner.note_expired(&self.stats);
                    let elapsed = registration.owner.elapsed(now);
                    tracing::trace!(target: "async_snmp::transport", { request_id, %target, ?elapsed }, "transport timeout (slot missing)");
                    return Err(Error::Timeout(crate::Timeout::new(
                        target,
                        elapsed,
                        registration.owner.retries,
                    ))
                    .boxed());
                }
            };

            if let Some(ResponseCandidate {
                data,
                info,
                prepared,
                _permit,
            }) = response
            {
                let trace_data =
                    tracing::enabled!(target: "async_snmp::transport", tracing::Level::DEBUG)
                        .then(|| data.clone());
                let mut packet = crate::ReceivedPacket::new(data, info);
                packet.prepared = prepared;
                match validate(packet) {
                    Ok(Candidate::Accept(value)) => {
                        self.observation
                            .disposition(info, MessageDisposition::CandidateValidated);
                        self.remove_owned(request_id, &registration.owner);
                        return Ok(value);
                    }
                    Ok(Candidate::Reject) => {
                        self.observation
                            .disposition(info, MessageDisposition::CandidateRejected);
                        continue;
                    }
                    Err(error) => {
                        self.observation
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
            if let Some(hook) = registration.after_empty_lookup {
                hook(self);
            }

            tokio::select! {
                () = registration.owner.notify.notified() => {}
                () = tokio::time::sleep_until(registration.owner.deadline) => {}
            }
        }
    }

    #[cfg(test)]
    async fn wait_for_response(
        &self,
        registration: &UdpRegistration,
        target: SocketAddr,
    ) -> Result<(Bytes, SocketAddr)> {
        self.wait_for_response_with(registration, target, |packet| {
            let (data, source) = packet.into_parts();
            Ok(Candidate::Accept((data, source.peer_addr())))
        })
        .await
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
        let matches = match pending.get(&request_id) {
            Some(PendingEntry::Slot(slot)) => Arc::ptr_eq(&slot.owner, owner),
            Some(PendingEntry::Alias {
                owner: alias_owner, ..
            }) => Arc::ptr_eq(alias_owner, owner),
            None => false,
        };
        if matches {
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

    /// Remove all expired request slots.
    ///
    /// Should be called periodically to clean up slots that timed out
    /// but were never waited on.
    pub fn cleanup_expired(&self) {
        let now = Instant::now();
        let mut expired_owners = Vec::new();
        for shard in self.shards.iter() {
            let mut pending = shard.pending.lock().unwrap();
            pending.retain(|_, entry| {
                let keep = entry.owner().deadline > now;
                if !keep {
                    expired_owners.push(entry.owner().clone());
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
            .register(
                community_registration(30, b"public")
                    .with_aliases([20, 21])
                    .unwrap(),
                test_addr(),
                true,
            )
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
        let (accepted, source) = core
            .wait_for_response(&registration, test_addr())
            .await
            .unwrap();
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

    #[tokio::test]
    async fn candidate_token_follows_primary_and_alias_retry_handoffs() {
        for incoming in [9, 10] {
            let core = Arc::new(UdpCore::new());
            let window = CorrelationWindow::new();
            let first = core
                .register(
                    community_registration(10, b"public")
                        .with_aliases([9])
                        .unwrap()
                        .with_correlation_window(window.clone()),
                    test_addr(),
                    true,
                )
                .unwrap();
            let packet = received_packet(community_packet(incoming, b"public"), test_addr());
            let info = packet.info();
            let token = lookup_candidate(&core, &packet);
            drop(first);
            let second = core
                .register(
                    community_registration(11, b"public")
                        .with_aliases([9, 10])
                        .unwrap()
                        .with_correlation_window(window.clone()),
                    test_addr(),
                    true,
                )
                .unwrap();
            assert!(deliver_candidate(&core, token, packet));
            let received = core
                .wait_for_response_with(&second, test_addr(), |packet| {
                    Ok(Candidate::Accept(packet.info()))
                })
                .await
                .unwrap();
            assert_eq!(received, info);
        }
    }

    #[test]
    fn candidate_token_retry_handoff_rechecks_source_community_and_decode_policy() {
        for policy in ["source", "community", "decode"] {
            let core = Arc::new(UdpCore::new());
            let window = CorrelationWindow::new();
            let source = "127.0.0.2:161".parse().unwrap();
            let first = core
                .register(
                    community_registration(10, b"public").with_correlation_window(window.clone()),
                    test_addr(),
                    false,
                )
                .unwrap();
            let mut bytes = community_packet(10, b"public").to_vec();
            bytes.extend_from_slice(b"suffix");
            let packet = received_packet(Bytes::from(bytes), source);
            let token = lookup_candidate(&core, &packet);
            drop(first);
            let mut next = community_registration(
                11,
                if policy == "community" {
                    b"private"
                } else {
                    b"public"
                },
            )
            .with_aliases([10])
            .unwrap()
            .with_correlation_window(window.clone());
            if policy == "decode" {
                next = next.with_decode_config(crate::DecodeConfig::STRICT);
            }
            let _second = core
                .register(next, test_addr(), policy == "source")
                .unwrap();
            assert!(!deliver_candidate(&core, token, packet), "{policy}");
            assert_eq!(core.stats().correlated_datagrams, 0);
        }
    }

    #[tokio::test]
    async fn timeout_reports_elapsed_from_registration() {
        let core = Arc::new(UdpCore::new());
        let timeout = Duration::from_millis(50);
        let registration = register_v3(&core, 1, timeout, false);

        let err = core
            .wait_for_response(&registration, test_addr())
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
        drop(registration);
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn correlation_window_carries_gap_candidate_across_retry_handoff() {
        let core = Arc::new(UdpCore::new());
        let target = test_addr();
        let window = CorrelationWindow::new();
        let first = core
            .register(
                RequestRegistration::test_unchecked(10, Duration::from_secs(30))
                    .with_correlation_window(Arc::clone(&window)),
                target,
                false,
            )
            .unwrap();

        drop(first);
        assert_eq!(core.pending_counts(), (1, 0));
        let delayed = Bytes::from_static(b"delayed prior response");
        assert!(core.deliver(10, delayed.clone(), target));

        let second = core
            .register(
                RequestRegistration::test_unchecked(11, Duration::from_secs(30))
                    .with_correlation_window(Arc::clone(&window))
                    .with_aliases([10])
                    .unwrap(),
                target,
                false,
            )
            .unwrap();
        assert_eq!(core.pending_counts(), (1, 1));
        let (accepted, source) = core.wait_for_response(&second, target).await.unwrap();
        assert_eq!(accepted, delayed);
        assert_eq!(source, target);

        drop(second);
        assert_eq!(core.pending_counts(), (0, 1));
        drop(window);
        assert_eq!(core.pending_counts(), (0, 0));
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
        let (data, _) = core.wait_for_response(&registration, addr).await.unwrap();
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

        let (data, _) = core
            .wait_for_response(&registration, test_addr())
            .await
            .unwrap();
        assert_eq!(data, community_packet(7, b"public"));
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn validator_rejection_keeps_registration_for_queued_candidate() {
        let core = Arc::new(UdpCore::new());
        let addr = test_addr();
        let registration = register_v3(&core, 8, Duration::from_secs(30), false);
        assert!(core.deliver(8, Bytes::from_static(b"reject"), addr));
        assert!(core.deliver(8, Bytes::from_static(b"accept"), addr));

        let accepted = core
            .wait_for_response_with(&registration, addr, |packet| {
                let (data, _) = packet.into_parts();
                if data.as_ref() == b"accept" {
                    Ok(Candidate::Accept(data))
                } else {
                    Ok(Candidate::Reject)
                }
            })
            .await
            .unwrap();
        assert_eq!(accepted.as_ref(), b"accept");
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn alias_routes_delivery_to_owned_primary() {
        let core = Arc::new(UdpCore::new());
        let target = test_addr();
        let registration = core
            .register(
                RequestRegistration::test_unchecked(2, Duration::from_secs(5))
                    .with_aliases([1])
                    .unwrap(),
                target,
                false,
            )
            .unwrap();
        assert_eq!(core.pending_counts(), (1, 1));
        assert!(core.deliver(1, Bytes::from_static(b"late"), target));
        let (data, source) = core.wait_for_response(&registration, target).await.unwrap();
        assert_eq!(data.as_ref(), b"late");
        assert_eq!(source, target);
        drop(registration);
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[test]
    fn guard_drop_removes_primary_and_all_aliases() {
        let core = Arc::new(UdpCore::new());
        let registration = core
            .register(
                RequestRegistration::v3(30, deadline_after(Duration::from_secs(300)))
                    .with_aliases([10, 20, 25])
                    .unwrap(),
                test_addr(),
                false,
            )
            .unwrap();
        assert_eq!(core.pending_counts(), (1, 3));
        drop(registration);
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn collisions_do_not_modify_the_first_owner() {
        let core = Arc::new(UdpCore::new());
        let target = test_addr();
        let first = core
            .register(
                RequestRegistration::test_unchecked(20, Duration::from_secs(30))
                    .with_aliases([10, 11])
                    .unwrap(),
                target,
                false,
            )
            .unwrap();

        for registration in [
            RequestRegistration::v3(20, deadline_after(Duration::from_secs(30))),
            RequestRegistration::v3(10, deadline_after(Duration::from_secs(30))),
            RequestRegistration::v3(30, deadline_after(Duration::from_secs(30)))
                .with_aliases([11])
                .unwrap(),
        ] {
            let error = core
                .register(registration, target, false)
                .err()
                .expect("live primary or alias collision must fail");
            assert!(matches!(*error, Error::RequestIdInUse { .. }));
            assert_eq!(core.pending_counts(), (1, 2));
        }

        assert!(core.deliver(10, Bytes::from_static(b"first"), target));
        let (data, _) = core.wait_for_response(&first, target).await.unwrap();
        assert_eq!(data.as_ref(), b"first");
    }

    #[test]
    fn concurrent_collisions_allow_exactly_one_owner() {
        let target = test_addr();
        for (left, right) in [
            (
                RequestRegistration::v3(100, deadline_after(Duration::from_secs(30))),
                RequestRegistration::v3(100, deadline_after(Duration::from_secs(30))),
            ),
            (
                RequestRegistration::v3(100, deadline_after(Duration::from_secs(30)))
                    .with_aliases([90])
                    .unwrap(),
                RequestRegistration::v3(90, deadline_after(Duration::from_secs(30))),
            ),
            (
                RequestRegistration::v3(100, deadline_after(Duration::from_secs(30)))
                    .with_aliases([90])
                    .unwrap(),
                RequestRegistration::v3(200, deadline_after(Duration::from_secs(30)))
                    .with_aliases([90])
                    .unwrap(),
            ),
        ] {
            let core = Arc::new(UdpCore::new());
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let spawn = |registration| {
                let core = core.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    core.register(registration, target, false)
                })
            };
            let left_task = spawn(left);
            let right_task = spawn(right);
            let left = left_task.join().unwrap();
            let right = right_task.join().unwrap();
            assert_ne!(left.is_ok(), right.is_ok());
            let error = left.err().or_else(|| right.err()).unwrap();
            assert!(matches!(*error, Error::RequestIdInUse { .. }));
        }
    }

    #[test]
    fn duplicate_aliases_are_reserved_once() {
        let core = Arc::new(UdpCore::new());
        let registration = core
            .register(
                RequestRegistration::v3(30, deadline_after(Duration::from_secs(30)))
                    .with_aliases([10, 10, 30, 11, 10, 11])
                    .unwrap(),
                test_addr(),
                false,
            )
            .unwrap();
        assert_eq!(registration.aliases, BTreeSet::from([10, 11]));
        assert_eq!(core.pending_counts(), (1, 2));
    }

    #[tokio::test]
    async fn cleanup_preserves_timeout_metadata_and_counts_once() {
        let core = Arc::new(UdpCore::new());
        let registration = register_v3(&core, 40, Duration::ZERO, false);
        std::thread::sleep(Duration::from_millis(2));

        core.cleanup_expired();
        core.cleanup_expired();
        let error = core
            .wait_for_response(&registration, test_addr())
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
    fn over_maximum_aliases_are_rejected_before_registration() {
        let core = Arc::new(UdpCore::new());
        let aliases = 0..=crate::client::MAX_RETRIES as i32;
        let error = RequestRegistration::v3(50, deadline_after(Duration::from_secs(1)))
            .with_aliases(aliases)
            .unwrap_err();
        assert!(matches!(*error, Error::Config(_)));
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn zero_deadline_does_not_accept_a_parked_candidate() {
        let core = Arc::new(UdpCore::new());
        let target = test_addr();
        let registration = register_v3(&core, 51, Duration::ZERO, false);

        assert!(!core.deliver(51, Bytes::from_static(b"candidate"), target));
        let error = core
            .wait_for_response(&registration, target)
            .await
            .unwrap_err();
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
        let error = core
            .wait_for_response_with(&registration, target, |packet| {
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

    #[test]
    fn expired_alias_cleanup_does_not_remove_live_primary() {
        let core = Arc::new(UdpCore::new());
        let target = test_addr();
        let registration = core
            .register(
                RequestRegistration::v3(2, tokio::time::Instant::now())
                    .with_aliases([1])
                    .unwrap(),
                target,
                false,
            )
            .unwrap();
        core.cleanup_expired();
        assert_eq!(core.pending_counts(), (0, 0));
        assert_eq!(core.stats().expired_registrations, 1);
        drop(registration);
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
        let (notify, original_deadline) = {
            let pending = core.shard(request_id).pending.lock().unwrap();
            let PendingEntry::Slot(slot) = pending.get(&request_id).unwrap() else {
                panic!("expected pending slot");
            };
            (slot.owner.notify.clone(), slot.owner.deadline)
        };

        assert!(!core.deliver(request_id, community_packet(request_id, b"wrong"), other,));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), notify.notified())
                .await
                .is_err()
        );
        {
            let pending = core.shard(request_id).pending.lock().unwrap();
            let PendingEntry::Slot(slot) = pending.get(&request_id).unwrap() else {
                panic!("expected retained pending slot");
            };
            assert_eq!(slot.owner.deadline, original_deadline);
            assert!(slot.responses.is_empty());
        }

        assert!(core.deliver(request_id, community_packet(request_id, b"public"), target,));
        let (accepted, _) = core.wait_for_response(&registration, target).await.unwrap();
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
        let request_id = 501;
        let prior_request_id = 500;
        let registration = core
            .register(
                RequestRegistration::community(
                    request_id,
                    deadline_after(Duration::from_secs(5)),
                    crate::CommunityVersion::V2c,
                    Bytes::from_static(b"public"),
                    CommunityResponsePolicy::Exact,
                )
                .with_decode_config(crate::DecodeConfig::STRICT)
                .with_aliases([prior_request_id])
                .unwrap(),
                target,
                false,
            )
            .unwrap();
        let original_deadline = registration.owner.deadline;
        let clean = community_packet(request_id, b"public");
        let mut suffixed = community_packet(prior_request_id, b"public").to_vec();
        suffixed.extend_from_slice(b"suffix");

        let packet = received_packet(Bytes::from(suffixed), target);
        let info = packet.info();
        let envelope = CorrelationEnvelope::parse(packet.bytes()).unwrap();
        assert!(!core.deliver_parsed(prior_request_id, envelope, packet.into_parts().0, info));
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
        {
            let pending = core.shard(request_id).pending.lock().unwrap();
            let PendingEntry::Slot(slot) = pending.get(&request_id).unwrap() else {
                panic!("expected retained pending slot");
            };
            assert!(Arc::ptr_eq(&slot.owner, &registration.owner));
            assert_eq!(slot.owner.deadline, original_deadline);
            assert!(slot.responses.is_empty());
        }
        {
            let pending = core.shard(prior_request_id).pending.lock().unwrap();
            let PendingEntry::Alias { primary, owner } = pending.get(&prior_request_id).unwrap()
            else {
                panic!("expected retained retry alias");
            };
            assert_eq!(*primary, request_id);
            assert!(Arc::ptr_eq(owner, &registration.owner));
            assert_eq!(owner.deadline, original_deadline);
        }
        assert_eq!(core.pending_counts(), (1, 1));
        assert_eq!(core.stats().discarded_datagrams, 1);
        assert_eq!(core.stats().expired_registrations, 0);

        assert!(core.deliver(request_id, clean.clone(), target));
        let (accepted, source) = core.wait_for_response(&registration, target).await.unwrap();
        assert_eq!(accepted, clean);
        assert_eq!(source, target);
        assert_eq!(core.pending_counts(), (0, 1));
        assert_eq!(core.stats().correlated_datagrams, 1);
        assert_eq!(core.stats().expired_registrations, 0);
        drop(registration);
        assert_eq!(core.pending_counts(), (0, 0));
    }

    #[tokio::test]
    async fn accepted_community_rewrite_warns_with_actual_peer_and_alias() {
        let (log, _guard) = crate::util::capture_traces();
        let core = Arc::new(UdpCore::new());
        let target = test_addr();
        let actual: SocketAddr = "127.0.0.1:2601".parse().unwrap();
        let registration = core
            .register(
                RequestRegistration::community(
                    71,
                    deadline_after(Duration::from_secs(1)),
                    crate::CommunityVersion::V2c,
                    "request-community-secret",
                    CommunityResponsePolicy::AllowMismatchFromAnySource,
                )
                .with_aliases([70])
                .unwrap(),
                target,
                false,
            )
            .unwrap();
        let bytes = community_packet(70, b"response-community-secret");
        let packet = received_packet(bytes.clone(), actual);
        let envelope = CorrelationEnvelope::parse(&bytes).unwrap();
        assert!(core.deliver_parsed(70, envelope, bytes.clone(), packet.info()));
        assert!(!core.deliver_parsed(70, envelope, bytes, packet.info()));
        let (_, selected) = core.wait_for_response(&registration, target).await.unwrap();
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
