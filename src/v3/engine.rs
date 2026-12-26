//! Engine discovery and time synchronization (RFC 3414 Section 4).
//!
//! `SNMPv3` discovers an authoritative engine's identity before authenticated
//! traffic, then establishes boots/time only from an HMAC-verified message.
//! This module keeps those trust domains separate and provides:
//!
//! - `EngineCache`: Thread-safe target identities and per-engine authenticated time
//! - `DiscoveredEngine`: Validated identity and advertised receive capacity
//! - `EngineState`: Cached identity with optional authenticated time
//!
//! # Discovery flow
//!
//! 1. Client sends discovery request (noAuthNoPriv, empty engine ID)
//! 2. Agent responds with Report PDU containing usmStatsUnknownEngineIDs
//! 3. The client adopts only the response's engine ID and message-size limit
//! 4. Its first authenticated request uses boots/time zero
//! 5. An HMAC-verified response or Report establishes trusted boots/time
//!
//! # Time synchronization
//!
//! Per RFC 3414 Section 2.3, a non-authoritative engine (client) maintains:
//! - `snmpEngineBoots`: Boot counter from authoritative engine
//! - `snmpEngineTime`: Time value from authoritative engine
//! - `latestReceivedEngineTime`: Highest time received (anti-replay)
//!
//! The time window is 150 seconds. Messages outside this window are rejected.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::error::{Error, Result};
use crate::message_size::MessageSize;
#[cfg(test)]
use crate::message_size::UDP_RECEIVE_LIMITS;
use crate::transport::{TransportKind, shared_peer_key};

/// Time window in seconds (RFC 3414 Section 2.2.3).
pub const TIME_WINDOW: u32 = 150;

/// Maximum valid snmpEngineTime value (RFC 3414 Section 2.2.1).
///
/// Per RFC 3414, snmpEngineTime is a 31-bit value (0..2,147,483,647).
/// When the value reaches this maximum, the authoritative engine should
/// reset it to zero and increment snmpEngineBoots.
pub const MAX_ENGINE_TIME: u32 = 2_147_483_647;

/// Compute engine boots and time from a base boots value and total elapsed
/// seconds since engine start.
///
/// Per RFC 3414 Section 2.3, engine time spans the complete 31-bit range
/// `0..=MAX_ENGINE_TIME`. On the following second, boots increments and time
/// wraps to zero. The boots value is capped at `MAX_ENGINE_TIME` (the
/// "latched" state per RFC 3414 Section 2.2.3).
#[must_use]
pub fn compute_engine_boots_time(boots_base: u32, total_elapsed_secs: u64) -> (u32, u32) {
    let cycle = u64::from(MAX_ENGINE_TIME) + 1;
    let additional_boots = total_elapsed_secs / cycle;
    let current_time = (total_elapsed_secs % cycle) as u32;
    let boots = (u64::from(boots_base) + additional_boots).min(u64::from(MAX_ENGINE_TIME)) as u32;
    (boots, current_time)
}

/// Minimum valid SnmpEngineID length in octets (RFC 3411 Section 5).
pub const MIN_ENGINE_ID_LEN: usize = 5;

/// Maximum valid SnmpEngineID length in octets (RFC 3411 Section 5).
pub const MAX_ENGINE_ID_LEN: usize = 32;

/// RFC 5343 §3.1 `localEngineID`, a selector for the default scoped context.
///
/// Use with [`ScopedContext::new`](super::ScopedContext::new) and an empty
/// context name. This value cannot identify an authoritative engine.
pub const LOCAL_ENGINE_ID: &[u8] = &[0x80, 0, 0, 0, 6];

/// Number of random octets in a generated engine ID.
const GENERATED_ENGINE_ID_LEN: usize = 17;

/// Generate a locally-unique authoritative SnmpEngineID (RFC 3411 Section 5).
///
/// Returns 17 opaque random octets from the OS CSPRNG. RFC 3411 recommends an
/// enterprise-number-based layout but does not require it; this generator does
/// not claim a Private Enterprise Number on behalf of the library's caller.
/// Applications using the recommended layout should configure a stable engine
/// ID under their own IANA-assigned enterprise number instead.
///
/// Generate this value once and persist it with the authoritative engine's
/// boots counter. Generating a new value on every process start changes USM key
/// localization and does not provide a stable engine identity.
///
/// # Errors
///
/// Returns [`Error::RandomSource`] if the operating system cannot provide
/// random bytes.
pub fn generate_engine_id() -> Result<Bytes> {
    generate_engine_id_with(getrandom::fill)
}

fn generate_engine_id_with(
    mut fill: impl FnMut(&mut [u8]) -> std::result::Result<(), getrandom::Error>,
) -> Result<Bytes> {
    let mut id = [0_u8; GENERATED_ENGINE_ID_LEN];
    fill(&mut id).map_err(|source| Error::RandomSource { source }.boxed())?;

    // RFC 3411 reserves the all-zero and all-0xff values. Their probability
    // from a CSPRNG is negligible, but keep the generator's contract absolute.
    if id.iter().all(|&byte| byte == 0) {
        id[GENERATED_ENGINE_ID_LEN - 1] = 1;
    } else if id.iter().all(|&byte| byte == 0xff) {
        id[GENERATED_ENGINE_ID_LEN - 1] = 0xfe;
    }

    Ok(Bytes::copy_from_slice(&id))
}

/// Accepted authoritative engine IDs for one SNMPv3 command or Inform target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RemoteEngineIdPolicy {
    /// Require the RFC 3411 range of 5–32 octets.
    #[default]
    Standard,
    /// Also accept 1–4 octets. Reserved values remain invalid.
    AllowShort,
}

impl RemoteEngineIdPolicy {
    /// Admit the exact bytes of a remote authoritative engine ID.
    pub fn admit(self, id: impl Into<Bytes>) -> Result<RemoteEngineId> {
        let id = id.into();
        self.validate(&id)?;
        Ok(RemoteEngineId(id))
    }

    /// Copy a wire ID without retaining the surrounding packet.
    pub(crate) fn admit_slice(self, id: &[u8]) -> Result<RemoteEngineId> {
        self.validate(id)?;
        Ok(RemoteEngineId(Bytes::copy_from_slice(id)))
    }

    pub(crate) fn validate(self, engine_id: &[u8]) -> Result<()> {
        let min = match self {
            Self::Standard => MIN_ENGINE_ID_LEN,
            Self::AllowShort => 1,
        };
        let len = engine_id.len();
        if !(min..=MAX_ENGINE_ID_LEN).contains(&len) {
            return Err(Error::Config(
            format!(
                "engine ID length {len} out of range (must be {min}..={MAX_ENGINE_ID_LEN} octets)"
            )
            .into(),
        )
        .boxed());
        }
        if engine_id.iter().all(|&b| b == 0x00) {
            return Err(Error::Config("engine ID must not be all zero".into()).boxed());
        }
        if engine_id.iter().all(|&b| b == 0xff) {
            return Err(Error::Config("engine ID must not be all 0xff".into()).boxed());
        }
        if engine_id == LOCAL_ENGINE_ID {
            return Err(Error::Config(
                "RFC 5343 localEngineID is reserved for context discovery".into(),
            )
            .boxed());
        }
        Ok(())
    }
}

/// An authoritative engine ID admitted under a [remote policy](RemoteEngineIdPolicy).
/// A client applies its own policy when reusing this identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RemoteEngineId(Bytes);

impl RemoteEngineId {
    /// Keep only the ID when storing a slice of a received message.
    pub(crate) fn compact(&self) -> Self {
        Self(Bytes::copy_from_slice(&self.0))
    }

    /// Exact bytes used on the wire and in USM key localization.
    #[must_use]
    pub fn as_bytes(&self) -> &Bytes {
        &self.0
    }
}

/// Validate an authoritative SnmpEngineID, excluding the RFC 3411 reserved
/// values and the RFC 5343 [`LOCAL_ENGINE_ID`] context selector.
pub fn validate_engine_id(engine_id: &[u8]) -> Result<()> {
    RemoteEngineIdPolicy::Standard.validate(engine_id)
}

/// Statistics OIDs used in Report PDUs.
pub mod report_oids {
    use crate::Oid;
    use crate::oid;

    /// 1.3.6.1.6.3.15.1.1.1.0 - usmStatsUnsupportedSecLevels
    #[must_use]
    pub fn unsupported_sec_levels() -> Oid {
        oid!(1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0)
    }

    /// 1.3.6.1.6.3.15.1.1.2.0 - usmStatsNotInTimeWindows
    #[must_use]
    pub fn not_in_time_windows() -> Oid {
        oid!(1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0)
    }

    /// 1.3.6.1.6.3.15.1.1.3.0 - usmStatsUnknownUserNames
    #[must_use]
    pub fn unknown_user_names() -> Oid {
        oid!(1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0)
    }

    /// 1.3.6.1.6.3.15.1.1.4.0 - usmStatsUnknownEngineIDs
    #[must_use]
    pub fn unknown_engine_ids() -> Oid {
        oid!(1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0)
    }

    /// 1.3.6.1.6.3.15.1.1.5.0 - usmStatsWrongDigests
    #[must_use]
    pub fn wrong_digests() -> Oid {
        oid!(1, 3, 6, 1, 6, 3, 15, 1, 1, 5, 0)
    }

    /// 1.3.6.1.6.3.15.1.1.6.0 - usmStatsDecryptionErrors
    #[must_use]
    pub fn decryption_errors() -> Oid {
        oid!(1, 3, 6, 1, 6, 3, 15, 1, 1, 6, 0)
    }

    /// 1.3.6.1.6.3.11.2.1.3.0 - snmpUnknownPDUHandlers
    #[must_use]
    pub fn unknown_pdu_handlers() -> Oid {
        oid!(1, 3, 6, 1, 6, 3, 11, 2, 1, 3, 0)
    }

    /// 1.3.6.1.6.3.12.1.5.0 - snmpUnknownContexts
    #[must_use]
    pub fn unknown_contexts() -> Oid {
        oid!(1, 3, 6, 1, 6, 3, 12, 1, 5, 0)
    }
}

/// A validated engine identity and its advertised receive capacity.
///
/// Discovery supplies the initial capacity. An accepted Response can
/// subsequently lower it for this transport and target.
///
/// This type deliberately contains no boots/time fields: discovery cannot
/// establish authenticated timeliness state. Constructing it validates the
/// authoritative engine ID before it can enter an [`EngineCache`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredEngine {
    engine_id: RemoteEngineId,
    msg_max_size: MessageSize,
}

impl DiscoveredEngine {
    /// Validate a discovered authoritative engine identity.
    ///
    /// Pass the peer's advertised `msgMaxSize` from the decoded message header.
    /// For a manually encoded request, enforce the smaller of that value and
    /// the local transport's send capacity.
    pub fn new(engine_id: impl Into<Bytes>, msg_max_size: MessageSize) -> Result<Self> {
        Ok(Self::from_engine_id(
            RemoteEngineIdPolicy::Standard.admit(engine_id)?,
            msg_max_size,
        ))
    }

    /// Pair a policy-admitted authority with its advertised receive capacity.
    #[must_use]
    pub fn from_engine_id(engine_id: RemoteEngineId, msg_max_size: MessageSize) -> Self {
        Self {
            engine_id,
            msg_max_size,
        }
    }

    pub(crate) fn authority(&self) -> &RemoteEngineId {
        &self.engine_id
    }

    /// Return the authoritative engine ID.
    #[must_use]
    pub fn engine_id(&self) -> &Bytes {
        self.engine_id.as_bytes()
    }

    /// Return the remote engine's advertised receive capacity.
    #[must_use]
    pub fn msg_max_size(&self) -> MessageSize {
        self.msg_max_size
    }
}

/// HMAC-established notion of an authoritative engine's boots/time tuple.
///
/// Discovery never constructs this value. It is created and advanced only by
/// RFC 3414 Section 3.2 Step 7(b) after a message's HMAC has been verified.
#[derive(Debug, Clone)]
pub struct AuthenticatedEngineTime {
    boots: u32,
    received_time_base: u32,
    received_at: Instant,
    latest_received_time: u32,
}

impl AuthenticatedEngineTime {
    fn new_at(boots: u32, time: u32, now: Instant) -> Self {
        Self {
            boots,
            received_time_base: time,
            received_at: now,
            latest_received_time: time,
        }
    }

    /// The boots value at the last trusted high-water update.
    #[must_use]
    pub fn boots(&self) -> u32 {
        self.boots
    }

    /// The engine time at the last trusted high-water update.
    #[must_use]
    pub fn received_time_base(&self) -> u32 {
        self.received_time_base
    }

    /// The greatest authenticated engine time received for the current boots.
    #[must_use]
    pub fn latest_received_time(&self) -> u32 {
        self.latest_received_time
    }

    fn estimated_at(&self, now: Instant) -> (u32, u32) {
        if self.boots == MAX_ENGINE_TIME {
            return (
                MAX_ENGINE_TIME,
                self.received_time_base.min(MAX_ENGINE_TIME),
            );
        }

        let elapsed = now
            .checked_duration_since(self.received_at)
            .unwrap_or_default()
            .as_secs();
        let total_time = u64::from(self.received_time_base).saturating_add(elapsed);
        let cycle = u64::from(MAX_ENGINE_TIME) + 1;
        let additional_boots = total_time / cycle;
        let engine_time = (total_time % cycle) as u32;
        let engine_boots =
            (u64::from(self.boots) + additional_boots).min(u64::from(MAX_ENGINE_TIME)) as u32;
        (engine_boots, engine_time)
    }

    fn roll_forward_at(&mut self, now: Instant) {
        let (estimated_boots, estimated_time) = self.estimated_at(now);
        if estimated_boots > self.boots {
            self.boots = estimated_boots;
            self.received_time_base = estimated_time;
            self.received_at = now;
            self.latest_received_time = estimated_time;
        }
    }

    fn update_at(&mut self, response_boots: u32, response_time: u32, now: Instant) -> bool {
        self.roll_forward_at(now);
        if response_boots > self.boots
            || (response_boots == self.boots && response_time > self.latest_received_time)
        {
            self.boots = response_boots;
            self.received_time_base = response_time;
            self.received_at = now;
            self.latest_received_time = response_time;
            true
        } else {
            false
        }
    }
}

/// Read-only cached state, structurally separating discovered identity from
/// optional HMAC-established time.
#[derive(Debug, Clone)]
pub struct EngineState {
    discovered: DiscoveredEngine,
    // Snapshot of the shared target mapping used to encode requests. Independent
    // clients can replace this mapping without replacing this client's keys.
    pub(crate) cache_generation: u64,
    // Applies to the identity and capacity, never to the shared authenticated clock.
    pub(crate) off_target_discovery: bool,
    authenticated_time: Option<AuthenticatedEngineTime>,
}

impl EngineState {
    /// Create engine state whose boots/time have already been authenticated by
    /// the caller's internal protocol path.
    #[cfg(test)]
    pub(crate) fn new(engine_id: Bytes, engine_boots: u32, engine_time: u32) -> Self {
        Self::with_msg_max_size(
            engine_id,
            engine_boots,
            engine_time,
            UDP_RECEIVE_LIMITS.advertised(),
        )
    }

    /// Create an identity learned through unauthenticated discovery.
    #[must_use]
    pub(crate) fn from_discovery(discovered: DiscoveredEngine) -> Self {
        Self {
            discovered,
            cache_generation: 0,
            off_target_discovery: false,
            authenticated_time: None,
        }
    }

    /// Create authenticated state with explicit msgMaxSize.
    #[cfg(test)]
    pub(crate) fn with_msg_max_size(
        engine_id: Bytes,
        engine_boots: u32,
        engine_time: u32,
        msg_max_size: MessageSize,
    ) -> Self {
        let id = RemoteEngineIdPolicy::AllowShort.admit(engine_id).unwrap();
        Self::authenticated(
            DiscoveredEngine::from_engine_id(id, msg_max_size),
            engine_boots,
            engine_time,
        )
    }

    pub(crate) fn authenticated(
        discovered: DiscoveredEngine,
        engine_boots: u32,
        engine_time: u32,
    ) -> Self {
        Self {
            discovered,
            cache_generation: 0,
            off_target_discovery: false,
            authenticated_time: Some(AuthenticatedEngineTime::new_at(
                engine_boots,
                engine_time,
                Instant::now(),
            )),
        }
    }

    /// Create authenticated state with msgMaxSize capped to a session limit.
    #[cfg(test)]
    fn with_msg_max_size_capped(
        engine_id: Bytes,
        engine_boots: u32,
        engine_time: u32,
        reported_msg_max_size: MessageSize,
        session_max: MessageSize,
    ) -> Self {
        Self::with_msg_max_size(
            engine_id,
            engine_boots,
            engine_time,
            reported_msg_max_size.min(session_max),
        )
    }

    /// Return the authoritative engine ID.
    #[must_use]
    pub fn engine_id(&self) -> &Bytes {
        self.discovered.engine_id()
    }

    /// Return the validated discovery identity and advertised capacity.
    #[must_use]
    pub fn discovered(&self) -> &DiscoveredEngine {
        &self.discovered
    }

    /// Return the remote engine's advertised receive capacity.
    #[must_use]
    pub fn msg_max_size(&self) -> MessageSize {
        self.discovered.msg_max_size()
    }

    /// Return the HMAC-established time, if synchronization occurred.
    #[must_use]
    pub fn authenticated_time(&self) -> Option<&AuthenticatedEngineTime> {
        self.authenticated_time.as_ref()
    }

    /// Return the progressing trusted boots/time pair, or `(0, 0)` before the
    /// first authenticated message establishes a notion.
    #[must_use]
    pub(crate) fn estimated_boots_time(&self) -> (u32, u32) {
        self.estimated_boots_time_at(Instant::now())
    }

    pub(crate) fn estimated_boots_time_at(&self, now: Instant) -> (u32, u32) {
        self.authenticated_time
            .as_ref()
            .map_or((0, 0), |time| time.estimated_at(now))
    }

    pub(crate) fn last_authenticated_update_at(&self) -> Option<Instant> {
        self.authenticated_time
            .as_ref()
            .map(|time| time.received_at)
    }

    /// Apply a forward-only authenticated high-water update after the internal
    /// caller has verified the message HMAC and engine identity.
    #[cfg(test)]
    fn update_time(&mut self, response_boots: u32, response_time: u32) -> bool {
        self.update_time_at(response_boots, response_time, Instant::now())
    }

    fn update_time_at(&mut self, response_boots: u32, response_time: u32, now: Instant) -> bool {
        match self.authenticated_time.as_mut() {
            Some(time) => time.update_at(response_boots, response_time, now),
            None => {
                self.authenticated_time = Some(AuthenticatedEngineTime::new_at(
                    response_boots,
                    response_time,
                    now,
                ));
                true
            }
        }
    }

    pub(crate) fn limit_capacity(&mut self, capacity: MessageSize) {
        self.discovered.msg_max_size = self.discovered.msg_max_size.min(capacity);
    }

    fn merge_capacity(&mut self, other: &DiscoveredEngine, off_target: bool) {
        // An off-target Report cannot constrain an on-target discovery.
        if self.off_target_discovery || !off_target {
            self.limit_capacity(other.msg_max_size);
        }
    }

    fn merge_time(&mut self, time: &AuthenticatedEngineTime) -> bool {
        self.update_time_at(time.boots, time.latest_received_time, time.received_at)
    }

    /// Merge the capacity and any newer authenticated time for this identity.
    pub(crate) fn merge_from(&mut self, other: &Self) -> bool {
        if self.discovered.engine_id != other.discovered.engine_id {
            return false;
        }
        self.merge_capacity(&other.discovered, other.off_target_discovery);
        other
            .authenticated_time
            .as_ref()
            .is_some_and(|time| self.merge_time(time))
    }

    /// Apply RFC 3414 Step 7(b) after the internal caller has verified the
    /// message HMAC and engine identity, then evaluate the asymmetric window.
    pub(crate) fn check_and_update_timeliness(&mut self, msg_boots: u32, msg_time: u32) -> bool {
        self.check_and_update_timeliness_at(msg_boots, msg_time, Instant::now())
    }

    fn check_and_update_timeliness_at(
        &mut self,
        msg_boots: u32,
        msg_time: u32,
        now: Instant,
    ) -> bool {
        self.update_time_at(msg_boots, msg_time, now);
        self.in_remote_time_window_at(msg_boots, msg_time, now)
    }

    fn in_remote_time_window_at(&self, msg_boots: u32, msg_time: u32, now: Instant) -> bool {
        let (local_boots, local_time) = self.estimated_boots_time_at(now);
        local_boots != MAX_ENGINE_TIME
            && msg_boots >= local_boots
            && (msg_boots != local_boots || msg_time >= local_time.saturating_sub(TIME_WINDOW))
    }

    /// Check the authoritative-role symmetric window against authenticated time.
    #[must_use]
    #[cfg(test)]
    fn is_in_time_window(&self, msg_boots: u32, msg_time: u32) -> bool {
        let (local_boots, local_time) = self.estimated_boots_time();
        in_authoritative_time_window(local_boots, local_time, msg_boots, msg_time)
    }
}

fn validate_authenticated_time(engine_boots: u32, engine_time: u32) -> Result<()> {
    if engine_boots > MAX_ENGINE_TIME {
        return Err(Error::Config(
            format!(
                "authenticated engine boots {engine_boots} out of range (must be 0..={MAX_ENGINE_TIME})"
            )
            .into(),
        )
        .boxed());
    }
    if engine_time > MAX_ENGINE_TIME {
        return Err(Error::Config(
            format!(
                "authenticated engine time {engine_time} out of range (must be 0..={MAX_ENGINE_TIME})"
            )
            .into(),
        )
        .boxed());
    }
    Ok(())
}

/// Time window check when the local engine's boots/time are the reference
/// (RFC 3414 Section 2.2.3, applied by Section 3.2 Step 7a in the
/// authoritative role).
///
/// The message is in the window only if local boots is not latched at
/// [`MAX_ENGINE_TIME`], the message boots equals local boots, and the message
/// time is within [`TIME_WINDOW`] seconds of local time (symmetric).
///
/// For messages from a remote authoritative engine (Step 7b), use
/// Internal non-authoritative processing applies the asymmetric, self-updating
/// Step 7(b) check after HMAC verification.
pub fn in_authoritative_time_window(
    local_boots: u32,
    local_time: u32,
    msg_boots: u32,
    msg_time: u32,
) -> bool {
    local_boots != MAX_ENGINE_TIME
        && msg_boots == local_boots
        && msg_time.abs_diff(local_time) <= TIME_WINDOW
}

/// Default TTL for engine cache entries (5 minutes).
///
/// Entries not refreshed by a successful authenticated exchange within
/// this duration are considered stale for future cache lookups. This avoids
/// handing an old target mapping to newly constructed clients indefinitely;
/// an existing client retains its established identity until
/// [`Client::rediscover_engine`](crate::Client::rediscover_engine) is called.
const DEFAULT_ENGINE_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Debug)]
struct CachedTarget {
    discovered: DiscoveredEngine,
    generation: u64,
    off_target_discovery: bool,
    refreshed_at: Instant,
}

#[derive(Debug, Default)]
struct EngineCacheInner {
    last_generation: u64,
    targets: HashMap<(TransportKind, SocketAddr), CachedTarget>,
    authenticated_times: HashMap<Bytes, AuthenticatedEngineTime>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StoreKind {
    Discovery,
    CallerSupplied,
    Rediscovery,
}

#[derive(Debug)]
enum StoreOutcome {
    Stored(EngineState),
    IdentityConflict(EngineState),
}

/// USM clock processing and subsequent accepted exchange handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimelinessStage {
    Usm,
    /// Only on-target, correlated Responses can supply a new capacity.
    /// Pair the advertised limit with the cache generation at transmission.
    AcceptedResponse(Option<(MessageSize, u64)>),
}

#[derive(Debug)]
pub(crate) enum TimelinessPublicationOutcome {
    Published(EngineState),
    RestoredMapping(EngineState),
    Stale(EngineState),
    IdentityConflict { clock: Option<EngineState> },
}

/// Thread-safe cache of discovered `SNMPv3` engine state.
///
/// Each transport and target address pair maps to a discovered identity and
/// remote message-size limit. UDP and TCP can advertise different limits at
/// the same address. Custom datagram peers use `Udp` and sessions use `Tcp`.
/// IPv4 and its mapped IPv6 form share a target entry and discovery exchange. IPv6 flow information and redundant zones are ignored for target
/// identity. Scoped peers retain their zones. Authenticated time is keyed
/// separately by authoritative engine ID, so clients reaching the same engine
/// through multiple targets converge on one high-water value. Whole-state
/// inserts merge monotonically and cannot replace a newer trusted tuple with a
/// stale clone.
///
/// An accepted authenticated Response from the target can lower the cached
/// receive limit. An unauthenticated Response can lower the limit only for
/// the receiving client and its clones. A larger advertisement in a Response
/// leaves the limit unchanged. Overlapping ordinary discoveries that both
/// receive on-target Reports keep the smaller limit. Explicit rediscovery
/// can install a larger limit. Responses to earlier transmissions cannot
/// lower the new mapping, even when another client performed rediscovery.
///
/// Independently constructed clients that share a cache coalesce ordinary
/// discovery for the same transport, resolved [`SocketAddr`], response source policy,
/// [`DecodeConfig`](crate::DecodeConfig), [`RemoteEngineIdPolicy`] and
/// provisioned engine binding.
/// One client performs the exchange and publishes its outcome. On success, each
/// participant gets the response metadata and derives and installs its own keys.
/// Each client applies its own engine ID policy and key binding to a cached
/// identity. Clients can reuse an available identity across decode configurations
/// without reusing the original response metadata. In-flight discoveries do
/// not count toward [`len`](Self::len), capacity, or identity TTL.
///
/// Strict-source clients and connected sessions skip cached identities learned
/// from off-target UDP Reports. A Report from the target with the same engine
/// ID makes the entry reusable under either policy. If the target reports a
/// different ID while the off-target entry is active, strict discovery returns
/// [`Error::Config`] and preserves the mapping. Use
/// [`Client::rediscover_engine`](crate::Client::rediscover_engine) for an
/// intentional replacement, even on a newly constructed client.
///
/// Callers supplying a mapping via [`insert_discovered`](Self::insert_discovered)
/// or [`seed_authenticated`](Self::seed_authenticated) choose the target explicitly.
/// Use separate caches when the same address can refer to different devices
/// across networks.
///
/// # Entry lifetime
///
/// Cache hits and clients joining an existing discovery do not refresh the
/// target timestamp. Fresh discovery and every accepted HMAC-verified
/// message refresh it, including an older in-window message that does not
/// advance authenticated time. Entries older than the configured TTL
/// (default 5 minutes) are removed by [`get`](Self::get).
///
/// Expiry prevents a shared entry from being handed indefinitely to newly
/// constructed clients after a target is replaced. It does not silently clear
/// an existing client's established identity. After expiry or eviction, a live
/// client still uses the authenticated clock retained by other targets for
/// that engine ID. Call [`Client::rediscover_engine`](crate::Client::rediscover_engine)
/// to replace the identity intentionally.
///
/// Actively polled authenticated targets refresh their entry on every accepted
/// HMAC-verified response or Report, so the TTL has no effect during normal
/// authenticated operation.
///
/// # Capacity
///
/// The cache is unbounded by default. Applications that need a fixed bound can
/// use [`with_max_capacity`](Self::with_max_capacity), which evicts the oldest
/// entry when inserting at capacity.
///
/// # Panic recovery
///
/// Cache mutations are unwind-safe. If a mutation panics, or a previously
/// poisoned writer is detected, target mappings and authenticated-time
/// high-water state are cleared together before later operations proceed. The
/// panicking call still unwinds. [`recovery_count`](Self::recovery_count)
/// reports how many recoveries have completed.
///
/// # Trust boundary
///
/// Discovery identities and authenticated boots/time cannot be interchanged.
/// The mutable timeliness operations used after HMAC verification are not
/// public API:
///
/// ```compile_fail,E0624
/// use async_snmp::{DiscoveredEngine, UDP_RECEIVE_LIMITS, v3::EngineState};
///
/// let identity = DiscoveredEngine::new("remote-engine", UDP_RECEIVE_LIMITS.advertised()).unwrap();
/// let mut state = EngineState::authenticated(identity, 1, 10);
/// state.update_time(1, 20);
/// ```
///
/// Whole cached states likewise cannot be inserted or used to publish a
/// packet tuple:
///
/// ```compile_fail,E0599
/// use async_snmp::{EngineCache, TransportKind};
///
/// let cache = EngineCache::new();
/// let target = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
/// let state = cache.get(target).unwrap();
/// cache.insert(target, state);
/// ```
///
/// ```compile_fail,E0599
/// use async_snmp::{EngineCache, TransportKind};
///
/// let cache = EngineCache::new();
/// let addr: std::net::SocketAddr = "192.0.2.1:161".parse().unwrap();
/// cache.update_time(&(TransportKind::Udp, addr), 1, 20);
/// ```
///
/// Use [`insert_discovered`](Self::insert_discovered) for identity and capacity.
/// Only [`seed_authenticated`](Self::seed_authenticated) can preload a clock.
/// The caller must attest that the tuple came from an authenticated source.
///
/// # Example
///
/// ```rust,no_run
/// use async_snmp::{Auth, AuthProtocol, Client, EngineCache};
/// use std::sync::Arc;
///
/// # async fn example() -> async_snmp::Result<()> {
/// let cache = Arc::new(EngineCache::new());
///
/// let client1 = Client::builder("192.168.1.1:161",
///     async_snmp::UsmConfig::new("admin").auth(AuthProtocol::Sha1, "authpass").unwrap())
///     .engine_cache(cache.clone())
///     .connect()
///     .await?;
///
/// let client2 = Client::builder("192.168.1.2:161",
///     async_snmp::UsmConfig::new("admin").auth(AuthProtocol::Sha1, "authpass").unwrap())
///     .engine_cache(cache.clone())
///     .connect()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct EngineCache {
    inner: RwLock<EngineCacheInner>,
    pub(crate) discovery_coordinator: std::sync::Arc<crate::client::DiscoveryCoordinator>,
    recoveries: AtomicU64,
    max_capacity: Option<usize>,
    ttl: Duration,
    #[cfg(test)]
    panic_stage: std::sync::atomic::AtomicU8,
}

impl Default for EngineCache {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineCache {
    pub(crate) fn canonical_target(
        (kind, addr): (TransportKind, SocketAddr),
    ) -> (TransportKind, SocketAddr) {
        (kind, shared_peer_key(addr))
    }

    /// Create an empty engine cache with the default settings.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(EngineCacheInner::default()),
            discovery_coordinator: std::sync::Arc::new(crate::client::DiscoveryCoordinator::new()),
            recoveries: AtomicU64::new(0),
            max_capacity: None,
            ttl: DEFAULT_ENGINE_CACHE_TTL,
            #[cfg(test)]
            panic_stage: std::sync::atomic::AtomicU8::new(0),
        }
    }

    fn record_recovery(&self) {
        // Atomic::try_update requires Rust 1.95; the MSRV is 1.88.
        #[allow(deprecated)]
        let _ = self
            .recoveries
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_add(1))
            });
    }

    fn clear_inner(inner: &mut EngineCacheInner) {
        inner.targets.clear();
        inner.authenticated_times.clear();
    }

    fn with_inner<R>(&self, mutation: impl FnOnce(&mut EngineCacheInner) -> R) -> R {
        let mut inner = match self.inner.write() {
            Ok(inner) => inner,
            Err(poisoned) => {
                let mut inner = poisoned.into_inner();
                Self::clear_inner(&mut inner);
                self.record_recovery();
                self.inner.clear_poison();
                inner
            }
        };

        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| mutation(&mut inner))) {
            Ok(result) => result,
            Err(payload) => {
                Self::clear_inner(&mut inner);
                self.record_recovery();
                drop(inner);
                std::panic::resume_unwind(payload);
            }
        }
    }

    /// Return the number of cache recoveries completed after a mutation panic
    /// or detection of a previously poisoned writer.
    #[must_use]
    pub fn recovery_count(&self) -> u64 {
        self.recoveries.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn mutation_checkpoint(&self, stage: CacheMutationStage) {
        if self
            .panic_stage
            .compare_exchange(stage as u8, 0, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            panic!("injected engine cache mutation panic at {stage:?}");
        }
    }

    /// Set a maximum capacity. When full, the oldest entry is evicted on insert.
    #[must_use]
    pub fn with_max_capacity(mut self, max_capacity: usize) -> Self {
        self.max_capacity = Some(max_capacity.max(1));
        self
    }

    /// Set the TTL for cache entries. Entries not refreshed within this
    /// duration are removed on lookup, triggering re-discovery.
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Returns the cached engine state for a target.
    ///
    /// Returns `None` if the entry does not exist or has expired.
    /// Expired entries are removed from the cache.
    pub fn get(&self, target: (TransportKind, SocketAddr)) -> Option<EngineState> {
        self.get_at(&target, Instant::now())
    }

    pub(crate) fn get_at(
        &self,
        target: &(TransportKind, SocketAddr),
        now: Instant,
    ) -> Option<EngineState> {
        let target = &Self::canonical_target(*target);
        self.with_inner(|inner| {
            self.expire_target_if_needed(inner, target, now);
            compose_cached_state(inner, target)
        })
    }

    /// A target can expire or be evicted while another transport or address
    /// still holds the authenticated clock for the live client's engine.
    pub(crate) fn refresh_live_state(
        &self,
        target: (TransportKind, SocketAddr),
        state: &mut EngineState,
    ) {
        let target = Self::canonical_target(target);
        self.with_inner(|inner| {
            self.expire_target_if_needed(inner, &target, Instant::now());
            if let Some(mapping) = inner.targets.get(&target)
                && mapping.discovered.engine_id() == state.engine_id()
            {
                state.merge_capacity(&mapping.discovered, mapping.off_target_discovery);
                state.cache_generation = mapping.generation;
            }
            if let Some(time) = inner.authenticated_times.get(state.engine_id()) {
                state.merge_time(time);
            }
        });
    }

    /// Store a validated, unauthenticated discovery identity for a target.
    ///
    /// If a max capacity is set and the cache is full, the least recently
    /// refreshed target identity is evicted.
    pub fn insert_discovered(
        &self,
        target: (TransportKind, SocketAddr),
        engine: DiscoveredEngine,
    ) -> Result<()> {
        let expected_engine_id = engine.engine_id().clone();
        let state = EngineState::from_discovery(engine);
        let outcome = self.store_at(target, state, Instant::now(), StoreKind::CallerSupplied);
        match outcome {
            StoreOutcome::Stored(stored) if stored.engine_id() == &expected_engine_id => Ok(()),
            StoreOutcome::IdentityConflict(_) | StoreOutcome::Stored(_) => Err(Error::Config(
                "target is already mapped to a different unexpired engine identity".into(),
            )
            .boxed()),
        }
    }

    pub(crate) fn insert_state(
        &self,
        target: (TransportKind, SocketAddr),
        state: EngineState,
    ) -> EngineState {
        self.insert_state_at(target, state, Instant::now())
    }

    pub(crate) fn insert_state_at(
        &self,
        target: (TransportKind, SocketAddr),
        state: EngineState,
        now: Instant,
    ) -> EngineState {
        match self.store_at(target, state, now, StoreKind::Discovery) {
            StoreOutcome::Stored(state) | StoreOutcome::IdentityConflict(state) => state,
        }
    }

    /// Seed state from a source the caller has independently authenticated.
    ///
    /// This is intended for restoring authenticated cache data maintained by
    /// an application. It must not be used with boots/time copied from an
    /// unauthenticated discovery response. The identity, boots, and time are
    /// validated before the cache is changed.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid engine ID or boots/time above
    /// `MAX_ENGINE_TIME`.
    pub fn seed_authenticated(
        &self,
        target: (TransportKind, SocketAddr),
        engine: DiscoveredEngine,
        engine_boots: u32,
        engine_time: u32,
    ) -> Result<()> {
        validate_authenticated_time(engine_boots, engine_time)?;
        let expected_engine_id = engine.engine_id().clone();
        let state = EngineState::authenticated(engine, engine_boots, engine_time);
        let outcome = self.store_at(target, state, Instant::now(), StoreKind::CallerSupplied);
        match outcome {
            StoreOutcome::Stored(stored) if stored.engine_id() == &expected_engine_id => Ok(()),
            StoreOutcome::IdentityConflict(_) | StoreOutcome::Stored(_) => Err(Error::Config(
                "target is already mapped to a different unexpired engine identity".into(),
            )
            .boxed()),
        }
    }

    /// Replace one target identity after an explicit, validated rediscovery.
    ///
    /// Unlike ordinary inserts, this deliberately overrides an active
    /// conflicting mapping. Holding the cache write lock makes the replacement
    /// win over stale clients that reinsert the old identity while discovery is
    /// in flight; subsequent ordinary inserts cannot replace the new mapping.
    /// The returned state includes authenticated time already shared under the new
    /// authoritative engine ID.
    pub(crate) fn replace_target(
        &self,
        target: (TransportKind, SocketAddr),
        state: EngineState,
    ) -> EngineState {
        match self.store_at(target, state, Instant::now(), StoreKind::Rediscovery) {
            StoreOutcome::Stored(state) => state,
            StoreOutcome::IdentityConflict(_) => {
                unreachable!("explicit replacement cannot report an identity conflict")
            }
        }
    }

    fn store_at(
        &self,
        target: (TransportKind, SocketAddr),
        mut state: EngineState,
        now: Instant,
        kind: StoreKind,
    ) -> StoreOutcome {
        let target = Self::canonical_target(target);
        self.with_inner(|inner| {
            self.expire_target_if_needed(inner, &target, now);

            let existing = inner.targets.get(&target);
            if kind != StoreKind::Rediscovery
                && let Some(existing) = existing
            {
                let current = || {
                    compose_cached_state(inner, &target)
                        .expect("existing target must compose into cached state")
                };
                if existing.discovered.engine_id() != state.engine_id() {
                    return StoreOutcome::IdentityConflict(current());
                }
                // A late permissive flight must not displace a concurrent
                // on-target discovery before strict waiters install it.
                if state.off_target_discovery && !existing.off_target_discovery {
                    return StoreOutcome::Stored(current());
                }
            }

            // Ordinary discovery flights with different admission policies can
            // overlap. Keep any lower limit learned while awaiting a Report.
            // An on-target discovery can still supersede an off-target one.
            if kind == StoreKind::Discovery
                && let Some(existing) = existing
            {
                state.merge_capacity(&existing.discovered, existing.off_target_discovery);
                state.cache_generation = existing.generation;
            } else {
                inner.last_generation = inner.last_generation.wrapping_add(1);
                state.cache_generation = inner.last_generation;
            }

            if let Some(authenticated) = &state.authenticated_time {
                merge_authenticated_time(
                    &mut inner.authenticated_times,
                    state.engine_id(),
                    authenticated,
                );
                #[cfg(test)]
                self.mutation_checkpoint(CacheMutationStage::AuthenticatedTimeStored);
            }
            self.store_target(inner, target, state, now);
            StoreOutcome::Stored(
                compose_cached_state(inner, &target)
                    .expect("stored target must compose into cached state"),
            )
        })
    }

    // The caller has checked the identity and published any authenticated time.
    fn store_target(
        &self,
        inner: &mut EngineCacheInner,
        target: (TransportKind, SocketAddr),
        state: EngineState,
        now: Instant,
    ) {
        let existing = inner.targets.get(&target);
        let evicted = if let Some(cap) = self.max_capacity
            && existing.is_none()
            && inner.targets.len() >= cap
        {
            inner
                .targets
                .iter()
                .min_by_key(|(_, cached)| cached.refreshed_at)
                .map(|(target, _)| *target)
        } else {
            None
        };
        let replaced_engine = existing
            .filter(|cached| cached.discovered.engine_id() != state.engine_id())
            .map(|cached| cached.discovered.engine_id().clone());

        // Install first: the evicted target may be the last alias for this clock.
        inner.targets.insert(
            target,
            CachedTarget {
                discovered: state.discovered,
                generation: state.cache_generation,
                off_target_discovery: state.off_target_discovery,
                refreshed_at: now,
            },
        );
        #[cfg(test)]
        self.mutation_checkpoint(CacheMutationStage::TargetStored);
        if let Some(oldest_target) = evicted {
            self.remove_target(inner, &oldest_target);
        }
        if let Some(engine_id) = replaced_engine {
            self.remove_orphaned_time(inner, &engine_id);
        }
    }

    /// Update time after internal processing authenticated the message and
    /// validated its authoritative engine identity.
    #[cfg(test)]
    fn update_time(
        &self,
        target: &(TransportKind, SocketAddr),
        response_boots: u32,
        response_time: u32,
    ) -> bool {
        self.update_time_at(target, response_boots, response_time, Instant::now())
    }

    #[cfg(test)]
    fn update_time_at(
        &self,
        target: &(TransportKind, SocketAddr),
        response_boots: u32,
        response_time: u32,
        now: Instant,
    ) -> bool {
        let target = &Self::canonical_target(*target);
        self.with_inner(|inner| {
            let Some(engine_id) = inner
                .targets
                .get(target)
                .map(|cached| cached.discovered.engine_id().clone())
            else {
                return false;
            };
            let changed = match inner.authenticated_times.get_mut(&engine_id) {
                Some(time) => time.update_at(response_boots, response_time, now),
                None => {
                    inner.authenticated_times.insert(
                        engine_id,
                        AuthenticatedEngineTime::new_at(response_boots, response_time, now),
                    );
                    true
                }
            };
            #[cfg(test)]
            self.mutation_checkpoint(CacheMutationStage::AuthenticatedTimeStored);
            if let Some(cached) = inner.targets.get_mut(target) {
                cached.refreshed_at = now;
            }
            changed
        })
    }

    /// Atomically apply authenticated timeliness processing to shared state.
    ///
    /// USM publishes the authenticated clock even for a message outside the
    /// time window. Once the exchange accepts the message, recheck the same
    /// tuple against any concurrent advancement and refresh the target TTL.
    /// The live clock is merged in both phases, so rebuilding the cache
    /// cannot weaken an established client's time window.
    pub(crate) fn check_and_update_timeliness(
        &self,
        target: &(TransportKind, SocketAddr),
        local_state: &EngineState,
        engine_id: &[u8],
        msg_boots: u32,
        msg_time: u32,
        stage: TimelinessStage,
    ) -> TimelinessPublicationOutcome {
        self.check_and_update_timeliness_at(
            target,
            local_state,
            engine_id,
            msg_boots,
            msg_time,
            stage,
            Instant::now(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn check_and_update_timeliness_at(
        &self,
        target: &(TransportKind, SocketAddr),
        local_state: &EngineState,
        engine_id: &[u8],
        msg_boots: u32,
        msg_time: u32,
        stage: TimelinessStage,
        now: Instant,
    ) -> TimelinessPublicationOutcome {
        let target = &Self::canonical_target(*target);
        if local_state.engine_id().as_ref() != engine_id {
            return TimelinessPublicationOutcome::IdentityConflict { clock: None };
        }

        self.with_inner(|inner| {
            self.expire_target_if_needed(inner, target, now);

            let mapping = inner.targets.get(target);
            let identity_conflict =
                mapping.is_some_and(|cached| cached.discovered.engine_id().as_ref() != engine_id);
            if identity_conflict && matches!(stage, TimelinessStage::AcceptedResponse(_)) {
                return TimelinessPublicationOutcome::IdentityConflict { clock: None };
            }
            let mapping_missing = mapping.is_none() || identity_conflict;

            let engine_id = local_state.engine_id().clone();
            let mut state = local_state.clone();
            if let Some(shared_time) = inner.authenticated_times.get(&engine_id) {
                state.merge_time(shared_time);
            }

            state.update_time_at(msg_boots, msg_time, now);
            if let Some(authenticated) = &state.authenticated_time {
                merge_authenticated_time(&mut inner.authenticated_times, &engine_id, authenticated);
                #[cfg(test)]
                self.mutation_checkpoint(CacheMutationStage::AuthenticatedTimeStored);
            }

            let timely = state.in_remote_time_window_at(msg_boots, msg_time, now);
            if timely && let TimelinessStage::AcceptedResponse(capacity) = stage {
                if mapping_missing {
                    self.store_target(inner, *target, state, now);
                }
                let mapping = inner
                    .targets
                    .get_mut(target)
                    .expect("accepted target mapping must be present");
                mapping.refreshed_at = now;
                if let Some((capacity, generation)) = capacity
                    && generation == mapping.generation
                {
                    mapping.discovered.msg_max_size = mapping.discovered.msg_max_size.min(capacity);
                }

                let state = compose_cached_state(inner, target)
                    .expect("published target must compose into cached state");
                return if mapping_missing {
                    TimelinessPublicationOutcome::RestoredMapping(state)
                } else {
                    TimelinessPublicationOutcome::Published(state)
                };
            }

            if mapping_missing {
                self.remove_orphaned_time(inner, &engine_id);
            } else {
                state = compose_cached_state(inner, target)
                    .expect("existing target must compose into cached state");
            }
            if identity_conflict {
                // The verified engine may still have a live client or other
                // aliases. Publish its clock without using the rebound target.
                TimelinessPublicationOutcome::IdentityConflict { clock: Some(state) }
            } else if timely {
                TimelinessPublicationOutcome::Published(state)
            } else {
                TimelinessPublicationOutcome::Stale(state)
            }
        })
    }

    /// Remove cached identity for a target. Shared authenticated time remains while
    /// another target still maps to the same authoritative engine.
    pub fn remove(&self, target: (TransportKind, SocketAddr)) -> Option<EngineState> {
        let target = &Self::canonical_target(target);
        self.with_inner(|inner| {
            let state = compose_cached_state(inner, target)?;
            self.remove_target(inner, target);
            Some(state)
        })
    }

    /// Clear all cached identities and authenticated time.
    pub fn clear(&self) {
        self.with_inner(|inner| {
            inner.targets.clear();
            #[cfg(test)]
            self.mutation_checkpoint(CacheMutationStage::TargetsCleared);
            inner.authenticated_times.clear();
        });
    }

    /// Returns the number of cached target identities, including expired entries.
    pub fn len(&self) -> usize {
        self.with_inner(|inner| inner.targets.len())
    }

    /// Check if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[cfg(test)]
    pub(crate) fn poison_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.inner.write().expect("engine cache test lock");
            panic!("poison engine cache for test");
        }));
        assert!(self.inner.is_poisoned());
    }

    #[cfg(test)]
    fn inject_panic_at(&self, stage: CacheMutationStage) {
        self.panic_stage.store(stage as u8, Ordering::Relaxed);
    }

    fn expire_target_if_needed(
        &self,
        inner: &mut EngineCacheInner,
        target: &(TransportKind, SocketAddr),
        now: Instant,
    ) {
        if inner.targets.get(target).is_some_and(|cached| {
            now.checked_duration_since(cached.refreshed_at)
                .unwrap_or_default()
                > self.ttl
        }) {
            self.remove_target(inner, target);
        }
    }

    fn remove_target(&self, inner: &mut EngineCacheInner, target: &(TransportKind, SocketAddr)) {
        if let Some(cached) = inner.targets.remove(target) {
            #[cfg(test)]
            self.mutation_checkpoint(CacheMutationStage::TargetRemoved);
            self.remove_orphaned_time(inner, cached.discovered.engine_id());
        }
    }

    fn remove_orphaned_time(&self, inner: &mut EngineCacheInner, engine_id: &Bytes) {
        if !inner
            .targets
            .values()
            .any(|cached| cached.discovered.engine_id() == engine_id)
        {
            inner.authenticated_times.remove(engine_id);
        }
        #[cfg(test)]
        self.mutation_checkpoint(CacheMutationStage::AuthenticatedTimeRemoved);
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
enum CacheMutationStage {
    AuthenticatedTimeStored = 1,
    TargetStored = 2,
    TargetRemoved = 3,
    AuthenticatedTimeRemoved = 4,
    TargetsCleared = 5,
}

fn compose_cached_state(
    inner: &EngineCacheInner,
    target: &(TransportKind, SocketAddr),
) -> Option<EngineState> {
    let cached = inner.targets.get(target)?;
    Some(EngineState {
        discovered: cached.discovered.clone(),
        cache_generation: cached.generation,
        off_target_discovery: cached.off_target_discovery,
        authenticated_time: inner
            .authenticated_times
            .get(cached.discovered.engine_id())
            .cloned(),
    })
}

fn merge_authenticated_time(
    authenticated_times: &mut HashMap<Bytes, AuthenticatedEngineTime>,
    engine_id: &Bytes,
    incoming: &AuthenticatedEngineTime,
) {
    match authenticated_times.get_mut(engine_id) {
        Some(current) => {
            current.update_at(
                incoming.boots,
                incoming.latest_received_time,
                incoming.received_at,
            );
        }
        None => {
            authenticated_times.insert(engine_id.clone(), incoming.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_engine_id_is_valid() {
        let id = generate_engine_id().unwrap();

        assert_eq!(id.len(), GENERATED_ENGINE_ID_LEN);
        validate_engine_id(&id).expect("generated engine ID must validate");
    }

    #[test]
    fn test_generate_engine_id_uses_random_bytes_as_opaque_identifier() {
        let expected = [0x42; GENERATED_ENGINE_ID_LEN];
        let id = generate_engine_id_with(|output| {
            output.copy_from_slice(&expected);
            Ok(())
        })
        .unwrap();

        assert_eq!(id.as_ref(), expected);
    }

    #[test]
    fn test_generate_engine_id_avoids_reserved_values() {
        for reserved in [0x00, 0xff] {
            let id = generate_engine_id_with(|output| {
                output.fill(reserved);
                Ok(())
            })
            .unwrap();
            validate_engine_id(&id).expect("generated engine ID must not be reserved");
        }
    }

    #[test]
    fn test_generate_engine_id_distinct_across_generations() {
        let a = generate_engine_id().unwrap();
        let b = generate_engine_id().unwrap();
        assert_ne!(a, b, "two generated engine IDs must not collide");
    }

    #[test]
    fn test_generate_engine_id_propagates_random_source_failure() {
        let error = generate_engine_id_with(|_| Err(getrandom::Error::UNEXPECTED)).unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::RandomSource);
    }

    #[test]
    fn test_validate_engine_id_rejects_invalid() {
        // Too short.
        assert!(validate_engine_id(&[0x80, 0x00, 0x00, 0x01]).is_err());
        // Too long.
        assert!(validate_engine_id(&[0x11; MAX_ENGINE_ID_LEN + 1]).is_err());
        // All zero.
        assert!(validate_engine_id(&[0x00; 8]).is_err());
        // All 0xff.
        assert!(validate_engine_id(&[0xff; 8]).is_err());
    }

    #[test]
    fn remote_engine_id_policy_checks_bounds_and_reserved_values() {
        for len in [0, 1, 2, 3, 4, 5, 32, 33] {
            for policy in [
                RemoteEngineIdPolicy::Standard,
                RemoteEngineIdPolicy::AllowShort,
            ] {
                let min = if policy == RemoteEngineIdPolicy::AllowShort {
                    1
                } else {
                    5
                };
                let mut id = vec![0; len];
                if let Some(last) = id.last_mut() {
                    *last = 0x42;
                }
                let result = policy.admit(id.clone());
                assert_eq!(result.is_ok(), (min..=32).contains(&len));
                if let Ok(admitted) = result {
                    assert_eq!(admitted.as_bytes().as_ref(), id);
                }
                for reserved in [0, 0xff] {
                    assert!(policy.admit(vec![reserved; len]).is_err());
                }
            }
        }
        assert!(crate::ScopedContext::new("abcd", "").is_err());
        assert!(
            crate::AuthoritativeEngine::install("abcd", |_| Ok::<_, std::convert::Infallible>(()))
                .is_err()
        );
        assert!(crate::v3::UsmSecurityParams::new("abcd", 0, 0, "user").is_err());
    }

    #[test]
    fn local_engine_id_selects_only_the_default_context_and_never_an_authority() {
        assert_eq!(LOCAL_ENGINE_ID, b"\x80\0\0\0\x06");
        let context = crate::ScopedContext::new(LOCAL_ENGINE_ID, "").unwrap();
        assert_eq!(context.engine_id().as_ref(), LOCAL_ENGINE_ID);
        assert!(crate::ScopedContext::new(LOCAL_ENGINE_ID, "named").is_err());
        for policy in [
            RemoteEngineIdPolicy::Standard,
            RemoteEngineIdPolicy::AllowShort,
        ] {
            assert!(policy.admit(LOCAL_ENGINE_ID).is_err());
            assert!(policy.admit(&b"\x80\0\0\0\x06x"[..]).is_ok());
        }
        assert!(crate::v3::PersistedAuthoritativeEngine::new(LOCAL_ENGINE_ID, 1).is_err());
        assert!(
            crate::AuthoritativeEngine::install::<std::convert::Infallible, _>(
                LOCAL_ENGINE_ID,
                |_| panic!("invalid authority reached persistence")
            )
            .is_err()
        );
        assert!(crate::v3::UsmSecurityParams::new(LOCAL_ENGINE_ID, 0, 0, "user").is_err());
    }

    #[test]
    fn test_validate_engine_id_accepts_valid() {
        // Minimum length. The RFC 3411 format layouts are a recommended
        // generation algorithm, not additional syntax constraints.
        validate_engine_id(&[0x80, 0x00, 0x00, 0x00, 0x01]).unwrap();
        // Maximum length, including an enterprise-defined legacy value.
        validate_engine_id(&[0x22; MAX_ENGINE_ID_LEN]).unwrap();
        // Typical configured text value.
        validate_engine_id(b"my-engine").unwrap();
    }

    #[test]
    fn test_engine_state_estimated_time() {
        let state = EngineState::new(Bytes::from_static(b"engine"), 1, 1000);

        // Estimated time should be at least engine_time
        let estimated = state.estimated_boots_time().1;
        assert!(estimated >= 1000);
    }

    #[test]
    fn test_engine_state_update_time() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 1, 1000);

        // Same boots, newer time -> should update
        assert!(state.update_time(1, 1100));
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1100
        );

        // Same boots, older time -> should NOT update
        assert!(!state.update_time(1, 1050));
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1100
        );

        // New boot cycle -> should update
        assert!(state.update_time(2, 500));
        assert_eq!(state.authenticated_time().unwrap().boots(), 2);
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            500
        );
    }

    /// Test anti-replay protection via latestReceivedEngineTime (RFC 3414 Section 3.2 Step 7b).
    ///
    /// The anti-replay mechanism rejects messages with engine time values that are
    /// not newer than the latest received time. This prevents replay attacks where
    /// an attacker captures and re-sends old authenticated messages.
    #[test]
    fn test_anti_replay_rejects_old_time() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 1, 1000);
        assert!(state.update_time(1, 1500));

        // Attempt to replay a message from time 1400 (before latest)
        // update_time returns false, indicating the update was rejected
        assert!(
            !state.update_time(1, 1400),
            "Should reject replay: time 1400 < latest 1500"
        );
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1500,
            "Latest should not change"
        );

        // Even time 1500 (equal) should be rejected - must be strictly greater
        assert!(
            !state.update_time(1, 1500),
            "Should reject replay: time 1500 == latest 1500"
        );
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1500
        );

        // Time 1501 (newer) should be accepted
        assert!(
            state.update_time(1, 1501),
            "Should accept: time 1501 > latest 1500"
        );
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1501
        );
    }

    /// Test anti-replay across boot cycles.
    ///
    /// A new boot cycle (higher boots value) always resets the `latest_received_engine_time`
    /// since the agent has rebooted and time values are relative to the boot.
    #[test]
    fn test_anti_replay_new_boot_cycle_resets() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 1, 1000);
        assert!(state.update_time(1, 5000));

        // New boot cycle with lower time value - should accept
        // because the engine rebooted (boots increased)
        assert!(
            state.update_time(2, 100),
            "New boot cycle should accept even with lower time"
        );
        assert_eq!(state.authenticated_time().unwrap().boots(), 2);
        assert_eq!(
            state.authenticated_time().unwrap().received_time_base(),
            100
        );
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            100,
            "Latest should reset to new time"
        );

        // Now subsequent updates in the new boot cycle follow normal rules
        assert!(
            !state.update_time(2, 50),
            "Should reject older time in same boot cycle"
        );
        assert!(state.update_time(2, 150), "Should accept newer time");
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            150
        );
    }

    /// Test anti-replay rejects old boot cycles.
    ///
    /// An attacker cannot replay messages from a previous boot cycle.
    #[test]
    fn test_anti_replay_rejects_old_boot_cycle() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 5, 1000);

        // Attempt to use old boot cycle (boots=4) - should reject
        assert!(
            !state.update_time(4, 9999),
            "Should reject old boot cycle even with high time"
        );
        assert_eq!(
            state.authenticated_time().unwrap().boots(),
            5,
            "Boots should not change"
        );
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1000,
            "Latest should not change"
        );

        // Attempt boots=0 - should reject
        assert!(!state.update_time(0, 9999), "Should reject boots=0 replay");
    }

    /// Test anti-replay with exact boundary values.
    #[test]
    fn test_anti_replay_boundary_values() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 1, 0);

        // Start with time=0
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            0
        );

        // Time=1 should be accepted (> 0)
        assert!(state.update_time(1, 1));
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1
        );

        // Time=0 should be rejected (< 1)
        assert!(!state.update_time(1, 0));

        // The largest pre-rollover time can be accepted.
        assert!(state.update_time(1, MAX_ENGINE_TIME - 1));
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            MAX_ENGINE_TIME - 1
        );

        // The maximum is the final representable high-water value in this boot.
        assert!(state.update_time(1, MAX_ENGINE_TIME));
        assert_eq!(state.estimated_boots_time(), (1, MAX_ENGINE_TIME));
        assert!(!state.update_time(1, MAX_ENGINE_TIME));
    }

    #[test]
    fn test_engine_state_time_window() {
        let state = EngineState::new(Bytes::from_static(b"engine"), 1, 1000);

        // Same boots, within window
        assert!(state.is_in_time_window(1, 1000));
        assert!(state.is_in_time_window(1, 1100)); // +100s
        assert!(state.is_in_time_window(1, 900)); // -100s

        // Different boots -> out of window
        assert!(!state.is_in_time_window(2, 1000));
        assert!(!state.is_in_time_window(0, 1000));

        // Way outside time window
        assert!(!state.is_in_time_window(1, 2000)); // +1000s > 150s
    }

    /// Test the exact 150-second time window boundary per RFC 3414 Section 2.2.3.
    ///
    /// The time window is exactly 150 seconds. Messages with time difference
    /// of exactly 150 seconds should be accepted, but 151 seconds should fail.
    #[test]
    fn test_time_window_150s_exact_boundary() {
        // Use high engine_time to avoid underflow complications
        let state = EngineState::new(Bytes::from_static(b"engine"), 1, 10000);

        // At exactly +150 seconds from engine_time (10000 + 150 = 10150)
        // The is_in_time_window compares against estimated_time(), which adds
        // elapsed time. For a fresh EngineState, elapsed should be ~0.
        // So msg_time of 10150 should be within window (diff = 150 <= TIME_WINDOW)
        assert!(
            state.is_in_time_window(1, 10150),
            "Message at exactly +150s boundary should be in window"
        );

        // At exactly +151 seconds (diff = 151 > TIME_WINDOW = 150)
        assert!(
            !state.is_in_time_window(1, 10151),
            "Message at +151s should be outside window"
        );

        // At exactly -150 seconds (10000 - 150 = 9850)
        assert!(
            state.is_in_time_window(1, 9850),
            "Message at exactly -150s boundary should be in window"
        );

        // At exactly -151 seconds (10000 - 151 = 9849)
        assert!(
            !state.is_in_time_window(1, 9849),
            "Message at -151s should be outside window"
        );
    }

    /// Test time window with maximum engine boots value (2_147_483_647).
    ///
    /// Per RFC 3414 Section 2.2.3, when snmpEngineBoots is 2_147_483_647 (latched),
    /// all messages should be rejected as outside the time window.
    #[test]
    fn test_time_window_boots_latched() {
        // Maximum boots value indicates the engine has been rebooted too many times
        // and should reject all authenticated messages
        let state = EngineState::new(Bytes::from_static(b"engine"), 2_147_483_647, 1000);

        // Even with matching boots and same time, should fail when latched
        assert!(
            !state.is_in_time_window(2_147_483_647, 1000),
            "Latched boots should reject all messages"
        );

        // Any other time should also fail
        assert!(!state.is_in_time_window(2_147_483_647, 1100));
        assert!(!state.is_in_time_window(2_147_483_647, 900));
    }

    /// Test time window edge cases with boot counter differences.
    ///
    /// Boot counter must match exactly; any difference means out of window.
    #[test]
    fn test_time_window_boots_mismatch() {
        let state = EngineState::new(Bytes::from_static(b"engine"), 100, 1000);

        // Boots too high
        assert!(!state.is_in_time_window(101, 1000));
        assert!(!state.is_in_time_window(200, 1000));

        // Boots too low (replay from previous boot cycle)
        assert!(!state.is_in_time_window(99, 1000));
        assert!(!state.is_in_time_window(0, 1000));
    }

    /// Non-authoritative timeliness (RFC 3414 Section 3.2 Step 7b): a message
    /// with time within the window is accepted without updating the LCD.
    #[test]
    fn test_check_and_update_timeliness_within_window_accepted() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 3, 1000);

        // Older time but within 150s of our notion: accepted, latest unchanged
        assert!(state.check_and_update_timeliness(3, 900));
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1000
        );

        // Exactly at the boundary (1000 - 150 = 850): accepted
        assert!(state.check_and_update_timeliness(3, 850));
    }

    #[test]
    fn test_check_and_update_timeliness_controllable_boundary_without_rollback() {
        let now = Instant::now();
        let mut at_boundary = EngineState::new(Bytes::from_static(b"engine"), 3, 1000);
        at_boundary.authenticated_time.as_mut().unwrap().received_at = now;
        assert!(at_boundary.check_and_update_timeliness_at(3, 950, now + Duration::from_secs(100)));
        assert_eq!(
            at_boundary
                .authenticated_time()
                .unwrap()
                .latest_received_time(),
            1000,
            "an older in-window message must not lower the high-water mark"
        );

        let mut outside = EngineState::new(Bytes::from_static(b"engine"), 3, 1000);
        outside.authenticated_time.as_mut().unwrap().received_at = now;
        assert!(!outside.check_and_update_timeliness_at(3, 949, now + Duration::from_secs(100)));
        assert_eq!(
            outside.authenticated_time().unwrap().latest_received_time(),
            1000
        );
    }

    #[test]
    fn test_check_and_update_timeliness_newer_time_updates_lcd() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 3, 1000);

        assert!(state.check_and_update_timeliness(3, 1200));
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1200
        );
        assert_eq!(
            state.authenticated_time().unwrap().received_time_base(),
            1200
        );
    }

    #[test]
    fn test_check_and_update_timeliness_stale_time_rejected() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 3, 1000);

        // 500 < 1000 - 150: replayed/stale message
        assert!(!state.check_and_update_timeliness(3, 500));
        // Just past the boundary
        assert!(!state.check_and_update_timeliness(3, 849));
    }

    #[test]
    fn test_check_and_update_timeliness_old_boots_rejected() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 3, 1000);

        assert!(!state.check_and_update_timeliness(2, 5000));
        assert_eq!(
            state.authenticated_time().unwrap().boots(),
            3,
            "old boot cycle must not update LCD"
        );
    }

    #[test]
    fn test_check_and_update_timeliness_reboot_accepted() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 3, 1000);

        // Sender rebooted: higher boots with low time is accepted and updates LCD
        assert!(state.check_and_update_timeliness(4, 10));
        assert_eq!(state.authenticated_time().unwrap().boots(), 4);
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            10
        );

        // Messages from the previous boot cycle are now rejected
        assert!(!state.check_and_update_timeliness(3, 99999));
    }

    #[test]
    fn test_check_and_update_timeliness_latched_boots_rejected() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), MAX_ENGINE_TIME, 1000);

        assert!(!state.check_and_update_timeliness(MAX_ENGINE_TIME, 1000));
    }

    #[test]
    fn test_engine_cache_basic_operations() {
        let cache = EngineCache::new();
        let addr = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());

        // Initially empty
        assert!(cache.is_empty());
        assert!(cache.get(addr).is_none());

        // Insert
        let state = EngineState::new(Bytes::from_static(b"engine1"), 1, 1000);
        cache.insert_state(addr, state);

        assert_eq!(cache.len(), 1);
        assert!(!cache.is_empty());

        // Get
        let retrieved = cache.get(addr).unwrap();
        assert_eq!(retrieved.engine_id().as_ref(), b"engine1");
        assert_eq!(retrieved.authenticated_time().unwrap().boots(), 1);

        // Update time
        assert!(cache.update_time(&addr, 1, 1100));

        // Remove
        let removed = cache.remove(addr).unwrap();
        assert_eq!(
            removed.authenticated_time().unwrap().latest_received_time(),
            1100
        );
        assert!(cache.is_empty());
    }

    #[test]
    fn off_target_discovery_shares_authenticated_time_without_lowering_on_target_capacity() {
        let cache = EngineCache::new();
        let target = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        let id = Bytes::from_static(b"remote-engine");
        let mut local = EngineState::new(id.clone(), 1, 100);
        let capacity = local.msg_max_size();
        let mut remote = EngineState::with_msg_max_size(id, 1, 200, MessageSize::new(484).unwrap());
        remote.off_target_discovery = true;
        // An authenticated reply can restore an expired target mapping.
        cache.check_and_update_timeliness(
            &target,
            &remote,
            remote.engine_id(),
            1,
            201,
            TimelinessStage::AcceptedResponse(None),
        );
        let restored = cache.get(target).unwrap();
        assert!(restored.off_target_discovery);
        assert!(local.merge_from(&restored));
        assert_eq!(local.msg_max_size(), capacity);
        assert_eq!(
            local.authenticated_time().unwrap().latest_received_time(),
            201
        );

        cache.insert_state(target, local);
        let winner = cache.insert_state(target, remote);
        assert!(!winner.off_target_discovery);
        assert_eq!(winner.msg_max_size(), capacity);
        assert!(!cache.get(target).unwrap().off_target_discovery);
    }

    #[test]
    fn test_public_discovery_insert_cannot_establish_authenticated_time() {
        let cache = EngineCache::new();
        let addr = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        let discovered = DiscoveredEngine::new(
            Bytes::from_static(b"remote-engine"),
            crate::MessageSize::new(1400).unwrap(),
        )
        .unwrap();

        cache.insert_discovered(addr, discovered).unwrap();

        let cached = cache.get(addr).unwrap();
        assert_eq!(cached.engine_id(), b"remote-engine".as_slice());
        assert!(cached.authenticated_time().is_none());
        assert_eq!(cached.estimated_boots_time(), (0, 0));
    }

    #[test]
    fn test_authenticated_seed_validates_invariants_before_publication() {
        let cache = EngineCache::new();
        let addr = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        let discovered = || {
            DiscoveredEngine::new(
                Bytes::from_static(b"remote-engine"),
                crate::MessageSize::new(1400).unwrap(),
            )
            .unwrap()
        };

        assert!(
            cache
                .seed_authenticated(addr, discovered(), MAX_ENGINE_TIME + 1, 10)
                .is_err()
        );
        assert!(
            cache
                .seed_authenticated(addr, discovered(), 1, MAX_ENGINE_TIME + 1)
                .is_err()
        );
        assert!(cache.is_empty());

        cache.seed_authenticated(addr, discovered(), 0, 10).unwrap();
        let zero_boots = cache.get(addr).unwrap();
        assert_eq!(zero_boots.authenticated_time().unwrap().boots(), 0);

        cache
            .seed_authenticated(addr, discovered(), 7, 500)
            .unwrap();
        let cached = cache.get(addr).unwrap();
        assert_eq!(cached.engine_id(), b"remote-engine".as_slice());
        let time = cached.authenticated_time().unwrap();
        assert_eq!((time.boots(), time.latest_received_time()), (7, 500));
    }

    #[test]
    fn test_public_cache_inserts_reject_active_identity_conflicts() {
        let cache = EngineCache::new();
        let addr = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        let capacity = crate::MessageSize::new(1400).unwrap();
        cache
            .insert_discovered(
                addr,
                DiscoveredEngine::new(Bytes::from_static(b"engine-one"), capacity).unwrap(),
            )
            .unwrap();

        let error = cache
            .insert_discovered(
                addr,
                DiscoveredEngine::new(Bytes::from_static(b"engine-two"), capacity).unwrap(),
            )
            .unwrap_err();
        assert!(matches!(*error, Error::Config(_)));
        assert_eq!(
            cache.get(addr).unwrap().engine_id(),
            b"engine-one".as_slice()
        );
    }

    #[test]
    fn public_insert_recovers_a_poisoned_cache() {
        let cache = EngineCache::new();
        let addr = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        cache.insert_state(
            addr,
            EngineState::new(Bytes::from_static(b"previous-engine"), 1, 10),
        );
        cache.poison_for_test();

        cache
            .insert_discovered(
                addr,
                DiscoveredEngine::new(
                    Bytes::from_static(b"remote-engine"),
                    crate::MessageSize::new(1400).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();

        assert_eq!(cache.recovery_count(), 1);
        let recovered = cache.get(addr).unwrap();
        assert_eq!(recovered.engine_id(), b"remote-engine".as_slice());
        assert!(recovered.authenticated_time().is_none());
    }

    #[test]
    fn public_operations_repair_poison_before_reporting_state() {
        for operation in 0..4 {
            let cache = EngineCache::new();
            let addr = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
            cache.insert_state(addr, EngineState::new(Bytes::from_static(b"engine"), 1, 10));
            cache.poison_for_test();

            match operation {
                0 => assert!(cache.get(addr).is_none()),
                1 => assert_eq!(cache.len(), 0),
                2 => assert!(cache.remove(addr).is_none()),
                3 => cache.clear(),
                _ => unreachable!(),
            }

            assert_eq!(cache.recovery_count(), 1);
            assert!(!cache.inner.is_poisoned());
            let inner = cache.inner.read().unwrap();
            assert!(inner.targets.is_empty());
            assert!(inner.authenticated_times.is_empty());
        }
    }

    #[test]
    fn mutation_panics_clear_coupled_state_and_preserve_cache_policies() {
        let addr = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        let other = (TransportKind::Udp, "192.0.2.2:161".parse().unwrap());

        for stage in [
            CacheMutationStage::AuthenticatedTimeStored,
            CacheMutationStage::TargetStored,
            CacheMutationStage::TargetRemoved,
            CacheMutationStage::AuthenticatedTimeRemoved,
            CacheMutationStage::TargetsCleared,
        ] {
            let cache = EngineCache::new()
                .with_max_capacity(1)
                .with_ttl(Duration::from_secs(5));
            let now = Instant::now();

            if matches!(
                stage,
                CacheMutationStage::TargetRemoved
                    | CacheMutationStage::AuthenticatedTimeRemoved
                    | CacheMutationStage::TargetsCleared
            ) {
                cache.insert_state_at(
                    addr,
                    EngineState::new(Bytes::from_static(b"seed-engine"), 1, 10),
                    now,
                );
            }

            cache.inject_panic_at(stage);
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match stage {
                CacheMutationStage::AuthenticatedTimeStored => {
                    cache.insert_state_at(
                        addr,
                        EngineState::new(Bytes::from_static(b"engine"), 1, 10),
                        now,
                    );
                }
                CacheMutationStage::TargetStored => {
                    cache.insert_state_at(
                        addr,
                        EngineState::from_discovery(
                            DiscoveredEngine::new(
                                Bytes::from_static(b"engine"),
                                MessageSize::new(1400).unwrap(),
                            )
                            .unwrap(),
                        ),
                        now,
                    );
                }
                CacheMutationStage::TargetRemoved
                | CacheMutationStage::AuthenticatedTimeRemoved => {
                    let _ = cache.remove(addr);
                }
                CacheMutationStage::TargetsCleared => cache.clear(),
            }));

            assert!(panic.is_err(), "stage {stage:?} must preserve the panic");
            assert_eq!(cache.recovery_count(), 1, "stage {stage:?}");
            assert!(!cache.inner.is_poisoned(), "stage {stage:?}");
            {
                let inner = cache.inner.read().unwrap();
                assert!(inner.targets.is_empty(), "stage {stage:?}");
                assert!(inner.authenticated_times.is_empty(), "stage {stage:?}");
            }

            cache.insert_state_at(
                addr,
                EngineState::new(Bytes::from_static(b"first"), 1, 20),
                now,
            );
            cache.insert_state_at(
                other,
                EngineState::new(Bytes::from_static(b"second"), 1, 30),
                now + Duration::from_secs(1),
            );
            assert!(cache.get_at(&addr, now + Duration::from_secs(1)).is_none());
            assert!(cache.get_at(&other, now + Duration::from_secs(5)).is_some());
            assert!(cache.get_at(&other, now + Duration::from_secs(7)).is_none());
            let inner = cache.inner.read().unwrap();
            assert!(inner.authenticated_times.is_empty(), "stage {stage:?}");
        }
    }

    #[test]
    fn test_engine_cache_explicit_replacement_latches_new_identity() {
        let cache = EngineCache::new();
        let addr = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());
        let shared_addr = (TransportKind::Udp, "192.168.1.2:161".parse().unwrap());
        let old = EngineState::from_discovery(
            DiscoveredEngine::new(
                Bytes::from_static(b"old-engine"),
                MessageSize::new(1400).unwrap(),
            )
            .unwrap(),
        );
        let new = EngineState::from_discovery(
            DiscoveredEngine::new(
                Bytes::from_static(b"new-engine"),
                MessageSize::new(1500).unwrap(),
            )
            .unwrap(),
        );
        let shared = EngineState::new(Bytes::from_static(b"new-engine"), 7, 500);

        cache.insert_state(addr, old.clone());
        cache.insert_state(shared_addr, shared);
        let replaced = cache.replace_target(addr, new);
        cache.insert_state(addr, old);

        assert_eq!(replaced.engine_id().as_ref(), b"new-engine");
        let trusted = replaced.authenticated_time().unwrap();
        assert_eq!((trusted.boots(), trusted.latest_received_time()), (7, 500));

        let cached = cache.get(addr).unwrap();
        assert_eq!(cached.engine_id().as_ref(), b"new-engine");
        assert_eq!(cached.msg_max_size(), 1500);
    }

    #[test]
    fn test_engine_cache_shares_authenticated_time_by_engine_id() {
        let cache = EngineCache::new();
        let addr1 = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());
        let addr2 = (TransportKind::Udp, "192.168.1.2:161".parse().unwrap());
        let engine_id = Bytes::from_static(b"shared-engine");

        cache.insert_state(
            addr1,
            EngineState::from_discovery(
                DiscoveredEngine::new(engine_id.clone(), MessageSize::new(1400).unwrap()).unwrap(),
            ),
        );
        cache.insert_state(
            addr2,
            EngineState::from_discovery(
                DiscoveredEngine::new(engine_id, MessageSize::new(1500).unwrap()).unwrap(),
            ),
        );
        assert!(cache.update_time(&addr1, 4, 500));

        let state2 = cache.get(addr2).unwrap();
        let trusted = state2.authenticated_time().unwrap();
        assert_eq!((trusted.boots(), trusted.latest_received_time()), (4, 500));
        assert_eq!(state2.msg_max_size(), 1500);
    }

    #[test]
    fn test_engine_cache_stale_clone_cannot_overwrite_newer_time() {
        let cache = EngineCache::new();
        let addr = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());
        let engine_id = Bytes::from_static(b"engine1");

        cache.insert_state(addr, EngineState::new(engine_id.clone(), 7, 500));
        cache.insert_state(addr, EngineState::new(engine_id.clone(), 6, 9000));
        cache.insert_state(
            addr,
            EngineState::from_discovery(
                DiscoveredEngine::new(engine_id, MessageSize::new(1400).unwrap()).unwrap(),
            ),
        );

        let state = cache.get(addr).unwrap();
        let trusted = state.authenticated_time().unwrap();
        assert_eq!((trusted.boots(), trusted.latest_received_time()), (7, 500));
    }

    #[test]
    fn test_engine_cache_concurrent_updates_converge_monotonically() {
        use std::sync::Arc;

        let cache = Arc::new(EngineCache::new());
        let addr = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());
        let discovered = DiscoveredEngine::new(
            Bytes::from_static(b"engine1"),
            crate::MessageSize::new(1400).unwrap(),
        )
        .unwrap();
        cache.insert_discovered(addr, discovered.clone()).unwrap();

        let older = Arc::clone(&cache);
        let newer = Arc::clone(&cache);
        let older_engine = discovered.clone();
        let newer_engine = discovered;
        let older_task = std::thread::spawn(move || {
            for _ in 0..100 {
                older
                    .seed_authenticated(addr, older_engine.clone(), 4, 9000)
                    .unwrap();
            }
        });
        let newer_task = std::thread::spawn(move || {
            for _ in 0..100 {
                newer
                    .seed_authenticated(addr, newer_engine.clone(), 5, 10)
                    .unwrap();
            }
        });
        older_task.join().unwrap();
        newer_task.join().unwrap();

        let state = cache.get(addr).unwrap();
        let trusted = state.authenticated_time().unwrap();
        assert_eq!((trusted.boots(), trusted.latest_received_time()), (5, 10));
    }

    #[test]
    fn test_engine_cache_ttl_expiry() {
        let cache = EngineCache::new().with_ttl(Duration::from_secs(5));
        let addr = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());
        let now = Instant::now();

        let state = EngineState::new(Bytes::from_static(b"engine1"), 1, 1000);
        cache.insert_state_at(addr, state, now);
        assert!(cache.get_at(&addr, now + Duration::from_secs(5)).is_some());
        assert!(
            cache.get_at(&addr, now + Duration::from_secs(6)).is_none(),
            "expired entry should return None"
        );
        assert!(cache.is_empty(), "expired entry should be removed");
    }

    #[test]
    fn live_refresh_uses_alias_clock_without_restoring_expired_target() {
        let cache = EngineCache::new().with_ttl(Duration::from_secs(60));
        let addr = "192.0.2.1:161".parse().unwrap();
        let udp = (TransportKind::Udp, addr);
        let tcp = (TransportKind::Tcp, addr);
        let id = Bytes::from_static(b"shared-engine");
        let mut live = EngineState::new(id.clone(), 1, 100);
        let now = Instant::now();
        cache.insert_state_at(udp, live.clone(), now - Duration::from_secs(120));
        cache.insert_state_at(tcp, EngineState::new(id, 2, 10), now);

        cache.refresh_live_state(udp, &mut live);
        assert_eq!(live.authenticated_time().unwrap().boots(), 2);
        assert_eq!(cache.len(), 1);
        assert!(cache.get(tcp).is_some());
    }

    #[test]
    fn authenticated_publication_restores_ttl_expired_mapping() {
        let cache = EngineCache::new().with_ttl(Duration::from_secs(5));
        let addr = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        let now = Instant::now();
        let engine_id = Bytes::from_static(b"engine1");
        let local_state = EngineState::new(engine_id.clone(), 1, 1000);
        cache.insert_state_at(addr, local_state.clone(), now);

        let outcome = cache.check_and_update_timeliness_at(
            &addr,
            &local_state,
            &engine_id,
            1,
            1100,
            TimelinessStage::AcceptedResponse(None),
            now + Duration::from_secs(6),
        );

        let TimelinessPublicationOutcome::RestoredMapping(state) = outcome else {
            panic!("authenticated publication must restore the expired mapping");
        };
        assert_eq!(state.engine_id(), &engine_id);
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1100
        );
        assert!(cache.get_at(&addr, now + Duration::from_secs(6)).is_some());
    }

    #[test]
    fn authenticated_publication_restores_capacity_evicted_mapping() {
        let cache = EngineCache::new().with_max_capacity(1);
        let addr = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        let other = (TransportKind::Udp, "192.0.2.2:161".parse().unwrap());
        let now = Instant::now();
        let engine_id = Bytes::from_static(b"engine1");
        let local_state =
            cache.insert_state_at(addr, EngineState::new(engine_id.clone(), 1, 1000), now);
        cache.insert_state_at(
            other,
            EngineState::new(Bytes::from_static(b"engine2"), 1, 50),
            now + Duration::from_secs(1),
        );
        assert!(cache.get_at(&addr, now + Duration::from_secs(1)).is_none());

        let outcome = cache.check_and_update_timeliness_at(
            &addr,
            &local_state,
            &engine_id,
            1,
            1100,
            TimelinessStage::AcceptedResponse(Some((
                MessageSize::new(484).unwrap(),
                local_state.cache_generation,
            ))),
            now + Duration::from_secs(2),
        );

        assert!(matches!(
            outcome,
            TimelinessPublicationOutcome::RestoredMapping(_)
        ));
        assert!(cache.get_at(&other, now + Duration::from_secs(2)).is_none());
        let restored = cache.get_at(&addr, now + Duration::from_secs(2)).unwrap();
        assert_eq!(
            restored
                .authenticated_time()
                .unwrap()
                .latest_received_time(),
            1100
        );
        assert_eq!(restored.msg_max_size(), 484);
    }

    #[test]
    fn restored_mapping_accepts_capacity_from_fresh_requests_by_an_older_client() {
        let cache = EngineCache::new();
        let target = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        let id = Bytes::from_static(b"engine1");
        let mut original = cache.insert_state(target, EngineState::new(id.clone(), 1, 1000));
        let earlier = original.cache_generation;
        let replacement = cache.replace_target(target, EngineState::new(id.clone(), 1, 1000));
        cache.remove(target).unwrap();

        let publish = |state: &EngineState, time, size, generation| {
            cache.check_and_update_timeliness(
                &target,
                state,
                &id,
                1,
                time,
                TimelinessStage::AcceptedResponse(Some((
                    MessageSize::new(size).unwrap(),
                    generation,
                ))),
            )
        };
        assert!(matches!(
            publish(&replacement, 1010, 1472, replacement.cache_generation),
            TimelinessPublicationOutcome::RestoredMapping(_)
        ));

        // An older transmission can advance the clock without shrinking the
        // restored mapping, even if this client already refreshed for a retry.
        cache.refresh_live_state(target, &mut original);
        publish(&original, 1020, 484, earlier);
        let state = cache.get(target).unwrap();
        assert_eq!(state.msg_max_size(), 1472);
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1020
        );
        publish(&original, 1030, 900, original.cache_generation);
        assert_eq!(cache.get(target).unwrap().msg_max_size(), 900);
    }

    #[test]
    fn restoring_a_target_preserves_the_evicted_alias_clock() {
        let cache = EngineCache::new().with_max_capacity(1);
        let target = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        let alias = (TransportKind::Udp, "192.0.2.2:161".parse().unwrap());
        let engine_id = Bytes::from_static(b"shared-engine");
        let local = EngineState::new(engine_id.clone(), 1, 1000);
        cache.insert_state(alias, EngineState::new(engine_id.clone(), 1, 1100));

        // An older in-window response restores the mapping without advancing the clock.
        let outcome = cache.check_and_update_timeliness(
            &target,
            &local,
            &engine_id,
            1,
            1050,
            TimelinessStage::AcceptedResponse(None),
        );
        assert!(matches!(
            outcome,
            TimelinessPublicationOutcome::RestoredMapping(_)
        ));
        assert!(cache.get(alias).is_none());
        let restored = cache.get(target).unwrap();
        assert_eq!(
            restored
                .authenticated_time()
                .unwrap()
                .latest_received_time(),
            1100
        );
    }

    #[test]
    fn authenticated_publication_restores_removed_and_cleared_mappings() {
        for clear in [false, true] {
            let cache = EngineCache::new();
            let addr = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
            let engine_id = Bytes::from_static(b"engine1");
            let local_state = EngineState::new(engine_id.clone(), 1, 1000);
            cache.insert_state(addr, local_state.clone());
            if clear {
                cache.clear();
            } else {
                cache.remove(addr).expect("seeded mapping");
            }

            let outcome = cache.check_and_update_timeliness(
                &addr,
                &local_state,
                &engine_id,
                1,
                1100,
                TimelinessStage::AcceptedResponse(None),
            );
            assert!(matches!(
                outcome,
                TimelinessPublicationOutcome::RestoredMapping(_)
            ));
            assert_eq!(
                cache
                    .get(addr)
                    .unwrap()
                    .authenticated_time()
                    .unwrap()
                    .latest_received_time(),
                1100
            );
        }
    }

    #[test]
    fn capacity_replacement_preserves_same_engine_high_water_time() {
        let cache = EngineCache::new().with_max_capacity(1);
        let first = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        let replacement = (TransportKind::Udp, "192.0.2.2:161".parse().unwrap());
        let now = Instant::now();
        let engine_id = Bytes::from_static(b"shared-engine");
        cache.insert_state_at(first, EngineState::new(engine_id.clone(), 5, 500), now);
        cache.insert_state_at(
            replacement,
            EngineState::new(engine_id, 4, 9000),
            now + Duration::from_secs(1),
        );

        assert!(cache.get_at(&first, now + Duration::from_secs(1)).is_none());
        let state = cache
            .get_at(&replacement, now + Duration::from_secs(1))
            .unwrap();
        let time = state.authenticated_time().unwrap();
        assert_eq!((time.boots(), time.latest_received_time()), (5, 500));
    }

    #[test]
    fn concurrent_rebind_and_authenticated_recovery_never_mix_identities() {
        use std::sync::{Arc, Barrier};

        for _ in 0..64 {
            let cache = Arc::new(EngineCache::new());
            let addr = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
            let local_id = Bytes::from_static(b"engine-local");
            let foreign_id = Bytes::from_static(b"engine-foreign");
            let local_state = EngineState::new(local_id.clone(), 1, 1000);
            let barrier = Arc::new(Barrier::new(3));

            let publishing_cache = Arc::clone(&cache);
            let publishing_barrier = Arc::clone(&barrier);
            let publishing_state = local_state.clone();
            let publishing_id = local_id.clone();
            let publisher = std::thread::spawn(move || {
                publishing_barrier.wait();
                publishing_cache.check_and_update_timeliness(
                    &addr,
                    &publishing_state,
                    &publishing_id,
                    1,
                    1100,
                    TimelinessStage::AcceptedResponse(None),
                )
            });

            let rebinding_cache = Arc::clone(&cache);
            let rebinding_barrier = Arc::clone(&barrier);
            let rebinder = std::thread::spawn(move || {
                rebinding_barrier.wait();
                rebinding_cache.insert_discovered(
                    addr,
                    DiscoveredEngine::new(foreign_id, crate::MessageSize::new(1400).unwrap())
                        .unwrap(),
                )
            });

            barrier.wait();
            let publication = publisher.join().unwrap();
            let rebind = rebinder.join().unwrap();
            let cached = cache.get(addr).unwrap();
            match publication {
                TimelinessPublicationOutcome::RestoredMapping(_) => {
                    assert!(rebind.is_err());
                    assert_eq!(cached.engine_id(), &local_id);
                    assert_eq!(
                        cached.authenticated_time().unwrap().latest_received_time(),
                        1100
                    );
                }
                TimelinessPublicationOutcome::IdentityConflict { clock: None } => {
                    rebind.unwrap();
                    assert_eq!(cached.engine_id(), b"engine-foreign".as_slice());
                    assert!(cached.authenticated_time().is_none());
                }
                other => panic!("unexpected concurrent publication outcome: {other:?}"),
            }
        }
    }

    #[test]
    fn test_engine_cache_ttl_refresh_on_every_accepted_authenticated_message() {
        let cache = EngineCache::new().with_ttl(Duration::from_secs(5));
        let addr = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());
        let now = Instant::now();
        let engine_id = Bytes::from_static(b"engine1");
        let local_state = EngineState::new(engine_id.clone(), 1, 1000);

        cache.insert_state_at(addr, local_state.clone(), now);
        let outcome = cache.check_and_update_timeliness_at(
            &addr,
            &local_state,
            &engine_id,
            1,
            900,
            TimelinessStage::AcceptedResponse(None),
            now + Duration::from_secs(4),
        );
        assert!(matches!(
            outcome,
            TimelinessPublicationOutcome::Published(_)
        ));
        assert!(
            cache.get_at(&addr, now + Duration::from_secs(8)).is_some(),
            "accepted authenticated input must refresh TTL without advancing high-water"
        );
    }

    #[test]
    fn usm_clock_publication_reaches_aliases_without_refreshing_the_target_mapping() {
        let cache = EngineCache::new().with_ttl(Duration::from_secs(5));
        let target = (TransportKind::Udp, "192.0.2.1:161".parse().unwrap());
        let alias = (TransportKind::Udp, "192.0.2.2:161".parse().unwrap());
        let now = Instant::now();
        let engine_id = Bytes::from_static(b"engine1");
        let state = EngineState::new(engine_id.clone(), 1, 1000);
        cache.insert_state_at(target, state.clone(), now);
        cache.insert_state_at(alias, state.clone(), now + Duration::from_secs(3));

        let outcome = cache.check_and_update_timeliness_at(
            &target,
            &state,
            &engine_id,
            1,
            1100,
            TimelinessStage::Usm,
            now + Duration::from_secs(4),
        );
        assert!(matches!(
            outcome,
            TimelinessPublicationOutcome::Published(_)
        ));
        let later = now + Duration::from_secs(6);
        assert!(cache.get_at(&target, later).is_none());
        assert_eq!(
            cache
                .get_at(&alias, later)
                .unwrap()
                .authenticated_time()
                .unwrap()
                .latest_received_time(),
            1100
        );

        let outcome = cache.check_and_update_timeliness_at(
            &target,
            &state,
            &engine_id,
            1,
            1200,
            TimelinessStage::Usm,
            later,
        );
        assert!(matches!(
            outcome,
            TimelinessPublicationOutcome::Published(_)
        ));
        assert!(cache.get_at(&target, later).is_none());
        assert_eq!(
            cache
                .get_at(&alias, later)
                .unwrap()
                .authenticated_time()
                .unwrap()
                .latest_received_time(),
            1200
        );
    }

    #[test]
    fn test_engine_cache_live_state_prevents_rebuilt_cache_from_accepting_old_boots() {
        let cache = EngineCache::new();
        let addr = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());
        let now = Instant::now();
        let engine_id = Bytes::from_static(b"engine1");
        let mut local_state = EngineState::new(engine_id.clone(), 5, 1000);
        local_state.authenticated_time.as_mut().unwrap().received_at = now;

        cache.insert_state_at(
            addr,
            EngineState::from_discovery(
                DiscoveredEngine::new(engine_id.clone(), MessageSize::new(1400).unwrap()).unwrap(),
            ),
            now,
        );
        let outcome = cache.check_and_update_timeliness_at(
            &addr,
            &local_state,
            &engine_id,
            4,
            5000,
            TimelinessStage::AcceptedResponse(None),
            now + Duration::from_secs(1),
        );

        let TimelinessPublicationOutcome::Stale(canonical) = outcome else {
            panic!("rebuilt cache must reject stale input");
        };
        let trusted = canonical.authenticated_time().unwrap();
        assert_eq!((trusted.boots(), trusted.latest_received_time()), (5, 1000));
    }

    #[test]
    fn test_engine_cache_rejected_message_does_not_refresh_existing_entry() {
        let cache = EngineCache::new().with_ttl(Duration::from_secs(5));
        let addr = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());
        let now = Instant::now();
        let engine_id = Bytes::from_static(b"engine1");
        let mut local_state = EngineState::new(engine_id.clone(), 5, 1000);
        local_state.authenticated_time.as_mut().unwrap().received_at = now;

        cache.insert_state_at(addr, local_state.clone(), now);
        let outcome = cache.check_and_update_timeliness_at(
            &addr,
            &local_state,
            &engine_id,
            4,
            5000,
            TimelinessStage::AcceptedResponse(None),
            now + Duration::from_secs(4),
        );
        assert!(matches!(outcome, TimelinessPublicationOutcome::Stale(_)));
        assert!(cache.get_at(&addr, now + Duration::from_secs(6)).is_none());
    }

    #[test]
    fn test_engine_cache_rejected_message_does_not_resurrect_expired_entry() {
        let cache = EngineCache::new().with_ttl(Duration::from_secs(5));
        let addr = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());
        let now = Instant::now();
        let engine_id = Bytes::from_static(b"engine1");
        let mut local_state = EngineState::new(engine_id.clone(), 5, 1000);
        local_state.authenticated_time.as_mut().unwrap().received_at = now;

        cache.insert_state_at(addr, local_state.clone(), now);
        let outcome = cache.check_and_update_timeliness_at(
            &addr,
            &local_state,
            &engine_id,
            4,
            5000,
            TimelinessStage::AcceptedResponse(None),
            now + Duration::from_secs(6),
        );
        assert!(matches!(outcome, TimelinessPublicationOutcome::Stale(_)));
        assert!(cache.get_at(&addr, now + Duration::from_secs(6)).is_none());
        assert!(cache.is_empty());
    }

    #[test]
    fn test_engine_cache_max_capacity_eviction() {
        let cache = EngineCache::new().with_max_capacity(2);
        let addr1 = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());
        let addr2 = (TransportKind::Udp, "192.168.1.2:161".parse().unwrap());
        let addr3 = (TransportKind::Udp, "192.168.1.3:161".parse().unwrap());

        let now = Instant::now();
        cache.insert_state_at(
            addr1,
            EngineState::new(Bytes::from_static(b"e1"), 1, 100),
            now,
        );
        cache.insert_state_at(
            addr2,
            EngineState::new(Bytes::from_static(b"e2"), 1, 200),
            now + Duration::from_secs(1),
        );

        assert_eq!(cache.len(), 2);

        // Third insert should evict the least recently refreshed target.
        cache.insert_state_at(
            addr3,
            EngineState::new(Bytes::from_static(b"e3"), 1, 300),
            now + Duration::from_secs(2),
        );
        assert_eq!(cache.len(), 2);
        assert!(cache.get(addr1).is_none(), "oldest entry should be evicted");
        assert!(cache.get(addr2).is_some());
        assert!(cache.get(addr3).is_some());
    }

    #[test]
    fn test_discovered_engine_rejects_invalid_identity() {
        let capacity = crate::MessageSize::new(1400).unwrap();
        assert!(DiscoveredEngine::new(Bytes::new(), capacity).is_err());
        assert!(DiscoveredEngine::new(Bytes::from_static(b"abcd"), capacity).is_err());
        assert!(DiscoveredEngine::new(Bytes::from_static(b"valid"), capacity).is_ok());
        assert!(DiscoveredEngine::new(Bytes::from_static(&[0; 5]), capacity).is_err());
        assert!(DiscoveredEngine::new(Bytes::from_static(&[0xff; 5]), capacity).is_err());
        assert!(DiscoveredEngine::new(Bytes::from(vec![1; 33]), capacity).is_err());
    }

    // ========================================================================
    // Engine Boots Overflow Tests (RFC 3414 Section 2.2.3)
    // ========================================================================

    /// Test that `update_time` accepts transition to maximum boots value.
    ///
    /// When the engine reboots and boots reaches 2_147_483_647 (`i32::MAX`),
    /// the update should be accepted since it's a valid new boot cycle.
    #[test]
    fn test_engine_boots_transition_to_max() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 2_147_483_646, 1000);

        // Boot cycle to max value should be accepted
        assert!(
            state.update_time(2_147_483_647, 100),
            "Transition to boots=2_147_483_647 should be accepted"
        );
        assert_eq!(state.authenticated_time().unwrap().boots(), 2_147_483_647);
        assert_eq!(
            state.authenticated_time().unwrap().received_time_base(),
            100
        );
    }

    /// Test `update_time` behavior when boots is latched.
    ///
    /// The `update_time` function still tracks received times for anti-replay
    /// purposes. The security rejection happens in `is_in_time_window()`.
    /// However, when boots=2_147_483_647, there's no valid "higher" boots value,
    /// so boot cycle transitions are impossible.
    #[test]
    fn test_engine_boots_latched_update_behavior() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 2_147_483_647, 1000);

        // Time tracking still works for same boots
        assert!(
            state.update_time(2_147_483_647, 2000),
            "Time tracking updates should still work"
        );
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            2000
        );

        // Old time rejected per normal anti-replay
        assert!(!state.update_time(2_147_483_647, 1500));
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            2000
        );

        // The key security check is in is_in_time_window
        assert!(
            !state.is_in_time_window(2_147_483_647, 2000),
            "Latched state should still reject all messages"
        );
    }

    /// Test that time window rejects all messages when boots is latched.
    ///
    /// This is the key security property: once an engine's boots counter
    /// reaches its maximum value, all authenticated messages should be
    /// rejected to prevent replay attacks.
    #[test]
    fn test_engine_boots_latched_time_window_always_fails() {
        let state = EngineState::new(Bytes::from_static(b"engine"), 2_147_483_647, 1000);

        // All time values should fail when latched
        assert!(!state.is_in_time_window(2_147_483_647, 0));
        assert!(!state.is_in_time_window(2_147_483_647, 1000));
        assert!(!state.is_in_time_window(2_147_483_647, 1001));
        assert!(!state.is_in_time_window(2_147_483_647, u32::MAX));

        // Even previous boots values should fail
        assert!(!state.is_in_time_window(2_147_483_646, 1000));
        assert!(!state.is_in_time_window(0, 1000));
    }

    /// Test creating `EngineState` directly with latched boots value.
    ///
    /// An agent that has been running for a very long time might already
    /// be in the latched state when we first discover it.
    #[test]
    fn test_engine_state_created_latched() {
        let state = EngineState::new(Bytes::from_static(b"engine"), 2_147_483_647, 5000);

        assert_eq!(state.authenticated_time().unwrap().boots(), 2_147_483_647);
        assert_eq!(
            state.authenticated_time().unwrap().received_time_base(),
            5000
        );
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            5000
        );

        // Should immediately be in latched state
        assert!(
            !state.is_in_time_window(2_147_483_647, 5000),
            "Newly created latched engine should reject all messages"
        );
    }

    /// Test that boots values near the maximum work correctly.
    ///
    /// Verify normal operation immediately before reaching the latch point.
    #[test]
    fn test_engine_boots_near_max_operates_normally() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 2_147_483_645, 1000);

        // Normal time window checks should work
        assert!(state.is_in_time_window(2_147_483_645, 1000));
        assert!(state.is_in_time_window(2_147_483_645, 1100));
        assert!(!state.is_in_time_window(2_147_483_645, 1200)); // Outside 150s window

        // Should accept boot to 2_147_483_646
        assert!(state.update_time(2_147_483_646, 500));
        assert_eq!(state.authenticated_time().unwrap().boots(), 2_147_483_646);
        assert!(state.is_in_time_window(2_147_483_646, 500));

        // Should accept boot to 2_147_483_647 (becomes latched)
        assert!(state.update_time(2_147_483_647, 100));
        assert_eq!(state.authenticated_time().unwrap().boots(), 2_147_483_647);

        // Now latched - all messages rejected
        assert!(!state.is_in_time_window(2_147_483_647, 100));
    }

    /// Test that `update_time` correctly handles the comparison when
    /// current boots is high but not yet latched.
    #[test]
    fn test_engine_boots_high_value_update_logic() {
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 2_147_483_640, 1000);

        // Old boot cycles should be rejected
        assert!(!state.update_time(2147483639, 9999));
        assert!(!state.update_time(0, 9999));

        // Same boot, older time should be rejected
        assert!(!state.update_time(2_147_483_640, 500));

        // Same boot, newer time should be accepted
        assert!(state.update_time(2_147_483_640, 1500));
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            1500
        );

        // New boot should be accepted
        assert!(state.update_time(2_147_483_641, 100));
        assert_eq!(state.authenticated_time().unwrap().boots(), 2_147_483_641);
    }

    /// Test `EngineCache` behavior with latched engines.
    ///
    /// Even when latched, time tracking updates are accepted (for anti-replay).
    /// The security rejection is enforced by `is_in_time_window()`, not `update_time()`.
    #[test]
    fn test_engine_cache_latched_engine() {
        let cache = EngineCache::new();
        let addr = (TransportKind::Udp, "192.168.1.1:161".parse().unwrap());

        // Insert latched engine
        cache.insert_state(
            addr,
            EngineState::new(Bytes::from_static(b"latched"), 2_147_483_647, 1000),
        );

        // Time tracking still works
        assert!(
            cache.update_time(&addr, 2_147_483_647, 2000),
            "Time tracking should update even for latched engine"
        );

        // Verify state was updated
        let state = cache.get(addr).unwrap();
        assert_eq!(
            state.authenticated_time().unwrap().latest_received_time(),
            2000
        );

        // But the key security property: is_in_time_window rejects
        assert!(
            !state.is_in_time_window(2_147_483_647, 2000),
            "Latched engine should reject all time window checks"
        );
    }

    // ========================================================================
    // msgMaxSize Capping Tests
    // ========================================================================
    //
    // Per net-snmp behavior, agent-reported msgMaxSize values should be capped
    // to the session's maximum to prevent buffer issues with non-compliant agents.

    /// Test that `EngineState` stores the agent's advertised msgMaxSize.
    ///
    /// The `msg_max_size` field tracks the maximum message size the remote engine
    /// can accept, as reported in `SNMPv3` message headers.
    #[test]
    fn test_engine_state_stores_msg_max_size() {
        let state = EngineState::with_msg_max_size(
            Bytes::from_static(b"engine"),
            1,
            1000,
            crate::MessageSize::new(65507).unwrap(),
        );
        assert_eq!(state.msg_max_size(), 65507);
    }

    /// Test that the default constructor uses the maximum UDP message size.
    ///
    /// When msgMaxSize is not provided (e.g., during basic discovery),
    /// default to the maximum safe UDP datagram size (65507 bytes).
    #[test]
    fn test_engine_state_default_msg_max_size() {
        let state = EngineState::new(Bytes::from_static(b"engine"), 1, 1000);
        assert_eq!(
            state.msg_max_size(),
            UDP_RECEIVE_LIMITS.advertised(),
            "Default msg_max_size should be the maximum UDP datagram size"
        );
    }

    /// Test that msgMaxSize is capped to session maximum.
    ///
    /// Non-compliant agents may advertise msgMaxSize values larger than they
    /// (or we) can actually handle. Values exceeding the session maximum are
    /// silently capped to prevent buffer issues.
    #[test]
    fn test_engine_state_msg_max_size_capped_to_session_max() {
        // Agent advertises 2GB, but we cap to 65507 (our session max)
        let state = EngineState::with_msg_max_size_capped(
            Bytes::from_static(b"engine"),
            1,
            1000,
            MessageSize::new(2_000_000_000).unwrap(), // Agent claims 2GB
            UDP_RECEIVE_LIMITS.advertised(),          // Our session maximum
        );
        assert_eq!(
            state.msg_max_size(),
            65507,
            "msg_max_size should be capped to session maximum"
        );
    }

    /// Test that msgMaxSize within session maximum is not modified.
    ///
    /// When the agent advertises a reasonable value below our maximum,
    /// it should be stored as-is without capping.
    #[test]
    fn test_engine_state_msg_max_size_within_limit_not_capped() {
        let state = EngineState::with_msg_max_size_capped(
            Bytes::from_static(b"engine"),
            1,
            1000,
            MessageSize::new(1472).unwrap(), // Agent claims 1472 (Ethernet MTU - headers)
            UDP_RECEIVE_LIMITS.advertised(), // Our session maximum
        );
        assert_eq!(
            state.msg_max_size(),
            1472,
            "msg_max_size within limit should not be capped"
        );
    }

    /// Test msgMaxSize capping at exact boundary.
    ///
    /// When agent's msgMaxSize exactly equals session maximum, no capping occurs.
    #[test]
    fn test_engine_state_msg_max_size_at_exact_boundary() {
        let state = EngineState::with_msg_max_size_capped(
            Bytes::from_static(b"engine"),
            1,
            1000,
            UDP_RECEIVE_LIMITS.advertised(), // Exactly at session max
            UDP_RECEIVE_LIMITS.advertised(), // Our session maximum
        );
        assert_eq!(state.msg_max_size(), 65507);
    }

    /// Test msgMaxSize capping with TCP transport maximum.
    ///
    /// TCP transports may have higher limits. Verify capping works with
    /// the larger TCP message size limit.
    #[test]
    fn test_engine_state_msg_max_size_tcp_limit() {
        const TCP_MAX: u32 = 0x7FFF_FFFF; // net-snmp TCP maximum

        // Agent claims i32::MAX, we have same limit
        let state = EngineState::with_msg_max_size_capped(
            Bytes::from_static(b"engine"),
            1,
            1000,
            MessageSize::try_from(TCP_MAX).unwrap(),
            MessageSize::try_from(TCP_MAX).unwrap(),
        );
        assert_eq!(state.msg_max_size(), TCP_MAX);

        // Values above i32::MAX cannot enter EngineState; wire decoding and
        // transport configuration reject them before session capping.
        assert!(MessageSize::try_from(u32::MAX).is_err());
    }

    /// Test that `EngineState::new` uses the default `msg_max_size` constant.
    #[test]
    fn test_engine_state_new_uses_default_constant() {
        let state = EngineState::new(Bytes::from_static(b"engine"), 1, 1000);

        // UDP_RECEIVE_LIMITS.advertised() is the maximum UDP payload (65507)
        assert_eq!(state.msg_max_size(), UDP_RECEIVE_LIMITS.advertised());
    }

    // ========================================================================
    // Engine Time Overflow Tests (RFC 3414 Section 2.2.1)
    // ========================================================================
    //
    // Per RFC 3414, snmpEngineTime is a 31-bit value (0..2_147_483_647).
    // When the time value would exceed this, it must not go beyond MAX_ENGINE_TIME.

    /// Test that `estimated_time` caps at `MAX_ENGINE_TIME` (2^31-1).
    ///
    /// Per RFC 3414 Section 2.2.1, snmpEngineTime is 31-bit (0..2_147_483_647).
    /// If time would exceed this value, it should cap at `MAX_ENGINE_TIME` rather
    /// than continuing to `u32::MAX`.
    #[test]
    fn test_estimated_time_caps_at_max_engine_time() {
        // Create state with engine_time near the maximum
        let state = EngineState::new(Bytes::from_static(b"engine"), 1, MAX_ENGINE_TIME - 10);

        // Even though we're adding elapsed time, result should never exceed MAX_ENGINE_TIME
        let estimated = state.estimated_boots_time().1;
        assert!(
            estimated <= MAX_ENGINE_TIME,
            "estimated_time() should never exceed MAX_ENGINE_TIME ({MAX_ENGINE_TIME}), got {estimated}"
        );
    }

    /// The maximum time value is representable; rollover occurs one second later.
    #[test]
    fn test_estimated_pair_rolls_after_max_engine_time() {
        let now = Instant::now();
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 1, 0);
        state.authenticated_time.as_mut().unwrap().received_at = now;

        assert_eq!(
            state.estimated_boots_time_at(now + Duration::from_secs(u64::from(MAX_ENGINE_TIME))),
            (1, MAX_ENGINE_TIME)
        );
        assert_eq!(
            state
                .estimated_boots_time_at(now + Duration::from_secs(u64::from(MAX_ENGINE_TIME) + 1)),
            (2, 0)
        );
    }

    #[test]
    fn test_max_engine_time_tuple_remains_timely() {
        let now = Instant::now();
        let mut state = EngineState::new(Bytes::from_static(b"engine"), 1, MAX_ENGINE_TIME);
        state.authenticated_time.as_mut().unwrap().received_at = now;

        assert!(state.check_and_update_timeliness_at(1, MAX_ENGINE_TIME, now));
        assert_eq!(state.estimated_boots_time_at(now), (1, MAX_ENGINE_TIME));
    }

    /// Test that `engine_time` values beyond `MAX_ENGINE_TIME` are invalid.
    ///
    /// This verifies the constant value is correct per RFC 3414.
    #[test]
    fn test_max_engine_time_constant() {
        // RFC 3414 specifies 31-bit (0..2_147_483_647), which is i32::MAX
        assert_eq!(MAX_ENGINE_TIME, 2_147_483_647);
        assert_eq!(MAX_ENGINE_TIME, i32::MAX as u32);
    }

    /// Test that normal time estimation works below `MAX_ENGINE_TIME`.
    ///
    /// For typical time values well below the maximum, estimation should
    /// work normally without artificial capping.
    #[test]
    fn test_estimated_time_normal_operation() {
        let state = EngineState::new(Bytes::from_static(b"engine"), 1, 1000);

        // For a fresh state, elapsed should be ~0, so estimated should be ~engine_time
        let estimated = state.estimated_boots_time().1;
        assert!(
            estimated >= 1000,
            "estimated_time() should be at least engine_time"
        );
        // Should not hit the cap
        assert!(
            estimated < MAX_ENGINE_TIME,
            "Normal time values should not hit MAX_ENGINE_TIME cap"
        );
    }
}
