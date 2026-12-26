//! SNMP client implementation.

mod attempts;
mod auth;
pub use attempts::{AttemptSnapshot, AttemptTotals, AttemptTracker};
mod builder;
mod chunks;
mod rejection;
mod response_shape;
mod retry;
mod target;
mod v3;
#[cfg(test)]
mod v3_peer_tests;
mod walk;

pub use auth::Auth;
pub use builder::{ClientBuilder, DEFAULT_CONSTRUCTION_TIMEOUT, TargetClientBuilder};
pub use chunks::{FixedCardinalityChunk, FixedCardinalityChunkError, FixedCardinalityChunkStream};
pub use response_shape::{
    BulkResponse, FixedCardinalityOperation, FixedCardinalityResponse, ReceivedResponse,
    ResponseMetadata, ResponseShapeAnomaly, ResponseShapePolicy,
};
pub use retry::{MAX_RETRIES, Retry, RetryBuilder, RetryConfigError};
pub(crate) use target::ConstructionDeadline;
pub use target::{IntoTarget, Target, TargetParseError};

// New unified entry point
impl Client<UdpHandle> {
    /// Create an SNMP client builder.
    ///
    /// This convenience entry point configures a library-maintained target
    /// transport. Use [`ClientBuilder::new`] when supplying an existing
    /// transport or reusing protocol/client policy across targets.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use async_snmp::{Auth, Client, Retry};
    /// use std::time::Duration;
    ///
    /// # async fn example() -> async_snmp::Result<()> {
    /// // (host, port) tuple - convenient when host and port are separate
    /// let client = Client::builder(("192.168.1.1", 161), Auth::v2c("public"))
    ///     .connect().await?;
    ///
    /// // Combined address string (port defaults to 161 if omitted)
    /// let client = Client::builder("switch.local", Auth::v2c("public"))
    ///     .connect().await?;
    ///
    /// // SocketAddr works too
    /// let addr: std::net::SocketAddr = "192.168.1.1:161".parse().unwrap();
    /// let client = Client::builder(addr, Auth::v2c("public"))
    ///     .connect().await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// UDP clients expose endpoint observation but not lifecycle authority:
    ///
    /// ```compile_fail
    /// async fn invalid(client: async_snmp::UdpClient) {
    ///     let _control = client.control();
    ///     client.shutdown().await;
    /// }
    /// ```
    pub fn builder(target: impl IntoTarget, auth: impl Into<Auth>) -> TargetClientBuilder {
        ClientBuilder::new(auth).target(target)
    }

    /// Snapshot cumulative statistics for this client's UDP endpoint.
    ///
    /// Dedicated clients observe their private endpoint. Clients built from a
    /// shared [`UdpEndpoint`](crate::UdpEndpoint) observe the same counters as
    /// every other client and handle using that endpoint.
    #[must_use]
    pub fn stats(&self) -> UdpStats {
        self.inner.transport.stats()
    }
}
use crate::error::{Error, ErrorStatus, InformEchoMismatch, Result, SnmpErrorLocation};
use crate::message::{CommunityMessage, Message, SecurityLevel};
use crate::oid::Oid;
use crate::pdu::{
    ErrorIndex, GetBulkPdu, NotificationPdu, Pdu, PduType, RequestPdu, TrapV1Notification,
};
#[cfg(test)]
use crate::transport::RequestTransport;
use crate::transport::{UdpHandle, UdpStats};
use crate::v3::{
    DerivedKeys, DesSaltState, EngineCache, EngineState, PrivProtocol, SaltCounter, UsmConfig,
};
use crate::value::Value;
use crate::varbind::VarBind;
use crate::version::{CommunityVersion, Version};
use bytes::Bytes;
use response_shape::{RequestShape, classify};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{Span, instrument};

pub use walk::{
    OidOrdering, WalkCollection, WalkError, WalkItem, WalkMetadataStream, WalkMethod, WalkOptions,
    WalkStream,
};

// ============================================================================
// Default configuration constants
// ============================================================================

/// Default timeout for SNMP requests.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Default timeout for unconfirmed notification sends.
pub const DEFAULT_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Default maximum OIDs per request.
///
/// Requests with more OIDs than this limit are automatically split into
/// multiple batches.
pub const DEFAULT_MAX_OIDS_PER_REQUEST: usize = 10;

/// Default max-repetitions for GETBULK operations.
///
/// Controls how many values are requested per GETBULK PDU during walks.
pub const DEFAULT_MAX_REPETITIONS: u32 = 25;

/// SNMP client.
///
/// Generic over transport type, with `UdpHandle` as default.
pub struct Client<T: crate::ManagerPeer = UdpHandle> {
    inner: Arc<ClientInner<T>>,
}

#[derive(Debug)]
pub(super) struct DecodedResponse {
    pub(super) pdu: Pdu,
    pub(super) metadata: ResponseMetadata,
}

impl DecodedResponse {
    fn finish(self, target: SocketAddr, request: &Pdu) -> Result<Self> {
        let (status, raw) = self.pdu.error_fields().expect("response PDU layout");
        tracing::debug!(target: "async_snmp::client", {
            snmp.pdu_type = ?self.pdu.pdu_type(),
            snmp.varbind_count = self.pdu.varbinds.len(),
            snmp.error_status = status,
            snmp.error_index = raw,
        }, "received {} response", self.pdu.pdu_type());
        if status == 0 {
            if request.pdu_type() == PduType::InformRequest
                && let Some(reason) = inform_echo_mismatch(&request.varbinds, &self.pdu.varbinds)
            {
                return Err(Error::InformEchoMismatch {
                    target,
                    reason,
                    metadata: Box::new(self.metadata),
                }
                .boxed());
            }
            return Ok(self);
        }

        // RFC 3416 §4.2.4 assigns positions in the corresponding request PDU.
        let location = if raw == 0 {
            SnmpErrorLocation::Unindexed
        } else if let Some((index, binding)) = ErrorIndex::resolve(raw, &request.varbinds) {
            SnmpErrorLocation::Binding {
                index,
                oid: Box::new(binding.oid.clone()),
            }
        } else {
            SnmpErrorLocation::Invalid {
                raw,
                request_len: request.varbinds.len(),
            }
        };
        Err(Error::Snmp {
            target,
            status: ErrorStatus::from_i32(status),
            location,
            metadata: Box::new(self.metadata),
        }
        .boxed())
    }
}

fn inform_echo_mismatch(request: &[VarBind], response: &[VarBind]) -> Option<InformEchoMismatch> {
    if request.len() != response.len() {
        return Some(InformEchoMismatch::Count {
            expected: request.len(),
            actual: response.len(),
        });
    }
    for (index, (expected, actual)) in request.iter().zip(response).enumerate() {
        if expected.oid != actual.oid {
            return Some(InformEchoMismatch::Name { index });
        }
        if expected.value != actual.value {
            return Some(InformEchoMismatch::Value { index });
        }
    }
    None
}

impl<T: crate::ManagerPeer> Clone for Client<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

struct ClientEngine {
    state: EngineState,
    derived_keys: DerivedKeys,
    /// Unique identity for this installed live engine generation.
    generation: Arc<()>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DiscoveryKey {
    target: (crate::TransportKind, SocketAddr),
    allows_off_target_responses: bool,
    expected_engine_id: Option<Bytes>,
    remote_engine_id_policy: crate::RemoteEngineIdPolicy,
    decode_config: crate::DecodeConfig,
}

#[derive(Debug)]
pub(crate) struct DiscoveryCoordinator {
    flights: Mutex<HashMap<DiscoveryKey, Arc<DiscoveryFlight>>>,
}

impl DiscoveryCoordinator {
    pub(crate) fn new() -> Self {
        Self {
            flights: Mutex::new(HashMap::new()),
        }
    }

    fn lock_flights(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<DiscoveryKey, Arc<DiscoveryFlight>>> {
        match self.flights.lock() {
            Ok(flights) => flights,
            Err(poisoned) => {
                let mut flights = poisoned.into_inner();
                flights.clear();
                self.flights.clear_poison();
                flights
            }
        }
    }

    fn acquire(&self, key: &DiscoveryKey) -> (Arc<DiscoveryFlight>, bool) {
        let mut flights = self.lock_flights();
        match flights.get(key) {
            Some(flight) => (Arc::clone(flight), false),
            None => {
                let flight = Arc::new(DiscoveryFlight::new());
                flights.insert(key.clone(), Arc::clone(&flight));
                (flight, true)
            }
        }
    }

    fn remove(&self, key: &DiscoveryKey, flight: &Arc<DiscoveryFlight>) {
        let mut flights = self.lock_flights();
        if flights
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, flight))
        {
            flights.remove(key);
        }
    }

    #[cfg(test)]
    pub(crate) fn flight_count(&self) -> usize {
        self.lock_flights().len()
    }
}

#[derive(Debug)]
pub(crate) struct DiscoveryFlight {
    completion: Mutex<Option<DiscoveryCompletion>>,
    complete: tokio::sync::Notify,
    retries: std::sync::atomic::AtomicU32,
}

#[derive(Debug)]
struct DiscoveryCompletion {
    published_at: tokio::time::Instant,
    outcome: DiscoveryOutcome,
}

impl DiscoveryFlight {
    fn new() -> Self {
        Self {
            completion: Mutex::new(None),
            complete: tokio::sync::Notify::new(),
            retries: std::sync::atomic::AtomicU32::new(0),
        }
    }

    fn publish(&self, outcome: DiscoveryOutcome) {
        let mut completion = self
            .completion
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *completion = Some(DiscoveryCompletion {
            published_at: tokio::time::Instant::now(),
            outcome,
        });
    }

    fn published_before(&self, deadline: tokio::time::Instant) -> Result<Option<DiscoveryOutcome>> {
        let completion = self
            .completion
            .lock()
            .map_err(|_| Error::Config("discovery outcome lock poisoned".into()).boxed())?;
        Ok(completion
            .as_ref()
            .filter(|completion| completion.published_at < deadline)
            .map(|completion| completion.outcome.clone()))
    }

    async fn wait_until(&self, deadline: tokio::time::Instant) -> Result<Option<DiscoveryOutcome>> {
        let notified = self.complete.notified();
        if let Some(outcome) = self.published_before(deadline)? {
            return Ok(Some(outcome));
        }
        if tokio::time::Instant::now() < deadline {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => {},
                () = notified => {},
            }
        }
        // Publication time determines the outcome even when both wakes are
        // ready or the waiter was scheduled after its deadline.
        self.published_before(deadline)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DiscoveredState {
    state: EngineState,
    metadata: ResponseMetadata,
}

type DiscoveryOutcome = std::result::Result<DiscoveredState, Arc<Error>>;

impl ClientEngine {
    fn new(state: EngineState, derived_keys: DerivedKeys) -> Self {
        Self {
            state,
            derived_keys,
            generation: Arc::new(()),
        }
    }
}

struct ClientInner<T: crate::ManagerPeer> {
    transport: T,
    config: ClientConfig,
    /// Coherent V3 identity, trusted time, and identity-localized keys.
    engine: RwLock<Option<ClientEngine>>,
    /// Salt counter for privacy (V3)
    salt_counter: Option<Arc<SaltCounter>>,
    /// Registered local transport capacity, retained through the last client clone.
    _capacity_registration: Option<crate::v3::local::ReceiveCapacityRegistration>,
    /// Shared engine cache (V3, optional)
    engine_cache: Option<Arc<EngineCache>>,
    /// Serializes explicit rediscovery against ordinary discovery.
    discovery_lock: AsyncMutex<()>,
    /// Cancellation-safe ordinary-discovery flights, shared through the cache.
    discovery_coordinator: Arc<DiscoveryCoordinator>,
    /// Keys derived against the local authoritative engine ID for V3 traps.
    local_derived_keys: RwLock<Option<DerivedKeys>>,
    #[cfg(test)]
    authenticated_response_validated_hook: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// Client configuration.
///
/// Most users should use [`ClientBuilder`] rather than constructing this directly.
/// Authentication selects the protocol version, so contradictory configurations
/// such as an SNMPv3 version without USM credentials are not representable.
///
/// ```compile_fail
/// use async_snmp::{ClientConfig, Version};
///
/// let _ = ClientConfig {
///     version: Version::V3,
///     v3_security: None,
///     ..ClientConfig::default()
/// };
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct ClientConfig {
    /// Optional shared accounting for started, completed and cancelled attempts.
    pub attempt_tracker: Option<AttemptTracker>,
    /// Authentication and corresponding SNMP version (default: V2c "public").
    pub auth: Auth,
    /// Management context for SNMPv3 commands (default: authoritative engine, empty name).
    pub command_context: crate::CommandContext,
    /// Accepted authoritative engine IDs for this command or Inform target.
    pub remote_engine_id_policy: crate::RemoteEngineIdPolicy,
    /// Name paired with the local engine for standalone SNMPv3 Traps and implicit Informs.
    /// Defaults to the empty name. An explicit Inform scope supplies its own name.
    pub notification_context_name: Bytes,
    /// Bounded response-decoding compatibility (default: permissive).
    ///
    /// One snapshot governs transport correlation, complete community
    /// messages, and every staged V3 decode.
    pub decode_config: crate::DecodeConfig,
    /// Policy for correlating v1/v2c response communities (default: exact).
    pub community_response_policy: crate::transport::CommunityResponsePolicy,
    /// Request timeout (default: 5 seconds)
    pub request_timeout: Duration,
    /// Optional timeout for one complete logical exchange (default: none).
    ///
    /// This includes timeout retransmissions, retry backoff, transport
    /// queueing and registration, writes, rejected candidates, and response
    /// waits. SNMPv3 discovery and the following ordinary request are separate
    /// exchanges and each receives its own deadline.
    pub exchange_timeout: Option<Duration>,
    /// Standalone send timeout (default: 5 seconds).
    ///
    /// This bounds unconfirmed notifications across transport queueing and
    /// write I/O. Confirmed requests continue to use [`Self::request_timeout`].
    pub send_timeout: Duration,
    /// Retry configuration (default: 3 retries, 1-second delay)
    pub retry: Retry,
    /// Maximum OIDs per request (default: 10)
    pub max_oids_per_request: usize,
    /// Fixed-cardinality response-shape policy (default: compatible).
    pub response_shape_policy: ResponseShapePolicy,
    /// Permit one packet-local correction from an unauthenticated
    /// `usmStatsNotInTimeWindows` Report on an authenticated V3 operation.
    ///
    /// This is disabled by default because the Report's boots/time tuple is
    /// unauthenticated and can cause one authenticated packet to be sent with
    /// attacker-selected time fields. The tuple is never stored as trusted
    /// engine state. Authenticated messages from the established engine can
    /// advance trusted time even if decryption or scoped-PDU correlation fails.
    pub allow_unauthenticated_v3_time_correction: bool,
    /// Default walk method, repetitions, ordering, and result limit.
    pub walk_options: WalkOptions,
    /// Shared local engine state (default: None). Delivered response and
    /// discovery candidates contribute to [`crate::LocalEngine::snmp_in_pkts`].
    /// Wrong digest lengths and HMAC mismatches during response authentication
    /// increment the engine's `usmStatsWrongDigests` counter. Decryption
    /// failures after timeliness validation increment `usmStatsDecryptionErrors`.
    ///
    /// SNMPv3 traps require a [`crate::LocalEngine`] prepared from a persisted
    /// [`crate::v3::AuthoritativeEngine`].
    /// Clients sharing this handle use one authoritative clock, persistence
    /// health, AES salt allocator and current DES sender state. Conflicts with
    /// separate [`Self::des_salt_state`] configuration.
    /// The transport's advertised receive capacity contributes to the engine
    /// minimum until the last clone of this client is dropped.
    pub local_engine: Option<crate::LocalEngine>,
    /// Durable DES/3DES sender state for polling or sending Informs without
    /// a shared engine. With [`Self::local_engine`], install the state through
    /// [`crate::LocalEngine::set_des_salt_state`].
    pub des_salt_state: Option<DesSaltState>,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("auth", &self.auth)
            .field("remote_engine_id_policy", &self.remote_engine_id_policy)
            .field("command_context", &self.command_context)
            .field("notification_context_name", &self.notification_context_name)
            .field("decode_config", &self.decode_config)
            .field("community_response_policy", &self.community_response_policy)
            .field("request_timeout", &self.request_timeout)
            .field("exchange_timeout", &self.exchange_timeout)
            .field("send_timeout", &self.send_timeout)
            .field("retry", &self.retry)
            .field("max_oids_per_request", &self.max_oids_per_request)
            .field("response_shape_policy", &self.response_shape_policy)
            .field(
                "allow_unauthenticated_v3_time_correction",
                &self.allow_unauthenticated_v3_time_correction,
            )
            .field("walk_options", &self.walk_options)
            .field("local_engine", &self.local_engine)
            .field("des_salt_state", &self.des_salt_state)
            .finish()
    }
}

impl Default for ClientConfig {
    /// Returns configuration for `SNMPv2c` with community "public".
    ///
    /// See field documentation for all default values.
    fn default() -> Self {
        Self {
            attempt_tracker: None,
            auth: Auth::default(),
            command_context: Default::default(),
            remote_engine_id_policy: crate::RemoteEngineIdPolicy::Standard,
            notification_context_name: Bytes::new(),
            decode_config: crate::DecodeConfig::default(),
            community_response_policy: crate::transport::CommunityResponsePolicy::Exact,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            exchange_timeout: None,
            send_timeout: DEFAULT_SEND_TIMEOUT,
            retry: Retry::default(),
            max_oids_per_request: DEFAULT_MAX_OIDS_PER_REQUEST,
            response_shape_policy: ResponseShapePolicy::Compatible,
            allow_unauthenticated_v3_time_correction: false,
            walk_options: WalkOptions::default(),
            local_engine: None,
            des_salt_state: None,
        }
    }
}

impl ClientConfig {
    fn version(&self) -> Version {
        self.auth.version()
    }

    fn community(&self) -> Result<crate::Community> {
        self.auth
            .community()
            .cloned()
            .ok_or_else(|| Error::Config("community authentication required".into()).boxed())
    }

    fn community_version(&self) -> Result<CommunityVersion> {
        self.auth
            .community_version()
            .ok_or_else(|| Error::Config("community authentication required".into()).boxed())
    }

    fn usm_config(&self) -> Option<&UsmConfig> {
        self.auth.usm_config()
    }

    pub(super) fn validate(&self) -> Result<()> {
        if let Some(usm) = self.usm_config() {
            if let Some(id) = usm.localized_engine_id() {
                self.remote_engine_id_policy.validate(id)?;
            }
        } else if self.remote_engine_id_policy != crate::RemoteEngineIdPolicy::Standard {
            return Err(Error::Config("remote engine ID policy requires SNMPv3".into()).boxed());
        }
        if self.version() != Version::V3
            && (self.command_context != crate::CommandContext::default()
                || !self.notification_context_name.is_empty())
        {
            return Err(
                Error::Config("command and notification contexts require SNMPv3".into()).boxed(),
            );
        }
        if self.local_engine.is_some() && self.des_salt_state.is_some() {
            return Err(Error::Config("local_engine conflicts with des_salt_state".into()).boxed());
        }
        crate::transport::checked_deadline(self.request_timeout, "request timeout")?;
        crate::transport::checked_deadline(self.send_timeout, "send timeout")?;
        if let Some(timeout) = self.exchange_timeout {
            crate::transport::checked_deadline(timeout, "exchange timeout")?;
        }

        if self.max_oids_per_request == 0 {
            return Err(
                Error::Config("max_oids_per_request must be greater than 0".into()).boxed(),
            );
        }

        self.walk_options
            .validate(self.version())
            .map_err(|error| match *error {
                Error::InvalidMessage(message) => Error::Config(message).boxed(),
                _ => error,
            })?;

        let uses_des = self
            .usm_config()
            .and_then(UsmConfig::priv_protocol)
            .is_some_and(PrivProtocol::is_des_family);
        let des_state = self.local_engine.as_ref().map_or_else(
            || self.des_salt_state.clone(),
            crate::LocalEngine::des_salt_state,
        );
        if uses_des && des_state.is_none() {
            return Err(Error::Config(
                "durable DES sender state is required for DES/3DES privacy".into(),
            )
            .boxed());
        }
        if uses_des && let (Some(engine), Some(state)) = (&self.local_engine, &des_state) {
            state
                .validate_generating_engine_boots(engine.current_boots_time()?.0)
                .map_err(|error| Error::Privacy(error).boxed())?;
        }
        Ok(())
    }

    fn validate_and_precompute(&mut self) -> Result<()> {
        self.validate()?;
        if let Auth::Usm(config) = &mut self.auth {
            config.validate_and_precompute().map_err(|error| {
                Error::Config(format!("invalid USM configuration: {error}").into()).boxed()
            })?;
        }
        Ok(())
    }
}

impl<T: crate::ManagerPeer> Client<T> {
    /// Create a client with the given transport and configuration.
    ///
    /// For most use cases, prefer [`Client::builder()`] for a library-created
    /// transport or [`ClientBuilder::with_peer`] for a prepared manager peer.
    /// Use this lower-level constructor when configuring
    /// the client directly with [`ClientConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the configuration violates a client
    /// invariant, [`Error::Privacy`] for stale shared DES sender state, an
    /// authoritative persistence error when validating shared DES state needs
    /// to persist a clock rollover, or [`Error::RandomSource`] when AES salt
    /// initialization fails.
    pub fn new(transport: T, config: ClientConfig) -> Result<Self> {
        Self::with_optional_engine_cache(transport, config, None, true)
    }

    /// Create an SNMPv3 client with a shared engine cache.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when the configuration violates a client
    /// invariant, [`Error::Privacy`] for stale shared DES sender state, an
    /// authoritative persistence error when validating shared DES state needs
    /// to persist a clock rollover, or [`Error::RandomSource`] when AES salt
    /// initialization fails.
    pub fn with_engine_cache(
        transport: T,
        config: ClientConfig,
        engine_cache: Arc<EngineCache>,
    ) -> Result<Self> {
        Self::with_optional_engine_cache(transport, config, Some(engine_cache), true)
    }

    #[cfg(feature = "agent")]
    pub(crate) fn for_notification_sink(transport: T, config: ClientConfig) -> Result<Self> {
        // The endpoint owner accounts for receive capacity independently of this client.
        Self::with_optional_engine_cache(transport, config, None, false)
    }

    fn with_optional_engine_cache(
        transport: T,
        mut config: ClientConfig,
        engine_cache: Option<Arc<EngineCache>>,
        register_receive_capacity: bool,
    ) -> Result<Self> {
        config.validate_and_precompute()?;
        let salt_counter = config
            .usm_config()
            .filter(|security| {
                security.security_level().requires_priv()
                    && !security
                        .priv_protocol()
                        .is_some_and(PrivProtocol::is_des_family)
            })
            .map(|_| match &config.local_engine {
                Some(engine) => {
                    engine.ensure_salt_counter(SaltCounter::new)?;
                    Ok(engine.salt_counter().expect("AES salt initialized"))
                }
                None => SaltCounter::new().map(Arc::new),
            })
            .transpose()?;
        let discovery_coordinator = engine_cache.as_ref().map_or_else(
            || Arc::new(DiscoveryCoordinator::new()),
            |cache| Arc::clone(&cache.discovery_coordinator),
        );
        let capacity_registration = if register_receive_capacity {
            config.local_engine.as_ref().map(|engine| {
                engine.register_receive_capacity(transport.receive_limits().advertised())
            })
        } else {
            None
        };
        Ok(Self {
            inner: Arc::new(ClientInner {
                transport,
                config,
                engine: RwLock::new(None),
                salt_counter,
                _capacity_registration: capacity_registration,
                engine_cache,
                discovery_lock: AsyncMutex::new(()),
                discovery_coordinator,
                local_derived_keys: RwLock::new(None),
                #[cfg(test)]
                authenticated_response_validated_hook: RwLock::new(None),
            }),
        })
    }

    /// Returns the peer address.
    ///
    /// Returns the remote address that this client sends requests to.
    /// Named to match [`std::net::TcpStream::peer_addr()`].
    #[must_use]
    pub fn peer_addr(&self) -> SocketAddr {
        self.inner.transport.peer_addr()
    }

    /// Shared local engine configured through [`ClientConfig::local_engine`]
    /// or [`ClientBuilder::local_engine`].
    ///
    /// The returned clone observes current privacy-sender state and persistence
    /// health across every client and managed role using the same engine.
    pub fn local_engine(&self) -> Option<crate::LocalEngine> {
        self.inner.config.local_engine.clone()
    }

    fn receive_candidate<D>(&self, decode: impl FnOnce() -> Result<D>) -> Result<D> {
        match &self.inner.config.local_engine {
            Some(engine) => engine.receive(decode),
            None => decode(),
        }
    }

    fn des_salt_state(&self) -> Option<DesSaltState> {
        self.inner.config.local_engine.as_ref().map_or_else(
            || self.inner.config.des_salt_state.clone(),
            crate::LocalEngine::des_salt_state,
        )
    }

    /// Returns the SNMP version configured for this client.
    ///
    /// The version is selected by the client's authentication configuration and
    /// does not expose community or USM identity data.
    #[must_use]
    pub fn version(&self) -> Version {
        self.inner.config.version()
    }

    /// Return the configured response decode configuration.
    #[must_use]
    pub fn decode_config(&self) -> crate::DecodeConfig {
        self.inner.config.decode_config
    }

    /// Return the default options snapshotted by [`Self::walk`] and
    /// [`Self::walk_with_metadata`].
    #[must_use]
    pub fn walk_options(&self) -> WalkOptions {
        self.inner.config.walk_options
    }

    /// Returns the configured SNMPv3 USM security level.
    ///
    /// Returns `None` for SNMPv1 and SNMPv2c clients. For SNMPv3 clients, the
    /// value describes the configured security level and does not expose the
    /// USM identity or credentials.
    #[must_use]
    pub fn security_level(&self) -> Option<SecurityLevel> {
        self.inner
            .config
            .usm_config()
            .map(UsmConfig::security_level)
    }

    /// Generate next request ID.
    ///
    /// Uses the transport's allocator (backed by a global counter).
    fn next_request_id(&self) -> i32 {
        self.inner.transport.alloc_request_id()
    }

    /// Check if using V3 with authentication/encryption configured.
    fn is_v3(&self) -> bool {
        matches!(self.inner.config.auth, Auth::Usm(_))
    }

    /// Enforce the exact encoded size before transport I/O.
    ///
    /// SNMPv3 request/response exchanges additionally honor the remote
    /// engine's learned receive capacity. Local receive advertisement is not
    /// an outbound constraint.
    pub(super) fn enforce_outbound_size(
        &self,
        encoded_size: usize,
        remote_receive_capacity: Option<crate::MessageSize>,
    ) -> Result<()> {
        let transport_capacity = self.inner.transport.send_capacity();
        let effective_limit = remote_receive_capacity
            .map(crate::MessageSize::as_usize)
            .map_or(transport_capacity, |remote| transport_capacity.min(remote));
        crate::message_size::enforce_outbound_size(encoded_size, effective_limit)
    }

    fn start_exchange_deadline(&self) -> Result<Option<tokio::time::Instant>> {
        self.inner
            .config
            .exchange_timeout
            .map(|timeout| {
                tokio::time::Instant::now()
                    .checked_add(timeout)
                    .ok_or_else(|| {
                        Error::Config("exchange timeout exceeds the representable deadline".into())
                            .boxed()
                    })
            })
            .transpose()
    }

    fn transmission_deadline(
        &self,
        exchange_deadline: Option<tokio::time::Instant>,
    ) -> Result<tokio::time::Instant> {
        let attempt = tokio::time::Instant::now()
            .checked_add(self.inner.config.request_timeout)
            .ok_or_else(|| {
                Error::Config("request timeout exceeds the representable deadline".into()).boxed()
            })?;
        Ok(exchange_deadline.map_or(attempt, |deadline| deadline.min(attempt)))
    }

    async fn wait_for_retry(
        &self,
        delay: Duration,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<bool> {
        tokio::select! {
            biased;
            error = self.inner.transport.closed() => Err(error),
            retry = retry::wait_for_retry(delay, deadline) => Ok(retry),
        }
    }

    fn retry_retention_deadline(
        &self,
        attempt_deadline: tokio::time::Instant,
        retry_delay: Duration,
        exchange_deadline: Option<tokio::time::Instant>,
    ) -> Result<tokio::time::Instant> {
        if let Some(deadline) = exchange_deadline {
            return Ok(deadline);
        }
        attempt_deadline
            .checked_add(retry_delay)
            .and_then(|deadline| deadline.checked_add(self.inner.config.request_timeout))
            .ok_or_else(|| {
                Error::Config("request retry schedule exceeds the representable deadline".into())
                    .boxed()
            })
    }

    fn validate_community_candidate(
        &self,
        packet: crate::ReceivedPacket,
        request_id: i32,
        version: Version,
        community: &crate::Community,
    ) -> rejection::ValidationResult<DecodedResponse> {
        use crate::{CommunityResponsePolicy, RejectionReason, RejectionStage};
        use rejection::ValidationFailure;

        let (response_data, info) = packet.into_parts();
        tracing::trace!(target: "async_snmp::client", { snmp.bytes = response_data.len() }, "received response candidate");
        let decoded = self
            .receive_candidate(|| {
                Message::decode_bounded_matching_version(
                    response_data,
                    self.inner.transport.receive_limits().accepted(),
                    Some(info.peer_addr()),
                    self.inner.config.decode_config,
                    Some(version),
                )
            })
            .map_err(|error| ValidationFailure::decode(RejectionStage::Envelope, error))?;
        let Some(decoded) = decoded else {
            return Err(ValidationFailure::Reject(
                RejectionStage::Envelope,
                RejectionReason::VersionMismatch,
            ));
        };
        let response = decoded.value;
        let reject = |reason| ValidationFailure::Reject(RejectionStage::Correlation, reason);
        if let Message::Community(ref message) = response
            && !community.matches(message.community().as_bytes())
        {
            let accepted = match self.inner.config.community_response_policy {
                CommunityResponsePolicy::Exact => false,
                CommunityResponsePolicy::AllowMismatchFromTarget => {
                    info.peer_matches(self.peer_addr())
                }
                CommunityResponsePolicy::AllowMismatchFromAnySource => true,
            };
            if !accepted {
                return Err(reject(RejectionReason::CommunityMismatch));
            }
        }
        let response_pdu = response
            .into_pdu()
            .filter(|pdu| pdu.pdu_type() == PduType::Response)
            .ok_or_else(|| reject(RejectionReason::UnexpectedPduType))?;
        if response_pdu.request_id != request_id {
            return Err(reject(RejectionReason::UnexpectedRequestId));
        }
        Ok(DecodedResponse {
            metadata: ResponseMetadata::from_received(info, &response_pdu, decoded.anomalies),
            pdu: response_pdu,
        })
    }

    /// Send a request and wait for response (internal helper with pre-encoded data).
    #[instrument(
        level = "debug",
        skip(self, data),
        fields(
            snmp.target = %self.peer_addr(),
            snmp.request_id = request_id,
            snmp.attempt = tracing::field::Empty,
            snmp.elapsed_ms = tracing::field::Empty,
        )
    )]
    async fn send_and_recv(
        &self,
        request_id: i32,
        kind: PduType,
        data: bytes::Bytes,
    ) -> Result<DecodedResponse> {
        use rejection::{CandidateContext, Rejections};

        self.enforce_outbound_size(data.len(), None)?;
        let start = Instant::now();
        let exchange_deadline = self.start_exchange_deadline()?;
        let max_retries = if self.inner.transport.is_reliable() {
            0
        } else {
            self.inner.config.retry.retries()
        };
        let mut retries = 0;
        let mut rejections = Rejections::default();
        let version = self.inner.config.version();
        let community_version = self.inner.config.community_version()?;
        let community = self.inner.config.community()?;

        for attempt in 0..=max_retries {
            let attempt_deadline = self.transmission_deadline(exchange_deadline)?;
            // Only the receive wait may extend into backoff. Admission and
            // writing must finish by this transmission's original deadline.
            let (delay, response_deadline) = if attempt < max_retries {
                let delay = self.inner.config.retry.compute_delay(attempt);
                let deadline =
                    self.retry_retention_deadline(attempt_deadline, delay, exchange_deadline)?;
                (delay, deadline)
            } else {
                (Duration::ZERO, attempt_deadline)
            };
            let registration = crate::transport::RequestRegistration::community(
                request_id,
                attempt_deadline,
                community_version,
                community.clone(),
                self.inner.config.community_response_policy,
            )
            .for_operation(kind)
            .with_decode_config(self.inner.config.decode_config)
            .with_response_deadline(response_deadline);
            if tokio::time::Instant::now() >= attempt_deadline {
                break;
            }
            retries = attempt;
            Span::current().record("snmp.attempt", attempt);
            if attempt > 0 {
                tracing::debug!(target: "async_snmp::client", "retrying request");
            }

            tracing::trace!(target: "async_snmp::client", { snmp.bytes = data.len() }, "sending request");
            let exchange =
                self.inner
                    .transport
                    .request_with(data.clone(), registration, |packet| {
                        let context = CandidateContext::new(packet.info(), Some(request_id));
                        let result = self
                            .validate_community_candidate(packet, request_id, version, &community);
                        rejections.evaluate(context, result)
                    });
            tokio::pin!(exchange);
            let observed = attempts::observe_until(
                self.inner.config.attempt_tracker.as_ref(),
                attempt > 0,
                attempt_deadline,
                &mut exchange,
            )
            .await;

            // A send timeout has already ended the exchange. A pending
            // receive still owns the request ID and can satisfy the request
            // before we drop it and register the same ID for the next send.
            let backoff = async {
                if delay.is_zero() {
                    return self.wait_for_retry(delay, exchange_deadline).await;
                }
                // Anchor backoff to the same deadline as response retention.
                // A delayed poll must not restart the delay after the timeout.
                // An early transport timeout starts its delay immediately.
                let start = attempt_deadline.min(tokio::time::Instant::now());
                let retry_at = start
                    .checked_add(delay)
                    .unwrap_or(response_deadline)
                    .min(response_deadline);
                tracing::debug!(target: "async_snmp::client", { delay_ms = delay.as_millis() as u64 }, "backing off");
                tokio::select! {
                    biased;
                    error = self.inner.transport.closed() => Err(error),
                    () = tokio::time::sleep_until(retry_at) => {
                        Ok(exchange_deadline.is_none_or(|deadline| tokio::time::Instant::now() < deadline))
                    }
                }
            };
            tokio::pin!(backoff);
            let result = match observed {
                Some(result) => result,
                None if attempt == max_retries => break,
                None => {
                    tokio::select! {
                        biased;
                        result = &mut exchange => result,
                        retry = &mut backoff => {
                            if !retry? {
                                break;
                            }
                            continue;
                        }
                    }
                }
            };
            match result {
                Err(e) if matches!(*e, Error::Timeout(_)) => {
                    if attempt == max_retries || !backoff.await? {
                        break;
                    }
                }
                result => {
                    Span::current().record("snmp.elapsed_ms", start.elapsed().as_millis() as u64);
                    return result;
                }
            }
        }

        // All retries exhausted. Every failing attempt was a timeout (other
        // errors return early), so build the final error here with the true
        // total elapsed time and retry count rather than propagating the
        // per-attempt transport timeout, whose elapsed/retries are not
        // meaningful at this layer.
        let elapsed = start.elapsed();
        Span::current().record("snmp.elapsed_ms", elapsed.as_millis() as u64);
        tracing::debug!(target: "async_snmp::client", { request_id, target = %self.peer_addr(), ?elapsed, retries }, "request timed out");
        Err(rejections.timeout(self.peer_addr(), elapsed, retries))
    }

    /// Send a command or community Inform and wait for a response.
    async fn send_request(&self, pdu: Pdu) -> Result<DecodedResponse> {
        // Dispatch to V3 handler if configured
        if self.is_v3() {
            return self.send_v3_and_recv(pdu, v3::RequestScope::Command).await;
        }

        let (request, response) = self.exchange_community(pdu).await?;
        response.finish(self.peer_addr(), &request)
    }

    /// Retain the request for error attribution until the caller interprets the status.
    async fn exchange_community(&self, pdu: Pdu) -> Result<(Pdu, DecodedResponse)> {
        tracing::debug!(target: "async_snmp::client", { snmp.pdu_type = ?pdu.pdu_type(), snmp.varbind_count = pdu.varbinds.len() }, "sending {} request", pdu.pdu_type());

        let request_id = pdu.request_id;
        let message = CommunityMessage::new(
            self.inner.config.community_version()?,
            self.inner.config.community()?,
            pdu,
        )?;
        let data = message.encode()?;
        let request = message.into_pdu().expect("standard request PDU");
        let response = self
            .send_and_recv(request_id, request.pdu_type(), data)
            .await?;
        Ok((request, response))
    }

    fn apply_response_shape_policy(
        &self,
        response: FixedCardinalityResponse,
    ) -> Result<FixedCardinalityResponse> {
        if self.inner.config.response_shape_policy == ResponseShapePolicy::Strict
            && !response.anomalies.is_empty()
        {
            return Err(Error::ResponseShape {
                target: self.peer_addr(),
                response: Box::new(response),
            }
            .boxed());
        }
        Ok(response)
    }

    /// GET a single OID.
    ///
    /// Compatible mode preserves every returned binding and describes empty,
    /// excess, renamed responses, invalid instance values or unexpected
    /// exceptions in `anomalies`.
    #[instrument(skip(self), fields(snmp.target = %self.peer_addr(), snmp.oid = %oid))]
    pub async fn get(&self, oid: &Oid) -> Result<FixedCardinalityResponse> {
        let request_id = self.next_request_id();
        let pdu = RequestPdu::get(
            self.inner.config.version(),
            request_id,
            std::slice::from_ref(oid),
        )?
        .into_raw();
        let response = self.send_request(pdu).await?;
        let mut classified = classify(
            self.version(),
            RequestShape::Get(std::slice::from_ref(oid)),
            response.pdu.varbinds,
            0,
            0,
        );
        classified.metadata = response.metadata;
        self.apply_response_shape_policy(classified)
    }

    /// GET multiple OIDs.
    ///
    /// If the OID list exceeds `max_oids_per_request`, the request is
    /// automatically split into multiple batches. Response bindings are retained
    /// in received batch order. Consult `anomalies` before assuming positional
    /// correspondence with the input OIDs.
    ///
    /// Under [`ResponseShapePolicy::Strict`], [`Error::ResponseShape`] retains
    /// bindings from both completed batches and the failing batch. Anomaly
    /// indices refer to the entire operation. Other errors omit earlier bindings.
    /// Call [`Error::response_metadata()`] on the original error to inspect
    /// accepted messages, including those from earlier batches.
    ///
    /// Use [`get_many_chunks()`](Self::get_many_chunks) to retain completed
    /// batches separately and identify the failed request range.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use async_snmp::{Auth, Client, oid};
    /// # async fn example() -> async_snmp::Result<()> {
    /// # let client = Client::builder("127.0.0.1:161", Auth::v2c("public")).connect().await?;
    /// let results = client.get_many(&[
    ///     oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),  // sysDescr
    ///     oid!(1, 3, 6, 1, 2, 1, 1, 3, 0),  // sysUpTime
    ///     oid!(1, 3, 6, 1, 2, 1, 1, 5, 0),  // sysName
    /// ]).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(self, oids), fields(snmp.target = %self.peer_addr(), snmp.oid_count = oids.len()))]
    pub async fn get_many(&self, oids: &[Oid]) -> Result<FixedCardinalityResponse>
    where
        T: 'static,
    {
        self.get_many_chunks(oids)?.collect_response().await
    }

    /// Lazily GET multiple OIDs as sequential wire-level response chunks.
    ///
    /// All OIDs are validated when this method is called. No request is sent
    /// until the returned stream is polled, and after each item the next request
    /// waits for another poll. An agent `tooBig` response or a local
    /// [`Error::OutboundMessageTooLarge`] bisects a multi-OID request range and
    /// exposes successful child leaves independently. Either error on a
    /// single-OID range is terminal and is returned in
    /// [`FixedCardinalityChunkError::source`].
    ///
    /// The stream emits one [`FixedCardinalityChunkError`] for a terminal
    /// failure, then remains fused. Dropping the stream cancels any in-flight
    /// exchange. With [`TcpTransport`](crate::TcpTransport), the session removes
    /// the response registration and preserves framing for later exchanges.
    /// The writer finishes any partial write under the existing deadline and
    /// closes the session if the write fails or times out.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidOid`] before any I/O if any input OID cannot be
    /// represented on the wire.
    pub fn get_many_chunks(&self, oids: &[Oid]) -> Result<FixedCardinalityChunkStream<T>>
    where
        T: 'static,
    {
        FixedCardinalityChunkStream::new(self, oids, FixedCardinalityOperation::Get)
    }

    /// GETNEXT for a single OID.
    #[instrument(skip(self), fields(snmp.target = %self.peer_addr(), snmp.oid = %oid))]
    pub async fn get_next(&self, oid: &Oid) -> Result<FixedCardinalityResponse> {
        let response = self.send_request(self.get_next_request(oid)?).await?;
        self.apply_response_shape_policy(self.classify_get_next(oid, response))
    }

    fn get_next_request(&self, oid: &Oid) -> Result<Pdu> {
        Ok(RequestPdu::get_next(
            self.version(),
            self.next_request_id(),
            std::slice::from_ref(oid),
        )?
        .into_raw())
    }

    fn classify_get_next(&self, oid: &Oid, response: DecodedResponse) -> FixedCardinalityResponse {
        let mut classified = classify(
            self.version(),
            RequestShape::GetNext(std::slice::from_ref(oid)),
            response.pdu.varbinds,
            0,
            0,
        );
        classified.metadata = response.metadata;
        classified
    }

    /// GETNEXT for multiple OIDs.
    ///
    /// If the OID list exceeds `max_oids_per_request`, the request is
    /// automatically split into multiple batches. Response bindings are retained
    /// in received batch order. Consult `anomalies` before assuming positional
    /// correspondence with the input OIDs.
    ///
    /// Under [`ResponseShapePolicy::Strict`], [`Error::ResponseShape`] retains
    /// bindings from both completed batches and the failing batch. Anomaly
    /// indices refer to the entire operation. Other errors omit earlier bindings.
    /// Call [`Error::response_metadata()`] on the original error to inspect
    /// accepted messages, including those from earlier batches.
    ///
    /// Use [`get_next_many_chunks()`](Self::get_next_many_chunks) to retain
    /// completed batches separately and identify the failed request range.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use async_snmp::{Auth, Client, oid};
    /// # async fn example() -> async_snmp::Result<()> {
    /// # let client = Client::builder("127.0.0.1:161", Auth::v2c("public")).connect().await?;
    /// let results = client.get_next_many(&[
    ///     oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 2),  // ifDescr
    ///     oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 3),  // ifType
    /// ]).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(self, oids), fields(snmp.target = %self.peer_addr(), snmp.oid_count = oids.len()))]
    pub async fn get_next_many(&self, oids: &[Oid]) -> Result<FixedCardinalityResponse>
    where
        T: 'static,
    {
        self.get_next_many_chunks(oids)?.collect_response().await
    }

    /// Lazily GETNEXT multiple OIDs as sequential wire-level response chunks.
    ///
    /// This has the same validation, backpressure, bisection, terminal-error,
    /// and TCP cancellation behavior as [`get_many_chunks()`](Self::get_many_chunks).
    pub fn get_next_many_chunks(&self, oids: &[Oid]) -> Result<FixedCardinalityChunkStream<T>>
    where
        T: 'static,
    {
        FixedCardinalityChunkStream::new(self, oids, FixedCardinalityOperation::GetNext)
    }

    /// SET a single OID.
    ///
    /// A timeout can leave the write outcome unknown. Datagram retries can
    /// repeat an applied write. See [`Self::set_many`] for retry guidance.
    #[instrument(skip(self, value), fields(snmp.target = %self.peer_addr(), snmp.oid = %oid))]
    pub async fn set(&self, oid: &Oid, value: Value) -> Result<FixedCardinalityResponse> {
        let request_id = self.next_request_id();
        let requested = [(oid.clone(), value)];
        let pdu = RequestPdu::set(
            self.inner.config.version(),
            request_id,
            vec![VarBind::new(requested[0].0.clone(), requested[0].1.clone())],
        )?
        .into_raw();
        let response = self.send_request(pdu).await?;
        let mut classified = classify(
            self.version(),
            RequestShape::Set(&requested),
            response.pdu.varbinds,
            0,
            0,
        );
        classified.metadata = response.metadata;
        self.apply_response_shape_policy(classified)
    }

    /// SET multiple OIDs together in one PDU per transmission.
    ///
    /// An empty list succeeds without sending a request. If the list exceeds
    /// `max_oids_per_request`, this returns [`Error::Config`]. Splitting the
    /// list into separate calls creates independent transactions.
    ///
    /// # Retries and write outcomes
    ///
    /// A lost reply can cause the entire SET to run again. Datagram clients
    /// retry timeouts up to three times by default. Configure [`Retry::none()`]
    /// to disable timeout retries when repeated writes are unsafe. A timeout
    /// or cancellation after sending leaves the outcome unknown.
    /// If a smaller SNMPv3 message limit prevents a timeout retry, the
    /// client returns the timeout. A SET that exceeds the limit on its
    /// first transmission returns [`Error::OutboundMessageTooLarge`].
    ///
    /// Under [RFC 3416 §4.2.5](https://www.rfc-editor.org/rfc/rfc3416#section-4.2.5),
    /// the agent validates the whole list before assigning values. If it cannot
    /// undo all assignments after a failure, it reports `undoFailed`. Check
    /// device state before repeating a write after an uncertain or partial result.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use async_snmp::{Auth, Client, oid, Value};
    /// # async fn example() -> async_snmp::Result<()> {
    /// # let client = Client::builder("127.0.0.1:161", Auth::v2c("private")).connect().await?;
    /// let results = client.set_many(&[
    ///     (oid!(1, 3, 6, 1, 2, 1, 1, 5, 0), Value::from("new-hostname")),
    ///     (oid!(1, 3, 6, 1, 2, 1, 1, 6, 0), Value::from("new-location")),
    /// ]).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(self, varbinds), fields(snmp.target = %self.peer_addr(), snmp.oid_count = varbinds.len()))]
    pub async fn set_many(&self, varbinds: &[(Oid, Value)]) -> Result<FixedCardinalityResponse> {
        if varbinds.is_empty() {
            return Ok(FixedCardinalityResponse::empty(
                FixedCardinalityOperation::Set,
            ));
        }

        let max_per_request = self.inner.config.max_oids_per_request;

        if varbinds.len() > max_per_request {
            return Err(Error::Config(
                format!(
                    "set_many received {} bindings, exceeding max_oids_per_request ({})",
                    varbinds.len(),
                    max_per_request,
                )
                .into(),
            )
            .boxed());
        }

        let request_id = self.next_request_id();
        let vbs: Vec<VarBind> = varbinds
            .iter()
            .map(|(oid, value)| VarBind::new(oid.clone(), value.clone()))
            .collect();
        let pdu = RequestPdu::set(self.inner.config.version(), request_id, vbs)?.into_raw();
        let response = self.send_request(pdu).await?;
        let mut classified = classify(
            self.version(),
            RequestShape::Set(varbinds),
            response.pdu.varbinds,
            0,
            0,
        );
        classified.metadata = response.metadata;
        self.apply_response_shape_policy(classified)
    }

    /// Send a trap (fire-and-forget).
    ///
    /// For V1 clients: constructs a `TrapV1` PDU. The `trap_oid` is reverse-mapped
    /// to v1 `generic_trap/specific_trap/enterprise` fields per RFC 3584 Section 3.2.
    /// The transport selects the local IPv4 address for `agent_addr`. A
    /// concrete IPv4 UDP bind must supply a local unicast address. Multicast
    /// and limited broadcast addresses are rejected. The caller is responsible
    /// for avoiding directed broadcast addresses.
    /// Library-bound wildcard UDP sockets look up the route and use `0.0.0.0`
    /// when the ordinary local address is unknown. See
    /// [`UdpEndpointBuilder::from_socket`](crate::UdpEndpointBuilder::from_socket)
    /// for source selection on adopted sockets. A supplied `snmpTrapAddress.0`
    /// is copied as a varbind. Caller-owned I/O selects its own source
    /// through [`MessageIo::notification_source_ipv4`](crate::MessageIo::notification_source_ipv4).
    /// Use [`send_v1_trap`](Self::send_v1_trap) for explicit control over v1 fields.
    ///
    /// For V2c/V3 clients: constructs a `TrapV2` PDU with the mandatory sysUpTime.0
    /// and snmpTrapOID.0 prefix.
    ///
    /// For V3: uses the persisted local authoritative engine state configured
    /// through [`ClientBuilder::local_engine`].
    ///
    /// # Arguments
    ///
    /// * `trap_oid` - The trap OID (snmpTrapOID.0 value)
    /// * `uptime` - sysUpTime.0 value in hundredths of seconds
    /// * `varbinds` - Additional variable bindings (appended after the prefix)
    #[instrument(skip(self, varbinds), err, fields(snmp.target = %self.peer_addr(), snmp.trap_oid = %trap_oid))]
    pub async fn send_trap(
        &self,
        trap_oid: &Oid,
        uptime: u32,
        varbinds: Vec<VarBind>,
    ) -> Result<()> {
        if self.inner.config.version() == Version::V1 {
            let address = self.inner.transport.trap_v1_address()?;
            let trap =
                TrapV1Notification::from_notification_fields(trap_oid, uptime, varbinds, address)?;
            return self.send_v1_trap(trap).await;
        }

        let request_id = self.next_request_id();
        let pdu = NotificationPdu::trap_v2(
            self.inner.config.version(),
            request_id,
            uptime,
            trap_oid,
            varbinds,
        )?;

        if self.is_v3() {
            self.ensure_local_keys_derived()?;
            let msg_id = self.next_request_id();
            let data = self.build_v3_trap_message(pdu.as_raw(), msg_id)?;
            self.enforce_outbound_size(data.len(), None)?;
            tracing::debug!(target: "async_snmp::client", { snmp.pdu_type = "TrapV2", snmp.varbind_count = pdu.as_raw().varbinds().len(), snmp.bytes = data.len() }, "sending V3 trap");
            self.inner
                .transport
                .send_with_timeout(data.into(), self.inner.config.send_timeout)
                .await?;
        } else {
            let message = CommunityMessage::new(
                self.inner.config.community_version()?,
                self.inner.config.community()?,
                pdu,
            )?;
            let data = message.encode()?;
            self.enforce_outbound_size(data.len(), None)?;
            tracing::debug!(target: "async_snmp::client", { snmp.pdu_type = "TrapV2", snmp.bytes = data.len() }, "sending v2c trap");
            self.inner
                .transport
                .send_with_timeout(data, self.inner.config.send_timeout)
                .await?;
        }

        Ok(())
    }

    /// Send an `SNMPv1` trap with explicit v1 PDU fields.
    ///
    /// This is a lower-level method that accepts a validated [`TrapV1Notification`],
    /// giving full control over enterprise OID, `agent_addr`, `generic_trap`,
    /// `specific_trap`, and `time_stamp` fields.
    ///
    /// The client must be configured for V1 (`Auth::v1()`). Returns an error
    /// if the client version is not V1.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use async_snmp::{Auth, Client, TrapV1Notification, GenericTrap, oid};
    /// # async fn example() -> async_snmp::Result<()> {
    /// let client = Client::builder("192.168.1.100:162", Auth::v1("public"))
    ///     .connect().await?;
    ///
    /// let trap = TrapV1Notification::new(
    ///     oid!(1, 3, 6, 1, 4, 1, 9999),  // enterprise
    ///     [192, 168, 1, 1],               // agent address
    ///     GenericTrap::ColdStart,
    ///     0,
    ///     12345,                          // uptime in centiseconds
    ///     vec![],
    /// )?;
    /// client.send_v1_trap(trap).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(self, trap), err, fields(snmp.target = %self.peer_addr(), snmp.generic_trap = %trap.as_raw().generic_trap()))]
    pub async fn send_v1_trap(&self, trap: TrapV1Notification) -> Result<()> {
        if self.inner.config.version() != Version::V1 {
            return Err(Error::Config("send_v1_trap requires a V1 client".into()).boxed());
        }

        let message = CommunityMessage::v1_trap(self.inner.config.community()?, trap.into_raw())?;
        let data = message.encode()?;
        self.enforce_outbound_size(data.len(), None)?;
        tracing::debug!(target: "async_snmp::client", { snmp.pdu_type = "TrapV1", snmp.bytes = data.len() }, "sending v1 trap");
        self.inner
            .transport
            .send_with_timeout(data, self.inner.config.send_timeout)
            .await?;

        Ok(())
    }

    /// Send a v2c/v3 inform and wait for acknowledgement.
    ///
    /// Constructs an `InformRequest` PDU with the mandatory sysUpTime.0 and
    /// snmpTrapOID.0 prefix, sends it to the target, and waits for a Response
    /// PDU that echoes the request variable bindings. Uses the same retry and
    /// timeout logic as other request types. Only the target endpoint can
    /// acknowledge the Inform. UDP replies from a different IP or port are
    /// ignored even when polling accepts off-target replies.
    ///
    /// Returns metadata for discovery, correction Reports, and the
    /// acknowledgement in exchange order. A noError acknowledgement with a
    /// different binding count, name or value returns [`Error::InformEchoMismatch`]
    /// under either response-shape policy.
    ///
    /// SNMPv3 uses the configured local engine ID and
    /// [`ClientConfig::notification_context_name`] as the notification scope.
    /// Use [`Self::send_inform_with_scope`]
    /// to supply an independent scope. Without a local engine or explicit scope,
    /// the operation returns a configuration error before receiver discovery.
    /// The receiver remains authoritative for USM. SNMPv1 does not support Informs.
    ///
    /// # Arguments
    ///
    /// * `trap_oid` - The trap OID (snmpTrapOID.0 value)
    /// * `uptime` - sysUpTime.0 value in hundredths of seconds
    /// * `varbinds` - Additional variable bindings (appended after the prefix)
    pub async fn send_inform(
        &self,
        trap_oid: &Oid,
        uptime: u32,
        varbinds: Vec<VarBind>,
    ) -> Result<ResponseMetadata> {
        self.send_inform_using_scope(None, trap_oid, uptime, varbinds)
            .await
    }

    /// Send an Inform using the supplied notification scope and await its acknowledgement.
    ///
    /// A scoped engine ID suffices for SNMPv3 identity selection. Sender-side
    /// privacy state is still required for protocols that need it.
    /// This method requires an SNMPv3 client. SNMPv2c callers can use
    /// [`Self::send_inform`].
    pub async fn send_inform_with_scope(
        &self,
        scope: &crate::ScopedContext,
        trap_oid: &Oid,
        uptime: u32,
        varbinds: Vec<VarBind>,
    ) -> Result<ResponseMetadata> {
        self.send_inform_using_scope(Some(scope), trap_oid, uptime, varbinds)
            .await
    }

    #[instrument(name = "send_inform", level = "debug", skip(self, scope, varbinds), fields(snmp.target = %self.peer_addr(), snmp.trap_oid = %trap_oid))]
    async fn send_inform_using_scope(
        &self,
        scope: Option<&crate::ScopedContext>,
        trap_oid: &Oid,
        uptime: u32,
        varbinds: Vec<VarBind>,
    ) -> Result<ResponseMetadata> {
        async {
            let version = self.inner.config.version();
            if version == Version::V1 {
                return Err(Error::Config("v1 inform sending not supported".into()).boxed());
            }
            if version == Version::V2c && scope.is_some() {
                return Err(Error::Config("explicit Inform scope requires SNMPv3".into()).boxed());
            }

            let request_id = self.next_request_id();
            let pdu = NotificationPdu::inform(version, request_id, uptime, trap_oid, varbinds)?;
            let response = if version == Version::V3 {
                let local_scope;
                let originator = match scope {
                    Some(scope) => scope,
                    None => {
                        let config = &self.inner.config;
                        let engine = config.local_engine.as_ref().ok_or_else(|| {
                            Error::Config(
                                "SNMPv3 Inform requires a notification scope or a local engine".into(),
                            ).boxed()
                        })?;
                        local_scope = crate::ScopedContext::local(
                            engine,
                            config.notification_context_name.clone(),
                        );
                        &local_scope
                    }
                };
                self.send_v3_and_recv(pdu.into_raw(), v3::RequestScope::Inform(originator))
                    .await?
            } else {
                self.send_request(pdu.into_raw()).await?
            };
            Ok(response.metadata)
        }
        .await
        .inspect_err(|error| {
            tracing::debug!(target: "async_snmp::client", reason = %crate::error::SafeError(error), "Inform send failed");
        })
    }

    /// GETBULK request (SNMPv2c/v3 only).
    ///
    /// Efficiently retrieves multiple variable bindings in a single request.
    /// GETBULK splits the requested OIDs into two groups:
    ///
    /// - **Non-repeaters** (first N OIDs): Each gets a single GETNEXT, returning
    ///   the first lexicographic successor of the requested OID. To retrieve a
    ///   scalar instance such as `sysUpTime.0`, request its object OID without
    ///   the `.0` instance suffix.
    /// - **Repeaters** (remaining OIDs): Each gets up to `max_repetitions` GETNEXTs,
    ///   returning multiple values per OID. Use for walking table columns.
    ///
    /// Zero repetitions request successors for the non-repeaters only.
    ///
    /// Returns all decoded bindings in received order and response metadata in
    /// a [`BulkResponse`]. Walk-specific response checks apply to [`Self::walk`].
    ///
    /// # Arguments
    ///
    /// * `oids` - OIDs to retrieve
    /// * `non_repeaters` - How many OIDs (from the start) are non-repeating
    /// * `max_repetitions` - Maximum rows to return for each repeating OID
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidMessage`] when either GETBULK parameter exceeds
    /// `i32::MAX`.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use async_snmp::{Auth, Client, oid};
    /// # async fn example() -> async_snmp::Result<()> {
    /// # let client = Client::builder("127.0.0.1:161", Auth::v2c("public")).connect().await?;
    /// // Get sysUpTime.0 (non-repeater) plus 10 interface descriptions (repeater).
    /// // Both inputs are object OIDs; GETBULK returns their instance successors.
    /// let response = client.get_bulk(
    ///     &[oid!(1, 3, 6, 1, 2, 1, 1, 3), oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 2)],
    ///     1,  // first OID is non-repeating
    ///     10, // get up to 10 values for the second OID
    /// ).await?;
    /// let results = response.varbinds;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(self, oids), fields(
        snmp.target = %self.peer_addr(),
        snmp.oid_count = oids.len(),
        snmp.non_repeaters = non_repeaters,
        snmp.max_repetitions = max_repetitions
    ))]
    pub async fn get_bulk(
        &self,
        oids: &[Oid],
        non_repeaters: u32,
        max_repetitions: u32,
    ) -> Result<BulkResponse> {
        Pdu::checked_get_bulk_fields(non_repeaters, max_repetitions)?;
        let request_id = self.next_request_id();
        let pdu = GetBulkPdu::new(
            self.inner.config.version(),
            request_id,
            non_repeaters,
            max_repetitions,
            oids.iter().map(|oid| VarBind::null(oid.clone())).collect(),
        )?
        .into_raw();
        let response = self.send_request(pdu).await?;
        Ok(BulkResponse {
            varbinds: response.pdu.varbinds,
            metadata: response.metadata,
        })
    }

    /// Walk an OID subtree.
    ///
    /// Auto-selects GETNEXT for V1 and GETBULK for V2c/V3 by default.
    /// [`WalkOptions::method`] can select either operation explicitly.
    ///
    /// Returns an async stream that yields each variable binding in the subtree.
    /// Terminal errors can retain metadata for the failing exchange. Use
    /// [`Self::walk_with_metadata`] for the complete response history.
    /// The walk completes on an OID lexicographically beyond the subtree,
    /// `noSuchName` in SNMPv1, or a valid `EndOfMibView` in SNMPv2c/v3.
    /// SNMPv1 requires `noSuchName` to carry index 1 and echo the single
    /// cursor and NULL binding. An invalid index, changed echo or exception
    /// binding fails the walk under either response-shape policy.
    /// Both policies reject SNMPv1 Counter64 and SNMPv2c/v3 NULL results
    /// before yielding the batch or interpreting a subtree exit.
    /// An ordinary OID before the subtree root is an error under either ordering
    /// policy. A GETBULK response that leaves and then re-enters the subtree
    /// fails with [`WalkAbortReason::NonIncreasing`](crate::WalkAbortReason::NonIncreasing)
    /// before yielding any of its bindings. Strict GETBULK walks check successor
    /// order throughout each response, including bindings beyond the subtree boundary, before
    /// yielding any bindings from it. All consumption methods observe this same
    /// GETNEXT/GETBULK sequence. A scalar instance OID is not retrieved as a
    /// fallback; use [`get()`](Self::get) to retrieve a scalar value.
    /// A GETBULK response with zero bindings ends the stream with
    /// [`WalkAbortReason::NoProgress`](crate::WalkAbortReason::NoProgress).
    /// An empty GETNEXT response is a shape error, including during look-ahead.
    /// A GETBULK batch that exceeds the transmitted maximum, contains
    /// `noSuchObject` or `noSuchInstance`, or uses an invalid `EndOfMibView`
    /// sequence returns [`Error::BulkResponseShape`] before yielding any
    /// bindings from that batch.
    ///
    /// Uses the client's snapshotted [`WalkOptions`]. At a configured result limit,
    /// the stream inspects one look-ahead candidate and may make one extra
    /// request. Definite truncation is emitted as
    /// [`WalkAbortReason::ResultLimitExceeded`](crate::WalkAbortReason::ResultLimitExceeded).
    /// A walk is not an atomic MIB snapshot; values can change between the main
    /// sequence and the look-ahead.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use async_snmp::{Auth, Client, oid};
    /// # async fn example() -> async_snmp::Result<()> {
    /// # let client = Client::builder("127.0.0.1:161", Auth::v2c("public")).connect().await?;
    /// // Auto-selects GETBULK for V2c/V3, GETNEXT for V1
    /// let results = client.walk(oid!(1, 3, 6, 1, 2, 1, 1))?.collect().await?;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(self), fields(snmp.target = %self.peer_addr(), snmp.oid = %oid))]
    pub fn walk(&self, oid: Oid) -> Result<WalkStream<T>>
    where
        T: 'static,
    {
        self.walk_with(oid, self.inner.config.walk_options)
    }

    /// Walk using an operation-specific options snapshot.
    ///
    /// This override does not mutate the client default or teach the client a
    /// persistent device capability. Construction rejects GETBULK on SNMPv1
    /// and GETBULK repetitions outside `1..=i32::MAX`.
    #[instrument(skip(self), fields(snmp.target = %self.peer_addr(), snmp.oid = %oid, snmp.walk_method = ?options.method))]
    pub fn walk_with(&self, oid: Oid, options: WalkOptions) -> Result<WalkStream<T>>
    where
        T: 'static,
    {
        WalkStream::new(self.clone(), oid, self.inner.config.version(), options)
    }

    /// Walk using the client's default options while retaining response metadata.
    #[instrument(skip(self), fields(snmp.target = %self.peer_addr(), snmp.oid = %oid))]
    pub fn walk_with_metadata(&self, oid: Oid) -> Result<WalkMetadataStream<T>>
    where
        T: 'static,
    {
        self.walk_with_metadata_and(oid, self.inner.config.walk_options)
    }

    /// Walk with metadata using an operation-specific options snapshot.
    #[instrument(skip(self), fields(snmp.target = %self.peer_addr(), snmp.oid = %oid, snmp.walk_method = ?options.method))]
    pub fn walk_with_metadata_and(
        &self,
        oid: Oid,
        options: WalkOptions,
    ) -> Result<WalkMetadataStream<T>>
    where
        T: 'static,
    {
        self.walk_with(oid, options).map(WalkMetadataStream::new)
    }

    /// Explicit GETNEXT convenience returning the common plain stream type.
    pub fn walk_getnext(&self, oid: Oid) -> Result<WalkStream<T>>
    where
        T: 'static,
    {
        let mut options = self.inner.config.walk_options;
        options.method = WalkMethod::GetNext;
        self.walk_with(oid, options)
    }

    /// Explicit GETNEXT convenience returning the common metadata stream type.
    pub fn walk_getnext_with_metadata(&self, oid: Oid) -> Result<WalkMetadataStream<T>>
    where
        T: 'static,
    {
        let mut options = self.inner.config.walk_options;
        options.method = WalkMethod::GetNext;
        self.walk_with_metadata_and(oid, options)
    }

    /// Explicit GETBULK convenience returning the common plain stream type.
    /// Requires `1..=i32::MAX` repetitions.
    pub fn bulk_walk(&self, oid: Oid, max_repetitions: u32) -> Result<WalkStream<T>>
    where
        T: 'static,
    {
        let mut options = self.inner.config.walk_options;
        options.method = WalkMethod::GetBulk;
        options.max_repetitions = max_repetitions;
        self.walk_with(oid, options)
    }

    /// Explicit GETBULK convenience returning the common metadata stream type.
    /// Requires `1..=i32::MAX` repetitions.
    pub fn bulk_walk_with_metadata(
        &self,
        oid: Oid,
        max_repetitions: u32,
    ) -> Result<WalkMetadataStream<T>>
    where
        T: 'static,
    {
        let mut options = self.inner.config.walk_options;
        options.method = WalkMethod::GetBulk;
        options.max_repetitions = max_repetitions;
        self.walk_with_metadata_and(oid, options)
    }

    /// Explicit GETBULK convenience using the client's default repetitions.
    pub fn bulk_walk_default(&self, oid: Oid) -> Result<WalkStream<T>>
    where
        T: 'static,
    {
        let mut options = self.inner.config.walk_options;
        options.method = WalkMethod::GetBulk;
        self.walk_with(oid, options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::CommunityMessage;
    use crate::oid;
    use crate::oid::Oid;
    use crate::pdu::{Pdu, PduType};
    use crate::varbind::VarBind;
    use bytes::Bytes;
    use std::assert_matches;
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    #[test]
    fn error_location_uses_the_signed_index_and_the_request_bindings() {
        let target = "127.0.0.1:161".parse().unwrap();
        let request = Pdu::get_request(1, &[oid!(1, 3, 6, 1, 1), oid!(1, 3, 6, 1, 2)]);
        let echo = [
            request.varbinds[1].clone(),
            request.varbinds[0].clone(),
            VarBind::null(oid!(1, 3, 6, 1, 3)),
        ];
        let binding = |index, offset: usize| SnmpErrorLocation::Binding {
            index: ErrorIndex::new(index, request.varbinds.len()).unwrap(),
            oid: Box::new(request.varbinds[offset].oid.clone()),
        };
        let invalid = |raw| SnmpErrorLocation::Invalid {
            raw,
            request_len: request.varbinds.len(),
        };
        for (raw, response_bindings, expected) in [
            (0, &echo[..], SnmpErrorLocation::Unindexed),
            (-1, &echo[..], invalid(-1)),
            (i32::MIN, &echo[..], invalid(i32::MIN)),
            (1, &echo[..2], binding(1, 0)),
            (2, &[], binding(2, 1)),
            (3, &echo[..], invalid(3)),
        ] {
            let pdu = Pdu::response(1, 99, raw, response_bindings.to_vec());
            let info = crate::ReceivedMessageInfo::udp(
                crate::EndpointId::new(),
                "127.0.0.1:0".parse().unwrap(),
                target,
                None,
                tokio::time::Instant::now(),
                42,
            );
            let response = DecodedResponse {
                metadata: ResponseMetadata::from_received(info, &pdu, vec![]),
                pdu,
            };
            let error = response.finish(target, &request).unwrap_err();
            let Error::Snmp {
                status,
                location,
                metadata,
                ..
            } = *error
            else {
                panic!("expected SNMP error for index {raw}, got {error:?}");
            };
            assert_eq!(status, ErrorStatus::Unknown(99));
            assert_eq!(metadata.received_messages[0].error_status, Some(status));
            assert_eq!(metadata.received_messages[0].error_index, Some(raw));
            assert_eq!(location.raw_index(), raw);
            assert_eq!(location, expected);
        }
    }

    // -------------------------------------------------------------------------
    // Mock transport that returns a response with a configurable number of
    // varbinds, regardless of how many were requested.
    // -------------------------------------------------------------------------

    #[derive(Clone)]
    struct TruncatingTransport {
        /// Number of varbinds to include in each response.
        response_varbind_count: usize,
        /// Captured (`request_id`) values from sent requests, stored for building
        /// responses.
        pending: Arc<Mutex<VecDeque<i32>>>,
    }

    impl TruncatingTransport {
        fn new(response_varbind_count: usize) -> Self {
            Self {
                response_varbind_count,
                pending: Arc::new(Mutex::new(VecDeque::new())),
            }
        }
    }

    impl TruncatingTransport {
        fn recv(
            &self,
            _registration: crate::transport::RequestRegistration,
        ) -> impl std::future::Future<Output = Result<(Bytes, SocketAddr)>> + Send {
            let request_id = {
                let mut q = self.pending.lock().unwrap();
                q.pop_front().unwrap_or(1)
            };
            let n = self.response_varbind_count;
            let peer: SocketAddr = "127.0.0.1:161".parse().unwrap();

            async move {
                // Build a response PDU with n varbinds (NULL values).
                let varbinds: Vec<VarBind> = (0..n)
                    .map(|i| {
                        VarBind::new(
                            Oid::from_slice(&[1, 3, 6, 1, i as u32]),
                            crate::value::Value::Null,
                        )
                    })
                    .collect();

                let pdu = Pdu::response(request_id, 0, 0, varbinds);

                let msg = CommunityMessage::v2c(Bytes::from_static(b"public"), pdu).unwrap();
                let encoded = msg.encode().unwrap();
                Ok((encoded, peer))
            }
        }
    }

    impl RequestTransport for TruncatingTransport {
        fn send(&self, data: bytes::Bytes) -> impl std::future::Future<Output = Result<()>> + Send {
            // Decode the sent request to extract the request_id.
            let request_id = crate::transport::extract_request_id(&data).unwrap_or(1);
            {
                let mut q = self.pending.lock().unwrap();
                q.push_back(request_id);
            }
            async { Ok(()) }
        }

        fn request_with<T, F>(
            &self,
            data: bytes::Bytes,
            registration: crate::transport::RequestRegistration,
            validate: F,
        ) -> impl std::future::Future<Output = Result<T>> + Send
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<crate::transport::Candidate<T>> + Send,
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
            "127.0.0.1:161".parse().unwrap()
        }

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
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

    #[derive(Clone)]
    struct ImmediateFailureTransport {
        calls: Arc<AtomicUsize>,
        failure: fn(SocketAddr) -> Error,
    }

    impl ImmediateFailureTransport {
        fn timeout(calls: Arc<AtomicUsize>) -> Self {
            Self {
                calls,
                failure: |target| Error::Timeout(crate::Timeout::new(target, Duration::ZERO, 0)),
            }
        }
    }

    impl RequestTransport for ImmediateFailureTransport {
        async fn send(&self, _data: bytes::Bytes) -> Result<()> {
            Ok(())
        }

        async fn request_with<T, F>(
            &self,
            _data: bytes::Bytes,
            _registration: crate::transport::RequestRegistration,
            _validate: F,
        ) -> Result<T>
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<crate::transport::Candidate<T>> + Send,
        {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err((self.failure)(self.peer_addr()).boxed())
        }

        fn peer_addr(&self) -> SocketAddr {
            "127.0.0.1:161".parse().unwrap()
        }

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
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
    async fn community_inform_rejects_explicit_scope_and_traces_both_send_paths() {
        const PRIVATE_CAUSE: &str = "inform-transport-secret";
        let (log, _guard) = crate::util::capture_traces();
        let calls = Arc::new(AtomicUsize::new(0));
        let client = Client::new(
            ImmediateFailureTransport {
                calls: calls.clone(),
                failure: |target| Error::Network {
                    target,
                    source: std::io::Error::other(PRIVATE_CAUSE),
                },
            },
            ClientConfig {
                auth: Auth::v2c("public"),
                retry: Retry::none(),
                ..ClientConfig::default()
            },
        )
        .unwrap();
        let scope = crate::ScopedContext::new("scope-engine-secret", "scope-name-secret").unwrap();
        let trap_oid = crate::notification::oids::cold_start();
        let bindings = vec![VarBind::new(
            oid!(1, 3, 6, 1, 4, 1, 1, 0),
            Value::OctetString("inform-value-secret".into()),
        )];

        let error = client
            .send_inform_with_scope(&scope, &trap_oid, 0, bindings.clone())
            .await
            .unwrap_err();
        assert!(matches!(
            error.exchange_source(),
            Error::Config(message) if message.contains("explicit Inform scope requires SNMPv3")
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        let error = client
            .send_inform(&trap_oid, 0, bindings)
            .await
            .unwrap_err();
        assert!(matches!(
            error.exchange_source(),
            Error::Network { source, .. } if source.to_string() == PRIVATE_CAUSE
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let output = std::fs::read_to_string(log.path()).unwrap();
        let failures: Vec<_> = output
            .lines()
            .filter(|line| line.contains("Inform send failed"))
            .collect();
        assert_eq!(failures.len(), 2);
        for (line, reason) in failures.into_iter().zip(["configuration", "network"]) {
            assert!(line.starts_with("DEBUG") && line.contains("send_inform"));
            assert!(line.contains(&format!("reason={reason}")), "{line}");
        }
        for secret in [
            "scope-engine-secret",
            "scope-name-secret",
            "inform-value-secret",
            PRIVATE_CAUSE,
        ] {
            assert!(!output.contains(secret));
        }
    }

    #[tokio::test]
    async fn zero_backoff_community_retries_remain_cancellable() {
        let calls = Arc::new(AtomicUsize::new(0));
        let client = Client::new(
            ImmediateFailureTransport::timeout(calls.clone()),
            ClientConfig {
                auth: Auth::v2c("public"),
                retry: Retry::fixed(crate::MAX_RETRIES, Duration::ZERO).unwrap(),
                ..ClientConfig::default()
            },
        )
        .unwrap();

        let request =
            tokio::spawn(async move { client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        request.abort();
        assert!(
            calls.load(Ordering::Relaxed) < 10_000,
            "retry loop did not yield to cancellation"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn exchange_deadline_caps_retry_backoff_and_late_wakeup() {
        let (log, _guard) = crate::util::capture_traces();
        let budget = Duration::from_secs(5);
        // Cover a delay capped at the deadline and one that finished earlier
        // but whose exchange was not polled again until the deadline.
        for delay in [Duration::from_secs(10), Duration::from_secs(2)] {
            let calls = Arc::new(AtomicUsize::new(0));
            let client = Client::new(
                ImmediateFailureTransport::timeout(Arc::clone(&calls)),
                ClientConfig {
                    auth: Auth::v2c("public"),
                    request_timeout: Duration::from_secs(30),
                    exchange_timeout: Some(budget),
                    retry: Retry::fixed(2, delay).unwrap(),
                    ..ClientConfig::default()
                },
            )
            .unwrap();

            let requested_oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
            let started = tokio::time::Instant::now();
            let request = client.get(&requested_oid);
            tokio::pin!(request);
            assert!(futures::poll!(request.as_mut()).is_pending());
            assert_eq!(calls.load(Ordering::Relaxed), 1);

            tokio::time::advance(budget).await;
            let error = request.await.unwrap_err();
            assert!(matches!(*error, Error::Timeout(timeout) if timeout.retries() == 0));
            assert_eq!(tokio::time::Instant::now() - started, budget);
            assert_eq!(calls.load(Ordering::Relaxed), 1);
        }
        let output = std::fs::read_to_string(log.path()).unwrap();
        assert!(output.contains("request timed out"));
        assert!(!output.lines().any(|line| line.starts_with("ERROR")));
    }

    #[test]
    fn unrepresentable_exchange_timeout_is_rejected_at_construction() {
        let calls = Arc::new(AtomicUsize::new(0));
        let result = Client::new(
            ImmediateFailureTransport::timeout(calls),
            ClientConfig {
                auth: Auth::v2c("public"),
                exchange_timeout: Some(Duration::MAX),
                ..ClientConfig::default()
            },
        );
        assert!(matches!(result, Err(error) if matches!(*error, Error::Config(_))));
    }

    fn metadata_client(auth: Auth) -> Client<TruncatingTransport> {
        Client::new(
            TruncatingTransport::new(0),
            ClientConfig {
                auth,
                retry: Retry::none(),
                ..Default::default()
            },
        )
        .expect("valid client config")
    }

    #[test]
    fn client_protocol_metadata_covers_versions_and_security_levels() {
        let v1 = metadata_client(Auth::v1("private"));
        assert_eq!(v1.version(), Version::V1);
        assert_eq!(v1.security_level(), None);
        assert!(v1.inner.salt_counter.is_none());

        let v2c = metadata_client(Auth::v2c("public"));
        assert_eq!(v2c.version(), Version::V2c);
        assert_eq!(v2c.security_level(), None);
        assert!(v2c.inner.salt_counter.is_none());

        let no_auth = metadata_client(Auth::usm("no-auth-user"));
        assert_eq!(no_auth.version(), Version::V3);
        assert_eq!(no_auth.security_level(), Some(SecurityLevel::NoAuthNoPriv));
        assert!(no_auth.inner.salt_counter.is_none());

        #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
        {
            let auth = metadata_client(
                crate::UsmConfig::new("auth-user")
                    .auth(crate::AuthProtocol::Sha256, "authpassword")
                    .unwrap()
                    .into(),
            );
            assert_eq!(auth.version(), Version::V3);
            assert_eq!(auth.security_level(), Some(SecurityLevel::AuthNoPriv));
            assert!(auth.inner.salt_counter.is_none());

            let auth_priv = metadata_client(
                crate::UsmConfig::new("private-user")
                    .auth_priv(
                        crate::AuthProtocol::Sha256,
                        "authpassword",
                        crate::PrivProtocol::Aes128,
                        "privpassword",
                    )
                    .unwrap()
                    .into(),
            );
            assert_eq!(auth_priv.version(), Version::V3);
            assert_eq!(auth_priv.security_level(), Some(SecurityLevel::AuthPriv));
            assert!(auth_priv.inner.salt_counter.is_some());
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn independent_des_clients_require_and_share_caller_state() {
        let auth = crate::UsmConfig::new("des-user")
            .auth_priv(
                crate::AuthProtocol::Sha1,
                "auth-password",
                crate::PrivProtocol::Des,
                "priv-password",
            )
            .unwrap();
        let without_state = Client::new(
            TruncatingTransport::new(0),
            ClientConfig {
                auth: auth.clone().into(),
                ..ClientConfig::default()
            },
        );
        assert!(matches!(without_state, Err(error) if matches!(*error, Error::Config(_))));

        let state =
            crate::DesSaltState::install(|_| Ok::<(), std::convert::Infallible>(())).unwrap();
        let build = || {
            Client::new(
                TruncatingTransport::new(0),
                ClientConfig {
                    auth: auth.clone().into(),
                    des_salt_state: Some(state.clone()),
                    ..ClientConfig::default()
                },
            )
            .unwrap()
        };
        let first = build();
        let second = build();
        assert!(first.inner.salt_counter.is_none());
        assert!(second.inner.salt_counter.is_none());
        assert_eq!(
            first
                .inner
                .config
                .des_salt_state
                .as_ref()
                .unwrap()
                .reserve()
                .unwrap()
                .salt(),
            1
        );
        assert_eq!(
            second
                .inner
                .config
                .des_salt_state
                .as_ref()
                .unwrap()
                .reserve()
                .unwrap()
                .salt(),
            2
        );
    }

    #[tokio::test]
    async fn client_protocol_metadata_is_transport_independent() {
        let udp_transport = crate::UdpEndpoint::spawn("127.0.0.1:0").await.unwrap();
        let udp_handle = udp_transport
            .handle("127.0.0.1:161".parse().unwrap())
            .unwrap();
        let udp_client = Client::new(
            udp_handle,
            ClientConfig {
                auth: Auth::v1("private"),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(udp_client.version(), Version::V1);
        assert_eq!(udp_client.security_level(), None);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_transport = crate::TcpTransport::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let tcp_client = Client::new(
            tcp_transport,
            ClientConfig {
                auth: Auth::usm("no-auth-user"),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(tcp_client.version(), Version::V3);
        assert_eq!(
            tcp_client.security_level(),
            Some(SecurityLevel::NoAuthNoPriv)
        );
    }

    fn make_client(response_varbind_count: usize) -> Client<TruncatingTransport> {
        make_client_with_policy(response_varbind_count, ResponseShapePolicy::Compatible)
    }

    fn make_client_with_policy(
        response_varbind_count: usize,
        response_shape_policy: ResponseShapePolicy,
    ) -> Client<TruncatingTransport> {
        let transport = TruncatingTransport::new(response_varbind_count);
        let config = ClientConfig {
            auth: crate::Auth::v2c("public"),
            max_oids_per_request: 10,
            retry: crate::client::retry::Retry::none(),
            response_shape_policy,
            ..Default::default()
        };
        Client::new(transport, config).expect("valid client config")
    }

    /// Returns exact scripted response bindings, preserving their order and values.
    #[derive(Clone)]
    struct ScriptedResponseTransport {
        responses: Arc<Mutex<VecDeque<Vec<VarBind>>>>,
        pending: Arc<Mutex<VecDeque<i32>>>,
    }

    impl ScriptedResponseTransport {
        fn new(responses: Vec<Vec<VarBind>>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(responses.into())),
                pending: Arc::new(Mutex::new(VecDeque::new())),
            }
        }
    }

    impl ScriptedResponseTransport {
        fn recv(
            &self,
            _registration: crate::transport::RequestRegistration,
        ) -> impl std::future::Future<Output = Result<(Bytes, SocketAddr)>> + Send {
            let request_id = self.pending.lock().unwrap().pop_front().unwrap_or(1);
            let varbinds = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("missing scripted response");
            async move {
                let pdu = Pdu::response(request_id, 0, 0, varbinds);
                let message = CommunityMessage::v2c(Bytes::from_static(b"public"), pdu).unwrap();
                Ok((message.encode().unwrap(), "127.0.0.1:161".parse().unwrap()))
            }
        }
    }

    impl RequestTransport for ScriptedResponseTransport {
        fn send(&self, data: bytes::Bytes) -> impl std::future::Future<Output = Result<()>> + Send {
            let request_id = crate::transport::extract_request_id(&data).unwrap_or(1);
            self.pending.lock().unwrap().push_back(request_id);
            async { Ok(()) }
        }

        fn request_with<T, F>(
            &self,
            data: bytes::Bytes,
            registration: crate::transport::RequestRegistration,
            validate: F,
        ) -> impl std::future::Future<Output = Result<T>> + Send
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<crate::transport::Candidate<T>> + Send,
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
            "127.0.0.1:161".parse().unwrap()
        }

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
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

    fn scripted_client(
        responses: Vec<Vec<VarBind>>,
        response_shape_policy: ResponseShapePolicy,
    ) -> Client<ScriptedResponseTransport> {
        Client::new(
            ScriptedResponseTransport::new(responses),
            ClientConfig {
                auth: crate::Auth::v2c("public"),
                retry: crate::client::retry::Retry::none(),
                response_shape_policy,
                ..Default::default()
            },
        )
        .expect("valid client config")
    }

    fn response_shape_error(result: Result<FixedCardinalityResponse>) -> FixedCardinalityResponse {
        match *result.expect_err("strict policy must reject the scripted anomaly") {
            Error::ResponseShape { response, .. } => *response,
            ref other => panic!("expected ResponseShape, got {other:?}"),
        }
    }

    #[derive(Clone)]
    struct CountingTransport {
        sends: Arc<AtomicUsize>,
        allocations: Arc<AtomicUsize>,
    }

    #[derive(Clone)]
    struct SendTimeoutProbe {
        timeouts: Arc<Mutex<Vec<Duration>>>,
    }

    impl RequestTransport for SendTimeoutProbe {
        async fn send(&self, _data: bytes::Bytes) -> Result<()> {
            panic!("client trap sending must use the bounded send contract")
        }

        async fn send_with_timeout(&self, _data: bytes::Bytes, timeout: Duration) -> Result<()> {
            self.timeouts.lock().unwrap().push(timeout);
            Ok(())
        }

        async fn request_with<T, F>(
            &self,
            _data: bytes::Bytes,
            _registration: crate::transport::RequestRegistration,
            _validate: F,
        ) -> Result<T>
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<crate::transport::Candidate<T>> + Send,
        {
            panic!("send-timeout probe does not receive responses")
        }

        fn peer_addr(&self) -> SocketAddr {
            "127.0.0.1:162".parse().unwrap()
        }

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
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

    #[tokio::test]
    async fn v1_v2c_and_v3_traps_use_configured_send_timeout() {
        let timeouts = Arc::new(Mutex::new(Vec::new()));
        let trap_oid = crate::oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
        let send_timeout = Duration::from_secs(7);

        for auth in [crate::Auth::v1("public"), crate::Auth::v2c("public")] {
            let client = Client::new(
                SendTimeoutProbe {
                    timeouts: Arc::clone(&timeouts),
                },
                ClientConfig {
                    auth,
                    send_timeout,
                    ..Default::default()
                },
            )
            .unwrap();
            client.send_trap(&trap_oid, 0, vec![]).await.unwrap();
        }

        let authoritative_engine =
            crate::AuthoritativeEngine::install(b"test-trap-engine".to_vec(), |_| {
                Ok::<(), std::convert::Infallible>(())
            })
            .unwrap();
        let v3_client = Client::new(
            SendTimeoutProbe {
                timeouts: Arc::clone(&timeouts),
            },
            ClientConfig {
                auth: crate::Auth::usm("trapuser"),
                send_timeout,
                local_engine: Some(crate::LocalEngine::new(authoritative_engine).unwrap()),
                ..Default::default()
            },
        )
        .unwrap();
        v3_client.send_trap(&trap_oid, 0, vec![]).await.unwrap();

        assert_eq!(*timeouts.lock().unwrap(), [send_timeout; 3]);
    }

    #[derive(Clone)]
    struct CapacityTransport {
        capacity: usize,
        requests: Arc<AtomicUsize>,
    }

    impl RequestTransport for CapacityTransport {
        async fn send(&self, _data: bytes::Bytes) -> Result<()> {
            Ok(())
        }

        async fn request_with<U, F>(
            &self,
            _data: bytes::Bytes,
            _registration: crate::transport::RequestRegistration,
            _validate: F,
        ) -> Result<U>
        where
            U: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<crate::transport::Candidate<U>> + Send,
        {
            self.requests.fetch_add(1, Ordering::Relaxed);
            Err(Error::Config("capacity boundary reached transport".into()).boxed())
        }

        fn peer_addr(&self) -> SocketAddr {
            "127.0.0.1:161".parse().unwrap()
        }

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
        }

        fn is_reliable(&self) -> bool {
            true
        }

        fn send_capacity(&self) -> usize {
            self.capacity
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::UDP_RECEIVE_LIMITS
        }
    }

    #[tokio::test]
    async fn community_atomic_requests_enforce_exact_transport_boundary_before_send() {
        for (community_version, auth) in [
            (CommunityVersion::V1, crate::Auth::v1("public")),
            (CommunityVersion::V2c, crate::Auth::v2c("public")),
        ] {
            let pdu = Pdu::get_request(7, &[crate::oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)]);
            let exact_size = CommunityMessage::new(
                community_version,
                Bytes::from_static(b"public"),
                pdu.clone(),
            )
            .unwrap()
            .encode()
            .unwrap()
            .len();

            let exact_requests = Arc::new(AtomicUsize::new(0));
            let exact_client = Client::new(
                CapacityTransport {
                    capacity: exact_size,
                    requests: Arc::clone(&exact_requests),
                },
                ClientConfig {
                    auth: auth.clone(),
                    retry: crate::client::retry::Retry::none(),
                    ..Default::default()
                },
            )
            .unwrap();
            let error = exact_client.send_request(pdu.clone()).await.unwrap_err();
            assert!(matches!(*error, Error::Config(_)));
            assert_eq!(exact_requests.load(Ordering::Relaxed), 1);

            let oversized_requests = Arc::new(AtomicUsize::new(0));
            let oversized_client = Client::new(
                CapacityTransport {
                    capacity: exact_size - 1,
                    requests: Arc::clone(&oversized_requests),
                },
                ClientConfig {
                    auth,
                    retry: crate::client::retry::Retry::none(),
                    ..Default::default()
                },
            )
            .unwrap();
            let error = oversized_client.send_request(pdu).await.unwrap_err();
            assert!(matches!(
                *error,
                Error::OutboundMessageTooLarge { size, limit }
                    if size == exact_size && limit == exact_size - 1
            ));
            assert_eq!(oversized_requests.load(Ordering::Relaxed), 0);
        }
    }

    impl RequestTransport for CountingTransport {
        fn send(
            &self,
            _data: bytes::Bytes,
        ) -> impl std::future::Future<Output = Result<()>> + Send {
            self.sends.fetch_add(1, Ordering::Relaxed);
            async { Ok(()) }
        }

        async fn request_with<T, F>(
            &self,
            _data: bytes::Bytes,
            _registration: crate::transport::RequestRegistration,
            _validate: F,
        ) -> Result<T>
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<crate::transport::Candidate<T>> + Send,
        {
            panic!("receive must not be reached after encode failure")
        }

        fn peer_addr(&self) -> SocketAddr {
            "127.0.0.1:161".parse().unwrap()
        }

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
        }

        fn alloc_request_id(&self) -> i32 {
            self.allocations.fetch_add(1, Ordering::Relaxed);
            1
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

    #[tokio::test]
    async fn get_bulk_parameter_ranges_are_checked_before_request_side_effects() {
        let client = make_client(0);
        for (non_repeaters, max_repetitions) in [
            (0, 0),
            (crate::pdu::MAX_GET_BULK_VALUE, 0),
            (0, crate::pdu::MAX_GET_BULK_VALUE),
        ] {
            assert!(
                client
                    .get_bulk(&[], non_repeaters, max_repetitions)
                    .await
                    .is_ok()
            );
        }

        let sends = Arc::new(AtomicUsize::new(0));
        let allocations = Arc::new(AtomicUsize::new(0));
        let transport = CountingTransport {
            sends: Arc::clone(&sends),
            allocations: Arc::clone(&allocations),
        };
        let client = Client::new(
            transport,
            ClientConfig {
                auth: crate::Auth::v2c("public"),
                retry: crate::client::retry::Retry::none(),
                ..Default::default()
            },
        )
        .unwrap();

        for (non_repeaters, max_repetitions) in [
            (crate::pdu::MAX_GET_BULK_VALUE + 1, 0),
            (0, crate::pdu::MAX_GET_BULK_VALUE + 1),
        ] {
            let error = client
                .get_bulk(&[], non_repeaters, max_repetitions)
                .await
                .unwrap_err();
            assert!(matches!(*error, Error::InvalidMessage(_)));
        }
        assert_eq!(allocations.load(Ordering::Relaxed), 0);
        assert_eq!(sends.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn bulk_walk_repetitions_are_validated_before_request_side_effects() {
        let sends = Arc::new(AtomicUsize::new(0));
        let allocations = Arc::new(AtomicUsize::new(0));
        let transport = CountingTransport {
            sends: Arc::clone(&sends),
            allocations: Arc::clone(&allocations),
        };
        let base = Oid::from_slice(&[1, 3, 6, 1]);
        for auth in [Auth::v2c("public"), Auth::usm("user")] {
            for result_limit in [None, Some(0)] {
                let walk_options = WalkOptions {
                    result_limit,
                    ..WalkOptions::default()
                };
                let config = ClientConfig {
                    auth: auth.clone(),
                    walk_options,
                    ..ClientConfig::default()
                };
                let client = Client::new(transport.clone(), config.clone()).unwrap();
                for max_repetitions in [0, crate::pdu::MAX_GET_BULK_VALUE + 1] {
                    for method in [WalkMethod::Auto, WalkMethod::GetBulk] {
                        let options = WalkOptions {
                            method,
                            max_repetitions,
                            ..walk_options
                        };
                        let error = client.walk_with(base.clone(), options).err().unwrap();
                        assert!(matches!(*error, Error::InvalidMessage(_)));
                        let error = client
                            .walk_with_metadata_and(base.clone(), options)
                            .err()
                            .unwrap();
                        assert!(matches!(*error, Error::InvalidMessage(_)));

                        let error = Client::new(
                            transport.clone(),
                            ClientConfig {
                                walk_options: options,
                                ..config.clone()
                            },
                        )
                        .err()
                        .unwrap();
                        assert!(matches!(*error, Error::Config(_)));
                    }
                    let error = client
                        .bulk_walk(base.clone(), max_repetitions)
                        .err()
                        .unwrap();
                    assert!(matches!(*error, Error::InvalidMessage(_)));
                    let error = client
                        .bulk_walk_with_metadata(base.clone(), max_repetitions)
                        .err()
                        .unwrap();
                    assert!(matches!(*error, Error::InvalidMessage(_)));
                }
                for max_repetitions in [1, crate::pdu::MAX_GET_BULK_VALUE] {
                    assert!(client.bulk_walk(base.clone(), max_repetitions).is_ok());
                }
            }
        }
        assert_eq!(allocations.load(Ordering::Relaxed), 0);
        assert_eq!(sends.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn invalid_oid_is_not_sent() {
        fn assert_invalid<T>(result: Result<T>) {
            match result {
                Err(error) => assert!(
                    matches!(&*error, Error::InvalidOid(_)),
                    "expected InvalidOid, got {error:?}"
                ),
                Ok(_) => panic!("invalid OID operation succeeded"),
            }
        }

        let sends = Arc::new(AtomicUsize::new(0));
        let transport = CountingTransport {
            sends: Arc::clone(&sends),
            allocations: Arc::new(AtomicUsize::new(0)),
        };
        let client = Client::new(
            transport.clone(),
            ClientConfig {
                auth: crate::Auth::v2c("public"),
                retry: crate::client::retry::Retry::none(),
                ..Default::default()
            },
        )
        .expect("valid client config");
        let invalid = Oid::empty();
        let valid = Oid::from_slice(&[1, 3, 6, 1]);

        assert_invalid(client.get(&invalid).await);
        assert_invalid(client.get_next(&invalid).await);
        assert_invalid(client.get_bulk(std::slice::from_ref(&invalid), 0, 10).await);
        assert_invalid(client.set(&invalid, Value::Integer(1)).await);
        assert_invalid(
            client
                .set(&valid, Value::ObjectIdentifier(invalid.clone()))
                .await,
        );
        assert_invalid(client.send_trap(&invalid, 1, vec![]).await);
        assert_invalid(
            client
                .send_trap(&valid, 1, vec![VarBind::null(invalid.clone())])
                .await,
        );
        assert_invalid(client.send_inform(&invalid, 1, vec![]).await);

        assert_invalid(TrapV1Notification::new(
            invalid.clone(),
            [127, 0, 0, 1],
            crate::pdu::GenericTrap::EnterpriseSpecific,
            1,
            1,
            vec![],
        ));

        // The uncached V3 client must reject malformed request PDUs before
        // engine discovery can write its own packet to the transport.
        let v3_client = Client::new(
            transport,
            ClientConfig {
                auth: crate::Auth::Usm(crate::v3::UsmConfig::new("user")),
                retry: crate::client::retry::Retry::none(),
                ..Default::default()
            },
        )
        .expect("valid client config");
        assert_invalid(v3_client.get(&invalid).await);
        assert_invalid(v3_client.get_next(&invalid).await);
        assert_invalid(
            v3_client
                .get_bulk(std::slice::from_ref(&invalid), 0, 10)
                .await,
        );
        assert_invalid(v3_client.set(&invalid, Value::Integer(1)).await);
        assert_invalid(
            v3_client
                .set(&valid, Value::ObjectIdentifier(invalid.clone()))
                .await,
        );
        assert_invalid(v3_client.send_inform(&invalid, 1, vec![]).await);

        assert_eq!(sends.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn client_config_validation() {
        fn assert_config_error<T: crate::ManagerPeer>(result: Result<Client<T>>) {
            match result {
                Err(error) => assert!(matches!(*error, Error::Config(_))),
                Ok(_) => panic!("invalid client configuration was accepted"),
            }
        }

        let sends = Arc::new(AtomicUsize::new(0));
        let transport = CountingTransport {
            sends: Arc::clone(&sends),
            allocations: Arc::new(AtomicUsize::new(0)),
        };

        assert_config_error(Client::new(
            transport.clone(),
            ClientConfig {
                request_timeout: Duration::MAX,
                ..ClientConfig::default()
            },
        ));
        assert_config_error(Client::new(
            transport.clone(),
            ClientConfig {
                send_timeout: Duration::MAX,
                ..ClientConfig::default()
            },
        ));
        assert_config_error(Client::new(
            transport.clone(),
            ClientConfig {
                max_oids_per_request: 0,
                ..ClientConfig::default()
            },
        ));
        assert_config_error(Client::new(
            transport.clone(),
            ClientConfig {
                walk_options: WalkOptions {
                    max_repetitions: crate::pdu::MAX_GET_BULK_VALUE + 1,
                    ..WalkOptions::default()
                },
                ..ClientConfig::default()
            },
        ));
        assert_config_error(Client::new(
            transport.clone(),
            ClientConfig {
                auth: Auth::v1("public"),
                walk_options: WalkOptions {
                    method: WalkMethod::GetBulk,
                    ..WalkOptions::default()
                },
                ..ClientConfig::default()
            },
        ));
        assert_config_error(Client::new(
            transport.clone(),
            ClientConfig {
                walk_options: WalkOptions {
                    ordering: OidOrdering::AllowNonIncreasing,
                    result_limit: None,
                    ..WalkOptions::default()
                },
                ..ClientConfig::default()
            },
        ));
        assert_config_error(Client::with_engine_cache(
            transport.clone(),
            ClientConfig {
                max_oids_per_request: 0,
                ..ClientConfig::default()
            },
            Arc::new(EngineCache::new()),
        ));

        Client::new(
            transport.clone(),
            ClientConfig {
                request_timeout: Duration::ZERO,
                ..ClientConfig::default()
            },
        )
        .expect("zero timeout remains an explicit immediate deadline");
        Client::new(
            transport.clone(),
            ClientConfig {
                send_timeout: Duration::ZERO,
                ..ClientConfig::default()
            },
        )
        .expect("zero send timeout remains an explicit immediate deadline");

        for auth in [
            Auth::v1("public"),
            Auth::v2c("public"),
            Auth::Usm(UsmConfig::new("user")),
        ] {
            Client::new(
                transport.clone(),
                ClientConfig {
                    auth,
                    ..ClientConfig::default()
                },
            )
            .expect("valid v1, v2c, and v3 configs must construct");
        }

        assert_eq!(sends.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn single_operations_preserve_empty_and_excess_responses() {
        let oid = Oid::from_slice(&[1, 3, 6, 1, 1]);

        for response_count in [0, 2] {
            let get = make_client(response_count).get(&oid).await.unwrap();
            let get_next = make_client(response_count).get_next(&oid).await.unwrap();
            let set = make_client(response_count)
                .set(&oid, Value::Integer(1))
                .await
                .unwrap();

            for response in [get, get_next, set] {
                assert_eq!(response.varbinds.len(), response_count);
                if response_count == 0 {
                    assert_matches!(
                        response.anomalies.as_slice(),
                        [ResponseShapeAnomaly::Truncated { .. }, ..],
                        "{:?} with an empty response",
                        response.operation
                    );
                } else {
                    assert_matches!(
                        response.anomalies.as_slice(),
                        [ResponseShapeAnomaly::Excess { .. }, ..],
                        "{:?} with {response_count} bindings",
                        response.operation
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn strict_policy_returns_observable_shape_error() {
        let oid = Oid::from_slice(&[1, 3, 6, 1, 1]);
        let error = make_client_with_policy(2, ResponseShapePolicy::Strict)
            .get(&oid)
            .await
            .unwrap_err();
        match *error {
            Error::ResponseShape { response, .. } => {
                assert_eq!(response.varbinds.len(), 2);
                assert_matches!(
                    response.anomalies.as_slice(),
                    [ResponseShapeAnomaly::Excess { .. }, ..]
                );
            }
            other => panic!("expected ResponseShape, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn inform_requires_exact_echoed_varbinds() {
        let trap_oid = Oid::from_slice(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 1]);
        let additional = VarBind::new(
            Oid::from_slice(&[1, 3, 6, 1, 4, 1, 9999, 1]),
            Value::Integer(7),
        );
        let expected = Pdu::inform_request(1, 123, &trap_oid, vec![additional.clone()]).varbinds;

        for policy in [ResponseShapePolicy::Compatible, ResponseShapePolicy::Strict] {
            scripted_client(vec![expected.clone()], policy)
                .send_inform(&trap_oid, 123, vec![additional.clone()])
                .await
                .expect("an exact Inform echo must be accepted");

            let mut renamed = expected.clone();
            renamed[0].oid = Oid::from_slice(&[1, 3, 6, 1, 2, 1, 1, 4, 0]);
            let mut reordered = expected.clone();
            reordered.swap(0, 1);
            let mut changed = expected.clone();
            changed[2].value = Value::Integer(8);

            let mut excess = renamed.clone();
            excess.push(additional.clone());
            for (response, expected_reason, detail) in [
                (
                    Vec::new(),
                    InformEchoMismatch::Count {
                        expected: 3,
                        actual: 0,
                    },
                    "expected 3 bindings, received 0",
                ),
                (
                    excess,
                    InformEchoMismatch::Count {
                        expected: 3,
                        actual: 4,
                    },
                    "expected 3 bindings, received 4",
                ),
                (
                    renamed,
                    InformEchoMismatch::Name { index: 0 },
                    "binding name differs at index 0",
                ),
                (
                    reordered,
                    InformEchoMismatch::Name { index: 0 },
                    "binding name differs at index 0",
                ),
                (
                    changed,
                    InformEchoMismatch::Value { index: 2 },
                    "binding value differs at index 2",
                ),
            ] {
                let client = scripted_client(vec![response], policy);
                let error = client
                    .send_inform(&trap_oid, 123, vec![additional.clone()])
                    .await
                    .expect_err("a malformed Inform acknowledgement must be rejected");
                assert!(matches!(
                    error.exchange_source(),
                    Error::InformEchoMismatch { target, reason, .. }
                        if *target == client.peer_addr() && *reason == expected_reason
                ));
                assert_eq!(crate::error::SafeError(&error).to_string(), detail);
                assert_eq!(
                    error.to_string(),
                    format!(
                        "Inform acknowledgement from {} has an echo mismatch: {detail}",
                        client.peer_addr()
                    )
                );
            }
        }
    }

    #[tokio::test]
    async fn compatible_policy_preserves_scripted_semantics_across_all_fixed_operations() {
        let a = Oid::from_slice(&[1, 3, 6, 1, 1]);
        let b = Oid::from_slice(&[1, 3, 6, 1, 2]);
        let c = Oid::from_slice(&[1, 3, 6, 1, 3]);
        let responses = vec![
            vec![VarBind::new(c.clone(), Value::Integer(10))],
            vec![
                VarBind::new(b.clone(), Value::Integer(20)),
                VarBind::new(a.clone(), Value::Integer(10)),
            ],
            vec![VarBind::new(a.clone(), Value::Integer(10))],
            vec![
                VarBind::new(b.clone(), Value::Integer(20)),
                VarBind::new(b.clone(), Value::EndOfMibView),
            ],
            vec![VarBind::new(a.clone(), Value::Integer(2))],
            vec![
                VarBind::new(a.clone(), Value::Integer(1)),
                VarBind::new(b.clone(), Value::Integer(3)),
            ],
        ];
        let client = scripted_client(responses.clone(), ResponseShapePolicy::Compatible);

        let get = client.get(&a).await.unwrap();
        assert_eq!(get.varbinds, responses[0]);
        assert_matches!(
            get.anomalies.as_slice(),
            [ResponseShapeAnomaly::OidMismatch { .. }]
        );

        let get_many = client.get_many(&[a.clone(), b.clone()]).await.unwrap();
        assert_eq!(get_many.varbinds, responses[1]);
        assert_matches!(
            get_many.anomalies.as_slice(),
            [ResponseShapeAnomaly::Reordered { .. }]
        );

        let get_next = client.get_next(&a).await.unwrap();
        assert_eq!(get_next.varbinds, responses[2]);
        assert_matches!(
            get_next.anomalies.as_slice(),
            [ResponseShapeAnomaly::GetNextNotSuccessor { .. }]
        );

        let get_next_many = client.get_next_many(&[a.clone(), b.clone()]).await.unwrap();
        assert_eq!(get_next_many.varbinds, responses[3]);
        assert!(get_next_many.anomalies.is_empty());

        let set = client.set(&a, Value::Integer(1)).await.unwrap();
        assert_eq!(set.varbinds, responses[4]);
        assert_matches!(
            set.anomalies.as_slice(),
            [ResponseShapeAnomaly::SetValueMismatch { .. }]
        );

        let set_many = client
            .set_many(&[
                (a.clone(), Value::Integer(1)),
                (b.clone(), Value::Integer(2)),
            ])
            .await
            .unwrap();
        assert_eq!(set_many.varbinds, responses[5]);
        assert_matches!(
            set_many.anomalies.as_slice(),
            [ResponseShapeAnomaly::SetValueMismatch { .. }]
        );
    }

    #[tokio::test]
    async fn strict_policy_retains_scripted_evidence_across_all_fixed_operations() {
        let a = Oid::from_slice(&[1, 3, 6, 1, 1]);
        let b = Oid::from_slice(&[1, 3, 6, 1, 2]);
        let c = Oid::from_slice(&[1, 3, 6, 1, 3]);
        let responses = vec![
            vec![VarBind::new(c.clone(), Value::Integer(10))],
            vec![
                VarBind::new(b.clone(), Value::Integer(20)),
                VarBind::new(a.clone(), Value::Integer(10)),
            ],
            vec![VarBind::new(a.clone(), Value::Integer(10))],
            vec![
                VarBind::new(b.clone(), Value::Integer(20)),
                VarBind::new(c.clone(), Value::EndOfMibView),
            ],
            vec![VarBind::new(a.clone(), Value::Integer(2))],
            vec![
                VarBind::new(a.clone(), Value::Integer(1)),
                VarBind::new(b.clone(), Value::Integer(3)),
            ],
        ];
        let client = scripted_client(responses.clone(), ResponseShapePolicy::Strict);

        let errors = [
            response_shape_error(client.get(&a).await),
            response_shape_error(client.get_many(&[a.clone(), b.clone()]).await),
            response_shape_error(client.get_next(&a).await),
            response_shape_error(client.get_next_many(&[a.clone(), b.clone()]).await),
            response_shape_error(client.set(&a, Value::Integer(1)).await),
            response_shape_error(
                client
                    .set_many(&[
                        (a.clone(), Value::Integer(1)),
                        (b.clone(), Value::Integer(2)),
                    ])
                    .await,
            ),
        ];

        for (response, expected) in errors.iter().zip(responses) {
            assert_eq!(response.varbinds, expected);
            assert!(!response.anomalies.is_empty());
        }
        assert_matches!(
            errors[3].anomalies.as_slice(),
            [ResponseShapeAnomaly::GetNextEndOfMibNameMismatch { .. }]
        );
    }

    #[tokio::test]
    async fn walk_does_not_consume_an_anomalous_single_response() {
        let oid = Oid::from_slice(&[1, 3, 6, 1, 1]);
        let mut walk = make_client(2).walk_getnext(oid).unwrap();
        let error = walk.next().await.unwrap().unwrap_err();
        assert!(matches!(*error, Error::ResponseShape { .. }));
        assert!(walk.next().await.is_none());
    }

    #[tokio::test]
    async fn get_many_preserves_truncated_response() {
        let client = make_client(1);
        let oids = [
            Oid::from_slice(&[1, 3, 6, 1, 1]),
            Oid::from_slice(&[1, 3, 6, 1, 2]),
            Oid::from_slice(&[1, 3, 6, 1, 3]),
        ];

        let response = client.get_many(&oids).await.unwrap();
        assert_eq!(response.varbinds.len(), 1);
        assert_matches!(
            response.anomalies.as_slice(),
            [ResponseShapeAnomaly::Truncated { .. }]
        );
    }

    #[tokio::test]
    async fn get_many_preserves_inflated_response() {
        let client = make_client(5);
        let oids = [
            Oid::from_slice(&[1, 3, 6, 1, 1]),
            Oid::from_slice(&[1, 3, 6, 1, 2]),
            Oid::from_slice(&[1, 3, 6, 1, 3]),
        ];

        let response = client.get_many(&oids).await.unwrap();
        assert_eq!(response.varbinds.len(), 5);
        assert_matches!(
            response.anomalies.as_slice(),
            [ResponseShapeAnomaly::Excess { .. }]
        );
    }

    #[tokio::test]
    async fn get_many_accepts_correct_response_count() {
        // Request 3 OIDs and the mock returns exactly 3 varbinds.
        let client = make_client(3);
        let oids = [
            Oid::from_slice(&[1, 3, 6, 1, 1]),
            Oid::from_slice(&[1, 3, 6, 1, 2]),
            Oid::from_slice(&[1, 3, 6, 1, 3]),
        ];

        let result = client.get_many(&oids).await;
        assert!(result.is_ok(), "expected Ok, got: {:?}", result.err());
        assert_eq!(result.unwrap().varbinds.len(), 3);
    }

    #[tokio::test]
    async fn get_next_many_preserves_truncated_response() {
        let client = make_client(1);
        let oids = [
            Oid::from_slice(&[1, 3, 6, 1, 1]),
            Oid::from_slice(&[1, 3, 6, 1, 2]),
            Oid::from_slice(&[1, 3, 6, 1, 3]),
        ];

        let response = client.get_next_many(&oids).await.unwrap();
        assert_eq!(response.varbinds.len(), 1);
        assert_matches!(
            response.anomalies.as_slice(),
            [ResponseShapeAnomaly::Truncated { .. }]
        );
    }

    #[tokio::test]
    async fn get_next_many_preserves_inflated_response() {
        let client = make_client(5);
        let oids = [
            Oid::from_slice(&[1, 3, 6, 1, 1]),
            Oid::from_slice(&[1, 3, 6, 1, 2]),
            Oid::from_slice(&[1, 3, 6, 1, 3]),
        ];

        let response = client.get_next_many(&oids).await.unwrap();
        assert_eq!(response.varbinds.len(), 5);
        assert_matches!(
            response.anomalies.as_slice(),
            [ResponseShapeAnomaly::Excess { .. }]
        );
    }

    #[tokio::test]
    async fn get_next_many_accepts_correct_response_count() {
        // Request 3 OIDs and the mock returns exactly 3 varbinds.
        let client = make_client(3);
        let oids = [
            Oid::from_slice(&[1, 3, 6, 1, 1]),
            Oid::from_slice(&[1, 3, 6, 1, 2]),
            Oid::from_slice(&[1, 3, 6, 1, 3]),
        ];

        let result = client.get_next_many(&oids).await;
        assert!(result.is_ok(), "expected Ok, got: {:?}", result.err());
        assert_eq!(result.unwrap().varbinds.len(), 3);
    }

    #[tokio::test]
    async fn set_many_preserves_truncated_response() {
        // Request 3 varbinds but the mock returns only 1.
        let client = make_client(1);
        let varbinds = [
            (
                Oid::from_slice(&[1, 3, 6, 1, 1]),
                crate::value::Value::Integer(1),
            ),
            (
                Oid::from_slice(&[1, 3, 6, 1, 2]),
                crate::value::Value::Integer(2),
            ),
            (
                Oid::from_slice(&[1, 3, 6, 1, 3]),
                crate::value::Value::Integer(3),
            ),
        ];

        let result = client.set_many(&varbinds).await;
        assert!(result.is_ok(), "expected Ok, got: {:?}", result.err());
        assert_eq!(result.unwrap().varbinds.len(), 1);
    }

    #[tokio::test]
    async fn set_many_preserves_inflated_response() {
        // Request 3 varbinds but the mock returns 5.
        let client = make_client(5);
        let varbinds = [
            (
                Oid::from_slice(&[1, 3, 6, 1, 1]),
                crate::value::Value::Integer(1),
            ),
            (
                Oid::from_slice(&[1, 3, 6, 1, 2]),
                crate::value::Value::Integer(2),
            ),
            (
                Oid::from_slice(&[1, 3, 6, 1, 3]),
                crate::value::Value::Integer(3),
            ),
        ];

        let response = client.set_many(&varbinds).await.unwrap();
        assert_eq!(response.varbinds.len(), 5);
        assert_matches!(
            response.anomalies.as_slice(),
            [ResponseShapeAnomaly::Excess { .. }]
        );
    }

    #[tokio::test]
    async fn set_many_accepts_correct_response_count() {
        // Request 3 varbinds and the mock returns exactly 3.
        let client = make_client(3);
        let varbinds = [
            (
                Oid::from_slice(&[1, 3, 6, 1, 1]),
                crate::value::Value::Integer(1),
            ),
            (
                Oid::from_slice(&[1, 3, 6, 1, 2]),
                crate::value::Value::Integer(2),
            ),
            (
                Oid::from_slice(&[1, 3, 6, 1, 3]),
                crate::value::Value::Integer(3),
            ),
        ];

        let result = client.set_many(&varbinds).await;
        assert!(result.is_ok(), "expected Ok, got: {:?}", result.err());
        assert_eq!(result.unwrap().varbinds.len(), 3);
    }

    // -------------------------------------------------------------------------
    // Mock transport that returns tooBig when request exceeds a varbind threshold.
    // -------------------------------------------------------------------------

    #[derive(Clone)]
    struct TooBigTransport {
        /// Max varbinds per request before returning tooBig.
        max_varbinds: usize,
        pending: Arc<Mutex<VecDeque<(i32, usize)>>>,
    }

    impl TooBigTransport {
        fn new(max_varbinds: usize) -> Self {
            Self {
                max_varbinds,
                pending: Arc::new(Mutex::new(VecDeque::new())),
            }
        }
    }

    impl TooBigTransport {
        fn recv(
            &self,
            _registration: crate::transport::RequestRegistration,
        ) -> impl std::future::Future<Output = Result<(Bytes, SocketAddr)>> + Send {
            let (request_id, varbind_count) = {
                let mut q = self.pending.lock().unwrap();
                q.pop_front().unwrap_or((1, 0))
            };
            let max = self.max_varbinds;
            let peer: SocketAddr = "127.0.0.1:161".parse().unwrap();

            async move {
                let pdu = if varbind_count > max {
                    // Return tooBig with empty varbinds (per RFC 3416)
                    Pdu::response(request_id, ErrorStatus::TooBig.as_i32(), 0, vec![])
                } else {
                    // Echo back one varbind per requested OID
                    let varbinds: Vec<VarBind> = (0..varbind_count)
                        .map(|i| {
                            VarBind::new(
                                Oid::from_slice(&[1, 3, 6, 1, i as u32]),
                                crate::value::Value::Integer(i as i32),
                            )
                        })
                        .collect();
                    Pdu::response(request_id, 0, 0, varbinds)
                };

                let msg = CommunityMessage::v2c(Bytes::from_static(b"public"), pdu).unwrap();
                Ok((msg.encode().unwrap(), peer))
            }
        }
    }

    impl RequestTransport for TooBigTransport {
        fn send(&self, data: bytes::Bytes) -> impl std::future::Future<Output = Result<()>> + Send {
            let request_id = crate::transport::extract_request_id(&data).unwrap_or(1);
            // Decode the message to count varbinds
            let msg = CommunityMessage::decode(
                Bytes::copy_from_slice(&data),
                crate::DecodeConfig::default(),
            )
            .unwrap()
            .value;
            let varbind_count = msg.pdu().standard().unwrap().varbinds.len();
            {
                let mut q = self.pending.lock().unwrap();
                q.push_back((request_id, varbind_count));
            }
            async { Ok(()) }
        }

        fn request_with<T, F>(
            &self,
            data: bytes::Bytes,
            registration: crate::transport::RequestRegistration,
            validate: F,
        ) -> impl std::future::Future<Output = Result<T>> + Send
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<crate::transport::Candidate<T>> + Send,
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
            "127.0.0.1:161".parse().unwrap()
        }

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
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

    #[tokio::test]
    async fn inform_preserves_empty_varbind_too_big_response() {
        let client = Client::new(
            TooBigTransport::new(0),
            ClientConfig {
                auth: crate::Auth::v2c("public"),
                retry: Retry::none(),
                ..Default::default()
            },
        )
        .expect("valid client config");
        let trap_oid = Oid::from_slice(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 1]);

        let error = client
            .send_inform(&trap_oid, 123, Vec::new())
            .await
            .expect_err("tooBig must remain an SNMP protocol error");
        assert!(matches!(
            *error,
            Error::Snmp {
                status: ErrorStatus::TooBig,
                ..
            }
        ));
    }

    #[derive(Clone)]
    struct InformMetadataTransport {
        pending: Arc<Mutex<VecDeque<Pdu>>>,
        malformed_echo: bool,
    }

    impl InformMetadataTransport {
        fn recv(
            &self,
            _registration: crate::transport::RequestRegistration,
        ) -> impl std::future::Future<Output = Result<(Bytes, SocketAddr)>> + Send {
            let request = self.pending.lock().unwrap().pop_front().unwrap();
            let malformed_echo = self.malformed_echo;
            async move {
                let mut varbinds = request.varbinds;
                if malformed_echo {
                    varbinds.pop();
                }
                let response = Pdu::response(request.request_id, 0, 0, varbinds);
                let message =
                    CommunityMessage::v2c(Bytes::from_static(b"public"), response).unwrap();
                let mut encoded = message.encode().unwrap().to_vec();
                encoded.extend_from_slice(&[0xaa, 0xbb]);
                Ok((Bytes::from(encoded), "127.0.0.1:161".parse().unwrap()))
            }
        }
    }

    impl RequestTransport for InformMetadataTransport {
        fn send(&self, data: bytes::Bytes) -> impl std::future::Future<Output = Result<()>> + Send {
            let message = CommunityMessage::decode(
                Bytes::copy_from_slice(&data),
                crate::DecodeConfig::default(),
            )
            .unwrap()
            .value;
            self.pending
                .lock()
                .unwrap()
                .push_back(message.pdu().standard().unwrap().clone());
            async { Ok(()) }
        }

        fn request_with<T, F>(
            &self,
            data: bytes::Bytes,
            registration: crate::transport::RequestRegistration,
            validate: F,
        ) -> impl std::future::Future<Output = Result<T>> + Send
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<crate::transport::Candidate<T>> + Send,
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
            "127.0.0.1:161".parse().unwrap()
        }

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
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

    #[tokio::test]
    async fn inform_metadata_api_retains_acknowledgement_anomalies() {
        let client = Client::new(
            InformMetadataTransport {
                pending: Arc::new(Mutex::new(VecDeque::new())),
                malformed_echo: false,
            },
            ClientConfig {
                auth: crate::Auth::v2c("public"),
                retry: Retry::none(),
                ..Default::default()
            },
        )
        .unwrap();
        let metadata = client
            .send_inform(
                &Oid::from_slice(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 1]),
                123,
                vec![],
            )
            .await
            .unwrap();
        let [ack] = metadata.received_messages.as_slice() else {
            panic!("one Inform acknowledgement")
        };
        assert_eq!(ack.pdu_type, PduType::Response);
        assert!(ack.info.received_len() > 2);
        assert_eq!(
            metadata.decode_anomalies().cloned().collect::<Vec<_>>(),
            vec![crate::DecodeAnomaly::TrailingBytes {
                original_length: 2,
                canonical_length: 0,
            }]
        );
    }

    #[tokio::test]
    async fn malformed_inform_acknowledgement_retains_decode_anomalies() {
        let client = Client::new(
            InformMetadataTransport {
                pending: Arc::new(Mutex::new(VecDeque::new())),
                malformed_echo: true,
            },
            ClientConfig {
                auth: crate::Auth::v2c("public"),
                retry: Retry::none(),
                ..Default::default()
            },
        )
        .unwrap();
        let error = client
            .send_inform(
                &Oid::from_slice(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 1]),
                123,
                vec![],
            )
            .await
            .expect_err("a malformed acknowledgement must be rejected");

        assert_eq!(error.kind(), crate::ErrorKind::MalformedResponse);
        assert_eq!(
            error
                .response_metadata()
                .unwrap()
                .decode_anomalies()
                .cloned()
                .collect::<Vec<_>>(),
            vec![crate::DecodeAnomaly::TrailingBytes {
                original_length: 2,
                canonical_length: 0,
            }]
        );
    }

    #[tokio::test]
    async fn get_many_bisects_on_too_big() {
        // Agent can handle at most 3 varbinds per request. We ask for 8.
        // With max_oids_per_request=10, the initial batch is all 8 OIDs.
        // That triggers tooBig, so it bisects to 4+4, each of which still
        // triggers tooBig, then bisects to 2+2+2+2 which all succeed.
        let transport = TooBigTransport::new(3);
        let config = ClientConfig {
            auth: crate::Auth::v2c("public"),
            max_oids_per_request: 10,
            retry: crate::client::retry::Retry::none(),
            ..Default::default()
        };
        let client = Client::new(transport, config).expect("valid client config");

        let oids: Vec<Oid> = (0..8u32)
            .map(|i| Oid::from_slice(&[1, 3, 6, 1, i]))
            .collect();

        let result = client.get_many(&oids).await.unwrap();
        assert_eq!(result.varbinds.len(), 8);
    }

    #[tokio::test]
    async fn get_many_single_oid_too_big_is_unrecoverable() {
        // Agent returns tooBig even for a single OID - can't bisect further.
        let transport = TooBigTransport::new(0);
        let config = ClientConfig {
            auth: crate::Auth::v2c("public"),
            max_oids_per_request: 10,
            retry: crate::client::retry::Retry::none(),
            ..Default::default()
        };
        let client = Client::new(transport, config).expect("valid client config");

        let oids = [Oid::from_slice(&[1, 3, 6, 1, 1])];
        let err = client.get_many(&oids).await.unwrap_err();
        assert!(
            matches!(
                &*err,
                Error::Snmp {
                    status: ErrorStatus::TooBig,
                    ..
                }
            ),
            "expected TooBig, got: {err}"
        );
    }

    #[tokio::test]
    async fn get_next_many_bisects_on_too_big() {
        // Same as get_many test but for GETNEXT.
        let transport = TooBigTransport::new(3);
        let config = ClientConfig {
            auth: crate::Auth::v2c("public"),
            max_oids_per_request: 10,
            retry: crate::client::retry::Retry::none(),
            ..Default::default()
        };
        let client = Client::new(transport, config).expect("valid client config");

        let oids: Vec<Oid> = (0..8u32)
            .map(|i| Oid::from_slice(&[1, 3, 6, 1, i]))
            .collect();

        let result = client.get_next_many(&oids).await.unwrap();
        assert_eq!(result.varbinds.len(), 8);
    }

    // Batched path: get_many with more OIDs than max_per_request.
    #[tokio::test]
    async fn get_many_batched_preserves_truncated_response_offsets() {
        // max_oids_per_request = 10, request 12 OIDs, mock returns 1 per batch.
        // Request and response ranges remain globally meaningful after each under-count.
        let transport = TruncatingTransport::new(1);
        let config = ClientConfig {
            auth: crate::Auth::v2c("public"),
            max_oids_per_request: 10,
            retry: crate::client::retry::Retry::none(),
            ..Default::default()
        };
        let client = Client::new(transport, config).expect("valid client config");

        let oids: Vec<Oid> = (0..12u32)
            .map(|i| Oid::from_slice(&[1, 3, 6, 1, i]))
            .collect();

        let response = client.get_many(&oids).await.unwrap();
        assert_eq!(response.varbinds.len(), 2);
        assert_matches!(
            response.anomalies.as_slice(),
            [
                ResponseShapeAnomaly::Truncated { request_range, response_range, .. },
                ResponseShapeAnomaly::Truncated {
                    request_range: second_request,
                    response_range: second_response,
                    ..
                }
            ] if request_range == &(0..10)
                && response_range == &(0..1)
                && second_request == &(10..12)
                && second_response == &(1..2)
        );
    }

    #[tokio::test]
    async fn get_many_batched_preserves_inflated_response_offsets() {
        // max_oids_per_request = 10, request 12 OIDs, mock returns 12 per batch.
        let transport = TruncatingTransport::new(12);
        let config = ClientConfig {
            auth: crate::Auth::v2c("public"),
            max_oids_per_request: 10,
            retry: crate::client::retry::Retry::none(),
            ..Default::default()
        };
        let client = Client::new(transport, config).expect("valid client config");

        let oids: Vec<Oid> = (0..12u32)
            .map(|i| Oid::from_slice(&[1, 3, 6, 1, i]))
            .collect();

        let response = client.get_many(&oids).await.unwrap();
        assert_eq!(response.varbinds.len(), 24);
        assert_matches!(
            response.anomalies.as_slice(),
            [
                ResponseShapeAnomaly::Excess { request_range, response_range, .. },
                ResponseShapeAnomaly::Excess {
                    request_range: second_request,
                    response_range: second_response,
                    ..
                }
            ] if request_range == &(0..10)
                && response_range == &(0..12)
                && second_request == &(10..12)
                && second_response == &(12..24)
        );
    }

    // -------------------------------------------------------------------------
    // Mock transport returning a response with a configurable PDU type,
    // community, and message version, for response-validation tests.
    // -------------------------------------------------------------------------

    #[derive(Clone)]
    struct AdversarialTransport {
        pdu_type: PduType,
        community: &'static [u8],
        respond_as_v1: bool,
        first_candidate: Option<Bytes>,
        pending: Arc<Mutex<VecDeque<i32>>>,
    }

    impl AdversarialTransport {
        fn new(pdu_type: PduType, community: &'static [u8], respond_as_v1: bool) -> Self {
            Self {
                pdu_type,
                community,
                respond_as_v1,
                first_candidate: None,
                pending: Arc::new(Mutex::new(VecDeque::new())),
            }
        }
    }

    impl AdversarialTransport {
        fn recv(
            &self,
            _registration: crate::transport::RequestRegistration,
        ) -> impl std::future::Future<Output = Result<(Bytes, SocketAddr)>> + Send {
            let request_id = self.pending.lock().unwrap().pop_front().unwrap_or(1);
            let peer: SocketAddr = "127.0.0.1:161".parse().unwrap();
            let pdu = Pdu::standard(
                crate::pdu::StandardPduType::try_from(self.pdu_type).unwrap(),
                request_id,
                0,
                0,
                vec![VarBind::new(
                    Oid::from_slice(&[1, 3, 6, 1, 1]),
                    crate::value::Value::Integer(42),
                )],
            );
            let community = Bytes::from_static(self.community);
            let msg = if self.respond_as_v1 {
                CommunityMessage::v1(community, pdu)
            } else {
                CommunityMessage::v2c(community, pdu)
            }
            .unwrap();
            let encoded = msg.encode().unwrap();
            async move { Ok((encoded, peer)) }
        }
    }

    impl RequestTransport for AdversarialTransport {
        fn send(&self, data: bytes::Bytes) -> impl std::future::Future<Output = Result<()>> + Send {
            let request_id = crate::transport::extract_request_id(&data).unwrap_or(1);
            self.pending.lock().unwrap().push_back(request_id);
            async { Ok(()) }
        }

        fn request_with<T, F>(
            &self,
            data: bytes::Bytes,
            registration: crate::transport::RequestRegistration,
            validate: F,
        ) -> impl std::future::Future<Output = Result<T>> + Send
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<crate::transport::Candidate<T>> + Send,
        {
            // Deliver candidates directly so these cases exercise the client
            // checks independently of the transport correlation policy.
            let registration = crate::transport::RequestRegistration::test_unchecked(
                registration.request_id(),
                registration
                    .response_deadline
                    .saturating_duration_since(tokio::time::Instant::now()),
            );
            crate::transport::request_with_scripted(
                self,
                data,
                registration,
                move |registration| {
                    use futures_util::StreamExt as _;

                    let first = self
                        .first_candidate
                        .clone()
                        .map(|bytes| Ok((bytes, self.peer_addr())));
                    futures_util::stream::iter(first).chain(futures_util::stream::once(
                        async move { self.recv(registration).await },
                    ))
                },
                validate,
            )
        }

        fn peer_addr(&self) -> SocketAddr {
            "127.0.0.1:161".parse().unwrap()
        }

        fn local_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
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

    fn adversarial_client(
        pdu_type: PduType,
        community: &'static [u8],
        respond_as_v1: bool,
    ) -> Client<AdversarialTransport> {
        let transport = AdversarialTransport::new(pdu_type, community, respond_as_v1);
        let config = ClientConfig {
            auth: crate::Auth::v2c("public"),
            retry: crate::client::retry::Retry::none(),
            ..Default::default()
        };
        Client::new(transport, config).expect("valid client config")
    }

    #[tokio::test(start_paused = true)]
    async fn manager_counts_unsupported_versions_separately_from_correlation_failures() {
        let local =
            crate::LocalEngine::new(crate::AuthoritativeEngine::for_test("local-engine", 1))
                .unwrap();
        for wrong_version in [false, true] {
            let mut transport =
                AdversarialTransport::new(PduType::Response, b"other", wrong_version);
            transport.first_candidate = Some(Bytes::from_static(&[0x30, 3, 2, 1, 2]));
            let client = Client::new(
                transport,
                ClientConfig {
                    auth: crate::Auth::v2c("public"),
                    local_engine: Some(local.clone()),
                    retry: Retry::none(),
                    ..Default::default()
                },
            )
            .unwrap();
            let error = client.get(&oid!(1, 3, 6, 1, 1)).await.unwrap_err();
            assert!(matches!(*error, Error::Timeout(_)));
        }
        assert_eq!(local.snmp_in_pkts(), 4);
        assert_eq!(local.snmp_in_bad_versions(), 2);
        assert_eq!(local.snmp_in_bad_community_names(), 0);
    }

    /// Control: the adversarial transport is otherwise well-formed, so a
    /// Response PDU with the sent community passes validation.
    #[tokio::test]
    async fn response_validation_accepts_well_formed_response() {
        let client = adversarial_client(PduType::Response, b"public", false);
        let result = client.get(&Oid::from_slice(&[1, 3, 6, 1, 1])).await;
        assert!(result.is_ok(), "expected Ok, got: {:?}", result.err());
    }

    #[tokio::test]
    async fn community_response_validation_ignores_v3_before_accepting_same_attempt() {
        let mut transport = AdversarialTransport::new(PduType::Response, b"public", false);
        transport.first_candidate = Some(
            crate::message::V3Message::discovery_request(42, crate::MessageSize::new(484).unwrap())
                .unwrap()
                .encode()
                .unwrap(),
        );
        let client = Client::new(
            transport,
            ClientConfig {
                auth: crate::Auth::v2c("public"),
                retry: Retry::none(),
                ..ClientConfig::default()
            },
        )
        .unwrap();

        let response = client.get(&oid!(1, 3, 6, 1, 1)).await.unwrap();
        assert_eq!(response.metadata.received_messages.len(), 1);
        assert_eq!(response.single().unwrap().oid, oid!(1, 3, 6, 1, 1));
    }

    /// RFC 3416 Section 4.2: an echoed request-type PDU with a matching
    /// request-id is not a Response and must be rejected.
    #[tokio::test(start_paused = true)]
    async fn response_validation_rejects_echoed_request_pdu() {
        let client = adversarial_client(PduType::GetRequest, b"public", false);
        let err = client
            .get(&Oid::from_slice(&[1, 3, 6, 1, 1]))
            .await
            .unwrap_err();
        assert!(
            matches!(*err, Error::Timeout(_)),
            "expected Timeout after the rejected candidate, got: {err}"
        );
    }

    /// A custom transport cannot bypass the exact-match default.
    #[tokio::test(start_paused = true)]
    async fn response_validation_rejects_community_mismatch() {
        let client = adversarial_client(PduType::Response, b"other", false);
        let err = client
            .get(&Oid::from_slice(&[1, 3, 6, 1, 1]))
            .await
            .unwrap_err();
        let Error::Timeout(timeout) = *err else {
            panic!("expected timeout after the rejected candidate, got {err}");
        };
        let summary = timeout.rejections().expect("validator rejection");
        assert_eq!(summary.count(), 1);
        assert_eq!(
            summary.representative().stage(),
            crate::RejectionStage::Correlation
        );
        assert_eq!(
            summary.representative().reason(),
            &crate::RejectionReason::CommunityMismatch
        );
        assert!(!summary.representative().hmac_verified());
        assert_eq!(summary.representative().peer(), client.peer_addr());
    }

    #[tokio::test(start_paused = true)]
    async fn response_validation_rejects_unexpected_request_id() {
        let client = adversarial_client(PduType::Response, b"public", false);
        // Queue a stale reply ahead of the request's positive ID.
        let pending = &client.inner.transport.pending;
        pending.lock().unwrap().push_back(0);
        let err = client.get(&oid!(1, 3, 6, 1, 1)).await.unwrap_err();
        let Error::Timeout(timeout) = *err else {
            panic!("expected timeout after the rejected candidate, got {err}");
        };
        let summary = timeout.rejections().expect("validator rejection");
        let rejection = summary.representative();
        assert_eq!(rejection.stage(), crate::RejectionStage::Correlation);
        assert_eq!(
            rejection.reason(),
            &crate::RejectionReason::UnexpectedRequestId
        );
        let request_id = pending.lock().unwrap()[0];
        assert_eq!(rejection.request_id(), Some(request_id));
    }

    #[tokio::test]
    async fn response_validation_accepts_explicit_any_source_rewrite() {
        let transport = AdversarialTransport::new(PduType::Response, b"other", false);
        let config = ClientConfig {
            community_response_policy:
                crate::transport::CommunityResponsePolicy::AllowMismatchFromAnySource,
            retry: crate::client::retry::Retry::none(),
            ..Default::default()
        };
        let client = Client::new(transport, config).expect("valid client config");
        let result = client.get(&Oid::from_slice(&[1, 3, 6, 1, 1])).await;
        assert!(result.is_ok(), "expected Ok, got: {:?}", result.err());
    }

    /// A v1 response to a v2c request is rejected (version mismatch).
    #[tokio::test(start_paused = true)]
    async fn response_validation_rejects_version_mismatch() {
        let client = adversarial_client(PduType::Response, b"public", true);
        let err = client
            .get(&Oid::from_slice(&[1, 3, 6, 1, 1]))
            .await
            .unwrap_err();
        assert!(
            matches!(*err, Error::Timeout(_)),
            "expected Timeout after the rejected candidate, got: {err}"
        );
    }
}
