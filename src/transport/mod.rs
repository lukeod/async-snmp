//! Client transports, listener sources, and transport limits for SNMP.
//!
//! # Choose a transport
//!
//! | Goal | Approach |
//! | --- | --- |
//! | Poll a few targets over UDP | Call [`TargetClientBuilder::connect`](crate::TargetClientBuilder::connect). Each client gets its own local socket and receive loop. |
//! | Poll many UDP targets from one process | Create one [`UdpEndpoint`] and pass it to [`TargetClientBuilder::build_with`](crate::TargetClientBuilder::build_with) for each target. The clients share a socket and receive loop. |
//! | Carry larger messages or use a TCP-only network path | Call [`TargetClientBuilder::connect_tcp`](crate::TargetClientBuilder::connect_tcp) when the peer accepts SNMP over TCP. The connection carries BER-framed messages and supports concurrent exchanges. |
//! | Use a prebound UDP socket for client exchanges | Pass the socket to [`UdpEndpointBuilder::from_socket`]. Use this path to keep a provisioned port or apply socket options before handoff. |
//! | Configure a managed agent or receiver to listen on a local address | Use [`ListenerSource::udp`] for datagrams or [`ListenerSource::tcp`] to accept TCP connections. Add multiple sources to serve both protocols or bind multiple addresses. |
//! | Hand a bound socket to a managed agent or receiver | Use [`ListenerSource::udp_socket`] for a UDP socket or [`ListenerSource::tcp_listener`] for an acceptor. The service drives reception. |
//! | Control TCP socket setup before connecting | Pass a configured socket to [`TcpTransportBuilder::from_socket`] and set the target. Use [`TcpTransportBuilder::from_stream`] if the application has already connected or accepted the stream. |
//! | Choose UDP or TCP from runtime configuration | Configure the transport, convert its handle to [`BuiltinTransport`], and pass it to [`ClientBuilder::build_with_transport`](crate::ClientBuilder::build_with_transport) to get one client type. |
//! | Use application-specific client I/O | Implement [`RequestTransport`] and pass it to [`ClientBuilder::build_with_transport`](crate::ClientBuilder::build_with_transport). The implementation owns the target, I/O, and response correlation. |
//!
//! Use separate UDP endpoints when clients need different source ports or
//! independent shutdown and failure handling.
//!
//! # Set message sizes and buffering
//!
//! For UDP, keep requests and expected responses within the path MTU after IP
//! and UDP headers to avoid fragmentation. [`UdpEndpointBuilder::send_capacity`]
//! caps encoded outgoing messages. [`UdpEndpointBuilder::receive_capacity`]
//! sets the size advertised to SNMPv3 peers, while the library still accepts
//! datagrams up to its full UDP receive limit. [`UdpEndpointBuilder::max_message_size`]
//! sets both the advertisement and send cap. Tune the kernel socket queues with
//! [`UdpEndpointBuilder::recv_buffer_size`] and [`UdpEndpointBuilder::send_buffer_size`].
//! Increase the receive queue if bursts cause kernel drops.
//!
//! For TCP, [`TcpTransportBuilder::max_message_size`] caps incoming BER frames
//! and sets the advertised receive size. [`TcpTransportBuilder::send_capacity`]
//! caps outgoing messages. Set [`TcpOptions::max_buffered_bytes`] to at least
//! the sum of the two limits. The budget reserves the send capacity for writes.
//! Size the per-session [`TcpOptions::write_queue_capacity`] and
//! [`TcpOptions::max_in_flight`] for expected concurrency. For accepted
//! connections, apply limits through [`TcpListenerSource::session_options`]
//! and size the service-wide byte budget for concurrent sessions.

mod builtin;
pub(crate) mod dispatch;
#[cfg(all(test, feature = "agent"))]
mod dispatch_tests;
pub(crate) mod framing;
pub(crate) mod ingress;
mod manager;
pub use manager::{MessageDriver, MessageIo, MessageManager, MessagePeer};
#[cfg_attr(not(feature = "agent"), allow(dead_code))]
pub(crate) mod listener;
pub(crate) mod network;
#[cfg(all(test, feature = "agent"))]
mod shared_tcp_tests;
pub use listener::{BoundListener, ListenerSource, TcpListenerSource};
pub(crate) mod observation;
pub use observation::{
    DEFAULT_OBSERVATION_CAPACITY, MessageDisposition, ObservationEvent, ObservationReceiver,
    ObservationStats, SentMessageInfo, TransportObserver,
};
mod received;
pub use received::*;
mod tcp;
mod udp;
#[cfg(target_os = "openbsd")]
pub(crate) mod udp_buffer;
mod udp_core;
pub(crate) mod udp_error;

pub use builtin::*;
pub use tcp::*;
pub use udp::*;

use crate::Community;
use crate::DecodeConfig;
use crate::ber::length::parse_ber_length;
use crate::error::Error;
use crate::error::Result;
use crate::message_size::ReceiveLimits;
use crate::version::{CommunityVersion, Version};
use bytes::Bytes;
use std::collections::BTreeSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::{Duration, Instant};

/// Global request ID counter, initialized with a cryptographically random seed.
///
/// Using a global counter ensures request IDs are unique across all
/// transports within the process, preventing collisions when multiple
/// transports exist or when sockets are rapidly recreated.
static REQUEST_ID_COUNTER: LazyLock<AtomicI32> =
    LazyLock::new(|| AtomicI32::new(request_id_seed_with(getrandom::fill)));

static CORRELATION_WINDOW_ID: AtomicU64 = AtomicU64::new(1);

/// Exchange-lifetime ownership for a sequence of V3 retry registrations.
pub(crate) struct CorrelationWindow {
    id: u64,
    udp_cores: Mutex<Vec<Weak<udp_core::UdpCore>>>,
    udp_admission: tokio::sync::Mutex<
        std::collections::HashMap<EndpointId, Arc<tokio::sync::OwnedSemaphorePermit>>,
    >,
}

impl CorrelationWindow {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            id: CORRELATION_WINDOW_ID.fetch_add(1, Ordering::Relaxed),
            udp_cores: Mutex::new(Vec::new()),
            udp_admission: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    pub(crate) const fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn register_udp_core(&self, core: &Arc<udp_core::UdpCore>) {
        let mut cores = self
            .udp_cores
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        cores.retain(|registered| registered.strong_count() > 0);
        let weak = Arc::downgrade(core);
        if !cores.iter().any(|registered| registered.ptr_eq(&weak)) {
            cores.push(weak);
        }
    }
}

impl std::fmt::Debug for CorrelationWindow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CorrelationWindow")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Drop for CorrelationWindow {
    fn drop(&mut self) {
        let cores = self
            .udp_cores
            .get_mut()
            .unwrap_or_else(|error| error.into_inner());
        for core in cores.iter().filter_map(Weak::upgrade) {
            core.remove_window(self.id);
        }
    }
}

fn request_id_seed_with(
    mut fill: impl FnMut(&mut [u8]) -> std::result::Result<(), getrandom::Error>,
) -> i32 {
    let mut buf = [0u8; 4];
    if let Err(error) = fill(&mut buf) {
        tracing::warn!(target: "async_snmp::transport", %error, "OS random source unavailable; using deterministic request ID seed");
        buf = 1_i32.to_ne_bytes();
    }
    i32::from_ne_bytes(buf)
}

/// Allocate a globally unique request ID.
///
/// Returns a positive non-zero i32 (range 1..=2,147,483,647) that is unique
/// within this process. Per RFC 1157/3412, request-id/msgID is defined as
/// INTEGER (0..2,147,483,647), and some implementations may not handle negative
/// values correctly.
///
/// The counter is seeded with random bytes to minimize collision risk across
/// process restarts.
pub fn alloc_request_id() -> i32 {
    loop {
        let id = REQUEST_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
        let id = id & 0x7FFF_FFFF;
        if id != 0 {
            return id;
        }
    }
}

/// Policy for correlating SNMPv1/v2c responses whose community was rewritten.
///
/// Response versions always have to match. UDP strict-source checking is an
/// independent control and, when enabled, rejects every off-target response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CommunityResponsePolicy {
    /// Require byte-for-byte equality with the request community.
    #[default]
    Exact,
    /// Accept a rewritten community only from the configured target.
    ///
    /// An off-target response whose community matches exactly remains accepted
    /// when UDP strict-source checking is disabled.
    AllowMismatchFromTarget,
    /// Accept a rewritten community from any source.
    ///
    /// With permissive UDP source checking this explicitly accepts both peer
    /// and community mismatches and therefore weakens spoof resistance.
    AllowMismatchFromAnySource,
}

/// Protocol-specific response identity held inside a request registration.
#[derive(Debug, Clone)]
pub(crate) enum ResponseCorrelation {
    /// SNMPv1/v2c responses must match this version and community policy.
    Community {
        /// Expected SNMP version.
        version: Version,
        /// Community sent in the request.
        community: Community,
        /// Policy for safely accepting a rewritten community.
        policy: CommunityResponsePolicy,
    },
    /// SNMPv3 correlation uses msgID and its existing authenticated checks.
    V3,
    #[cfg(test)]
    Unchecked,
}

/// Correlation metadata for an in-flight request.
///
/// Construct registrations with [`Self::community`] or [`Self::v3`]. Identity,
/// community, and deadline metadata is read-only after construction; aliases
/// are normalized and bounded by [`Self::with_aliases`].
///
/// ```compile_fail
/// use async_snmp::RequestRegistration;
/// use tokio::time::{Duration, Instant};
///
/// let mut registration = RequestRegistration::v3(7, Instant::now() + Duration::from_secs(1));
/// registration.request_id = 8;
/// ```
///
/// Protocol-specific correlation details are intentionally internal rather
/// than a separately constructible public enum:
///
/// ```compile_fail
/// use async_snmp::transport::ResponseCorrelation;
/// ```
///
/// Community registrations accept only [`CommunityVersion`], so an SNMPv3
/// registration cannot be constructed through the community API:
///
/// ```compile_fail
/// use async_snmp::{CommunityResponsePolicy, RequestRegistration, Version};
/// use bytes::Bytes;
/// use tokio::time::{Duration, Instant};
///
/// RequestRegistration::community(
///     7,
///     Instant::now() + Duration::from_secs(1),
///     Version::V3,
///     Bytes::from_static(b"public"),
///     CommunityResponsePolicy::Exact,
/// );
/// ```
#[derive(Debug, Clone)]
pub struct RequestRegistration {
    udp_admission: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
    pub(crate) classification_security: Option<Arc<ResponseSecurityContext>>,
    /// Request ID (v1/v2c) or msgID (v3).
    request_id: i32,
    /// Admission and writing must finish by this deadline.
    send_deadline: tokio::time::Instant,
    /// Sent SNMPv3 requests may receive candidates during retry backoff.
    pub(crate) response_deadline: tokio::time::Instant,
    /// Protocol-specific response identity.
    correlation: ResponseCorrelation,
    /// Decode configuration snapshot used by correlation and validation.
    decode_config: DecodeConfig,
    /// Prior transmission IDs that may still receive a response for this operation.
    aliases: BTreeSet<i32>,
    /// Internal lifetime shared by registrations in one V3 retry window.
    correlation_window: Option<Arc<CorrelationWindow>>,
}

/// Built-in client context used only for shared-endpoint classification. The
/// exchange validator remains responsible for complete response acceptance.
#[derive(Debug)]
pub(crate) struct ResponseSecurityContext {
    pub(crate) usm: crate::v3::UsmConfig,
    pub(crate) engine_id: Option<Bytes>,
}

impl RequestRegistration {
    /// Construct v1/v2c registration metadata.
    #[must_use]
    pub fn community(
        request_id: i32,
        deadline: tokio::time::Instant,
        version: CommunityVersion,
        community: impl Into<Community>,
        policy: CommunityResponsePolicy,
    ) -> Self {
        Self {
            request_id,
            send_deadline: deadline,
            response_deadline: deadline,
            correlation: ResponseCorrelation::Community {
                version: version.into(),
                community: community.into(),
                policy,
            },
            decode_config: DecodeConfig::DEFAULT,
            aliases: BTreeSet::new(),
            correlation_window: None,
            udp_admission: None,
            classification_security: None,
        }
    }

    /// Construct SNMPv3 registration metadata.
    #[must_use]
    pub fn v3(request_id: i32, deadline: tokio::time::Instant) -> Self {
        Self {
            request_id,
            send_deadline: deadline,
            response_deadline: deadline,
            correlation: ResponseCorrelation::V3,
            decode_config: DecodeConfig::DEFAULT,
            aliases: BTreeSet::new(),
            correlation_window: None,
            udp_admission: None,
            classification_security: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn test_unchecked(request_id: i32, timeout: Duration) -> Self {
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(tokio::time::Instant::now);
        Self {
            request_id,
            send_deadline: deadline,
            response_deadline: deadline,
            correlation: ResponseCorrelation::Unchecked,
            decode_config: DecodeConfig::DEFAULT,
            aliases: BTreeSet::new(),
            correlation_window: None,
            udp_admission: None,
            classification_security: None,
        }
    }

    pub(crate) fn with_classification_usm(
        mut self,
        config: crate::v3::UsmConfig,
        engine_id: Option<Bytes>,
    ) -> Self {
        self.classification_security = Some(Arc::new(ResponseSecurityContext {
            usm: config,
            engine_id,
        }));
        self
    }

    /// Attach prior transmission IDs to this registration.
    ///
    /// The primary ID and duplicate aliases are omitted so transports can
    /// reserve and correlate one coherent set of IDs.
    pub fn with_aliases(mut self, aliases: impl IntoIterator<Item = i32>) -> Result<Self> {
        let aliases: BTreeSet<_> = aliases
            .into_iter()
            .filter(|alias| *alias != self.request_id)
            .collect();
        if aliases.len() > crate::client::MAX_RETRIES as usize {
            return Err(Error::Config(
                format!(
                    "request aliases exceed retry limit {}",
                    crate::client::MAX_RETRIES
                )
                .into(),
            )
            .boxed());
        }
        self.aliases = aliases;
        Ok(self)
    }

    /// Attach the decode configuration snapshot used for this exchange.
    ///
    /// The default is [`DecodeConfig::DEFAULT`], matching the client decode
    /// default. Compatible correlation accepts a bounded UDP datagram suffix
    /// after one complete declared SNMP message TLV as an explicit deviation
    /// from RFC 3417's one-message-per-datagram mapping. Strict correlation
    /// rejects such a suffix before invoking the response validator. In either
    /// mode, identity fields are read only from the declared top-level envelope.
    #[must_use]
    pub const fn with_decode_config(mut self, config: DecodeConfig) -> Self {
        self.decode_config = config;
        self
    }

    pub(crate) fn with_correlation_window(mut self, window: Arc<CorrelationWindow>) -> Self {
        self.correlation_window = Some(window);
        self
    }

    pub(crate) fn correlation_window(&self) -> Option<&Arc<CorrelationWindow>> {
        self.correlation_window.as_ref()
    }

    pub(crate) fn clear_correlation_window(&mut self) {
        self.correlation_window = None;
    }

    /// Decode configuration used by correlation and full validation.
    #[must_use]
    pub const fn decode_config(&self) -> DecodeConfig {
        self.decode_config
    }

    /// Primary request ID (v1/v2c) or message ID (v3).
    #[must_use]
    pub const fn request_id(&self) -> i32 {
        self.request_id
    }

    /// Deadline for receiving and validating a response.
    #[must_use]
    pub const fn deadline(&self) -> tokio::time::Instant {
        self.response_deadline
    }

    pub(crate) fn with_response_deadline(mut self, deadline: tokio::time::Instant) -> Self {
        debug_assert!(deadline >= self.send_deadline);
        self.response_deadline = deadline;
        self
    }

    /// Prior transmission IDs accepted for this operation.
    #[must_use]
    pub fn aliases(&self) -> &BTreeSet<i32> {
        &self.aliases
    }

    /// Evaluate transport-level response identity without consuming the exchange.
    ///
    /// This checks the outer request ID (or SNMPv3 `msgID`) against the primary
    /// ID and aliases, verifies the registered protocol version, and applies
    /// the configured community response policy. Pass whether the received
    /// peer matches the target under the transport's address comparison rules.
    ///
    /// A matching identity is only a candidate. Callers must still decode and
    /// validate the response PDU and, for SNMPv3, perform the required security
    /// and scoped-PDU checks before accepting it.
    #[must_use]
    pub fn evaluate_response_identity(&self, data: &[u8], matches: bool) -> ResponseIdentity {
        self.evaluate_with_envelope(data, None, matches)
    }

    fn evaluate_with_envelope(
        &self,
        data: &[u8],
        envelope: Option<CorrelationEnvelope>,
        source_is_target: bool,
    ) -> ResponseIdentity {
        #[cfg(test)]
        if envelope.is_none() && matches!(self.correlation, ResponseCorrelation::Unchecked) {
            return ResponseIdentity::Match;
        }
        let Some(envelope) = envelope.or_else(|| CorrelationEnvelope::parse(data)) else {
            return ResponseIdentity::Reject(CorrelationRejection::MalformedEnvelope);
        };
        if !self.decode_config.trailing_bytes && envelope.content_end != data.len() {
            return ResponseIdentity::Reject(CorrelationRejection::TrailingBytes);
        }
        let Some(response_id) = envelope.request_id(data) else {
            return ResponseIdentity::Reject(CorrelationRejection::MissingIdentifier);
        };
        if response_id != self.request_id && !self.aliases.contains(&response_id) {
            return ResponseIdentity::Reject(CorrelationRejection::IdentifierMismatch);
        }

        self.correlation.evaluate(data, envelope, source_is_target)
    }
}

/// Result of evaluating immutable transport-level response identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseIdentity {
    /// The registered outer ID, version, and community matched exactly.
    Match,
    /// The outer ID and version matched, and the community rewrite policy
    /// explicitly accepted a different community.
    AcceptedCommunityMismatch,
    /// The packet did not match the registered response identity.
    Reject(CorrelationRejection),
}

/// Why an input could not be correlated to an outstanding exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CorrelationRejection {
    /// The outer envelope did not identify a supported protocol.
    MalformedEnvelope,
    /// The active decode policy forbids bytes after the outer envelope.
    TrailingBytes,
    /// The PDU request ID or SNMPv3 message ID could not be read.
    MissingIdentifier,
    /// The identifier was outside the registration and its aliases.
    IdentifierMismatch,
    /// The envelope indicated a different protocol version.
    VersionMismatch,
    /// The received community did not satisfy the registration policy.
    CommunityMismatch,
    /// The built-in transport's strict source policy rejected the sending peer.
    SourceMismatch,
}

impl ResponseCorrelation {
    fn evaluate(
        &self,
        data: &[u8],
        envelope: CorrelationEnvelope,
        source_is_target: bool,
    ) -> ResponseIdentity {
        #[cfg(test)]
        if matches!(self, Self::Unchecked) {
            return ResponseIdentity::Match;
        }

        let Self::Community {
            version,
            community,
            policy,
        } = self
        else {
            return if envelope.version == Version::V3 {
                ResponseIdentity::Match
            } else {
                ResponseIdentity::Reject(CorrelationRejection::VersionMismatch)
            };
        };

        if envelope.version != *version {
            return ResponseIdentity::Reject(CorrelationRejection::VersionMismatch);
        }
        let Some((_, actual_community)) = envelope.community_identity(data) else {
            return ResponseIdentity::Reject(CorrelationRejection::MissingIdentifier);
        };
        if community.matches(actual_community) {
            return ResponseIdentity::Match;
        }
        match policy {
            CommunityResponsePolicy::Exact => {
                ResponseIdentity::Reject(CorrelationRejection::CommunityMismatch)
            }
            CommunityResponsePolicy::AllowMismatchFromTarget if source_is_target => {
                ResponseIdentity::AcceptedCommunityMismatch
            }
            CommunityResponsePolicy::AllowMismatchFromAnySource => {
                ResponseIdentity::AcceptedCommunityMismatch
            }
            CommunityResponsePolicy::AllowMismatchFromTarget => {
                ResponseIdentity::Reject(CorrelationRejection::CommunityMismatch)
            }
        }
    }
}

pub(crate) fn trace_correlation_rejection(
    info: crate::ReceivedMessageInfo,
    version: Option<Version>,
    wire_id: Option<i32>,
    reason: CorrelationRejection,
    routing: &'static str,
    disposition: MessageDisposition,
) {
    let (request_id, message_id) = correlation_ids(version, wire_id);
    tracing::debug!(
        target: "async_snmp::transport",
        stage = "correlation",
        ?reason,
        routing,
        ?disposition,
        peer = %info.peer_addr(),
        transport = ?info.transport(),
        request_id,
        message_id,
        "response correlation rejected"
    );
}

fn correlation_ids(version: Option<Version>, wire_id: Option<i32>) -> (Option<i32>, Option<i32>) {
    match version {
        Some(Version::V3) => (None, wire_id),
        Some(Version::V1 | Version::V2c) => (wire_id, None),
        None => (None, None),
    }
}

pub(crate) fn diagnostic_ids(data: &[u8]) -> (Option<i32>, Option<i32>) {
    CorrelationEnvelope::parse(data)
        .map(|envelope| correlation_ids(Some(envelope.version), envelope.request_id(data)))
        .unwrap_or_default()
}

fn trace_missing_correlation_identity(data: &[u8], info: crate::ReceivedMessageInfo) {
    let envelope = CorrelationEnvelope::parse(data);
    let reason = if envelope.is_some() {
        CorrelationRejection::MissingIdentifier
    } else {
        CorrelationRejection::MalformedEnvelope
    };
    trace_correlation_rejection(
        info,
        envelope.map(|e| e.version),
        None,
        reason,
        "discarded",
        MessageDisposition::Malformed,
    );
}

#[cfg(test)]
static_assertions::assert_not_impl_any!(
    ResponseCorrelation: PartialEq,
    Eq,
    PartialOrd,
    Ord,
    std::hash::Hash
);

/// Result of validating a correlated response candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Candidate<T> {
    /// Accept this candidate and complete the exchange.
    Accept(T),
    /// Ignore this candidate and continue waiting under the original deadline.
    Reject,
}

/// Client-side transport abstraction.
///
/// All transports implement this trait uniformly. For shared transports,
/// handles (not the pool itself) implement RequestTransport. A response that fails the
/// registered correlation metadata or the caller's validator must be ignored
/// without consuming the pending request or extending its deadline.
///
/// `request_with` is required from every implementation, including implementations
/// compiled as part of this crate's unit tests:
///
/// ```compile_fail,E0046
/// use async_snmp::{ReceiveLimits, RequestTransport, Result};
/// use std::net::{Ipv4Addr, SocketAddr};
///
/// struct IncompleteTransport;
///
/// impl RequestTransport for IncompleteTransport {
///     async fn send(&self, _data: bytes::Bytes) -> Result<()> { Ok(()) }
///
///     fn peer_addr(&self) -> SocketAddr {
///         SocketAddr::from((Ipv4Addr::LOCALHOST, 161))
///     }
///
///     fn local_addr(&self) -> SocketAddr {
///         SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
///     }
///
///     fn is_reliable(&self) -> bool { true }
///     fn receive_limits(&self) -> ReceiveLimits { ReceiveLimits::tcp(8192).unwrap() }
///     fn send_capacity(&self) -> usize { usize::MAX }
/// }
/// ```
pub trait RequestTransport: Send + Sync {
    /// Send owned encoded data to the target.
    ///
    /// Ownership lets queued stream writers retain the encoded allocation without
    /// copying it. Clone [`Bytes`] when retaining a request for another attempt.
    /// Implementations that return a finite [`send_capacity`](Self::send_capacity)
    /// must reject larger data with
    /// [`Error::OutboundMessageTooLarge`]
    /// before performing transport I/O. This applies to direct `send` calls;
    /// [`request_with`](Self::request_with) implementations must enforce the
    /// same check for request/response exchanges.
    fn send(&self, data: bytes::Bytes) -> impl Future<Output = Result<()>> + Send;

    /// Send data under one total timeout.
    ///
    /// The timeout starts when this future is first polled and includes any
    /// transport-internal queueing as well as the actual write. The default
    /// implementation applies a deadline around [`send`](Self::send). Stream transports may
    /// override this to distinguish expiry before stream I/O from expiry after
    /// a partially completed write.
    fn send_with_timeout(
        &self,
        data: bytes::Bytes,
        timeout: Duration,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            crate::message_size::enforce_outbound_size(data.len(), self.send_capacity())?;
            checked_deadline(timeout, "transport send timeout")?;
            let deadline = tokio::time::Instant::now()
                .checked_add(timeout)
                .ok_or_else(|| {
                    Error::Config(
                        "transport send timeout exceeds the representable deadline".into(),
                    )
                    .boxed()
                })?;
            if tokio::time::Instant::now() >= deadline {
                return Err(
                    Error::Timeout(crate::Timeout::new(self.peer_addr(), timeout, 0)).boxed(),
                );
            }
            tokio::time::timeout_at(deadline, self.send(data))
                .await
                .map_err(|_| {
                    Error::Timeout(crate::Timeout::new(self.peer_addr(), timeout, 0)).boxed()
                })?
        }
    }

    /// Send owned encoded request data and wait until the validator accepts a response.
    ///
    /// This is the required complete request/response extension hook. The
    /// implementation must install the primary identity and every alias before
    /// sending, use [`RequestRegistration::deadline`] across queueing, write,
    /// candidate rejection, and response wait, and remove all registration
    /// state on every completion or cancellation path. Identity-correlated
    /// candidates must pass through `validate` as a [`ReceivedPacket`] retaining
    /// their original bytes and receive metadata; `packet.info().received_len()`
    /// must equal `packet.bytes().len()`. Capture the timestamp
    /// at complete-message receipt, before correlation or validation. Construct
    /// receive metadata once per input and preserve its reception identity when
    /// passing the same candidate through different processing stages. Custom
    /// transports construct [`ReceivedMessageInfo`] and wrap the original bytes
    /// with [`ReceivedPacket::new`], without internal reply capabilities.
    /// Validators may use [`ReceivedPacket::into_parts`] to take both values.
    /// Rejection continues under the
    /// same deadline. Reliable transports must retain independent framing
    /// ownership when a caller is cancelled. A started write must finish its
    /// frame under its existing deadline or make the connection unusable.
    fn request_with<T, F>(
        &self,
        data: bytes::Bytes,
        registration: RequestRegistration,
        validate: F,
    ) -> impl Future<Output = Result<T>> + Send
    where
        T: Send,
        F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send;

    /// Wait for closure while the client is between transport operations.
    fn closed(&self) -> impl Future<Output = Box<Error>> + Send {
        std::future::pending()
    }

    /// The peer address for this transport.
    fn peer_addr(&self) -> SocketAddr;

    /// Local bind address.
    fn local_addr(&self) -> SocketAddr;

    /// IPv4 address to put in an originated SNMPv1 Trap header.
    ///
    /// The default uses the bound IPv4 address, including IPv4-mapped IPv6,
    /// and returns `0.0.0.0` when no IPv4 address is available. Transports
    /// with a wildcard bind can override this to select a source for the peer.
    fn notification_source_ipv4(&self) -> Result<Ipv4Addr> {
        Ok(match self.local_addr().ip().to_canonical() {
            IpAddr::V4(address) => address,
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        })
    }

    /// Allocate the next request ID.
    ///
    /// Default uses the global allocator for process-wide uniqueness.
    fn alloc_request_id(&self) -> i32 {
        alloc_request_id()
    }

    /// Whether this is a reliable transport (TCP/TLS).
    ///
    /// When true, Client skips retries (transport guarantees delivery or failure).
    /// When false (UDP/DTLS), Client retries on timeout.
    fn is_reliable(&self) -> bool;

    /// Validated local receive limits for this transport.
    ///
    /// The advertised value is wire-valid for SNMPv3. The accepted value is
    /// the hard total-input bound and may be slightly larger for bounded UDP
    /// receive-side tolerance.
    fn receive_limits(&self) -> ReceiveLimits;

    /// Maximum exact encoded message size that this transport sends.
    ///
    /// This is independent of [`receive_limits`](Self::receive_limits), whose
    /// advertised value describes what the local endpoint can receive. Use
    /// `usize::MAX` if the transport has no smaller outbound limit. Implementors
    /// with a finite limit must enforce it in direct [`send`](Self::send) calls and in
    /// [`request_with`](Self::request_with) before starting receive-side work.
    fn send_capacity(&self) -> usize;
}

/// Adapt a unit-test double's scripted response stream to the full
/// [`RequestTransport::request_with`] contract.
///
/// The script is installed before sending. Candidate polling starts after the
/// send completes, allowing scripted doubles to construct responses from the
/// sent request. Identity and validation rejections retain the original
/// deadline and advance to the next candidate. Once the script is exhausted,
/// the adapter remains pending until that deadline instead of manufacturing an
/// immediate timeout. Script errors are fatal, matching transport receive or
/// framing errors.
#[cfg(test)]
pub(crate) async fn request_with_scripted<T, F, R, S, U>(
    transport: &U,
    data: bytes::Bytes,
    registration: RequestRegistration,
    script: R,
    mut validate: F,
) -> Result<T>
where
    T: Send,
    F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
    R: FnOnce(RequestRegistration) -> S + Send,
    S: futures_core::Stream<Item = Result<(Bytes, SocketAddr)>> + Send,
    U: RequestTransport + ?Sized,
{
    use futures_util::StreamExt;

    crate::message_size::enforce_outbound_size(data.len(), transport.send_capacity())?;
    let started = tokio::time::Instant::now();
    let send_deadline = registration.send_deadline;
    let deadline = registration.response_deadline;
    let timeout = deadline.saturating_duration_since(started);
    let target = transport.peer_addr();

    let timeout_error = || Error::Timeout(crate::Timeout::new(target, timeout, 0)).boxed();

    // Match the production transports' precedence: an exhausted deadline wins
    // over a ready or malformed candidate and the scripted source is untouched.
    if tokio::time::Instant::now() >= send_deadline {
        return Err(timeout_error());
    }

    // Install the script before sending so resources it owns are cleaned up if
    // the request is cancelled during the write.
    let candidates = script(registration.clone());
    tokio::pin!(candidates);
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(send_deadline) => return Err(timeout_error()),
        result = transport.send(data) => result?,
    }

    if tokio::time::Instant::now() >= deadline {
        return Err(timeout_error());
    }

    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err(timeout_error());
        }

        let Some(candidate) = tokio::time::timeout_at(deadline, candidates.next())
            .await
            .map_err(|_| timeout_error())?
        else {
            // Exhaustion means no more packets are currently scripted, not
            // that the transport deadline elapsed. Retain the in-flight
            // operation until its original absolute deadline.
            tokio::time::sleep_until(deadline).await;
            return Err(timeout_error());
        };
        let (data, source) = candidate?;

        if matches!(
            registration.evaluate_response_identity(&data, source == target),
            ResponseIdentity::Reject(_)
        ) {
            continue;
        }
        let info = crate::ReceivedMessageInfo::udp(
            crate::EndpointId::new(),
            transport.local_addr(),
            source,
            None,
            tokio::time::Instant::now(),
            data.len(),
        );
        match validate(crate::ReceivedPacket::new(data, info))? {
            Candidate::Accept(value) => return Ok(value),
            Candidate::Reject => {}
        }
    }
}

#[cfg(test)]
mod cfg_test_transport_contract {
    use super::{
        Candidate, ReceivedPacket, RequestRegistration, RequestTransport, request_with_scripted,
    };
    use crate::{DecodeError, DecodeErrorKind, Error, ReceiveLimits, Result, UDP_RECEIVE_LIMITS};
    use bytes::Bytes;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/common/transport_contract.rs"
    ));

    #[test]
    fn transport_trait_surface_is_not_conditionally_compiled() {
        let source = include_str!("mod.rs").replace("\r\n", "\n");
        let (_, trait_and_after) = source
            .split_once("pub trait RequestTransport: Send + Sync {")
            .expect("RequestTransport trait declaration");
        let (trait_body, _) = trait_and_after
            .split_once("\n}\n\n/// Adapt a unit-test double")
            .expect("end of RequestTransport trait");

        assert_eq!(trait_body.matches("fn request_with").count(), 1);
        assert!(!trait_body.contains("fn recv("));
        assert!(!trait_body.contains("fn recv_with"));
        assert!(!trait_body.contains("fn request("));
        assert!(!trait_body.contains("#[cfg("));
    }

    fn target() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 161))
    }

    fn deadline_after(timeout: Duration) -> tokio::time::Instant {
        tokio::time::Instant::now() + timeout
    }

    fn timeout_fields(error: &Error) -> (SocketAddr, Duration, u32) {
        match error {
            Error::Timeout(timeout) => (timeout.target(), timeout.elapsed(), timeout.retries()),
            other => panic!("expected timeout, got {other}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn scripted_adapter_checks_zero_deadline_before_setup_and_bounds_pending_source() {
        let source_starts = Arc::new(AtomicUsize::new(0));
        let starts = Arc::clone(&source_starts);
        let error = request_with_scripted(
            &ContractTransport,
            bytes::Bytes::from_static(b"request"),
            RequestRegistration::test_unchecked(1, Duration::ZERO),
            move |_| {
                futures_util::stream::once(async move {
                    starts.fetch_add(1, Ordering::Relaxed);
                    Ok((Bytes::from_static(b"ready"), target()))
                })
            },
            |_| Ok(Candidate::Accept(())),
        )
        .await
        .unwrap_err();
        assert_eq!(timeout_fields(&error), (target(), Duration::ZERO, 0));
        assert_eq!(source_starts.load(Ordering::Relaxed), 0);

        let source_starts = Arc::new(AtomicUsize::new(0));
        let starts = Arc::clone(&source_starts);
        let receive = request_with_scripted(
            &ContractTransport,
            bytes::Bytes::from_static(b"request"),
            RequestRegistration::test_unchecked(2, Duration::from_secs(5)),
            move |_| {
                starts.fetch_add(1, Ordering::Relaxed);
                futures_util::stream::pending::<Result<(Bytes, SocketAddr)>>()
            },
            |_| Ok(Candidate::Accept(())),
        );
        tokio::pin!(receive);

        assert!(futures::poll!(receive.as_mut()).is_pending());
        tokio::time::advance(Duration::from_secs(5)).await;
        let error = match futures::poll!(receive.as_mut()) {
            std::task::Poll::Ready(Err(error)) => error,
            result => panic!("expired receive did not return timeout: {result:?}"),
        };
        assert_eq!(
            timeout_fields(&error),
            (target(), Duration::from_secs(5), 0)
        );
        assert_eq!(source_starts.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn scripted_adapter_skips_identity_and_validator_rejections_before_accepting() {
        const RESPONSE: &[u8] = &[
            0x30, 0x1c, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa2,
            0x0f, 0x02, 0x02, 0x30, 0x39, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x03, 0x30,
            0x01, 0x00,
        ];
        let registration = RequestRegistration::community(
            12_345,
            deadline_after(Duration::from_secs(1)),
            crate::CommunityVersion::V2c,
            Bytes::from_static(b"public"),
            crate::CommunityResponsePolicy::Exact,
        );
        let mut wrong_identity = RESPONSE.to_vec();
        wrong_identity[18] = 0x38;
        let candidates: Vec<Result<(Bytes, SocketAddr)>> = vec![
            Ok((Bytes::from_static(b"malformed"), target())),
            Ok((Bytes::from(wrong_identity), target())),
            Ok((Bytes::from_static(RESPONSE), target())),
            Ok((Bytes::from_static(RESPONSE), target())),
        ];
        let mut validations = 0;

        let accepted = request_with_scripted(
            &ContractTransport,
            bytes::Bytes::from_static(b"request"),
            registration,
            move |_| futures_util::stream::iter(candidates),
            |packet| {
                let (data, _) = packet.into_parts();
                validations += 1;
                if validations == 1 {
                    Ok(Candidate::Reject)
                } else {
                    Ok(Candidate::Accept(data))
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(accepted, Bytes::from_static(RESPONSE));
        assert_eq!(validations, 2);
    }

    #[tokio::test]
    async fn scripted_adapter_propagates_receive_errors() {
        let malformed = Error::Decode(
            DecodeError::new(
                0,
                DecodeErrorKind::UnexpectedTag {
                    expected: 0x30,
                    actual: 0x31,
                },
            )
            .with_peer(target()),
        )
        .boxed();
        let candidates: Vec<Result<(Bytes, SocketAddr)>> = vec![Err(malformed)];
        let validated = Arc::new(AtomicBool::new(false));
        let was_validated = Arc::clone(&validated);

        let error = request_with_scripted(
            &ContractTransport,
            bytes::Bytes::from_static(b"request"),
            RequestRegistration::test_unchecked(3, Duration::from_secs(1)),
            move |_| futures_util::stream::iter(candidates),
            move |packet| {
                let (_, _) = packet.into_parts();
                was_validated.store(true, Ordering::Relaxed);
                Ok(Candidate::Accept(()))
            },
        )
        .await
        .unwrap_err();

        assert!(matches!(
            *error,
            Error::Decode(DecodeError {
                kind: DecodeErrorKind::UnexpectedTag {
                    expected: 0x30,
                    actual: 0x31
                },
                peer: Some(peer),
                ..
            }) if peer == target()
        ));
        assert!(!validated.load(Ordering::Relaxed));
    }

    #[tokio::test(start_paused = true)]
    async fn scripted_adapter_exhaustion_waits_only_original_remaining_budget() {
        let configured_timeout = Duration::from_secs(10);
        let started = tokio::time::Instant::now();
        let receive = tokio::spawn(request_with_scripted(
            &ContractTransport,
            bytes::Bytes::from_static(b"request"),
            RequestRegistration::test_unchecked(4, configured_timeout),
            move |_| {
                futures_util::stream::once(async {
                    tokio::time::sleep(Duration::from_secs(4)).await;
                    Ok((Bytes::from_static(b"rejected"), target()))
                })
            },
            |_| Ok::<_, Box<Error>>(Candidate::<()>::Reject),
        ));

        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert!(!receive.is_finished());

        tokio::time::advance(Duration::from_secs(1)).await;
        let error = receive.await.unwrap().unwrap_err();
        assert_eq!(tokio::time::Instant::now() - started, configured_timeout);
        assert_eq!(timeout_fields(&error), (target(), configured_timeout, 0));
    }

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn dropping_scripted_adapter_cleans_up_installed_source_before_candidate_poll() {
        let started = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let source_started = Arc::clone(&started);
        let source_dropped = Arc::clone(&dropped);
        let mut receive = Box::pin(request_with_scripted(
            &ContractTransport,
            bytes::Bytes::from_static(b"request"),
            RequestRegistration::test_unchecked(5, Duration::from_secs(30)),
            move |_| {
                source_started.store(true, Ordering::Relaxed);
                let drop_flag = DropFlag(source_dropped);
                futures_util::stream::once(async move {
                    let _drop_flag = drop_flag;
                    std::future::pending::<Result<(Bytes, SocketAddr)>>().await
                })
            },
            |_| Ok(Candidate::Accept(())),
        ));

        assert!(futures::poll!(receive.as_mut()).is_pending());
        assert!(started.load(Ordering::Relaxed));
        assert!(!dropped.load(Ordering::Relaxed));

        drop(receive);
        assert!(dropped.load(Ordering::Relaxed));
    }

    #[derive(Clone)]
    struct ScriptedRequestTransport {
        registered: Arc<AtomicBool>,
        sent: Arc<AtomicBool>,
    }

    impl RequestTransport for ScriptedRequestTransport {
        async fn send(&self, _data: bytes::Bytes) -> Result<()> {
            assert!(self.registered.load(Ordering::Relaxed));
            self.sent.store(true, Ordering::Relaxed);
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
            let registered = Arc::clone(&self.registered);
            let sent = Arc::clone(&self.sent);
            request_with_scripted(
                self,
                data,
                registration,
                move |_| {
                    assert!(!sent.load(Ordering::Relaxed));
                    registered.store(true, Ordering::Relaxed);
                    futures_util::stream::once(async move {
                        assert!(sent.load(Ordering::Relaxed));
                        Ok((Bytes::from_static(b"response"), target()))
                    })
                },
                validate,
            )
        }

        fn peer_addr(&self) -> SocketAddr {
            target()
        }

        fn local_addr(&self) -> SocketAddr {
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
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
    async fn scripted_adapter_preserves_registration_before_send_ordering() {
        let transport = ScriptedRequestTransport {
            registered: Arc::new(AtomicBool::new(false)),
            sent: Arc::new(AtomicBool::new(false)),
        };
        let response = transport
            .request_with(
                bytes::Bytes::from_static(b"request"),
                RequestRegistration::test_unchecked(6, Duration::from_secs(1)),
                |packet| {
                    let (data, source) = packet.into_parts();
                    Ok(Candidate::Accept((data, source.peer_addr())))
                },
            )
            .await
            .unwrap();

        assert_eq!(response, (Bytes::from_static(b"response"), target()));
        assert!(transport.sent.load(Ordering::Relaxed));
    }
}

pub(crate) fn checked_deadline(timeout: Duration, description: &str) -> Result<Instant> {
    Instant::now().checked_add(timeout).ok_or_else(|| {
        crate::error::Error::Config(
            format!("{description} exceeds the representable deadline").into(),
        )
        .boxed()
    })
}

/// Select a peer address compatible with the socket's bind address and IPv6 mode.
pub(crate) fn normalize_udp_target(
    local_addr: SocketAddr,
    ipv6_only: bool,
    target: SocketAddr,
) -> Result<SocketAddr> {
    if let SocketAddr::V6(local) = local_addr {
        let ipv4_target = target.ip().to_canonical().is_ipv4();
        let local_ip = local.ip();
        if (ipv6_only && ipv4_target)
            || (!local_ip.is_unspecified() && local_ip.to_ipv4_mapped().is_some() != ipv4_target)
        {
            return Err(Error::Config(
                format!("UDP target {target} is incompatible with IPv6 socket {local_addr}").into(),
            )
            .boxed());
        }
    }
    match (local_addr, target) {
        (SocketAddr::V6(local), SocketAddr::V6(mut target))
            if local.ip().is_unicast_link_local()
                && target.ip().is_unicast_link_local()
                && target.scope_id() == 0 =>
        {
            target.set_scope_id(local.scope_id());
            Ok(SocketAddr::V6(target))
        }
        (SocketAddr::V6(_), SocketAddr::V4(target)) => Ok(SocketAddr::new(
            target.ip().to_ipv6_mapped().into(),
            target.port(),
        )),
        (SocketAddr::V4(_), SocketAddr::V6(target)) => {
            let Some(ip) = target.ip().to_ipv4_mapped() else {
                return Err(Error::Config(
                    format!("UDP target {target} is incompatible with IPv4 socket {local_addr}")
                        .into(),
                )
                .boxed());
            };
            Ok(SocketAddr::new(ip.into(), target.port()))
        }
        (_, target) => Ok(target),
    }
}

// ============================================================================
// Correlation envelope extraction (shared between transports)
// ============================================================================

/// One checked top-level SNMP message envelope used for shallow correlation.
///
/// `data` ends at the declared outer SEQUENCE boundary, even when the received
/// datagram contains a compatible suffix. Nested correlation parsing therefore
/// cannot inspect or match bytes outside that envelope.
#[derive(Clone, Copy)]
pub(crate) struct CorrelationEnvelope {
    content_end: usize,
    version: Version,
    after_version: usize,
}

impl CorrelationEnvelope {
    #[cfg_attr(all(test, async_snmp_no_panic), inline(always))]
    pub(crate) fn parse(data: &[u8]) -> Option<Self> {
        if data.first().copied()? != 0x30 {
            return None;
        }
        let (outer_len, outer_len_bytes) = parse_ber_length(data.get(1..)?)?;
        let content_start = 1usize.checked_add(outer_len_bytes)?;
        let content_end = content_start.checked_add(outer_len)?;
        if content_end > data.len() {
            return None;
        }

        let data = data.get(..content_end)?;

        let mut pos = content_start;
        if *data.get(pos)? != 0x02 {
            return None;
        }
        pos = pos.checked_add(1)?;
        let (version_len, version_len_bytes) = parse_ber_length(data.get(pos..)?)?;
        pos = pos.checked_add(version_len_bytes)?;
        let version_end = pos.checked_add(version_len)?;
        if version_end > content_end {
            return None;
        }
        let version = Version::from_i32(decode_ber_signed_integer(data.get(pos..version_end)?)?)?;
        Some(Self {
            content_end,
            version,
            after_version: version_end,
        })
    }

    #[cfg_attr(all(test, async_snmp_no_panic), inline(always))]
    fn community_identity(self, data: &[u8]) -> Option<(Version, &[u8])> {
        if !matches!(self.version, Version::V1 | Version::V2c) {
            return None;
        }

        let data = data.get(..self.content_end)?;
        let mut pos = self.after_version;
        if *data.get(pos)? != 0x04 {
            return None;
        }
        pos = pos.checked_add(1)?;
        let (community_len, community_len_bytes) = parse_ber_length(data.get(pos..)?)?;
        pos = pos.checked_add(community_len_bytes)?;
        let community_end = pos.checked_add(community_len)?;
        Some((self.version, data.get(pos..community_end)?))
    }

    #[cfg_attr(all(test, async_snmp_no_panic), inline(always))]
    pub(crate) fn request_id(self, data: &[u8]) -> Option<i32> {
        let data = data.get(..self.content_end)?;
        match self.version {
            Version::V1 | Version::V2c => extract_v1v2c_request_id(data, self.after_version),
            Version::V3 => extract_v3_msg_id(data, self.after_version),
        }
    }
}

/// Extract a checked v1/v2c version and borrowed community without allocating.
///
/// The default compatible policy mirrors [`extract_request_id`]. Returned
/// bytes are always borrowed from the declared top-level envelope, never from
/// a datagram suffix.
#[cfg(test)]
pub(crate) fn extract_community_identity(data: &[u8]) -> Option<(Version, &[u8])> {
    CorrelationEnvelope::parse(data)?.community_identity(data)
}

// ============================================================================
// Request ID Extraction (shared between transports)
// ============================================================================

/// Extract `request_id` (or msgID for V3) from an SNMP response.
///
/// SNMP message structure differs by version:
///
/// V1/V2c:
/// - SEQUENCE { INTEGER version, OCTET STRING community, PDU }
/// - PDU contains `request_id` as first INTEGER
///
/// V3:
/// - SEQUENCE { INTEGER version(3), SEQUENCE msgGlobalData { INTEGER msgID, ... }, ... }
/// - msgID in msgGlobalData is used for correlation
///
/// We navigate only within the first complete declared top-level envelope to
/// find the appropriate ID. A bounded datagram suffix is ignored here so the
/// registered strict/compatible policy can decide whether to accept it.
#[cfg(test)]
pub(crate) fn extract_request_id(data: &[u8]) -> Option<i32> {
    CorrelationEnvelope::parse(data)?.request_id(data)
}

/// Extract msgID from V3 message starting at msgGlobalData position.
#[cfg_attr(all(test, async_snmp_no_panic), inline(always))]
fn extract_v3_msg_id(data: &[u8], mut pos: usize) -> Option<i32> {
    // msgGlobalData SEQUENCE
    if *data.get(pos)? != 0x30 {
        return None;
    }
    pos = pos.checked_add(1)?;
    let (global_len, consumed) = parse_ber_length(data.get(pos..)?)?;
    pos = pos.checked_add(consumed)?;
    let global_end = pos.checked_add(global_len)?;
    data.get(pos..global_end)?;

    // First INTEGER inside msgGlobalData is msgID. Its complete encoding must
    // be contained by msgGlobalData rather than merely appearing later in the
    // outer packet.
    if *data.get(pos)? != 0x02 {
        return None;
    }
    pos = pos.checked_add(1)?;
    let (id_len, consumed) = parse_ber_length(data.get(pos..)?)?;
    pos = pos.checked_add(consumed)?;
    let id_end = pos.checked_add(id_len)?;
    if id_end > global_end {
        return None;
    }

    decode_ber_signed_integer(data.get(pos..id_end)?)
}

/// Extract `request_id` from V1/V2c message starting at community position.
#[cfg_attr(all(test, async_snmp_no_panic), inline(always))]
fn extract_v1v2c_request_id(data: &[u8], mut pos: usize) -> Option<i32> {
    // Community (OCTET STRING)
    if *data.get(pos)? != 0x04 {
        return None;
    }
    pos = pos.checked_add(1)?;
    let (community_len, consumed) = parse_ber_length(data.get(pos..)?)?;
    pos = pos.checked_add(consumed)?;
    pos = pos.checked_add(community_len)?;
    data.get(..pos)?;

    // PDU (context-specific, e.g., 0xA2 for Response)
    let pdu_tag = *data.get(pos)?;
    if !(0xA0..=0xA8).contains(&pdu_tag) {
        return None;
    }
    pos = pos.checked_add(1)?;
    let (pdu_len, consumed) = parse_ber_length(data.get(pos..)?)?;
    pos = pos.checked_add(consumed)?;
    let pdu_end = pos.checked_add(pdu_len)?;
    data.get(pos..pdu_end)?;

    // The complete request-id INTEGER must be contained by the PDU. Structural
    // and security validation beyond this shallow identity stays in the caller
    // validator.
    if *data.get(pos)? != 0x02 {
        return None;
    }
    pos = pos.checked_add(1)?;
    let (id_len, consumed) = parse_ber_length(data.get(pos..)?)?;
    pos = pos.checked_add(consumed)?;
    let id_end = pos.checked_add(id_len)?;
    if id_end > pdu_end {
        return None;
    }

    decode_ber_signed_integer(data.get(pos..id_end)?)
}

/// Decode the signed identity after removing value-preserving sign padding.
/// The complete message decoder applies the selected padding policy.
#[cfg_attr(all(test, async_snmp_no_panic), inline(always))]
fn decode_ber_signed_integer(bytes: &[u8]) -> Option<i32> {
    let bytes = crate::ber::trim_integer_sign_octets(bytes);
    if bytes.len() > 4 {
        return None;
    }
    let first = bytes.first()?;
    let initial = if first & 0x80 == 0 { 0 } else { -1 };
    Some(
        bytes
            .iter()
            .fold(initial, |value, &byte| (value << 8) | i32::from(byte)),
    )
}

#[cfg(test)]
mod request_id_tests {
    use super::*;
    use std::sync::atomic::AtomicI32;

    #[cfg(async_snmp_no_panic)]
    #[test]
    fn no_panic_wire_parsers() {
        use std::hint::black_box;

        #[no_panic::no_panic]
        fn check_ber_length(data: &[u8]) -> Option<(usize, usize)> {
            parse_ber_length(data)
        }

        type Correlation<'a> = (Option<(Version, &'a [u8])>, Option<i32>);

        #[no_panic::no_panic]
        fn check_correlation(data: &[u8]) -> Option<Correlation<'_>> {
            let envelope = CorrelationEnvelope::parse(data)?;
            Some((envelope.community_identity(data), envelope.request_id(data)))
        }

        // The file is just a source of runtime bytes. Its contents are immaterial.
        let input = std::fs::read("Cargo.toml").expect("read runtime proof input");
        let data = black_box(input.as_slice());
        let _ = black_box(check_ber_length(data));
        let _ = black_box(check_correlation(data));
    }

    /// RFC 1157 and RFC 3412 define request-id/msgID as INTEGER (0..2_147_483_647).
    #[test]
    fn request_id_is_always_positive() {
        for _ in 0..10_000 {
            let id = alloc_request_id();
            assert!(id > 0, "request ID must be positive, got {id}");
        }
    }

    /// Some SNMP implementations treat request-id 0 specially or reject it.
    #[test]
    fn request_id_zero_is_skipped() {
        for _ in 0..10_000 {
            let id = alloc_request_id();
            assert_ne!(id, 0, "request ID must not be zero");
        }
    }

    /// Validates wrap-around: counter going from `i32::MAX` to negative must
    /// still produce positive values via 31-bit masking (RFC 3412 range).
    #[test]
    fn request_id_wrap_around_stays_positive() {
        let counter = AtomicI32::new(i32::MAX - 100);

        let alloc_test_id = || -> i32 {
            loop {
                let id = counter.fetch_add(1, Ordering::Relaxed);
                let id = id & 0x7FFF_FFFF;
                if id != 0 {
                    return id;
                }
            }
        };

        for i in 0..200 {
            let id = alloc_test_id();
            assert!(
                id > 0,
                "request ID must be positive after wrap, iteration {i}, got {id}"
            );
        }
    }

    #[test]
    fn request_ids_are_unique() {
        use std::collections::HashSet;

        let mut seen = HashSet::new();
        for _ in 0..10_000 {
            let id = alloc_request_id();
            assert!(seen.insert(id), "request ID {id} was allocated twice");
        }
    }

    #[test]
    fn request_id_seed_falls_back_when_random_source_fails() {
        let seed = request_id_seed_with(|_| Err(getrandom::Error::UNEXPECTED));
        assert_eq!(seed, 1);
    }
}

#[cfg(test)]
mod extract_tests {
    use super::*;

    fn deadline_after(timeout: Duration) -> tokio::time::Instant {
        tokio::time::Instant::now() + timeout
    }

    const V1_RESPONSE: &[u8] = &[
        0x30, 0x1b, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa2, 0x0e,
        0x02, 0x01, 0x2a, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x03, 0x30, 0x01, 0x00,
    ];
    const V2C_RESPONSE: &[u8] = &[
        0x30, 0x1c, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa2, 0x0f,
        0x02, 0x02, 0x30, 0x39, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x03, 0x30, 0x01, 0x00,
    ];
    const V3_RESPONSE: &[u8] = &[
        0x30, 0x33, 0x02, 0x01, 0x03, 0x30, 0x11, 0x02, 0x02, 0x30, 0x39, 0x02, 0x03, 0x00, 0xff,
        0xe3, 0x04, 0x01, 0x04, 0x02, 0x01, 0x03, 0x04, 0x00, 0x30, 0x1b, 0x04, 0x00, 0x04, 0x00,
        0xa2, 0x15, 0x02, 0x02, 0x30, 0x39, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x09, 0x30,
        0x07, 0x06, 0x03, 0x2b, 0x06, 0x01, 0x05, 0x00,
    ];

    fn registration_for(version: Version) -> RequestRegistration {
        match version {
            Version::V1 => RequestRegistration::community(
                42,
                deadline_after(Duration::from_secs(1)),
                CommunityVersion::V1,
                Bytes::from_static(b"public"),
                CommunityResponsePolicy::Exact,
            ),
            Version::V2c => RequestRegistration::community(
                12345,
                deadline_after(Duration::from_secs(1)),
                CommunityVersion::V2c,
                Bytes::from_static(b"public"),
                CommunityResponsePolicy::Exact,
            ),
            Version::V3 => RequestRegistration::v3(12345, deadline_after(Duration::from_secs(1))),
        }
    }

    #[test]
    fn test_extract_request_id_v2c() {
        // A minimal SNMP v2c GET response with request_id = 12345
        let response = [
            0x30, 0x1c, // SEQUENCE
            0x02, 0x01, 0x01, // INTEGER 1 (v2c)
            0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, // "public"
            0xa2, 0x0f, // Response PDU
            0x02, 0x02, 0x30, 0x39, // INTEGER 12345
            0x02, 0x01, 0x00, // error-status
            0x02, 0x01, 0x00, // error-index
            0x30, 0x03, 0x30, 0x01, 0x00, // varbinds
        ];

        assert_eq!(extract_request_id(&response), Some(12345));
    }

    #[test]
    fn test_extract_request_id_v3() {
        // A minimal SNMPv3 Response message with msgID = 12345
        let v3_response = [
            0x30, 0x33, // SEQUENCE
            0x02, 0x01, 0x03, // version = 3
            0x30, 0x11, // msgGlobalData SEQUENCE
            0x02, 0x02, 0x30, 0x39, // INTEGER 12345 (msgID)
            0x02, 0x03, 0x00, 0xff, 0xe3, // INTEGER 65507 (msgMaxSize)
            0x04, 0x01, 0x04, // OCTET STRING (msgFlags)
            0x02, 0x01, 0x03, // INTEGER 3 (msgSecurityModel)
            0x04, 0x00, // msgSecurityParameters
            0x30, 0x1b, // ScopedPDU SEQUENCE
            0x04, 0x00, // contextEngineID
            0x04, 0x00, // contextName
            0xa2, 0x15, // ResponsePDU
            0x02, 0x02, 0x30, 0x39, // request_id
            0x02, 0x01, 0x00, // error-status
            0x02, 0x01, 0x00, // error-index
            0x30, 0x09, // varbinds
            0x30, 0x07, // varbind
            0x06, 0x03, 0x2b, 0x06, 0x01, // OID
            0x05, 0x00, // NULL
        ];

        assert_eq!(extract_request_id(&v3_response), Some(12345));
    }

    #[test]
    fn test_extract_request_id_v1() {
        // A minimal SNMPv1 GET response with request_id = 42
        let v1_response = [
            0x30, 0x1b, // SEQUENCE
            0x02, 0x01, 0x00, // INTEGER 0 (v1)
            0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, // "public"
            0xa2, 0x0e, // Response PDU
            0x02, 0x01, 0x2a, // INTEGER 42 (request_id)
            0x02, 0x01, 0x00, // error-status
            0x02, 0x01, 0x00, // error-index
            0x30, 0x03, 0x30, 0x01, 0x00, // varbinds
        ];

        assert_eq!(extract_request_id(&v1_response), Some(42));
    }

    #[test]
    fn test_extract_request_id_negative() {
        // Request ID = -1
        let response = [
            0x30, 0x18, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0xa2,
            0x0b, 0x02, 0x01, 0xff, // INTEGER -1
            0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00,
        ];

        assert_eq!(extract_request_id(&response), Some(-1));
    }

    #[test]
    fn test_extract_request_id_malformed() {
        assert_eq!(extract_request_id(&[]), None);
        assert_eq!(extract_request_id(&[0x02, 0x01, 0x00]), None);
        assert_eq!(extract_request_id(&[0x30, 0x10]), None);
    }

    #[test]
    fn test_extract_request_id_huge_long_form_length() {
        // Regression: request-id INTEGER with long-form length 0x88 followed by
        // eight 0xFF octets decodes to usize::MAX. Without a cap in
        // parse_ber_length, `pos + id_len` overflows and slicing panics,
        // killing the recv task.
        let malicious = [
            0x30, 0x0c, // SEQUENCE
            0x02, 0x01, 0x01, // INTEGER 1 (v2c)
            0x04, 0x00, // empty community
            0xa2, 0x0b, // Response PDU
            0x02, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, // INTEGER, length usize::MAX
        ];

        assert_eq!(extract_request_id(&malicious), None);
    }

    #[test]
    fn correlation_policy_handles_suffixes_for_all_versions() {
        for (version, packet) in [
            (Version::V1, V1_RESPONSE),
            (Version::V2c, V2C_RESPONSE),
            (Version::V3, V3_RESPONSE),
        ] {
            let mut suffixed = packet.to_vec();
            suffixed.extend_from_slice(V2C_RESPONSE);

            assert_eq!(
                registration_for(version).evaluate_response_identity(&suffixed, true),
                ResponseIdentity::Match,
                "compatible {version:?} correlation rejected a declared envelope with a suffix"
            );
            assert_eq!(
                registration_for(version)
                    .with_decode_config(DecodeConfig::STRICT)
                    .evaluate_response_identity(&suffixed, true),
                ResponseIdentity::Reject(CorrelationRejection::TrailingBytes),
                "strict {version:?} correlation accepted a datagram suffix"
            );
        }
    }

    #[test]
    fn correlation_never_uses_plausible_identity_from_suffix() {
        let mut first = V1_RESPONSE.to_vec();
        first.extend_from_slice(V2C_RESPONSE);

        assert_eq!(extract_request_id(&first), Some(42));
        assert_eq!(
            registration_for(Version::V2c).evaluate_response_identity(&first, true),
            ResponseIdentity::Reject(CorrelationRejection::IdentifierMismatch),
            "the v2c ID in the suffix must not correlate"
        );

        let version_only_envelope = [0x30, 0x03, 0x02, 0x01, 0x01];
        let mut missing_identity = version_only_envelope.to_vec();
        missing_identity.extend_from_slice(V2C_RESPONSE);
        assert_eq!(extract_request_id(&missing_identity), None);
        assert_eq!(
            registration_for(Version::V2c).evaluate_response_identity(&missing_identity, true),
            ResponseIdentity::Reject(CorrelationRejection::MissingIdentifier),
            "correlation must not continue parsing beyond the declared envelope"
        );
    }

    fn padded_length_tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 11];
        bytes[0] = tag;
        bytes[1] = 0x89;
        bytes[10] = u8::try_from(contents.len()).unwrap();
        bytes.extend_from_slice(contents);
        bytes
    }

    #[test]
    fn correlation_accepts_zero_padded_lengths_at_each_community_layer() {
        let mut pdu = padded_length_tlv(0x02, &[0x30, 0x39]);
        pdu.extend_from_slice(&[0x02, 0x01, 0, 0x02, 0x01, 0, 0x30, 0]);
        let mut message = padded_length_tlv(0x02, &[1]);
        message.extend(padded_length_tlv(0x04, b"public"));
        message.extend(padded_length_tlv(0xa2, &pdu));
        let packet = padded_length_tlv(0x30, &message);

        assert_eq!(extract_request_id(&packet), Some(12345));
        assert_eq!(
            registration_for(Version::V2c)
                .with_decode_config(DecodeConfig::STRICT)
                .evaluate_response_identity(&packet, true),
            ResponseIdentity::Match,
        );
        assert!(
            crate::message::CommunityMessage::decode(packet.into(), DecodeConfig::STRICT).is_ok()
        );
    }

    #[test]
    fn correlation_accepts_zero_padded_lengths_in_v3_msg_global_data() {
        let mut global = padded_length_tlv(0x02, &[0x30, 0x39]);
        global.extend_from_slice(&[0x02, 2, 0x20, 0, 0x04, 1, 0, 0x02, 1, 3]);
        let mut message = padded_length_tlv(0x02, &[3]);
        message.extend(padded_length_tlv(0x30, &global));
        let usm = crate::v3::UsmSecurityParams::new("long-ber-engine", 1, 0, "user")
            .unwrap()
            .encode()
            .unwrap();
        message.extend(padded_length_tlv(0x04, &usm));
        let scoped = crate::message::ScopedPdu::new(
            "long-ber-engine",
            "",
            crate::Pdu::response(12345, 0, 0, vec![]),
        );
        message.extend(scoped.encode_to_bytes().unwrap());
        let packet = padded_length_tlv(0x30, &message);

        assert_eq!(extract_request_id(&packet), Some(12345));
        for config in [DecodeConfig::DEFAULT, DecodeConfig::STRICT] {
            assert_eq!(
                registration_for(Version::V3)
                    .with_decode_config(config)
                    .evaluate_response_identity(&packet, true),
                ResponseIdentity::Match,
            );
            let decoded =
                crate::message::V3Message::decode(Bytes::copy_from_slice(&packet), config).unwrap();
            assert_eq!(decoded.value.msg_id(), 12345);
        }
    }

    #[test]
    fn shallow_correlation_normalizes_sign_before_width_checks() {
        use crate::DecodeAnomaly;
        use crate::message::{Message, ScopedPdu, peek_version};

        let version = |value| padded_length_tlv(0x02, &[0, 0, 0, 0, 0, 0, 0, 0, value]);
        let response = |id: &[u8]| {
            let mut pdu = padded_length_tlv(0x02, id);
            pdu.extend_from_slice(&[0x02, 1, 0, 0x02, 1, 0, 0x30, 0]);
            let mut packet = version(1);
            packet.extend(padded_length_tlv(0x04, b"public"));
            packet.extend(padded_length_tlv(0xa2, &pdu));
            Bytes::from(padded_length_tlv(0x30, &packet))
        };
        let message = response(&[0xff, 0xff, 0xff, 0xff, 0xff, 0x80, 0, 0, 0]);
        assert_eq!(
            peek_version(message.clone(), "127.0.0.1:161".parse().unwrap()).unwrap(),
            Version::V2c
        );
        assert_eq!(extract_request_id(&message), Some(i32::MIN));
        let outcome = Message::decode(message.clone(), DecodeConfig::DEFAULT).unwrap();
        assert_eq!(
            outcome.anomalies,
            [
                DecodeAnomaly::RedundantIntegerSignOctets {
                    original_length: 9,
                    canonical_length: 1
                },
                DecodeAnomaly::RedundantIntegerSignOctets {
                    original_length: 9,
                    canonical_length: 4
                },
            ]
        );
        assert!(Message::decode(message, DecodeConfig::STRICT).is_err());

        // The extra sign octets do not turn a true out-of-range value into an ID.
        assert_eq!(
            extract_request_id(&response(&[0, 0, 0, 1, 0, 0, 0, 0])),
            None
        );

        let mut global = padded_length_tlv(0x02, &[0, 0, 0, 0, 0, 0, 0, 0x30, 0x39]);
        global.extend_from_slice(&[0x02, 2, 0x20, 0, 0x04, 1, 0, 0x02, 1, 3]);
        let mut v3 = version(3);
        v3.extend(padded_length_tlv(0x30, &global));
        let usm = crate::v3::UsmSecurityParams::new("ber-sign-engine", 1, 0, "user").unwrap();
        v3.extend(padded_length_tlv(0x04, &usm.encode().unwrap()));
        let scoped = ScopedPdu::new(
            "ber-sign-engine",
            "",
            crate::Pdu::response(12345, 0, 0, vec![]),
        );
        v3.extend(scoped.encode_to_bytes().unwrap());
        let packet = Bytes::from(padded_length_tlv(0x30, &v3));
        assert_eq!(extract_request_id(&packet), Some(12345));
        let outcome =
            crate::message::V3Message::decode(packet.clone(), DecodeConfig::DEFAULT).unwrap();
        assert_eq!(outcome.value.msg_id(), 12345);
        assert_eq!(
            outcome.anomalies,
            [
                DecodeAnomaly::RedundantIntegerSignOctets {
                    original_length: 9,
                    canonical_length: 1
                },
                DecodeAnomaly::RedundantIntegerSignOctets {
                    original_length: 9,
                    canonical_length: 2
                },
            ]
        );
        assert!(crate::message::V3Message::decode(packet, DecodeConfig::STRICT).is_err());
    }

    #[test]
    fn malformed_truncated_and_oversized_envelopes_never_correlate() {
        let malformed_packets: &[&[u8]] = &[
            &[],
            &[0x31, 0x00],
            &[0x30, 0x80],
            &[0x30, 0xff],
            &[0x30, 0x05, 0x02, 0x01, 0x01],
            &[0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x30, 0x84, 0x7f, 0xff, 0xff, 0xff, 0x02, 0x01, 0x01],
        ];

        for packet in malformed_packets {
            assert_eq!(extract_request_id(packet), None);
            for version in [Version::V1, Version::V2c, Version::V3] {
                assert_eq!(
                    registration_for(version).evaluate_response_identity(packet, true),
                    ResponseIdentity::Reject(CorrelationRejection::MalformedEnvelope)
                );
            }
        }
    }
}
