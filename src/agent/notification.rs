//! Prepared notification senders.
//!
//! Notification senders share independently prepared peers and engine state.

use std::fmt;
use std::fmt::Write;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::stream::{FusedStream, Stream};
use futures_util::stream::FuturesUnordered;
use tokio::sync::Mutex as AsyncMutex;

use crate::client::{Auth, Client, ClientConfig, Retry};
use crate::error::{Error, Result};
use crate::handler::SecurityModel;
use crate::message::{CommunityMessage, SecurityLevel};
use crate::oid::Oid;
use crate::pdu::{NotificationPdu, TrapV1Address, TrapV1Notification};
use crate::transport::BuiltinTransport;
use crate::transport::RequestTransport;
use crate::v3::{LocalizedUsmKeys, UsmConfig};
use crate::varbind::VarBind;
use crate::version::{CommunityVersion, Version};
use crate::{Community, ScopedContext};

const MAX_NOTIFICATION_SINK_ID_LEN: usize = 32;

/// Stable caller-supplied identifier for a notification sink.
///
/// The identifier is operational metadata and is never derived from sink
/// credentials. Keep it stable across agent restarts when retaining sink
/// delivery outcomes outside the library. Configured identifiers
/// contain 1 to 32 octets, matching the `snmpTargetAddrName` size defined by
/// RFC 3413. Identifiers are opaque octets and need not contain UTF-8.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NotificationSinkId(Arc<[u8]>);

/// Error returned when a notification sink identifier has an invalid length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("notification sink ID length {length} is outside 1..=32 octets")]
pub struct NotificationSinkIdError {
    length: usize,
}

impl NotificationSinkIdError {
    /// Return the rejected identifier length in octets.
    #[must_use]
    pub const fn length(&self) -> usize {
        self.length
    }
}

impl NotificationSinkId {
    /// Create a notification sink identifier from bytes or text.
    ///
    /// Returns [`NotificationSinkIdError`] unless `id` contains 1 to 32
    /// octets. Text inputs are measured by their UTF-8 encoding.
    pub fn new(id: impl AsRef<[u8]>) -> std::result::Result<Self, NotificationSinkIdError> {
        Self::try_from(id.as_ref())
    }

    /// Return the identifier octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn from_arc(id: Arc<[u8]>) -> std::result::Result<Self, NotificationSinkIdError> {
        let length = id.len();
        if !(1..=MAX_NOTIFICATION_SINK_ID_LEN).contains(&length) {
            return Err(NotificationSinkIdError { length });
        }
        Ok(Self(id))
    }
}

fn write_escaped_id(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for &byte in bytes {
        for escaped in std::ascii::escape_default(byte) {
            f.write_char(char::from(escaped))?;
        }
    }
    Ok(())
}

impl fmt::Debug for NotificationSinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NotificationSinkId(b\"")?;
        write_escaped_id(self.as_bytes(), f)?;
        f.write_str("\")")
    }
}

impl fmt::Display for NotificationSinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_escaped_id(self.as_bytes(), f)
    }
}

impl AsRef<[u8]> for NotificationSinkId {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl TryFrom<&[u8]> for NotificationSinkId {
    type Error = NotificationSinkIdError;

    fn try_from(id: &[u8]) -> std::result::Result<Self, Self::Error> {
        Self::from_arc(Arc::from(id))
    }
}

impl TryFrom<Vec<u8>> for NotificationSinkId {
    type Error = NotificationSinkIdError;

    fn try_from(id: Vec<u8>) -> std::result::Result<Self, Self::Error> {
        Self::from_arc(Arc::from(id))
    }
}

impl<const N: usize> TryFrom<&[u8; N]> for NotificationSinkId {
    type Error = NotificationSinkIdError;

    fn try_from(id: &[u8; N]) -> std::result::Result<Self, Self::Error> {
        Self::try_from(id.as_slice())
    }
}

impl<const N: usize> TryFrom<[u8; N]> for NotificationSinkId {
    type Error = NotificationSinkIdError;

    fn try_from(id: [u8; N]) -> std::result::Result<Self, Self::Error> {
        Self::try_from(Vec::from(id))
    }
}

impl TryFrom<&str> for NotificationSinkId {
    type Error = NotificationSinkIdError;

    fn try_from(id: &str) -> std::result::Result<Self, Self::Error> {
        Self::try_from(id.as_bytes())
    }
}

impl TryFrom<String> for NotificationSinkId {
    type Error = NotificationSinkIdError;

    fn try_from(id: String) -> std::result::Result<Self, Self::Error> {
        Self::try_from(id.into_bytes())
    }
}

/// USM credentials for one managed outbound notification operation.
#[derive(Clone, Debug)]
pub struct NotificationUsm(Arc<UsmConfig>);

impl NotificationUsm {
    /// Configure an unauthenticated operation.
    pub fn no_auth(username: impl Into<Bytes>) -> Self {
        Self(Arc::new(UsmConfig::new(username)))
    }

    /// Configure final keys: sender-localized for Traps, receiver-localized for Informs.
    pub fn localized(username: impl Into<Bytes>, keys: LocalizedUsmKeys) -> Self {
        Self(Arc::new(UsmConfig::localized(username, keys)))
    }
}

/// Credentials for the operations available on a managed notification target.
#[derive(Clone, Debug)]
pub enum NotificationCredentials {
    /// A community notification target.
    Community {
        /// Community protocol version.
        version: CommunityVersion,
        /// Configured community.
        community: Community,
    },
    /// An SNMPv3 target with operation-specific credentials.
    V3 {
        /// Credentials for Traps, if supported.
        trap: Option<NotificationUsm>,
        /// Credentials for Informs, if supported.
        inform: Option<NotificationUsm>,
        /// Accepted authoritative engine IDs for this Inform receiver.
        inform_engine_id_policy: crate::RemoteEngineIdPolicy,
    },
}

impl NotificationCredentials {
    /// Configure an SNMPv1 Trap target.
    pub fn v1(community: impl Into<Community>) -> Self {
        Self::Community {
            version: CommunityVersion::V1,
            community: community.into(),
        }
    }

    /// Configure an SNMPv2c target for Traps and Informs.
    pub fn v2c(community: impl Into<Community>) -> Self {
        Self::Community {
            version: CommunityVersion::V2c,
            community: community.into(),
        }
    }

    /// Configure Trap and Inform credentials for an SNMPv3 target.
    pub fn v3(trap: Option<NotificationUsm>, inform: Option<NotificationUsm>) -> Self {
        Self::V3 {
            trap,
            inform,
            inform_engine_id_policy: crate::RemoteEngineIdPolicy::Standard,
        }
    }

    /// Configure a v3 Inform operation with a remote engine ID policy, and optional Traps.
    pub fn v3_with_inform_policy(
        trap: Option<NotificationUsm>,
        inform: NotificationUsm,
        inform_engine_id_policy: crate::RemoteEngineIdPolicy,
    ) -> Self {
        Self::V3 {
            trap,
            inform: Some(inform),
            inform_engine_id_policy,
        }
    }

    pub(super) fn uses_privacy(&self, matches: impl Fn(crate::PrivProtocol) -> bool) -> bool {
        match self {
            Self::Community { .. } => false,
            Self::V3 { trap, inform, .. } => trap
                .iter()
                .chain(inform)
                .filter_map(|operation| operation.0.priv_protocol())
                .any(matches),
        }
    }

    pub(super) fn is_v3(&self) -> bool {
        matches!(self, Self::V3 { .. })
    }

    pub(super) fn validate(&mut self, local_id: &[u8]) -> Result<()> {
        let Self::V3 {
            trap,
            inform,
            inform_engine_id_policy,
        } = self
        else {
            return Ok(());
        };
        if let Some(inform) = inform {
            if let Some(id) = inform.0.localized_engine_id() {
                inform_engine_id_policy.validate(id)?;
            }
        } else if *inform_engine_id_policy != crate::RemoteEngineIdPolicy::Standard {
            return Err(Error::Config(
                "remote engine ID policy requires an Inform operation".into(),
            )
            .boxed());
        }
        if trap.is_none() && inform.is_none() {
            return Err(Error::Config(
                "configure at least one SNMPv3 notification operation".into(),
            )
            .boxed());
        }
        if trap
            .as_ref()
            .and_then(|op| op.0.localized_engine_id())
            .is_some_and(|id| id != local_id)
        {
            return Err(Error::Config(
                "Trap keys belong to a different authoritative engine".into(),
            )
            .boxed());
        }
        for operation in trap.iter_mut().chain(inform) {
            Arc::make_mut(&mut operation.0)
                .validate_and_precompute()
                .map_err(|error| {
                    Error::Config(
                        format!("invalid notification sink USM configuration: {error}").into(),
                    )
                    .boxed()
                })?;
        }
        Ok(())
    }
}

/// Credential-free description of a configured notification sink.
///
/// This summary deliberately excludes community identifiers, USM usernames,
/// context names, keys, and the original authentication configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NotificationSinkSummary {
    index: usize,
    id: NotificationSinkId,
    dest: SocketAddr,
    transport: crate::TransportKind,
    endpoint_id: crate::EndpointId,
    session_id: Option<crate::SessionId>,
    local_addr: SocketAddr,
    receive_limits: crate::ReceiveLimits,
    send_capacity: usize,
    version: Version,
    trap_security_level: Option<SecurityLevel>,
    inform_security_level: Option<SecurityLevel>,
}

impl NotificationSinkSummary {
    /// Zero-based position in sink configuration order.
    #[must_use]
    pub fn index(&self) -> usize {
        self.index
    }

    /// Stable caller-supplied sink identifier.
    #[must_use]
    pub fn id(&self) -> &NotificationSinkId {
        &self.id
    }

    /// Sink destination address.
    #[must_use]
    pub fn dest(&self) -> SocketAddr {
        self.dest
    }

    /// Selected transport protocol.
    pub fn transport(&self) -> crate::TransportKind {
        self.transport
    }
    /// Identity of the selected endpoint.
    pub fn endpoint_id(&self) -> crate::EndpointId {
        self.endpoint_id
    }
    /// Exact selected TCP session, absent for UDP.
    pub fn session_id(&self) -> Option<crate::SessionId> {
        self.session_id
    }
    /// Bound UDP address or connected TCP local address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
    /// Advertised and accepted receive capacities for Inform exchanges.
    pub fn receive_limits(&self) -> crate::ReceiveLimits {
        self.receive_limits
    }
    /// Maximum encoded outgoing SNMP message length.
    pub fn send_capacity(&self) -> usize {
        self.send_capacity
    }

    /// SNMP version used for this sink.
    #[must_use]
    pub fn version(&self) -> Version {
        self.version
    }

    /// SNMPv3 security level for Traps, if configured.
    #[must_use]
    pub fn trap_security_level(&self) -> Option<SecurityLevel> {
        self.trap_security_level
    }

    /// SNMPv3 security level for Informs, if configured.
    #[must_use]
    pub fn inform_security_level(&self) -> Option<SecurityLevel> {
        self.inform_security_level
    }
}

/// A configured notification destination.
///
/// Stores resolved credentials and cached keys for sending traps and informs
/// to a specific target.
pub(crate) struct TrapSink {
    peer: BuiltinTransport,
    pub(crate) summary: NotificationSinkSummary,
    credentials: NotificationCredentials,
    /// Timeout for each unconfirmed trap message send.
    trap_send_timeout: Duration,
    /// Inform request timeout and retry policy.
    inform_timeout: Duration,
    inform_retry: Retry,
    /// Cached client for inform sending. Lazily created on first inform.
    inform_client: AsyncMutex<Option<Client<BuiltinTransport>>>,
}

impl TrapSink {
    /// Create from validated credentials and a resolved peer.
    pub(crate) fn new(
        index: usize,
        id: NotificationSinkId,
        peer: BuiltinTransport,
        credentials: NotificationCredentials,
        trap_send_timeout: Duration,
        inform_timeout: Duration,
        inform_retry: Retry,
    ) -> Self {
        let (version, trap_security_level, inform_security_level) = match &credentials {
            NotificationCredentials::Community { version, .. } => ((*version).into(), None, None),
            NotificationCredentials::V3 { trap, inform, .. } => (
                Version::V3,
                trap.as_ref().map(|op| op.0.security_level()),
                inform.as_ref().map(|op| op.0.security_level()),
            ),
        };
        let summary = NotificationSinkSummary {
            index,
            id,
            dest: peer.peer_addr(),
            transport: peer.transport_kind(),
            endpoint_id: peer.endpoint_id(),
            session_id: peer.session_id(),
            local_addr: peer.local_addr(),
            receive_limits: peer.receive_limits(),
            send_capacity: peer.send_capacity(),
            version,
            trap_security_level,
            inform_security_level,
        };
        Self {
            summary,
            peer,
            credentials,
            trap_send_timeout,
            inform_timeout,
            inform_retry,
            inform_client: AsyncMutex::new(None),
        }
    }

    /// Get or create the cached inform client for this sink.
    async fn get_or_create_inform_client(
        &self,
        local_engine: &crate::LocalEngine,
    ) -> Result<Client<BuiltinTransport>> {
        let mut guard = self.inform_client.lock().await;
        if let Some(ref client) = *guard {
            return Ok(client.clone());
        }

        if self.summary.version == Version::V1 {
            unreachable!("v1 does not support informs");
        }
        let config = ClientConfig {
            auth: match &self.credentials {
                NotificationCredentials::Community { version, community } => Auth::Community {
                    version: *version,
                    community: community.clone(),
                },
                NotificationCredentials::V3 { inform, .. } => Auth::Usm(
                    inform
                        .as_ref()
                        .expect("configured Inform operation")
                        .0
                        .as_ref()
                        .clone(),
                ),
            },
            remote_engine_id_policy: match &self.credentials {
                NotificationCredentials::V3 {
                    inform_engine_id_policy,
                    ..
                } => *inform_engine_id_policy,
                NotificationCredentials::Community { .. } => crate::RemoteEngineIdPolicy::Standard,
            },
            request_timeout: self.inform_timeout,
            retry: self.inform_retry.clone(),
            local_engine: Some(local_engine.clone()),
            ..ClientConfig::default()
        };

        let client = Client::for_notification_sink(self.peer.clone(), config)?;
        *guard = Some(client.clone());
        Ok(client)
    }
}

/// Reason that a configured notification sink was not attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SinkSkipReason {
    /// SNMPv1 does not support Inform requests.
    InformUnsupportedForV1,
    /// The sink has no credentials for this operation.
    OperationNotConfigured,
    /// VACM did not resolve a notify view containing the notification.
    NotInNotifyView,
}

impl std::fmt::Display for SinkSkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InformUnsupportedForV1 => write!(f, "SNMPv1 does not support informs"),
            Self::OperationNotConfigured => {
                write!(f, "notification operation is not configured for this sink")
            }
            Self::NotInNotifyView => write!(f, "notification is not in the sink's notify view"),
        }
    }
}

/// Delivery status for a configured notification sink.
#[derive(Debug)]
pub enum SinkStatus {
    /// Encoding and the local socket write succeeded for a trap, or the Inform
    /// was acknowledged.
    Succeeded,
    /// The delivery attempt failed.
    Failed(Box<Error>),
    /// The configured sink could not be attempted for the stated reason.
    Skipped(SinkSkipReason),
}

/// Delivery outcome for a single configured notification sink.
///
/// For traps, success reflects encoding and the local socket write, not remote
/// receipt. For confirmed informs, success reflects the full request/response
/// exchange, including acknowledgement.
#[derive(Debug)]
pub struct SinkOutcome {
    /// Credential-free configured sink identity and protocol summary.
    pub sink: NotificationSinkSummary,
    /// The delivery status for this sink.
    pub status: SinkStatus,
    /// Accepted response deviations for an Inform exchange. Empty for traps,
    /// skipped sinks, and local failures that consumed no response.
    pub metadata: crate::client::ResponseMetadata,
}

type PendingSinkOutcome<'a> = Pin<Box<dyn Future<Output = SinkOutcome> + Send + 'a>>;

/// Data to send as a Trap or Inform from an Agent or a selected notification peer.
///
/// The Agent uses the originating context name for notify VACM on every sink.
/// SNMPv3 carries that name and the Agent's engine ID in the scoped PDU.
#[derive(Clone, Debug)]
pub struct NotificationRequest {
    trap_oid: Oid,
    uptime: u32,
    varbinds: Vec<VarBind>,
    context_name: Bytes,
}

impl NotificationRequest {
    /// Create a notification from the default context.
    ///
    /// `trap_oid` is the notification OID, `uptime` is in hundredths of a second,
    /// and `varbinds` contains additional bindings after the required prefix.
    pub fn new(trap_oid: Oid, uptime: u32, varbinds: Vec<VarBind>) -> Self {
        Self {
            trap_oid,
            uptime,
            varbinds,
            context_name: Bytes::new(),
        }
    }

    /// Select the originating context by name. An empty name selects the default.
    #[must_use]
    pub fn with_context_name(mut self, context_name: impl Into<Bytes>) -> Self {
        self.context_name = context_name.into();
        self
    }
}

/// Lazy stream of notification sink completions.
///
/// Configured sink operations are driven concurrently as the stream is polled.
/// Each item is yielded as its operation reports completion, so stream order can
/// differ from sink configuration order. Dropping the stream cancels unfinished
/// sink futures, but does not undo network I/O or remote processing that already
/// occurred.
///
/// Use [`into_outcome`](Self::into_outcome) on a newly created stream to run
/// every sink operation and restore sink configuration order in the resulting
/// [`NotificationOutcome`].
#[must_use = "notification streams must be polled to send notifications"]
pub struct NotificationSendStream<'a> {
    sender: &'a NotificationSender,
    operation: NotificationOperation,
    request: Arc<NotificationRequest>,
    next_sink: usize,
    admission_limit: usize,
    pending: FuturesUnordered<PendingSinkOutcome<'a>>,
}

#[derive(Clone, Copy)]
enum NotificationOperation {
    Trap,
    Inform,
}

impl NotificationSendStream<'_> {
    /// Return the next sink outcome in completion order.
    pub async fn next(&mut self) -> Option<SinkOutcome> {
        std::future::poll_fn(|context| Pin::new(&mut *self).poll_next(context)).await
    }

    /// Consume the stream and return its remaining outcomes in configuration order.
    ///
    /// Outcomes already yielded by [`next`](Self::next) are not included.
    pub async fn into_outcome(mut self) -> NotificationOutcome {
        let mut sinks = Vec::with_capacity(self.sender.sinks.len());
        while let Some(outcome) = self.next().await {
            sinks.push(outcome);
        }
        sinks.sort_unstable_by_key(|outcome| outcome.sink.index());
        NotificationOutcome { sinks }
    }
}

impl<'a> NotificationSendStream<'a> {
    fn admit(&mut self) {
        while self.pending.len() < self.admission_limit && self.next_sink < self.sender.sinks.len()
        {
            let sink = &self.sender.sinks[self.next_sink];
            let sender = self.sender;
            self.next_sink += 1;
            let request = Arc::clone(&self.request);
            let operation = self.operation;
            self.pending.push(Box::pin(async move {
                match operation {
                    NotificationOperation::Trap => sender.trap_sink_outcome(sink, &request).await,
                    NotificationOperation::Inform => {
                        sender.inform_sink_outcome(sink, &request).await
                    }
                }
            }));
        }
    }
}

impl Stream for NotificationSendStream<'_> {
    type Item = SinkOutcome;

    fn poll_next(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.admit();
        Pin::new(&mut this.pending).poll_next(context)
    }
}

impl FusedStream for NotificationSendStream<'_> {
    fn is_terminated(&self) -> bool {
        self.next_sink == self.sender.sinks.len() && self.pending.is_empty()
    }
}

/// Aggregate outcome of sending a notification to all configured sinks.
///
/// Returned by [`NotificationSender::send_trap`](NotificationSender::send_trap) and
/// [`NotificationSender::send_inform`](NotificationSender::send_inform) so callers can observe
/// success, failure, or an explicit skip for every configured sink.
#[must_use = "inspect notification outcomes or use the explicit best-effort helper"]
#[derive(Debug)]
pub struct NotificationOutcome {
    sinks: Vec<SinkOutcome>,
}

impl NotificationOutcome {
    /// Per-sink outcomes, in sink configuration order.
    pub fn sinks(&self) -> &[SinkOutcome] {
        &self.sinks
    }

    /// Iterator over the sinks whose delivery failed.
    pub fn failures(&self) -> impl Iterator<Item = &SinkOutcome> {
        self.sinks
            .iter()
            .filter(|s| matches!(s.status, SinkStatus::Failed(_)))
    }

    /// Iterator over configured sinks that were not attempted.
    pub fn skipped(&self) -> impl Iterator<Item = &SinkOutcome> {
        self.sinks
            .iter()
            .filter(|s| matches!(s.status, SinkStatus::Skipped(_)))
    }

    /// `true` if every configured sink succeeded.
    ///
    /// This is also `true` when no sinks are configured, but is `false` when
    /// any configured sink failed or was skipped.
    pub fn all_succeeded(&self) -> bool {
        self.sinks
            .iter()
            .all(|s| matches!(s.status, SinkStatus::Succeeded))
    }

    /// Number of configured sinks represented in this outcome.
    pub fn len(&self) -> usize {
        self.sinks.len()
    }

    /// `true` if no sinks were configured.
    pub fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }

    /// Consume the outcome, returning the per-sink outcomes.
    pub fn into_sinks(self) -> Vec<SinkOutcome> {
        self.sinks
    }
}

/// Sends notifications through peers whose I/O has already been prepared.
/// The owning service or driver supplies the reader for each peer.
pub struct NotificationSender {
    _capacities: Vec<crate::ReceiveCapacityRegistration>,
    local_engine: crate::LocalEngine,
    sinks: Vec<TrapSink>,
    vacm: Option<super::VacmConfig>,
    fanout_limit: usize,
    cancel: tokio_util::sync::CancellationToken,
}

/// Configure ordered sinks, notify views, and delivery deadlines.
pub struct NotificationSenderBuilder {
    local_engine: crate::LocalEngine,
    sinks: Vec<(
        NotificationSinkId,
        BuiltinTransport,
        NotificationCredentials,
    )>,
    vacm: Option<super::VacmConfig>,
    fanout_limit: usize,
    cancel: tokio_util::sync::CancellationToken,
    trap_send_timeout: Duration,
    inform_timeout: Duration,
    inform_retry: Retry,
}

impl NotificationSenderBuilder {
    /// Add a prepared UDP peer or exact TCP session.
    #[must_use]
    pub fn sink(
        mut self,
        id: NotificationSinkId,
        peer: impl Into<BuiltinTransport>,
        credentials: NotificationCredentials,
    ) -> Self {
        self.sinks.push((id, peer.into(), credentials));
        self
    }

    /// Apply this VACM configuration's notify views to outgoing notifications.
    #[must_use]
    pub fn vacm(mut self, config: super::VacmConfig) -> Self {
        self.vacm = Some(config);
        self
    }

    /// Bound the number of concurrently active sinks in each delivery stream.
    #[must_use]
    pub fn fanout_limit(mut self, limit: usize) -> Self {
        self.fanout_limit = limit;
        self
    }

    /// Set the write deadline for each unconfirmed notification.
    #[must_use]
    pub fn trap_send_timeout(mut self, timeout: Duration) -> Self {
        self.trap_send_timeout = timeout;
        self
    }

    /// Set the response deadline for each Inform attempt.
    #[must_use]
    pub fn inform_timeout(mut self, timeout: Duration) -> Self {
        self.inform_timeout = timeout;
        self
    }

    /// Set the Inform retry policy.
    #[must_use]
    pub fn inform_retry(mut self, retry: Retry) -> Self {
        self.inform_retry = retry;
        self
    }

    /// Tie active and future sends to a caller-selected service lifetime.
    #[must_use]
    pub fn cancellation_token(mut self, cancel: tokio_util::sync::CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// Validate the sinks and prepare the originator without opening any sockets.
    pub fn build(self) -> Result<NotificationSender> {
        crate::transport::checked_deadline(self.trap_send_timeout, "trap send timeout")?;
        crate::transport::checked_deadline(self.inform_timeout, "inform timeout")?;
        if self.fanout_limit == 0 {
            return Err(Error::Config(
                "notification fanout limit must be greater than zero".into(),
            )
            .boxed());
        }
        let mut ids = std::collections::HashSet::new();
        let mut sinks = Vec::with_capacity(self.sinks.len());
        let mut needs_aes = false;
        for (index, (id, peer, mut credentials)) in self.sinks.into_iter().enumerate() {
            if !ids.insert(id.clone()) {
                return Err(
                    Error::Config(format!("duplicate notification sink ID: {id}").into()).boxed(),
                );
            }
            credentials.validate(self.local_engine.engine_id())?;
            if credentials.is_v3() && self.local_engine.authoritative_engine().is_none() {
                return Err(Error::Config(
                    "authoritative engine state is required for SNMPv3 notification originators"
                        .into(),
                )
                .boxed());
            }
            if credentials.uses_privacy(crate::PrivProtocol::is_des_family) {
                let boots = self
                    .local_engine
                    .authoritative_engine()
                    .expect("validated authoritative sender")
                    .engine_boots();
                if self
                    .local_engine
                    .des_salt_state()
                    .is_none_or(|state| state.engine_boots() != boots)
                {
                    return Err(Error::Config(
                        "durable DES sender state must match the local engine boots".into(),
                    )
                    .boxed());
                }
            }
            needs_aes |= credentials.uses_privacy(|protocol| !protocol.is_des_family());
            sinks.push(TrapSink::new(
                index,
                id,
                peer,
                credentials,
                self.trap_send_timeout,
                self.inform_timeout,
                self.inform_retry.clone(),
            ));
        }
        if needs_aes {
            self.local_engine
                .ensure_salt_counter(crate::v3::SaltCounter::new)?;
        }
        let mut endpoints = std::collections::HashSet::new();
        let capacities = sinks
            .iter()
            .filter(|sink| endpoints.insert((sink.peer.endpoint_id(), sink.peer.session_id())))
            .map(|sink| {
                self.local_engine.register_sender_capacity(
                    sink.peer.receive_limits().advertised(),
                    self.cancel.clone(),
                    sink.peer.closed_token(),
                )
            })
            .collect();
        Ok(NotificationSender {
            _capacities: capacities,
            local_engine: self.local_engine,
            sinks,
            vacm: self.vacm,
            fanout_limit: self.fanout_limit,
            cancel: self.cancel,
        })
    }
}

impl NotificationSender {
    /// Start an originator using this engine identity, boots, and privacy state.
    pub fn builder(local_engine: crate::LocalEngine) -> NotificationSenderBuilder {
        NotificationSenderBuilder {
            local_engine,
            sinks: Vec::new(),
            vacm: None,
            fanout_limit: 32,
            cancel: tokio_util::sync::CancellationToken::new(),
            trap_send_timeout: crate::DEFAULT_SEND_TIMEOUT,
            inform_timeout: crate::client::DEFAULT_REQUEST_TIMEOUT,
            inform_retry: Retry::default(),
        }
    }

    /// Credential-free summaries in configured order.
    pub fn notification_sinks(
        &self,
    ) -> impl ExactSizeIterator<Item = &NotificationSinkSummary> + DoubleEndedIterator {
        self.sinks.iter().map(|sink| &sink.summary)
    }

    async fn trap_sink_outcome(
        &self,
        sink: &TrapSink,
        request: &NotificationRequest,
    ) -> SinkOutcome {
        let status =
            if sink.summary.version == Version::V3 && sink.summary.trap_security_level.is_none() {
                SinkStatus::Skipped(SinkSkipReason::OperationNotConfigured)
            } else if !self.notification_allowed(
                sink,
                &request.trap_oid,
                &request.varbinds,
                false,
                &request.context_name,
            ) {
                SinkStatus::Skipped(SinkSkipReason::NotInNotifyView)
            } else {
                match self.send_trap_to_sink(sink, request).await {
                    Ok(()) => SinkStatus::Succeeded,
                    Err(error) => SinkStatus::Failed(error),
                }
            };
        SinkOutcome {
            sink: sink.summary.clone(),
            status,
            metadata: crate::client::ResponseMetadata::default(),
        }
    }

    async fn inform_sink_outcome(
        &self,
        sink: &TrapSink,
        request: &NotificationRequest,
    ) -> SinkOutcome {
        let (status, metadata) = if sink.summary.version == Version::V1 {
            (
                SinkStatus::Skipped(SinkSkipReason::InformUnsupportedForV1),
                crate::client::ResponseMetadata::default(),
            )
        } else if sink.summary.version == Version::V3
            && sink.summary.inform_security_level.is_none()
        {
            (
                SinkStatus::Skipped(SinkSkipReason::OperationNotConfigured),
                crate::client::ResponseMetadata::default(),
            )
        } else if !self.notification_allowed(
            sink,
            &request.trap_oid,
            &request.varbinds,
            true,
            &request.context_name,
        ) {
            (
                SinkStatus::Skipped(SinkSkipReason::NotInNotifyView),
                crate::client::ResponseMetadata::default(),
            )
        } else {
            match self.send_inform_to_sink(sink, request).await {
                Ok(metadata) => (SinkStatus::Succeeded, metadata),
                Err(error) => {
                    let metadata = error.response_metadata().cloned().unwrap_or_default();
                    (SinkStatus::Failed(error), metadata)
                }
            }
        };
        SinkOutcome {
            sink: sink.summary.clone(),
            status,
            metadata,
        }
    }

    /// Lazily send a trap to all configured sinks.
    ///
    /// No sink operation or request-ID allocation occurs until the returned
    /// stream is polled. Sink operations are then driven concurrently and
    /// outcomes are yielded as they complete. Dropping the stream cancels
    /// unfinished operations but cannot undo a trap write that already occurred.
    /// Use [`NotificationSendStream::into_outcome`] when outcomes are needed in
    /// sink configuration order.
    pub fn send_trap_stream(&self, request: NotificationRequest) -> NotificationSendStream<'_> {
        self.notification_stream(NotificationOperation::Trap, request)
    }

    /// Send a trap to all configured trap sinks, reporting every outcome.
    ///
    /// Constructs a `TrapV2` PDU with the mandatory sysUpTime.0 and
    /// snmpTrapOID.0 prefix and sends it to each destination. Trap success
    /// means encoding and the local socket write succeeded; traps are
    /// fire-and-forget and remote receipt is not confirmed.
    ///
    /// V1 trap sinks receive a converted v1 trap (RFC 3584 Section 3.2).
    /// The agent uses the sink's local IPv4 address for `agent-addr` and copies
    /// a supplied `snmpTrapAddress.0` as a varbind. Library-bound wildcard UDP
    /// sockets perform a best-effort route lookup. See
    /// [`UdpEndpointBuilder::from_socket`](crate::UdpEndpointBuilder::from_socket)
    /// for source selection on adopted sockets. If no IPv4 address is available,
    /// the field is `0.0.0.0`.
    /// For a V3 sink, this Agent is authoritative and sends its persisted
    /// engine ID with the current boots/time tuple.
    ///
    pub async fn send_trap(&self, request: NotificationRequest) -> NotificationOutcome {
        self.send_trap_stream(request).into_outcome().await
    }

    /// Send a trap to all configured sinks, warning and discarding outcomes.
    ///
    /// Use [`send_trap`](Self::send_trap) when the caller needs to observe
    /// per-sink success or failure. Warnings are emitted as each sink operation
    /// completes rather than after every sink has finished.
    pub async fn send_trap_best_effort(&self, request: NotificationRequest) {
        let mut stream = self.send_trap_stream(request);
        while let Some(sink) = stream.next().await {
            match &sink.status {
                SinkStatus::Failed(error) => {
                    tracing::warn!(target: "async_snmp::agent", { snmp.sink_id = %sink.sink.id(), snmp.dest = %sink.sink.dest(), error = %error }, "failed to send trap");
                }
                SinkStatus::Skipped(reason) => {
                    tracing::warn!(target: "async_snmp::agent", { snmp.sink_id = %sink.sink.id(), snmp.dest = %sink.sink.dest(), reason = %reason }, "skipped trap sink");
                }
                SinkStatus::Succeeded => {}
            }
        }
    }

    /// Lazily send an Inform to all configured sinks.
    ///
    /// No sink operation starts until the returned stream is polled. Sink
    /// operations are then driven concurrently and outcomes are yielded as they
    /// complete. Dropping the stream cancels unfinished local exchanges but
    /// cannot undo an Inform already processed by a remote receiver. Use
    /// [`NotificationSendStream::into_outcome`] when outcomes are needed in sink
    /// configuration order.
    pub fn send_inform_stream(&self, request: NotificationRequest) -> NotificationSendStream<'_> {
        self.notification_stream(NotificationOperation::Inform, request)
    }

    /// Send an inform to all configured notification sinks, reporting every outcome.
    ///
    /// Constructs an `InformRequest` PDU and sends it to each destination,
    /// waiting for acknowledgement from each. Sink exchanges run concurrently,
    /// and outcomes remain in sink configuration order. Reuses a cached client
    /// per sink over the same selected peer used for traps. Each peer’s
    /// owner drives its endpoint or session.
    ///
    /// V1 notification sinks are explicitly reported as skipped because v1 does not
    /// support informs. For a V3 sink, the receiver is authoritative; the
    /// cached client discovers the sink's engine identity and trusted clock.
    /// The scoped PDU identifies this Agent and the request's originating context. Each
    /// [`SinkOutcome::metadata`] retains accepted deviations from that sink's
    /// complete Inform exchange.
    ///
    pub async fn send_inform(&self, request: NotificationRequest) -> NotificationOutcome {
        self.send_inform_stream(request).into_outcome().await
    }

    /// Send an inform to all configured sinks, warning and discarding outcomes.
    ///
    /// Use [`send_inform`](Self::send_inform) when the caller needs to observe
    /// per-sink acknowledgement, failure, or skip status. Warnings are emitted
    /// as each sink operation completes rather than after every sink has
    /// finished.
    pub async fn send_inform_best_effort(&self, request: NotificationRequest) {
        let mut stream = self.send_inform_stream(request);
        while let Some(sink) = stream.next().await {
            match &sink.status {
                SinkStatus::Failed(error) => {
                    tracing::warn!(target: "async_snmp::agent", { snmp.sink_id = %sink.sink.id(), snmp.dest = %sink.sink.dest(), error = %error }, "failed to send inform");
                }
                SinkStatus::Skipped(reason) => {
                    tracing::warn!(target: "async_snmp::agent", { snmp.sink_id = %sink.sink.id(), snmp.dest = %sink.sink.dest(), reason = %reason }, "skipped inform sink");
                }
                SinkStatus::Succeeded => {}
            }
        }
    }

    fn notification_stream(
        &self,
        operation: NotificationOperation,
        request: NotificationRequest,
    ) -> NotificationSendStream<'_> {
        NotificationSendStream {
            sender: self,
            operation,
            request: Arc::new(request),
            next_sink: 0,
            admission_limit: self.fanout_limit,
            pending: FuturesUnordered::new(),
        }
    }

    /// Resolve and apply the target sink's VACM notify view.
    fn notification_allowed(
        &self,
        sink: &TrapSink,
        trap_oid: &Oid,
        varbinds: &[VarBind],
        inform: bool,
        context_name: &[u8],
    ) -> bool {
        let Some(vacm) = self.vacm.as_ref() else {
            return true;
        };

        let (model, security_name, security_level) = match &sink.credentials {
            NotificationCredentials::Community { version, community } => {
                let model = match version {
                    CommunityVersion::V1 => SecurityModel::V1,
                    CommunityVersion::V2c => SecurityModel::V2c,
                };
                (model, community.as_bytes(), SecurityLevel::NoAuthNoPriv)
            }
            NotificationCredentials::V3 {
                trap,
                inform: inform_security,
                ..
            } => {
                let security = if inform { inform_security } else { trap };
                let security = &security
                    .as_ref()
                    .expect("configured notification operation")
                    .0;
                (
                    SecurityModel::Usm,
                    security.username().as_ref(),
                    security.security_level(),
                )
            }
        };

        let Some(group) = vacm.get_group(model, security_name) else {
            return false;
        };
        let Some(access) = vacm.get_access(group, context_name, model, security_level) else {
            return false;
        };
        let notify_view = Some(&access.notify_view);

        if !vacm.check_access(notify_view, trap_oid)
            || varbinds
                .iter()
                .any(|varbind| !vacm.check_access(notify_view, &varbind.oid))
        {
            return false;
        }

        // SNMPv2c/v3 notifications carry these mandatory varbind names. In v1
        // they are represented by Trap-PDU fields instead.
        sink.summary.version == Version::V1
            || (vacm.check_access(notify_view, &crate::notification::oids::sys_uptime())
                && vacm.check_access(notify_view, &crate::notification::oids::snmp_trap_oid()))
    }

    /// Encode a trap for the sink's wire version and send it.
    async fn send_trap_to_sink(
        &self,
        sink: &TrapSink,
        request: &NotificationRequest,
    ) -> Result<()> {
        let request_id = crate::transport::alloc_request_id();
        self.ensure_notification_active()?;
        let trap_v2 = |version| {
            NotificationPdu::trap_v2(
                version,
                request_id,
                request.uptime,
                &request.trap_oid,
                request.varbinds.clone(),
            )
        };
        let data = match &sink.credentials {
            NotificationCredentials::Community {
                version: CommunityVersion::V1,
                community,
            } => {
                let address = TrapV1Address::Originator(sink.peer.notification_source_ipv4()?);
                let trap = TrapV1Notification::from_notification_fields(
                    &request.trap_oid,
                    request.uptime,
                    request.varbinds.clone(),
                    address,
                )?;
                CommunityMessage::v1_trap(community.clone(), trap.into_raw())?.encode()
            }
            NotificationCredentials::Community {
                version: CommunityVersion::V2c,
                community,
            } => CommunityMessage::new(
                CommunityVersion::V2c,
                community.clone(),
                trap_v2(Version::V2c)?,
            )?
            .encode(),
            NotificationCredentials::V3 { trap, .. } => {
                let pdu = trap_v2(Version::V3)?;
                let security = &trap.as_ref().expect("configured Trap operation").0;
                let engine = &self.local_engine;
                let derived = security
                    .derive_keys_inner(engine.engine_id())
                    .map_err(|error| Error::Config(error.to_string().into()).boxed())?;

                let (engine_boots, engine_time) = engine.current_boots_time()?;

                let msg_id = crate::transport::alloc_request_id();
                let encoded = crate::v3::encode::encode_v3_message_scoped(
                    pdu.as_raw(),
                    msg_id,
                    &crate::RemoteEngineIdPolicy::Standard.admit(engine.inner.engine_id.clone())?,
                    engine_boots,
                    engine_time,
                    security,
                    &ScopedContext::local(engine, request.context_name.clone()),
                    Some(&derived),
                    engine.salt_counter().as_deref(),
                    engine.des_salt_state().as_ref(),
                    Some(engine_boots),
                    false, // reportable=false for traps
                    sink.peer.receive_limits().advertised(),
                )?;
                Ok(Bytes::from(encoded))
            }
        }?;

        tracing::debug!(target: "async_snmp::agent", { snmp.sink_id = %sink.summary.id, snmp.dest = %sink.summary.dest, snmp.bytes = data.len() }, "sending trap");
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(Error::Config("notification sender stopped".into()).boxed()),
            result = sink.peer.send_with_timeout(data, sink.trap_send_timeout) => result?,
        }

        Ok(())
    }

    /// Send an inform to a single sink, reusing a cached client.
    async fn send_inform_to_sink(
        &self,
        sink: &TrapSink,
        request: &NotificationRequest,
    ) -> Result<crate::client::ResponseMetadata> {
        self.ensure_notification_active()?;
        let local_engine = &self.local_engine;
        let client = sink.get_or_create_inform_client(local_engine).await?;
        let send = async {
            let varbinds = request.varbinds.clone();
            if sink.summary.version == Version::V3 {
                let scope = ScopedContext::local(local_engine, request.context_name.clone());
                client
                    .send_inform_with_scope(&scope, &request.trap_oid, request.uptime, varbinds)
                    .await
            } else {
                client
                    .send_inform(&request.trap_oid, request.uptime, varbinds)
                    .await
            }
        };
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(Error::Config("notification sender stopped".into()).boxed()),
            result = send => result,
        }
    }

    fn ensure_notification_active(&self) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Err(Error::Config("notification sender stopped".into()).boxed());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    use super::NotificationUsm;
    use super::{
        NotificationCredentials, NotificationRequest, NotificationSinkId, PendingSinkOutcome,
        SinkOutcome, SinkSkipReason, SinkStatus, TrapSink,
    };
    use crate::agent::{Agent, VacmSecurityModel};
    use crate::handler::SecurityModel;
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    use crate::{AuthProtocol, PrivProtocol};
    use crate::{Error, SecurityLevel, Value, VarBind, oid};
    use bytes::Bytes;
    use futures_util::stream::FuturesUnordered;

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    fn trap_credentials(config: crate::UsmConfig, engine: &[u8]) -> NotificationCredentials {
        let user = fixture_usm(config, engine);
        NotificationCredentials::v3(Some(user), None)
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    fn fixture_usm(config: crate::UsmConfig, engine: &[u8]) -> NotificationUsm {
        if config.security_level() == SecurityLevel::NoAuthNoPriv {
            NotificationUsm::no_auth(config.username().clone())
        } else {
            NotificationUsm::localized(
                config.username().clone(),
                config.provision_localized_keys(engine.to_vec()).unwrap(),
            )
        }
    }

    async fn test_sink(credentials: NotificationCredentials) -> TrapSink {
        TrapSink::new(
            0,
            NotificationSinkId::new("test-sink").unwrap(),
            crate::UdpEndpoint::builder()
                .bind("127.0.0.1:0")
                .prepare()
                .await
                .unwrap()
                .into_parts()
                .0
                .handle("127.0.0.1:9".parse().unwrap())
                .unwrap()
                .into(),
            credentials,
            crate::client::DEFAULT_SEND_TIMEOUT,
            std::time::Duration::from_millis(10),
            crate::client::Retry::default(),
        )
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn agent_trap_rejects_des_state_after_authoritative_rollover() {
        let engine = crate::v3::AuthoritativeEngine::for_test(&b"agent-engine"[..], 1);
        let des_state =
            crate::v3::DesSaltState::install(|_| Ok::<(), std::convert::Infallible>(())).unwrap();
        let auth = crate::UsmConfig::new("trapuser")
            .auth_priv(
                crate::v3::AuthProtocol::Sha1,
                b"auth-password",
                crate::v3::PrivProtocol::Des,
                b"priv-password",
            )
            .unwrap();
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .authoritative_engine(engine.clone())
            .des_salt_state(des_state.clone())
            .allow_all_access()
            .shared_port(crate::SharedPort::Manager)
            .spawn()
            .await
            .unwrap();

        let sender = agent
            .notification_sender()
            .sink(
                NotificationSinkId::new("des-sink").unwrap(),
                agent
                    .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
                    .unwrap()
                    .handle("127.0.0.1:9".parse().unwrap())
                    .unwrap(),
                trap_credentials(auth, b"agent-engine"),
            )
            .build()
            .unwrap();

        engine.set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);
        let outcome = sender
            .send_trap(NotificationRequest::new(
                oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1),
                0,
                vec![],
            ))
            .await;
        let SinkStatus::Failed(error) = &outcome.sinks()[0].status else {
            panic!("stale DES state must fail the trap sink")
        };
        assert!(matches!(
            &**error,
            Error::Privacy(crate::v3::PrivacyError::DesEngineBootsMismatch {
                state_engine_boots: 1,
                generating_engine_boots: 2,
            })
        ));
        assert_eq!(des_state.reserve().unwrap().salt(), 1);
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn agent_des_inform_persistence_updates_health_and_recovers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let receiver_engine =
            crate::v3::AuthoritativeEngine::for_test(&b"receiver-inform-health"[..], 5);
        let receiver_des_state = crate::v3::DesSaltState::restart(
            crate::v3::PersistedDesSaltState::new(4).unwrap(),
            |_| Ok::<(), std::convert::Infallible>(()),
        )
        .unwrap();
        let mut receiver = crate::NotificationReceiver::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .authoritative_engine(receiver_engine)
            .des_salt_state(receiver_des_state)
            .usm_user(crate::UsmUserEntry::localized(
                "informuser",
                crate::UsmConfig::new("informuser")
                    .auth_priv(
                        AuthProtocol::Sha1,
                        b"auth-password",
                        PrivProtocol::Des,
                        b"priv-password",
                    )
                    .unwrap()
                    .provision_localized_keys("receiver-inform-health")
                    .unwrap(),
            ))
            .role(crate::NotificationRoleConfig::new().admit_all_notifications())
            .spawn()
            .await
            .unwrap();
        let receiver_addr = receiver.local_addr();
        let receiver_task = tokio::spawn(async move { receiver.recv().await });

        let persistence_calls = std::sync::Arc::new(AtomicUsize::new(0));
        let callback_calls = std::sync::Arc::clone(&persistence_calls);
        let engine =
            crate::v3::AuthoritativeEngine::install(b"agent-inform-health".to_vec(), move |_| {
                match callback_calls.fetch_add(1, Ordering::Relaxed) {
                    0 | 3.. => Ok(()),
                    _ => Err(std::io::Error::other("persistence unavailable")),
                }
            })
            .unwrap();
        let des_state =
            crate::v3::DesSaltState::install(|_| Ok::<(), std::convert::Infallible>(())).unwrap();
        let sink_auth = crate::UsmConfig::new("informuser")
            .auth_priv(
                AuthProtocol::Sha1,
                b"auth-password",
                PrivProtocol::Des,
                b"priv-password",
            )
            .unwrap();
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .authoritative_engine(engine.clone())
            .des_salt_state(des_state)
            .allow_all_access()
            .shared_port(crate::SharedPort::Manager)
            .spawn()
            .await
            .unwrap();

        let sender = agent
            .notification_sender()
            .sink(
                NotificationSinkId::new("des-inform").unwrap(),
                agent
                    .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
                    .unwrap()
                    .handle(receiver_addr)
                    .unwrap(),
                NotificationCredentials::v3(
                    None,
                    Some(fixture_usm(sink_auth, b"receiver-inform-health")),
                ),
            )
            .inform_timeout(std::time::Duration::from_secs(1))
            .inform_retry(crate::Retry::none())
            .build()
            .unwrap();
        engine.set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);
        let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);

        for expected_failures in [1, 2] {
            let outcome = sender
                .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
                .await;
            assert!(matches!(
                &outcome.sinks()[0].status,
                SinkStatus::Failed(error)
                    if error.kind() == crate::ErrorKind::AuthoritativeEnginePersistence
            ));
            assert!(matches!(
                agent.health(),
                crate::v3::LocalEngineHealth::AuthoritativePersistenceDegraded {
                    consecutive_failures,
                    ..
                } if consecutive_failures == expected_failures
            ));
        }

        let recovered = sender
            .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
            .await;
        assert!(matches!(
            &recovered.sinks()[0].status,
            SinkStatus::Failed(error)
                if matches!(
                    &**error,
                    Error::Privacy(crate::v3::PrivacyError::DesEngineBootsMismatch {
                        state_engine_boots: 1,
                        generating_engine_boots: 2,
                    })
                )
        ));
        assert_eq!(agent.health(), crate::v3::LocalEngineHealth::Healthy);
        assert_eq!(persistence_calls.load(Ordering::Relaxed), 4);

        receiver_task.abort();
        let _ = receiver_task.await;
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn cached_inform_client_uses_current_shared_des_state() {
        use std::convert::Infallible;

        let receiver_engine =
            crate::AuthoritativeEngine::for_test(b"cached-inform-receiver".as_slice(), 5);
        let receiver_des =
            crate::DesSaltState::restart(crate::PersistedDesSaltState::new(4).unwrap(), |_| {
                Ok::<_, Infallible>(())
            })
            .unwrap();
        let mut receiver = crate::NotificationReceiver::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .authoritative_engine(receiver_engine)
            .des_salt_state(receiver_des)
            .usm_user(crate::UsmUserEntry::localized(
                "user",
                crate::UsmConfig::new("user")
                    .auth_priv(
                        AuthProtocol::Sha1,
                        b"authentication",
                        PrivProtocol::Des,
                        b"privacy-password",
                    )
                    .unwrap()
                    .provision_localized_keys("cached-inform-receiver")
                    .unwrap(),
            ))
            .role(crate::NotificationRoleConfig::new().admit_all_notifications())
            .spawn()
            .await
            .unwrap();
        let authoritative =
            crate::AuthoritativeEngine::for_test(b"cached-inform-sender".as_slice(), 1);
        let local = crate::LocalEngine::new(authoritative.clone()).unwrap();
        let first_state = crate::DesSaltState::install(|_| Ok::<_, Infallible>(())).unwrap();
        local.set_des_salt_state(Some(first_state.clone())).unwrap();
        let auth = crate::UsmConfig::new("user")
            .auth_priv(
                AuthProtocol::Sha1,
                b"authentication",
                PrivProtocol::Des,
                b"privacy-password",
            )
            .unwrap();
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .local_engine(local.clone())
            .allow_all_access()
            .shared_port(crate::SharedPort::Manager)
            .spawn()
            .await
            .unwrap();

        let sender = agent
            .notification_sender()
            .sink(
                NotificationSinkId::new("cached-des").unwrap(),
                agent
                    .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
                    .unwrap()
                    .handle(receiver.local_addr())
                    .unwrap(),
                NotificationCredentials::v3(
                    None,
                    Some(fixture_usm(auth, b"cached-inform-receiver")),
                ),
            )
            .inform_timeout(std::time::Duration::from_secs(1))
            .inform_retry(crate::Retry::none())
            .build()
            .unwrap();
        let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
        assert!(
            sender
                .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
                .await
                .all_succeeded()
        );
        let cached = sender.sinks[0].inform_client.lock().await.clone().unwrap();
        assert!(std::sync::Arc::ptr_eq(
            &cached.local_engine().unwrap().inner,
            &local.inner,
        ));

        local.set_des_salt_state(None).unwrap();
        let removed = sender
            .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
            .await;
        assert!(matches!(
            &removed.sinks()[0].status,
            SinkStatus::Failed(error) if matches!(&**error, Error::Config(_))
        ));
        local.set_des_salt_state(Some(first_state.clone())).unwrap();
        assert!(
            sender
                .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
                .await
                .all_succeeded()
        );

        authoritative.set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);
        let stale = sender
            .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
            .await;
        assert!(matches!(
            &stale.sinks()[0].status,
            SinkStatus::Failed(error) if matches!(
                &**error,
                Error::Privacy(crate::v3::PrivacyError::DesEngineBootsMismatch { .. })
            )
        ));
        let next_state =
            crate::DesSaltState::restart(
                first_state.persisted_state(),
                |_| Ok::<_, Infallible>(()),
            )
            .unwrap();
        local.set_des_salt_state(Some(next_state)).unwrap();
        assert!(
            sender
                .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
                .await
                .all_succeeded()
        );
        for _ in 0..3 {
            let notification = receiver.recv().await.unwrap();
            assert!(matches!(
                notification.inform_ack,
                crate::NotificationAcknowledgement::Completed(crate::InformAckOutcome::Sent)
            ));
        }
        agent.shutdown().await.unwrap();
        receiver.shutdown().await.unwrap();
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[tokio::test]
    async fn notify_view_uses_each_sink_identity_context_and_security_level() {
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .vacm(|v| {
                v.group("v1-community", SecurityModel::V1, "v1")
                    .group("v2-community", SecurityModel::V2c, "v2")
                    .group("context-user", SecurityModel::Usm, "context")
                    .group("security-user", SecurityModel::Usm, "security")
                    .access("v1", SecurityModel::V1, SecurityLevel::NoAuthNoPriv, |a| {
                        a.notify_view("all")
                    })
                    .access("v2", SecurityModel::V2c, SecurityLevel::NoAuthNoPriv, |a| {
                        a.notify_view("all")
                    })
                    .access(
                        "context",
                        SecurityModel::Usm,
                        SecurityLevel::NoAuthNoPriv,
                        |a| {
                            a.context_prefix("tenant/")
                                .context_match_prefix()
                                .notify_view("empty")
                        },
                    )
                    .access(
                        "context",
                        SecurityModel::Usm,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.context_prefix("tenant/blue").notify_view("all"),
                    )
                    .access(
                        "security",
                        SecurityModel::Usm,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.context_prefix("secure").notify_view("empty"),
                    )
                    .access(
                        "security",
                        SecurityModel::Usm,
                        SecurityLevel::AuthPriv,
                        |a| a.context_prefix("secure").notify_view("all"),
                    )
                    .view("all", |view| view.include(oid!(1, 3, 6)))
                    .view("empty", |view| view)
            })
            .spawn()
            .await
            .unwrap();
        let agent_sender = agent.notification_sender().build().unwrap();
        let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);

        assert!(agent_sender.notification_allowed(
            &test_sink(NotificationCredentials::v1("v1-community")).await,
            &trap_oid,
            &[],
            false,
            b""
        ));
        assert!(agent_sender.notification_allowed(
            &test_sink(NotificationCredentials::v2c("v2-community")).await,
            &trap_oid,
            &[],
            false,
            b""
        ));
        assert!(
            agent_sender.notification_allowed(
                &test_sink(trap_credentials(
                    crate::UsmConfig::new("context-user"),
                    b"test-local-engine"
                ),)
                .await,
                &trap_oid,
                &[],
                false,
                b"tenant/blue"
            )
        );
        assert!(
            !agent_sender.notification_allowed(
                &test_sink(trap_credentials(
                    crate::UsmConfig::new("context-user"),
                    b"test-local-engine"
                ),)
                .await,
                &trap_oid,
                &[],
                false,
                b"tenant/red"
            )
        );
        assert!(
            !agent_sender.notification_allowed(
                &test_sink(trap_credentials(
                    crate::UsmConfig::new("security-user")
                        .auth(AuthProtocol::Sha256, "auth-password")
                        .unwrap(),
                    b"test-local-engine"
                ))
                .await,
                &trap_oid,
                &[],
                false,
                b"secure"
            )
        );
        assert!(
            agent_sender.notification_allowed(
                &test_sink(trap_credentials(
                    crate::UsmConfig::new("security-user")
                        .auth_priv(
                            AuthProtocol::Sha256,
                            "auth-password",
                            PrivProtocol::Aes128,
                            "privacy-password",
                        )
                        .unwrap(),
                    b"test-local-engine"
                ))
                .await,
                &trap_oid,
                &[],
                false,
                b"secure"
            )
        );
    }

    #[tokio::test]
    async fn notify_view_denies_trap_oid_extra_varbind_and_missing_views() {
        let denied_trap = oid!(1, 3, 6, 1, 4, 1, 9999, 1);
        let allowed_trap = oid!(1, 3, 6, 1, 4, 1, 9999, 2);
        let denied_extra = oid!(1, 3, 6, 1, 4, 1, 9999, 3);
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .vacm(|v| {
                v.group("trap-denied", SecurityModel::V2c, "trap-denied")
                    .group("extra-denied", SecurityModel::V2c, "extra-denied")
                    .group("missing", SecurityModel::V2c, "missing")
                    .group("empty", SecurityModel::V2c, "empty")
                    .group("no-access", SecurityModel::V2c, "no-access")
                    .access(
                        "trap-denied",
                        SecurityModel::V2c,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.notify_view("trap-view"),
                    )
                    .access(
                        "extra-denied",
                        SecurityModel::V2c,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.notify_view("extra-view"),
                    )
                    .access(
                        "missing",
                        SecurityModel::V2c,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.notify_view("not-defined"),
                    )
                    .access(
                        "empty",
                        SecurityModel::V2c,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a,
                    )
                    .view("trap-view", |view| {
                        view.include(oid!(1, 3, 6)).exclude(denied_trap.clone())
                    })
                    .view("extra-view", |view| {
                        view.include(oid!(1, 3, 6)).exclude(denied_extra.clone())
                    })
            })
            .spawn()
            .await
            .unwrap();
        let agent_sender = agent.notification_sender().build().unwrap();
        let extra = VarBind::new(denied_extra, Value::Integer(1));

        assert!(!agent_sender.notification_allowed(
            &test_sink(NotificationCredentials::v2c("trap-denied")).await,
            &denied_trap,
            &[],
            false,
            b""
        ));
        assert!(!agent_sender.notification_allowed(
            &test_sink(NotificationCredentials::v2c("extra-denied")).await,
            &allowed_trap,
            &[extra],
            false,
            b""
        ));
        assert!(!agent_sender.notification_allowed(
            &test_sink(NotificationCredentials::v2c("missing")).await,
            &allowed_trap,
            &[],
            false,
            b""
        ));
        assert!(!agent_sender.notification_allowed(
            &test_sink(NotificationCredentials::v2c("empty")).await,
            &allowed_trap,
            &[],
            false,
            b""
        ));
        assert!(!agent_sender.notification_allowed(
            &test_sink(NotificationCredentials::v2c("no-access")).await,
            &allowed_trap,
            &[],
            false,
            b""
        ));
        assert!(!agent_sender.notification_allowed(
            &test_sink(NotificationCredentials::v2c("no-group")).await,
            &allowed_trap,
            &[],
            false,
            b""
        ));
    }

    #[tokio::test]
    async fn notify_view_checks_v2_mandatory_varbind_names_but_not_v1_fields() {
        let trap_oid = oid!(1, 3, 6, 1, 4, 1, 9999, 1);
        let extra_oid = oid!(1, 3, 6, 1, 4, 1, 9999, 2);
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .vacm(|v| {
                v.group("v1", SecurityModel::V1, "group")
                    .group("v2", SecurityModel::V2c, "group")
                    .access(
                        "group",
                        VacmSecurityModel::Any,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.notify_view("notification-only"),
                    )
                    .view("notification-only", |view| {
                        view.include(trap_oid.clone()).include(extra_oid.clone())
                    })
            })
            .spawn()
            .await
            .unwrap();
        let agent_sender = agent.notification_sender().build().unwrap();
        let extra = VarBind::new(extra_oid, Value::Integer(1));

        assert!(agent_sender.notification_allowed(
            &test_sink(NotificationCredentials::v1("v1")).await,
            &trap_oid,
            std::slice::from_ref(&extra),
            false,
            b""
        ));
        assert!(!agent_sender.notification_allowed(
            &test_sink(NotificationCredentials::v2c("v2")).await,
            &trap_oid,
            &[extra],
            false,
            b""
        ));
    }

    #[tokio::test]
    async fn notification_vacm_is_permissive_when_unconfigured_and_mixed_per_sink() {
        let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
        let permissive = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .spawn()
            .await
            .unwrap();
        let permissive_sender = permissive.notification_sender().build().unwrap();
        assert!(permissive_sender.notification_allowed(
            &test_sink(NotificationCredentials::v2c("unmapped")).await,
            &trap_oid,
            &[VarBind::new(oid!(9, 9), Value::Integer(1))],
            false,
            b""
        ));

        let mixed = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .vacm(|v| {
                v.group("allowed", SecurityModel::V2c, "allowed")
                    .group("denied", SecurityModel::V2c, "denied")
                    .access(
                        "allowed",
                        SecurityModel::V2c,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.notify_view("all"),
                    )
                    .access(
                        "denied",
                        SecurityModel::V2c,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.notify_view("empty"),
                    )
                    .view("all", |view| view.include(oid!(1, 3, 6)))
                    .view("empty", |view| view)
            })
            .shared_port(crate::SharedPort::Manager)
            .spawn()
            .await
            .unwrap();

        let mixed_sender = mixed
            .notification_sender()
            .sink(
                NotificationSinkId::new("allowed").unwrap(),
                mixed
                    .udp_endpoint(mixed.bound_addresses()[0].endpoint_id)
                    .unwrap()
                    .handle("127.0.0.1:9".parse().unwrap())
                    .unwrap(),
                crate::NotificationCredentials::v2c("allowed"),
            )
            .sink(
                NotificationSinkId::new("denied").unwrap(),
                mixed
                    .udp_endpoint(mixed.bound_addresses()[0].endpoint_id)
                    .unwrap()
                    .handle("127.0.0.1:9".parse().unwrap())
                    .unwrap(),
                crate::NotificationCredentials::v2c("denied"),
            )
            .build()
            .unwrap();
        let outcome = mixed_sender
            .send_trap(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
            .await;
        assert!(matches!(outcome.sinks()[0].status, SinkStatus::Succeeded));
        assert!(matches!(
            outcome.sinks()[1].status,
            SinkStatus::Skipped(SinkSkipReason::NotInNotifyView)
        ));

        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .vacm(|v| {
                v.group("denied", SecurityModel::V2c, "denied")
                    .access(
                        "denied",
                        SecurityModel::V2c,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.notify_view("empty"),
                    )
                    .view("empty", |view| view)
            })
            .shared_port(crate::SharedPort::Manager)
            .spawn()
            .await
            .unwrap();

        let sender = agent
            .notification_sender()
            .sink(
                NotificationSinkId::new("denied").unwrap(),
                agent
                    .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
                    .unwrap()
                    .handle("127.0.0.1:9".parse().unwrap())
                    .unwrap(),
                crate::NotificationCredentials::v2c("denied"),
            )
            .build()
            .unwrap();
        let denied_inform = sender
            .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
            .await;
        assert!(matches!(
            denied_inform.sinks()[0].status,
            SinkStatus::Skipped(SinkSkipReason::NotInNotifyView)
        ));

        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .vacm(|v| v)
            .shared_port(crate::SharedPort::Manager)
            .spawn()
            .await
            .unwrap();

        let sender = agent
            .notification_sender()
            .sink(
                NotificationSinkId::new("denied-v1").unwrap(),
                agent
                    .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
                    .unwrap()
                    .handle("127.0.0.1:9".parse().unwrap())
                    .unwrap(),
                crate::NotificationCredentials::v1("denied"),
            )
            .build()
            .unwrap();
        let denied_v1_inform = sender
            .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
            .await;
        assert!(matches!(
            denied_v1_inform.sinks()[0].status,
            SinkStatus::Skipped(SinkSkipReason::InformUnsupportedForV1)
        ));
    }

    #[tokio::test]
    async fn public_agent_notification_path_rejects_receive_only_values() {
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .allow_all_access()
            .shared_port(crate::SharedPort::Manager)
            .spawn()
            .await
            .unwrap();

        let sender = agent
            .notification_sender()
            .sink(
                NotificationSinkId::new("public").unwrap(),
                agent
                    .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
                    .unwrap()
                    .handle("127.0.0.1:9".parse().unwrap())
                    .unwrap(),
                crate::NotificationCredentials::v2c("public"),
            )
            .build()
            .unwrap();
        let malformed = VarBind::new(
            oid!(1, 3, 6, 1, 4, 1, 9999, 1),
            Value::Unknown {
                tag: 0x48,
                data: Bytes::from_static(b"raw"),
            },
        );

        let outcome = sender
            .send_trap(NotificationRequest::new(
                oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1),
                0,
                vec![malformed],
            ))
            .await;
        assert_eq!(outcome.len(), 1);
        match &outcome.sinks()[0].status {
            SinkStatus::Failed(error) => {
                assert!(matches!(&**error, Error::InvalidMessage(_)));
            }
            status => panic!("expected outbound validation failure, got {status:?}"),
        }
    }

    #[tokio::test]
    async fn dropping_an_unpolled_stream_allows_a_later_send() {
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .shared_port(crate::SharedPort::Manager)
            .spawn()
            .await
            .unwrap();

        let sender = agent
            .notification_sender()
            .sink(
                NotificationSinkId::new("lazy").unwrap(),
                agent
                    .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
                    .unwrap()
                    .handle("127.0.0.1:9".parse().unwrap())
                    .unwrap(),
                crate::NotificationCredentials::v1("public"),
            )
            .build()
            .unwrap();
        let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);

        let stream = sender.send_trap_stream(NotificationRequest::new(trap_oid.clone(), 0, vec![]));
        drop(stream);

        let mut stream =
            sender.send_trap_stream(NotificationRequest::new(trap_oid.clone(), 0, vec![]));
        assert!(matches!(
            stream.next().await.unwrap().status,
            SinkStatus::Succeeded
        ));
    }

    #[tokio::test]
    async fn trap_stream_admits_at_most_the_configured_fanout_limit() {
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .shared_port(crate::SharedPort::Manager)
            .prepare()
            .await
            .unwrap();
        let (agent, _runner, _) = agent.into_parts();
        let endpoint = agent
            .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
            .unwrap();
        let mut builder = agent.notification_sender().fanout_limit(2);
        for index in 0..5 {
            builder = builder.sink(
                NotificationSinkId::new(format!("sink-{index}")).unwrap(),
                endpoint
                    .handle(format!("127.0.0.1:{}", 20_000 + index).parse().unwrap())
                    .unwrap(),
                crate::NotificationCredentials::v2c("public"),
            );
        }
        let sender = builder.build().unwrap();
        let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
        let mut stream =
            sender.send_trap_stream(NotificationRequest::new(trap_oid.clone(), 0, vec![]));

        assert_eq!(stream.pending.len(), 0);
        stream.admit();
        assert_eq!(stream.pending.len(), 2);
        assert_eq!(stream.next_sink, 2);

        let first = stream.next().await.unwrap();
        assert!(matches!(first.status, SinkStatus::Succeeded));
        assert!(stream.pending.len() <= 2);
        stream.admit();
        assert_eq!(stream.pending.len(), 2);
        assert_eq!(stream.next_sink, 3);

        let outcome = stream.into_outcome().await;
        assert_eq!(outcome.len(), 4);
        assert!(outcome.all_succeeded());
    }

    #[tokio::test(start_paused = true)]
    async fn notification_stream_yields_admitted_futures_in_completion_order() {
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .spawn()
            .await
            .unwrap();
        let agent_sender = agent.notification_sender().build().unwrap();
        let pending = FuturesUnordered::new();
        for (index, delay) in [(0, 20), (1, 1)] {
            let mut sink = test_sink(NotificationCredentials::v2c("public"))
                .await
                .summary;
            sink.index = index;
            pending.push(Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                SinkOutcome {
                    sink,
                    status: SinkStatus::Succeeded,
                    metadata: crate::client::ResponseMetadata::default(),
                }
            }) as PendingSinkOutcome<'_>);
        }
        let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
        let mut stream =
            agent_sender.send_trap_stream(NotificationRequest::new(trap_oid.clone(), 0, vec![]));
        stream.admission_limit = 2;
        stream.pending = pending;

        assert_eq!(stream.next().await.unwrap().sink.index(), 1);
        assert_eq!(stream.next().await.unwrap().sink.index(), 0);
    }

    #[tokio::test]
    async fn two_originators_sharing_an_engine_send_distinct_v3_ids() {
        let engine = crate::LocalEngine::new(crate::AuthoritativeEngine::for_test(
            b"shared-originator".as_slice(),
            1,
        ))
        .unwrap();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = crate::UdpEndpoint::spawn("127.0.0.1:0").await.unwrap();
        let mut messages = std::collections::HashSet::new();
        let mut requests = std::collections::HashSet::new();
        for _ in 0..2 {
            let sender = super::NotificationSender::builder(engine.clone())
                .sink(
                    NotificationSinkId::new("collector").unwrap(),
                    endpoint.handle(socket.local_addr().unwrap()).unwrap(),
                    NotificationCredentials::v3(
                        Some(super::NotificationUsm::no_auth("collector")),
                        None,
                    ),
                )
                .build()
                .unwrap();
            let sent = sender
                .send_trap(NotificationRequest::new(
                    crate::notification::oids::cold_start(),
                    0,
                    vec![],
                ))
                .await;
            assert!(sent.all_succeeded(), "{sent:?}");
            let mut packet = [0; 1472];
            let (length, _) = socket.recv_from(&mut packet).await.unwrap();
            let trap = crate::message::V3Message::decode(
                Bytes::copy_from_slice(&packet[..length]),
                crate::DecodeConfig::default(),
            )
            .unwrap()
            .value;
            assert!(messages.insert(trap.msg_id()));
            assert!(requests.insert(trap.into_pdu().unwrap().request_id()));
        }
    }
}
