//! Complete-message notification processing without socket or task ownership.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;

use super::varbind::extract_notification_varbinds;
use super::{
    Community, Notification, NotificationAdmissionDecision, NotificationAdmissionInfo,
    NotificationAdmissionPolicy, NotificationPduClass, NotificationPrefixRejection,
    NotificationVarbindValidation, NotificationWireIdentity, V3NotificationWireIdentity,
};
use crate::message::{CommunityMessage, CommunityPdu};
use crate::pdu::{Pdu, PduType, ResponsePdu};
use crate::response_finalizer::effective_limit;
use crate::v3::process::{
    DispatchFailure, UsmFailure, V3Inbound, V3InboundMessage, V3LocalContext, V3Role,
    process_prepared_v3_inbound,
};
use crate::{
    Error, LocalEngine, ProcessingInput, ProcessingLimits, Result, UsmSecurityContext, Version,
};

/// Configuration for a socketless [`NotificationProcessor`].
///
/// Building creates no sockets or background tasks. An explicitly configured
/// USM context, including an empty one, requires a persisted local engine and
/// an explicit admission policy before users can be installed at runtime.
pub struct NotificationProcessorBuilder {
    local_engine: Option<LocalEngine>,
    security_context: Option<UsmSecurityContext>,
    communities: Vec<Community>,
    varbind_validation: NotificationVarbindValidation,
    max_response_size: usize,
    decode_config: crate::DecodeConfig,
    admission_policy: Option<Arc<dyn NotificationAdmissionPolicy>>,
}

impl Default for NotificationProcessorBuilder {
    fn default() -> Self {
        Self {
            local_engine: None,
            security_context: None,
            communities: Vec::new(),
            varbind_validation: NotificationVarbindValidation::default(),
            max_response_size: crate::MESSAGE_SIZE_MAXIMUM,
            decode_config: crate::DecodeConfig::DEFAULT,
            admission_policy: None,
        }
    }
}

impl NotificationProcessorBuilder {
    /// Use local identity, authoritative time, counters and sender state shared
    /// with other notification processors, clients or command responders.
    pub fn local_engine(mut self, engine: LocalEngine) -> Self {
        self.local_engine = Some(engine);
        self
    }

    /// Select credentials and remote-engine timeliness for this processor.
    /// Selection occurs before processing; security failure never tries another context.
    pub fn security_context(mut self, context: UsmSecurityContext) -> Self {
        self.security_context = Some(context);
        self
    }

    /// Accept this cleartext community for v1/v2c notifications. With no entries,
    /// any community is accepted; a matching community is not authentication.
    pub fn community(mut self, community: impl Into<Community>) -> Self {
        self.communities.push(community.into());
        self
    }

    /// Select notification-prefix validation (default: named identity).
    pub fn varbind_validation(mut self, validation: NotificationVarbindValidation) -> Self {
        self.varbind_validation = validation;
        self
    }

    /// Bound encoded Responses and Reports independently of input limits.
    /// The default applies only the supplied endpoint and peer limits.
    pub fn max_response_size(mut self, size: usize) -> Self {
        self.max_response_size = size;
        self
    }

    /// Select bounded message-decoding compatibility.
    pub fn decode_config(mut self, config: crate::DecodeConfig) -> Self {
        self.decode_config = config;
        self
    }

    /// Apply a fallible admission policy before Inform sizing and delivery.
    /// An error or panic discards the notification without an Inform Response.
    pub fn try_admission_policy(mut self, policy: impl NotificationAdmissionPolicy) -> Self {
        self.admission_policy = Some(Arc::new(policy));
        self
    }

    /// Apply an infallible synchronous admission policy.
    pub fn admission_policy(
        self,
        policy: impl Fn(&NotificationAdmissionInfo<'_>) -> NotificationAdmissionDecision
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.try_admission_policy(super::InfallibleAdmissionPolicy(policy))
    }

    /// Explicitly admit all validated notifications, including unauthenticated messages.
    pub fn admit_all_notifications(self) -> Self {
        self.try_admission_policy(super::AdmitAllNotifications)
    }

    /// Validate configuration and prepare protocol state without I/O or tasks.
    /// Community-only processors can omit local state. They count USM failures
    /// but send no SNMPv3 Reports without a persisted local engine. Durable DES
    /// state is needed when encoding replies to DES notifications.
    pub fn build(self) -> Result<NotificationProcessor> {
        if self.max_response_size > crate::MESSAGE_SIZE_MAXIMUM {
            return Err(
                Error::Config("max_response_size exceeds the SNMP size range".into()).boxed(),
            );
        }
        if self.security_context.is_some() {
            if self.admission_policy.is_none() {
                return Err(Error::Config(
                    "a USM notification processor requires an admission policy".into(),
                )
                .boxed());
            }
            if self
                .local_engine
                .as_ref()
                .and_then(LocalEngine::authoritative_engine)
                .is_none()
            {
                return Err(Error::Config(
                    "persisted local engine state is required for SNMPv3 notification processing"
                        .into(),
                )
                .boxed());
            }
        }
        let local_engine = match self.local_engine {
            Some(engine) => engine,
            None => {
                LocalEngine::from_prepared(None, crate::v3::generate_engine_id()?, 1, None, None)
            }
        };
        let security_context =
            self.security_context
                .unwrap_or_default()
                .attach(&local_engine, true, true)?;
        Ok(NotificationProcessor::configured(
            local_engine,
            security_context,
            self.communities,
            self.varbind_validation,
            self.max_response_size,
            self.decode_config,
            self.admission_policy,
        ))
    }
}

/// Socketless SNMPv1/v2c/v3 notification processing.
///
/// Supply complete datagrams or framed stream messages with [`ProcessingInput`].
/// This processor owns protocol configuration, not a socket, runner or delivery
/// queue. A successful Inform carries an owned response capability: encode it
/// only after application acceptance/persistence, then send the bytes through
/// the caller-owned transport. Dropping the capability does not acknowledge.
/// Managed [`super::NotificationReceiver`] services use the same machinery.
#[derive(Clone)]
pub struct NotificationProcessor {
    pub(super) inner: Arc<ProcessorInner>,
}

pub(super) struct ProcessorInner {
    pub(super) local_engine: LocalEngine,
    pub(super) security_context: UsmSecurityContext,
    pub(super) communities: Vec<Community>,
    pub(super) varbind_validation: NotificationVarbindValidation,
    pub(super) max_response_size: usize,
    pub(super) decode_config: crate::DecodeConfig,
    pub(super) admission_policy: Option<Arc<dyn NotificationAdmissionPolicy>>,
}

impl std::fmt::Debug for NotificationProcessor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationProcessor")
            .field("local_engine", &self.inner.local_engine)
            .field("security_context", &self.inner.security_context)
            .finish_non_exhaustive()
    }
}

/// An encoded protocol reply and the original input identifiers available to the receiver.
#[non_exhaustive]
pub struct NotificationReply {
    /// Complete encoded SNMP Response or Report. Send it on the incoming route.
    pub bytes: Bytes,
    /// Original PDU request ID, if available. A Report can encode zero when
    /// the request ID was unavailable.
    pub request_id: Option<i32>,
    /// Original SNMPv3 message ID. Absent for a community reply.
    pub message_id: Option<i32>,
}

impl std::fmt::Debug for NotificationReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationReply")
            .field("encoded_len", &self.bytes.len())
            .field("request_id", &self.request_id)
            .field("message_id", &self.message_id)
            .finish()
    }
}

/// Protocol outcome for one complete input. Send any [`NotificationReply`]
/// on the route that delivered the input.
#[derive(Debug)]
#[non_exhaustive]
pub enum NotificationProcessResult {
    /// A one-way Trap passed security, prefix validation and admission.
    Trap(Box<ProcessedNotification>),
    /// A deliverable Inform and its single-use response capability.
    Inform(Box<ProcessedInform>),
    /// An admitted Inform exceeded the effective response-size limit.
    /// Processing ends before delivery.
    InformTooBig {
        /// Encoded empty-varbind `tooBig` reply to send, or `None` for a
        /// counted silent drop.
        response: Option<NotificationReply>,
    },
    /// The input was filtered by notification processing or the admission policy.
    Rejected(NotificationRejection),
    /// MPD found no application registered for the SNMPv3 PDU.
    UnknownPduHandler {
        /// An encoded Report when the PDU class and response size permit one.
        report: Option<NotificationReply>,
    },
    /// Failed USM processing; the corresponding local counter was incremented.
    UsmFailed {
        /// Specific failed USM step.
        failure: UsmFailure,
        /// Encoded Report when the PDU type and effective size limit permit one.
        /// If the type is unknown, the reportable flag determines
        /// eligibility. Send the Report on the incoming route.
        report: Option<NotificationReply>,
    },
    /// Remote-authoritative timeliness failure; no counter or Report is emitted.
    RemoteNotInTimeWindow,
}

/// Why the receiver filtered an input before notification delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotificationRejection {
    /// The admission policy denied the notification.
    PolicyDenied,
    /// The admission policy returned an error.
    PolicyError,
    /// The admission policy panicked.
    PolicyPanicked,
    /// The notification bindings failed the selected prefix policy.
    InvalidPrefix(NotificationPrefixRejection),
    /// The community is outside the configured community policy.
    CommunityMismatch,
    /// An SNMPv3 command contained an unsupported value tag. The engine
    /// counted a parse error instead of generating a missing-handler Report.
    MalformedCommand,
    /// The input does not belong to the notification receiver's role.
    OutsideRole,
    /// A confirmed notification selected an authority other than the receiver.
    WrongAuthoritativeEngine,
}

fn reject_notification(
    info: crate::ReceivedMessageInfo,
    request_id: Option<i32>,
    message_id: Option<i32>,
    reason: NotificationRejection,
) -> NotificationProcessResult {
    if reason == NotificationRejection::PolicyPanicked {
        tracing::error!(target: "async_snmp::notification", stage = "admission", ?reason, peer = %info.peer_addr(), transport = ?info.transport(), request_id, message_id, "notification admission policy panicked");
    } else {
        let stage = match reason {
            NotificationRejection::PolicyDenied | NotificationRejection::PolicyError => "admission",
            NotificationRejection::InvalidPrefix(_) => "prefix",
            _ => "receiver",
        };
        tracing::debug!(target: "async_snmp::notification", stage, ?reason, peer = %info.peer_addr(), transport = ?info.transport(), request_id, message_id, "notification rejected");
    }
    NotificationProcessResult::Rejected(reason)
}

/// One accepted notification and its original complete-message metadata.
#[derive(Debug)]
pub struct ProcessedNotification {
    /// Accepted notification content. Authentication depends on version/level.
    pub notification: Notification,
    /// Original metadata, without an authenticated transport identity claim.
    pub receive_info: crate::ReceivedMessageInfo,
    /// Original version and wire transaction/security identity.
    pub wire_identity: NotificationWireIdentity,
}

/// An admitted Inform with its unencoded response. The caller can persist the
/// event before consuming the response or drop both to withhold acknowledgment.
#[derive(Debug)]
pub struct ProcessedInform {
    /// Decoded content and metadata from the complete input.
    pub event: ProcessedNotification,
    /// Response for this Inform, retaining its validated security context.
    pub response: InformResponse,
}

/// An owned, validated Inform response capability.
///
/// The ordinary Response PDU has already passed outbound validation, including
/// every echoed name and value. Credential replacement affects
/// later inputs; this capability retains the keys that validated its request.
/// Encoding samples current authoritative time and current DES sender state.
/// Completion consumes the capability. Dropping it sends/encodes nothing;
/// retransmissions can produce independent capabilities and are not deduplicated.
#[must_use = "encode after application acceptance, or drop without acknowledging"]
pub struct InformResponse {
    pdu: ResponsePdu,
    context: InformReplyContext,
}

struct InformReplyContext {
    engine: LocalEngine,
    advertised: crate::MessageSize,
    send_limit: usize,
    info: crate::ReceivedMessageInfo,
    envelope: InformEnvelope,
}

struct InformRequest {
    envelope: InformEnvelope,
    pdu: Pdu,
}

enum InformResponseSize<T = ()> {
    Fits(T),
    Oversized(Option<Bytes>),
}

enum InformEnvelope {
    Community(Community),
    V3(Box<V3InformEnvelope>),
}

struct V3InformEnvelope {
    global_data: crate::message::MsgGlobalData,
    username: Bytes,
    context_engine_id: Bytes,
    context_name: Bytes,
    derived_keys: crate::v3::DerivedKeys,
}

impl std::fmt::Debug for InformResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InformResponse")
            .field("receive_info", &self.context.info)
            .finish_non_exhaustive()
    }
}

/// Result of encoding the response to an accepted Inform.
#[non_exhaustive]
pub enum EncodedInformResponse {
    /// The ordinary response fit.
    Response(Bytes),
    /// The ordinary response grew beyond the limit after admission and the
    /// empty-varbind `tooBig` alternate fit.
    TooBig(Bytes),
    /// Both responses exceeded the limit and the silent drop was counted.
    Suppressed,
}

impl EncodedInformResponse {
    /// Take the encoded reply, if one fit.
    pub fn into_bytes(self) -> Option<Bytes> {
        match self {
            Self::Response(bytes) | Self::TooBig(bytes) => Some(bytes),
            Self::Suppressed => None,
        }
    }
}

impl std::fmt::Debug for EncodedInformResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Response(bytes) => f.debug_tuple("Response").field(&bytes.len()).finish(),
            Self::TooBig(bytes) => f.debug_tuple("TooBig").field(&bytes.len()).finish(),
            Self::Suppressed => f.write_str("Suppressed"),
        }
    }
}

impl InformResponse {
    /// Encode the reply using captured request keys and current local engine
    /// state. This requires no socket, timer or runtime.
    /// If updated SNMPv3 boots or time push the ordinary response over the
    /// limit after admission, try the empty-varbind `tooBig` alternate.
    pub fn encode(self) -> Result<EncodedInformResponse> {
        let context = self.context;
        let ordinary = self.pdu.into_raw();
        match &context.envelope {
            InformEnvelope::Community(community) => context
                .encode_community(community, ordinary)
                .map(EncodedInformResponse::Response),
            InformEnvelope::V3(v3) => {
                let usm = context.response_usm(v3)?;
                match context.check_v3_size(v3, &ordinary, &usm)? {
                    InformResponseSize::Fits(()) => context
                        .encode_v3(v3, ordinary, usm)
                        .map(EncodedInformResponse::Response),
                    InformResponseSize::Oversized(Some(bytes)) => {
                        Ok(EncodedInformResponse::TooBig(bytes))
                    }
                    InformResponseSize::Oversized(None) => Ok(EncodedInformResponse::Suppressed),
                }
            }
        }
    }
}

impl InformRequest {
    fn v3(inbound: V3InboundMessage) -> Self {
        Self {
            envelope: InformEnvelope::V3(Box::new(V3InformEnvelope {
                global_data: inbound.global_data,
                username: inbound.usm_params.username,
                context_engine_id: inbound.scoped_pdu.context_engine_id,
                context_name: inbound.scoped_pdu.context_name,
                derived_keys: inbound.derived_keys,
            })),
            pdu: inbound.scoped_pdu.pdu,
        }
    }

    fn prepare(
        self,
        processor: &NotificationProcessor,
        info: crate::ReceivedMessageInfo,
        limits: ProcessingLimits,
    ) -> Result<InformResponseSize<InformResponse>> {
        let (version, peer_limit) = match &self.envelope {
            InformEnvelope::Community(_) => (Version::V2c, None),
            InformEnvelope::V3(v3) => (Version::V3, Some(v3.global_data.msg_max_size.as_usize())),
        };
        let context = InformReplyContext {
            engine: processor.inner.local_engine.clone(),
            advertised: limits.receive().advertised(),
            send_limit: effective_limit(
                processor.inner.max_response_size.min(limits.send()),
                peer_limit,
            ),
            info,
            envelope: self.envelope,
        };
        // RFC 3416 §4.2.7 sizes a Response with the received error fields.
        // Only a fitting ordinary Response needs the received bindings.
        if let InformResponseSize::Oversized(alternate) = context.check_size(&self.pdu)? {
            return Ok(InformResponseSize::Oversized(alternate));
        }
        let pdu = ResponsePdu::success(version, self.pdu.request_id, self.pdu.varbinds)?;
        Ok(InformResponseSize::Fits(InformResponse { context, pdu }))
    }
}

impl InformReplyContext {
    fn check_size(&self, pdu: &Pdu) -> Result<InformResponseSize> {
        match &self.envelope {
            InformEnvelope::Community(community) => self.check_response_size(
                Version::V2c,
                pdu,
                |pdu| {
                    use crate::ber::{integer_content_len, tlv_encoded_len};
                    Ok(tlv_encoded_len(
                        tlv_encoded_len(integer_content_len(Version::V2c.as_i32()))
                            + tlv_encoded_len(community.as_bytes().len())
                            + pdu.standard_encoded_size(),
                    ))
                },
                |pdu| self.encode_community(community, pdu),
            ),
            InformEnvelope::V3(v3) => self.check_v3_size(v3, pdu, &self.response_usm(v3)?),
        }
    }

    fn check_v3_size(
        &self,
        v3: &V3InformEnvelope,
        pdu: &Pdu,
        usm: &crate::v3::UsmSecurityParams,
    ) -> Result<InformResponseSize> {
        self.check_response_size(
            Version::V3,
            pdu,
            |pdu| self.v3_response_size(v3, pdu, usm),
            |pdu| self.encode_v3(v3, pdu, usm.clone()),
        )
    }

    fn check_response_size(
        &self,
        version: Version,
        candidate: &Pdu,
        encoded_size: impl Fn(&Pdu) -> Result<usize>,
        encode: impl FnOnce(Pdu) -> Result<Bytes>,
    ) -> Result<InformResponseSize> {
        let limit = self.send_limit;
        if encoded_size(candidate)? <= limit {
            return Ok(InformResponseSize::Fits(()));
        }
        let alternate =
            ResponsePdu::too_big(version, candidate.request_id(), Vec::new())?.into_raw();
        if encoded_size(&alternate)? <= limit {
            return Ok(InformResponseSize::Oversized(Some(encode(alternate)?)));
        }
        self.engine
            .inner
            .snmp_silent_drops
            .fetch_add(1, Ordering::Relaxed);
        Ok(InformResponseSize::Oversized(None))
    }

    fn encode_community(&self, community: &Community, pdu: Pdu) -> Result<Bytes> {
        let bytes = CommunityMessage::v2c(community.clone(), pdu)?.encode()?;
        crate::message_size::enforce_outbound_size(bytes.len(), self.send_limit)?;
        Ok(bytes)
    }

    fn response_usm(&self, v3: &V3InformEnvelope) -> Result<crate::v3::UsmSecurityParams> {
        let (boots, time) = self.engine.current_boots_time()?;
        if v3.global_data.msg_flags.security_level.requires_auth()
            && boots == crate::v3::MAX_ENGINE_TIME
        {
            return Err(Error::Auth {
                target: self.info.peer_addr(),
            }
            .boxed());
        }
        crate::v3::UsmSecurityParams::new(
            self.engine.inner.engine_id.clone(),
            boots,
            time,
            v3.username.clone(),
        )
    }

    fn v3_response_size(
        &self,
        v3: &V3InformEnvelope,
        pdu: &Pdu,
        usm: &crate::v3::UsmSecurityParams,
    ) -> Result<usize> {
        crate::v3::encode::v3_response_encoded_size(
            pdu.standard_encoded_size(),
            &v3.global_data,
            self.advertised,
            usm,
            (&v3.context_engine_id, &v3.context_name),
            Some(&v3.derived_keys),
            self.info.peer_addr(),
        )
    }

    fn encode_v3(
        &self,
        v3: &V3InformEnvelope,
        pdu: Pdu,
        usm: crate::v3::UsmSecurityParams,
    ) -> Result<Bytes> {
        if v3.global_data.msg_flags.security_level.requires_priv()
            && v3
                .derived_keys
                .priv_key
                .as_ref()
                .is_some_and(|key| !key.protocol().is_des_family())
        {
            self.engine
                .ensure_salt_counter(crate::v3::SaltCounter::new)?;
        }
        let bytes = crate::v3::encode::encode_v3_response(
            pdu,
            v3.global_data.msg_id,
            self.advertised,
            v3.global_data.msg_flags.security_level,
            usm,
            v3.context_engine_id.clone(),
            v3.context_name.clone(),
            Some(&v3.derived_keys),
            self.engine.salt_counter().as_deref(),
            self.engine
                .des_salt_state()
                .as_ref()
                .map(crate::v3::encode::DesResponseSalt::State),
            self.info.peer_addr(),
        )?;
        crate::message_size::enforce_outbound_size(bytes.len(), self.send_limit)?;
        Ok(bytes)
    }
}

impl NotificationProcessor {
    /// Configure processing independently of network preparation or execution.
    pub fn builder() -> NotificationProcessorBuilder {
        NotificationProcessorBuilder::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn configured(
        local_engine: LocalEngine,
        security_context: UsmSecurityContext,
        communities: Vec<Community>,
        varbind_validation: NotificationVarbindValidation,
        max_response_size: usize,
        decode_config: crate::DecodeConfig,
        admission_policy: Option<Arc<dyn NotificationAdmissionPolicy>>,
    ) -> Self {
        Self {
            inner: Arc::new(ProcessorInner {
                local_engine,
                security_context,
                communities,
                varbind_validation,
                max_response_size,
                decode_config,
                admission_policy,
            }),
        }
    }

    /// Shared local authoritative state and protocol counters.
    pub fn local_engine(&self) -> LocalEngine {
        self.inner.local_engine.clone()
    }

    /// Process one complete message after selecting this logical listener.
    ///
    /// This also handles SNMPv3 engine discovery and stale Inform engine IDs.
    /// Send Reports and early `tooBig` replies from the result on the incoming
    /// route. Their [`NotificationReply`] values include the original input IDs
    /// available to the receiver.
    /// A fitting ordinary Inform Response must pass outbound binding validation
    /// before delivery. An accepted Inform carries an [`InformResponse`] for deferred encoding.
    pub fn process(&self, input: ProcessingInput) -> Result<NotificationProcessResult> {
        let info = input.info();
        let trace_data =
            tracing::enabled!(target: "async_snmp::notification", tracing::Level::DEBUG)
                .then(|| input.bytes().clone());
        let mut failed_reply_ids = None;
        let result = self.process_inner(input, &mut failed_reply_ids);
        self.inner.local_engine.count_asn_parse_error(&result);
        if let Err(error) = &result {
            if let Some((request_id, message_id)) = failed_reply_ids {
                tracing::debug!(target: "async_snmp::notification", stage = "reply_construction", reason = %crate::error::SafeError(error), peer = %info.peer_addr(), transport = ?info.transport(), request_id, message_id, "notification reply failed");
            } else if let Some(data) = trace_data {
                let (request_id, message_id) = crate::transport::diagnostic_ids(&data);
                tracing::debug!(target: "async_snmp::notification", stage = "processing", reason = %crate::error::SafeError(error), peer = %info.peer_addr(), transport = ?info.transport(), request_id, message_id, "notification rejected");
            }
        }
        result
    }

    fn admit_notification(
        &self,
        notification: Notification,
        info: crate::ReceivedMessageInfo,
        identity: NotificationWireIdentity,
        request: Option<InformRequest>,
        limits: ProcessingLimits,
        failed_reply_ids: &mut Option<(Option<i32>, Option<i32>)>,
    ) -> Result<NotificationProcessResult> {
        if let Some(policy) = &self.inner.admission_policy {
            let pdu_class = if request.is_some() {
                NotificationPduClass::Inform
            } else {
                NotificationPduClass::Trap
            };
            let admission =
                NotificationAdmissionInfo::new(info, &notification, &identity, pdu_class);
            let reason = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                policy.evaluate(&admission)
            })) {
                Ok(Ok(NotificationAdmissionDecision::Admit)) => None,
                Ok(Ok(NotificationAdmissionDecision::Reject)) => {
                    Some(NotificationRejection::PolicyDenied)
                }
                Ok(Err(_)) => Some(NotificationRejection::PolicyError),
                Err(_) => Some(NotificationRejection::PolicyPanicked),
            };
            if let Some(reason) = reason {
                return Ok(reject_notification(
                    info,
                    identity.request_id,
                    identity.v3.as_ref().map(|v3| v3.msg_id),
                    reason,
                ));
            }
        }
        let response = if let Some(request) = request {
            let prepared = request.prepare(self, info, limits).inspect_err(|_| {
                *failed_reply_ids = Some((
                    identity.request_id,
                    identity.v3.as_ref().map(|v3| v3.msg_id),
                ));
            })?;
            match prepared {
                InformResponseSize::Fits(response) => Some(response),
                InformResponseSize::Oversized(response) => {
                    let response = response.map(|bytes| NotificationReply {
                        bytes,
                        request_id: identity.request_id,
                        message_id: identity.v3.as_ref().map(|v3| v3.msg_id),
                    });
                    return Ok(NotificationProcessResult::InformTooBig { response });
                }
            }
        } else {
            None
        };
        let event = ProcessedNotification {
            notification,
            receive_info: info,
            wire_identity: identity,
        };
        Ok(match response {
            Some(response) => {
                NotificationProcessResult::Inform(Box::new(ProcessedInform { event, response }))
            }
            None => NotificationProcessResult::Trap(Box::new(event)),
        })
    }

    fn process_inner(
        &self,
        input: ProcessingInput,
        failed_reply_ids: &mut Option<(Option<i32>, Option<i32>)>,
    ) -> Result<NotificationProcessResult> {
        let version = self.inner.local_engine.receive(|| {
            crate::message::peek_version(input.bytes().clone(), input.info().peer_addr())
        })?;
        if version == Version::V3 {
            let info = input.info();
            let limits = input.limits();
            let wire = input.bytes().clone();
            return match self.v3_inbound(input)? {
                V3Inbound::Failed {
                    failure,
                    report,
                    request_id,
                    message_id,
                } => {
                    tracing::debug!(target: "async_snmp::notification", stage = "security", reason = ?failure, peer = %info.peer_addr(), transport = ?info.transport(), request_id, message_id, "notification security validation failed");
                    let report = report.map(|bytes| NotificationReply {
                        bytes,
                        request_id,
                        message_id: Some(message_id),
                    });
                    Ok(NotificationProcessResult::UsmFailed { failure, report })
                }
                V3Inbound::ReportConstructionFailed {
                    cause,
                    request_id,
                    message_id,
                } => {
                    *failed_reply_ids = Some((request_id, Some(message_id)));
                    Err(cause)
                }
                V3Inbound::RemoteNotInTimeWindow {
                    request_id,
                    message_id,
                } => {
                    tracing::debug!(target: "async_snmp::notification", stage = "security", reason = "remote_not_in_time_window", peer = %info.peer_addr(), transport = ?info.transport(), request_id, message_id, "notification security validation failed");
                    Ok(NotificationProcessResult::RemoteNotInTimeWindow)
                }
                V3Inbound::MalformedCommand {
                    request_id,
                    message_id,
                } => Ok(reject_notification(
                    info,
                    Some(request_id),
                    Some(message_id),
                    NotificationRejection::MalformedCommand,
                )),
                V3Inbound::Ignored => Ok(reject_notification(
                    info,
                    None,
                    crate::transport::diagnostic_ids(&wire).1,
                    NotificationRejection::OutsideRole,
                )),
                V3Inbound::Message(mut inbound) => {
                    let scoped = &inbound.scoped_pdu;
                    let pdu = &scoped.pdu;
                    let rejection = if matches!(pdu.pdu_type(), PduType::Response | PduType::Report)
                    {
                        Some(NotificationRejection::OutsideRole)
                    } else if pdu.is_confirmed()
                        && inbound.usm_params.engine_id.as_ref()
                            != self.inner.local_engine.engine_id()
                    {
                        Some(NotificationRejection::WrongAuthoritativeEngine)
                    } else {
                        None
                    };
                    if let Some(reason) = rejection {
                        return Ok(reject_notification(
                            info,
                            Some(pdu.request_id),
                            Some(inbound.global_data.msg_id),
                            reason,
                        ));
                    }
                    // Trap and Inform registrations accept any scoped engine
                    // and name, independently of the authoritative USM engine.
                    if !matches!(pdu.pdu_type(), PduType::TrapV2 | PduType::InformRequest) {
                        let report = DispatchFailure::UnknownPduHandler
                            .report(
                                &self.inner.local_engine,
                                &inbound,
                                limits,
                                self.inner.max_response_size,
                                info.peer_addr(),
                            )
                            .inspect_err(|_| {
                                *failed_reply_ids =
                                    Some((Some(pdu.request_id), Some(inbound.global_data.msg_id)));
                            })?;
                        tracing::debug!(target: "async_snmp::notification", stage = "receiver", reason = "unknown_pdu_handler", peer = %info.peer_addr(), transport = ?info.transport(), request_id = pdu.request_id, message_id = inbound.global_data.msg_id, "notification rejected");
                        let report = report.map(|bytes| NotificationReply {
                            bytes,
                            request_id: Some(pdu.request_id),
                            message_id: Some(inbound.global_data.msg_id),
                        });
                        return Ok(NotificationProcessResult::UnknownPduHandler { report });
                    }
                    let bindings = match extract_notification_varbinds(
                        pdu.varbinds(),
                        self.inner.varbind_validation,
                    ) {
                        Ok(bindings) => bindings,
                        Err(reason) => {
                            return Ok(reject_notification(
                                info,
                                Some(pdu.request_id),
                                Some(inbound.global_data.msg_id),
                                NotificationRejection::InvalidPrefix(reason),
                            ));
                        }
                    };
                    let identity = NotificationWireIdentity {
                        version,
                        request_id: Some(pdu.request_id),
                        v3: Some(V3NotificationWireIdentity {
                            msg_id: inbound.global_data.msg_id,
                            authoritative_engine_id: inbound.usm_params.engine_id.clone(),
                            authoritative_engine_boots: inbound.usm_params.engine_boots,
                            authoritative_engine_time: inbound.usm_params.engine_time,
                            username: inbound.usm_params.username.clone(),
                            security_level: inbound.security_level,
                        }),
                    };
                    let inform = pdu.pdu_type() == PduType::InformRequest;
                    let notification = if inform {
                        Notification::InformV3 {
                            username: inbound.usm_params.username.clone(),
                            context_engine_id: scoped.context_engine_id.clone(),
                            context_name: scoped.context_name.clone(),
                            security_level: inbound.security_level,
                            bindings,
                            request_id: pdu.request_id,
                            decode_anomalies: std::mem::take(&mut inbound.decode_anomalies),
                        }
                    } else {
                        Notification::TrapV3 {
                            username: inbound.usm_params.username.clone(),
                            context_engine_id: scoped.context_engine_id.clone(),
                            context_name: scoped.context_name.clone(),
                            security_level: inbound.security_level,
                            bindings,
                            request_id: pdu.request_id,
                            decode_anomalies: std::mem::take(&mut inbound.decode_anomalies),
                        }
                    };

                    self.admit_notification(
                        notification,
                        info,
                        identity,
                        inform.then(|| InformRequest::v3(*inbound)),
                        limits,
                        failed_reply_ids,
                    )
                }
            };
        }
        let info = input.info();
        let limits = input.limits();
        let decoded = CommunityMessage::decode_with_target(
            input.into_parts().0.into_parts().0,
            Some(info.peer_addr()),
            self.inner.decode_config,
        )?;
        let anomalies = decoded.anomalies;
        let (version, community, pdu) = decoded.value.into_parts();
        if !crate::util::community_matches(
            &self.inner.communities,
            community.as_bytes(),
            crate::util::EmptyCommunityPolicy::Allow,
        ) {
            self.inner.local_engine.count_bad_community_name();
            return Ok(reject_notification(
                info,
                pdu.standard().map(Pdu::request_id),
                None,
                NotificationRejection::CommunityMismatch,
            ));
        }
        match pdu {
            CommunityPdu::TrapV1(trap) => self.admit_notification(
                Notification::TrapV1 {
                    community,
                    trap,
                    decode_anomalies: anomalies,
                },
                info,
                NotificationWireIdentity {
                    version: Version::V1,
                    request_id: None,
                    v3: None,
                },
                None,
                limits,
                failed_reply_ids,
            ),
            CommunityPdu::Standard(pdu) if version == Version::V2c && pdu.is_notification() => {
                let bindings = match extract_notification_varbinds(
                    pdu.varbinds(),
                    self.inner.varbind_validation,
                ) {
                    Ok(bindings) => bindings,
                    Err(reason) => {
                        return Ok(reject_notification(
                            info,
                            Some(pdu.request_id),
                            None,
                            NotificationRejection::InvalidPrefix(reason),
                        ));
                    }
                };
                let request_id = pdu.request_id;
                let inform = pdu.pdu_type() == PduType::InformRequest;
                let notification = if inform {
                    Notification::InformV2c {
                        community: community.clone(),
                        bindings,
                        request_id,
                        decode_anomalies: anomalies,
                    }
                } else {
                    Notification::TrapV2c {
                        community: community.clone(),
                        bindings,
                        request_id,
                        decode_anomalies: anomalies,
                    }
                };

                self.admit_notification(
                    notification,
                    info,
                    NotificationWireIdentity {
                        version: Version::V2c,
                        request_id: Some(request_id),
                        v3: None,
                    },
                    inform.then_some(InformRequest {
                        envelope: InformEnvelope::Community(community),
                        pdu,
                    }),
                    limits,
                    failed_reply_ids,
                )
            }
            CommunityPdu::Standard(pdu) => {
                self.inner
                    .local_engine
                    .count_unhandled_community_pdu(pdu.pdu_type());
                Ok(reject_notification(
                    info,
                    Some(pdu.request_id),
                    None,
                    NotificationRejection::OutsideRole,
                ))
            }
        }
    }

    fn v3_inbound(&self, input: ProcessingInput) -> Result<V3Inbound> {
        let (packet, limits) = input.into_parts();
        let (data, info, prepared) = packet.into_prepared();
        let engine = &self.inner.local_engine;
        let state = &engine.inner;
        let clock = || engine.current_boots_time();
        let context = V3LocalContext {
            engine_id: &state.engine_id,
            authoritative_time: engine.authoritative_engine().map(|_| &clock as _),
            local_receive_capacity: limits.receive().advertised(),
            accepted_receive_size: limits.receive().accepted(),
            decode_config: self.inner.decode_config,
            outbound_limit: self.inner.max_response_size.min(limits.send()),
            usm_users: None,
            stats: &state.usm_stats,
            mpd: Some(engine.mpd_counters()),
            source: info.peer_addr(),
        };
        let role = V3Role::Receiver(&self.inner.security_context);
        process_prepared_v3_inbound(data, &context, &role, prepared)
    }
}
