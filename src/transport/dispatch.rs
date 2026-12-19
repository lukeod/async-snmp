//! Preparation-time roles and bounded complete-message classification.
//!
//! Classification authenticates/decrypts without publishing timeliness or Reports.
//! Exactly one selected application then performs its ordered security processing;
//! client candidates retain their exchange-specific validation. Failure never tries
//! another credential context. Application roles on one endpoint share USM users.
use super::{
    CorrelationEnvelope, CorrelationRejection, MessageDisposition, ReceivedMessage,
    RequestRegistration, TcpSessionSettings,
    ingress::ApplicationIngress,
    trace_correlation_rejection,
    udp_core::{CandidateRegistration, UdpCore},
};
use crate::ber::Decoder;
use crate::message::{RawMsgData, RawV3Message};
#[cfg(all(test, any(feature = "crypto-rustcrypto", feature = "crypto-fips")))]
use crate::v3::UsmUser;
use crate::v3::prepared::{PduPrefix, PreparedCrypto};
use crate::v3::{UsmSecurityContext, UsmSecurityParams};
use crate::{Error, PduType, Result, Version};
use bytes::Bytes;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Roles selected during endpoint preparation. Standalone UDP listeners discard
/// community Responses before admission and leave v3 to the application processor.
/// Standalone TCP also classifies v3 replies before waiting for an application slot.
/// Mixed listeners classify messages to select an application or exchange.
pub(crate) enum ListenerDispatch {
    #[cfg(feature = "agent")]
    Commands {
        ingress: ApplicationIngress,
        security_context: UsmSecurityContext,
    },
    Notifications {
        role: crate::notification::NotificationRole,
        processing: Arc<Semaphore>,
        bytes: Arc<Semaphore>,
    },
    Mixed(Arc<DispatchRoles>),
}

impl ListenerDispatch {
    #[cfg(feature = "agent")]
    pub(crate) fn commands(
        ingress: ApplicationIngress,
        security_context: UsmSecurityContext,
    ) -> Self {
        Self::Commands {
            ingress,
            security_context,
        }
    }

    pub(crate) fn notifications(role: crate::notification::NotificationRole) -> Self {
        let limit = role.processing_limit();
        Self::Notifications {
            role,
            processing: Arc::new(Semaphore::new(limit)),
            bytes: application_byte_budget(limit),
        }
    }

    pub(crate) fn mixed(roles: DispatchRoles) -> Self {
        Self::Mixed(Arc::new(roles))
    }

    pub(crate) fn validate_registration(&self, registration: &RequestRegistration) -> Result<()> {
        match self {
            Self::Mixed(roles) => roles.validate_registration(registration),
            _ => Err(Error::Config(
                "client exchanges were not enabled during endpoint preparation".into(),
            )
            .boxed()),
        }
    }

    pub(crate) fn dispatch(
        &self,
        message: ReceivedMessage,
        core: Arc<UdpCore>,
        tasks: &mut JoinSet<()>,
    ) {
        match self {
            Self::Mixed(roles) => roles.dispatch(message, core, tasks),
            _ if is_community_response(&message) => {
                core.note_discarded();
                message.observe(MessageDisposition::Unmatched);
            }
            #[cfg(feature = "agent")]
            Self::Commands { ingress, .. } => {
                ingress.deliver_udp(message);
            }
            Self::Notifications {
                role,
                processing,
                bytes,
            } => {
                if !role.is_enabled() {
                    message.observe(MessageDisposition::Disabled);
                    return;
                }
                let permits = processing.clone().try_acquire_owned().and_then(|slot| {
                    bytes
                        .clone()
                        .try_acquire_many_owned(message.bytes.len() as u32)
                        .map(|buffer| (slot, buffer))
                });
                let Ok(permits) = permits else {
                    let disposition = if role.note_overload() {
                        MessageDisposition::Overloaded
                    } else {
                        MessageDisposition::Disabled
                    };
                    message.observe(disposition);
                    return;
                };
                let role = role.clone();
                tasks.spawn(async move {
                    let _permits = permits;
                    role.process(message).await;
                });
            }
        }
    }

    pub(crate) async fn dispatch_tcp(
        &self,
        mut message: ReceivedMessage,
        mut buffers: super::framing::BufferPermits,
        core: Arc<UdpCore>,
        settings: &TcpSessionSettings,
        tasks: &mut JoinSet<()>,
    ) -> Result<()> {
        let (app, security_context) = match self {
            #[cfg(feature = "agent")]
            Self::Commands {
                ingress,
                security_context,
            } => (TcpApplication::Commands(ingress), security_context),
            Self::Notifications {
                role, processing, ..
            } => (
                TcpApplication::Notifications(role, processing),
                role.security_context(),
            ),
            Self::Mixed(roles) => {
                return roles
                    .dispatch_tcp(message, buffers, core, settings, tasks)
                    .await;
            }
        };
        // Standalone listeners have no exchange to receive a reply. Discard it
        // before waiting for a command or notification processing slot.
        let envelope = CorrelationEnvelope::parse(&message.bytes);
        if matches!(
            security_context.classify(&mut message, None, envelope, &mut false, &mut buffers),
            Ok(Some(PduType::Response | PduType::Report))
        ) {
            message.observe(MessageDisposition::Unmatched);
            return Ok(());
        }
        app.deliver(message, buffers, settings, tasks, false, None)
            .await
    }
}

fn application_byte_budget(limit: usize) -> Arc<Semaphore> {
    Arc::new(Semaphore::new(
        limit
            .saturating_mul(crate::UDP_RECEIVE_BUFFER_SIZE)
            .min(4 * 1024 * 1024),
    ))
}

enum TcpApplication<'a> {
    Commands(&'a ApplicationIngress),
    Notifications(
        &'a crate::notification::NotificationRole,
        &'a Arc<Semaphore>,
    ),
    Disabled,
}
impl TcpApplication<'_> {
    async fn deliver(
        self,
        message: ReceivedMessage,
        buffers: super::framing::BufferPermits,
        settings: &TcpSessionSettings,
        tasks: &mut JoinSet<()>,
        fail_fast: bool,
        rejected: Option<RejectedCorrelation>,
    ) -> Result<()> {
        let observation = message.reply.observation().clone();
        let info = message.info;
        let target = message.info.peer_addr();
        let session = message.info.session_id();
        let routing = match self {
            Self::Commands(_) => "commands",
            Self::Notifications(..) => "notifications",
            Self::Disabled => "unselected",
        };
        let admit = async {
            if let Self::Notifications(processor, processing) = self {
                if !processor.is_enabled() {
                    message.observe(super::MessageDisposition::Disabled);
                    return Ok::<Option<MessageDisposition>, Box<Error>>(Some(
                        MessageDisposition::Disabled,
                    ));
                }
                let admission = async {
                    let slot = acquire_tcp(processing.clone(), fail_fast).await?;
                    let session_slot = acquire_tcp(settings.application.clone(), fail_fast).await?;
                    if let Some(work) = processor.admit_tcp(message, fail_fast).await? {
                        tasks.spawn(async move {
                            let (_slot, _session_slot, _buffers) = (slot, session_slot, buffers);
                            let disposition = work.run().await.message_disposition();
                            if let Some(rejected) = rejected {
                                rejected.trace(info, routing, disposition);
                            }
                        });
                        Ok::<Option<MessageDisposition>, Box<Error>>(None)
                    } else {
                        Ok(Some(MessageDisposition::Disabled))
                    }
                };
                tokio::select! { biased;
                    () = processor.admission_closed() => { observation.disposition(info, MessageDisposition::Disabled); Ok(Some(MessageDisposition::Disabled)) },
                    result = admission => result,
                }
            } else if let Self::Commands(commands) = self {
                commands
                    .deliver_tcp(message, buffers, settings, fail_fast)
                    .await
                    .map(Some)
            } else {
                message.observe(super::MessageDisposition::Disabled);
                Ok(Some(MessageDisposition::Disabled))
            }
        };
        let result = match tokio::time::timeout(settings.service.overload_timeout, admit).await {
            Ok(Ok(disposition)) => Ok(disposition),
            Ok(Err(error)) => Err(Error::Network {
                target,
                source: std::io::Error::other(format!(
                    "TCP session {session:?} admission failed: {error}"
                )),
            }
            .boxed()),
            Err(_) => {
                // This branch cancelled ingress before it could publish its
                // outcome. Completed ingress errors report their own outcome.
                if matches!(self, Self::Commands(_)) {
                    observation.disposition(info, MessageDisposition::Overloaded);
                }
                Err(Error::Network {
                    target,
                    source: std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("TCP session {session:?} admission overload deadline"),
                    ),
                }
                .boxed())
            }
        };
        if let Self::Notifications(processor, _) = self
            && result.is_err()
        {
            // Admission errors race with consumer/role closure. An independently
            // disabled role does not make a shared session overloaded.
            if !processor.note_overload() {
                observation.disposition(info, super::MessageDisposition::Disabled);
                if let Some(rejected) = rejected {
                    rejected.trace(info, routing, MessageDisposition::Disabled);
                }
                return Ok(());
            }
            observation.disposition(info, super::MessageDisposition::Overloaded);
        }
        if let Some(rejected) = rejected
            && let Some(disposition) = result
                .as_ref()
                .copied()
                .unwrap_or(Some(MessageDisposition::Overloaded))
        {
            rejected.trace(info, routing, disposition);
        }
        result.map(|_| ())
    }
}

#[derive(Clone)]
pub(crate) struct DispatchRoles {
    pub(crate) commands: Option<ApplicationIngress>,
    pub(crate) notifications: Option<crate::notification::NotificationRole>,
    pub(crate) security_context: UsmSecurityContext,
    client_exchanges: bool,
    application: Arc<Semaphore>,
    exchanges: Arc<Semaphore>,
    application_bytes: Arc<Semaphore>,
    exchange_bytes: Arc<Semaphore>,
    peer_exchange_bytes: Arc<Mutex<HashMap<SocketAddr, Weak<Semaphore>>>>,
}

#[derive(Clone, Copy)]
struct RejectedCorrelation {
    version: Version,
    wire_id: i32,
    reason: CorrelationRejection,
}

impl RejectedCorrelation {
    fn trace(
        self,
        info: crate::ReceivedMessageInfo,
        routing: &'static str,
        disposition: MessageDisposition,
    ) {
        trace_correlation_rejection(
            info,
            Some(self.version),
            Some(self.wire_id),
            self.reason,
            routing,
            disposition,
        );
    }
}

impl DispatchRoles {
    pub(crate) fn new(
        commands: Option<ApplicationIngress>,
        notifications: Option<crate::notification::NotificationRole>,
        security_context: UsmSecurityContext,
        client_exchanges: bool,
        application_limit: usize,
    ) -> Self {
        Self {
            commands,
            notifications,
            security_context,
            client_exchanges,
            application: Arc::new(Semaphore::new(application_limit)),
            exchanges: Arc::new(Semaphore::new(64)),
            application_bytes: application_byte_budget(application_limit),
            exchange_bytes: Arc::new(Semaphore::new(4 * 1024 * 1024)),
            peer_exchange_bytes: Arc::new(Mutex::new(HashMap::new())),
        }
    }
    pub(crate) fn validate_registration(&self, registration: &RequestRegistration) -> Result<()> {
        if !self.client_exchanges {
            return Err(Error::Config(
                "client exchanges were not enabled during endpoint preparation".into(),
            )
            .boxed());
        }
        // Discovery has no authoritative engine ID for selecting a USM user.
        if let Some(context) = &registration.classification_security
            && let Some(engine_id) = &context.engine_id
            && let Some(user) = self.security_context.lookup(
                &self.security_context.snapshot(),
                engine_id,
                context.usm.username(),
            )
            && !user.supports_outbound_credentials(&context.usm, engine_id)?
        {
            return Err(Error::Config("shared endpoint USM identity has conflicting client credentials; use a distinct identity or endpoint".into()).boxed());
        }
        Ok(())
    }
    fn note_udp_overload(&self, message: &ReceivedMessage) {
        if let Some(commands) = self.commands.as_ref().filter(|role| role.is_enabled()) {
            commands
                .drops
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        } else if let Some(notifications) = &self.notifications {
            notifications.note_overload();
        }
        message.observe(super::MessageDisposition::Overloaded);
    }
    fn peer_response_budget(&self, peer: SocketAddr) -> Option<Arc<Semaphore>> {
        let peer = super::shared_peer_key(peer);
        let mut peers = self.peer_exchange_bytes.lock().unwrap();
        if let Some(budget) = peers.get(&peer).and_then(Weak::upgrade) {
            return Some(budget);
        }
        if peers.len() >= 1024 {
            peers.retain(|_, budget| budget.strong_count() != 0);
        }
        if peers.len() >= 1024 {
            return None;
        }
        let budget = Arc::new(Semaphore::new(1024 * 1024));
        peers.insert(peer, Arc::downgrade(&budget));
        Some(budget)
    }

    fn response_candidate(
        &self,
        core: &UdpCore,
        message: &ReceivedMessage,
        envelope: Option<CorrelationEnvelope>,
    ) -> (Option<CandidateRegistration>, Option<RejectedCorrelation>) {
        if self.client_exchanges
            && let Some(envelope) = envelope
            && let Some(wire_id) = envelope.request_id(&message.bytes)
        {
            return match core.candidate_registration(
                wire_id,
                &message.bytes,
                envelope,
                message.info,
            ) {
                Ok(candidate) => (candidate, None),
                Err(reason) => (
                    None,
                    Some(RejectedCorrelation {
                        version: envelope.version,
                        wire_id,
                        reason,
                    }),
                ),
            };
        }
        (None, None)
    }

    fn observe_unrouted_response(message: &ReceivedMessage, rejected: Option<RejectedCorrelation>) {
        if let Some(rejected) = rejected {
            let disposition = MessageDisposition::CorrelationRejected(rejected.reason);
            rejected.trace(message.info, "discarded", disposition);
            message.observe(disposition);
        } else {
            message.observe(MessageDisposition::Unmatched);
        }
    }

    fn reject_client_conflict(message: &ReceivedMessage) {
        let (request_id, message_id) = super::diagnostic_ids(&message.bytes);
        let info = message.info;
        let disposition = MessageDisposition::Rejected;
        tracing::debug!(target: "async_snmp::transport", stage = "dispatch", reason = "client_credentials_conflict", routing = "discarded", ?disposition, peer = %info.peer_addr(), transport = ?info.transport(), request_id, message_id, "response correlation rejected");
        message.observe(disposition);
    }

    fn notification_route(
        &self,
        class: Result<Option<PduType>>,
        has_commands: bool,
    ) -> Option<&crate::notification::NotificationRole> {
        match class {
            Ok(Some(PduType::TrapV1 | PduType::TrapV2 | PduType::InformRequest)) => {
                self.notifications.as_ref()
            }
            Ok(Some(_)) if has_commands => None,
            Ok(Some(_)) => self.notifications.as_ref(),
            // Unresolved application security needs the combined local and
            // remote authority rules. The message is offered to one role.
            Err(_) | Ok(None) => self.notifications.as_ref().filter(|role| role.is_enabled()),
        }
    }
    pub(crate) fn dispatch(
        self: &Arc<Self>,
        mut message: ReceivedMessage,
        core: Arc<UdpCore>,
        tasks: &mut JoinSet<()>,
    ) {
        let envelope = CorrelationEnvelope::parse(&message.bytes);
        let (registration, rejected) = self.response_candidate(&core, &message, envelope);
        let candidate = registration.is_some();
        let slots = if candidate {
            &self.exchanges
        } else {
            &self.application
        };
        let budget = if candidate {
            &self.exchange_bytes
        } else {
            &self.application_bytes
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            if let Some(rejected) = rejected {
                rejected.trace(message.info, "unselected", MessageDisposition::Overloaded);
            }
            self.note_udp_overload(&message);
            return;
        };
        let Ok(buffer) = budget
            .clone()
            .try_acquire_many_owned(message.bytes.len() as u32)
        else {
            if let Some(rejected) = rejected {
                rejected.trace(message.info, "unselected", MessageDisposition::Overloaded);
            }
            self.note_udp_overload(&message);
            return;
        };
        let peer_buffer = if candidate {
            let Some(budget) = self.peer_response_budget(message.info.peer_addr()) else {
                self.note_udp_overload(&message);
                return;
            };
            let Ok(permit) = budget.try_acquire_many_owned(message.bytes.len() as u32) else {
                self.note_udp_overload(&message);
                return;
            };
            Some(permit)
        } else {
            None
        };
        let mut buffers = super::framing::BufferPermits {
            _local: buffer,
            _shared: peer_buffer,
        };
        let roles = self.clone();
        tasks.spawn(async move {
            let mut client_context = candidate;
            let class = roles.security_context.classify(
                &mut message,
                registration
                    .as_ref()
                    .map(|candidate| candidate.registration()),
                envelope,
                &mut client_context,
                &mut buffers,
            );
            if message
                .prepared
                .as_ref()
                .is_some_and(|prepared| prepared.client_conflict)
            {
                Self::reject_client_conflict(&message);
                return;
            }
            let is_response = matches!(class, Ok(Some(PduType::Response | PduType::Report)));
            if is_response || (client_context && !matches!(class, Ok(Some(_)))) {
                if let Some(registration) = registration {
                    core.deliver_candidate(registration, message.into_packet(), buffers);
                } else {
                    core.note_discarded();
                    Self::observe_unrouted_response(&message, rejected);
                }
                return;
            }
            // Correlation is only a classification allowance. Application work
            // must obtain its own admission before releasing that allowance.
            let (_slot, _buffer) = if candidate {
                let Ok(app_slot) = roles.application.clone().try_acquire_owned() else {
                    roles.note_udp_overload(&message);
                    return;
                };
                let Ok(app_buffer) = roles
                    .application_bytes
                    .clone()
                    .try_acquire_many_owned(message.buffered_len() as u32)
                    .or_else(|_| {
                        message.discard_cached_plaintext();
                        roles
                            .application_bytes
                            .clone()
                            .try_acquire_many_owned(message.bytes.len() as u32)
                    })
                else {
                    roles.note_udp_overload(&message);
                    return;
                };
                drop(slot);
                drop(buffers);
                (app_slot, app_buffer.into())
            } else {
                (slot, buffers)
            };
            let commands = roles
                .commands
                .as_ref()
                .filter(|commands| commands.is_enabled());
            let info = message.info;
            let (routing, disposition) =
                if let Some(processor) = roles.notification_route(class, commands.is_some()) {
                    (
                        "notifications",
                        processor.process(message).await.message_disposition(),
                    )
                } else if let Some(commands) = commands {
                    ("commands", commands.deliver_udp(message))
                } else {
                    message.observe(MessageDisposition::Disabled);
                    ("unselected", MessageDisposition::Disabled)
                };
            if let Some(rejected) = rejected {
                rejected.trace(info, routing, disposition);
            }
        });
    }
    /// TCP reuses frame/session/service byte permits rather than UDP classifier
    /// budgets. Admission pauses occur between complete frames, outside peer
    /// framing deadlines. Mixed-role sessions fail immediately on app overload.
    pub(crate) async fn dispatch_tcp(
        self: &Arc<Self>,
        mut message: ReceivedMessage,
        mut buffers: super::framing::BufferPermits,
        core: Arc<UdpCore>,
        settings: &TcpSessionSettings,
        tasks: &mut JoinSet<()>,
    ) -> Result<()> {
        let envelope = CorrelationEnvelope::parse(&message.bytes);
        let (registration, rejected) = self.response_candidate(&core, &message, envelope);
        let mut client_context = registration.is_some();
        let class = self.security_context.classify(
            &mut message,
            registration
                .as_ref()
                .map(|candidate| candidate.registration()),
            envelope,
            &mut client_context,
            &mut buffers,
        );
        if message
            .prepared
            .as_ref()
            .is_some_and(|prepared| prepared.client_conflict)
        {
            Self::reject_client_conflict(&message);
            return Ok(());
        }
        if matches!(class, Ok(Some(PduType::Response | PduType::Report)))
            || (client_context && !matches!(class, Ok(Some(_))))
        {
            if let Some(registration) = registration {
                core.deliver_candidate(registration, message.into_packet(), buffers);
            } else {
                Self::observe_unrouted_response(&message, rejected);
            }
            return Ok(());
        }
        let commands = self.commands.as_ref().filter(|role| role.is_enabled());
        let notification = self.notification_route(class, commands.is_some());
        let app = match (notification, commands) {
            (Some(role), _) => TcpApplication::Notifications(role, &self.application),
            (_, Some(ingress)) => TcpApplication::Commands(ingress),
            _ => TcpApplication::Disabled,
        };
        app.deliver(
            message,
            buffers,
            settings,
            tasks,
            self.client_exchanges,
            rejected,
        )
        .await
    }
}

impl UsmSecurityContext {
    fn classify(
        &self,
        message: &mut ReceivedMessage,
        registration: Option<&RequestRegistration>,
        envelope: Option<CorrelationEnvelope>,
        client_context: &mut bool,
        buffers: &mut super::framing::BufferPermits,
    ) -> Result<Option<PduType>> {
        // Scoped classification reads only tags; exception-payload policy is
        // irrelevant here. Match default header policy to enable exact reuse.
        let decode = crate::DecodeConfig::DEFAULT;
        let source = message.info.peer_addr();
        let version = match envelope {
            Some(envelope) => envelope.version,
            None => crate::message::peek_version(message.bytes.clone(), source)?,
        };
        match version {
            Version::V1 | Version::V2c => {
                let Some(envelope) = envelope else {
                    return Ok(None);
                };
                community_pdu_class(message, envelope)
            }
            Version::V3 => {
                let decoded = (|| {
                    let raw = RawV3Message::decode_bounded(
                        message.bytes.clone(),
                        message.reply.limits.receive.accepted(),
                        Some(source),
                        decode,
                        crate::compatibility::HeaderWarnings::Defer,
                    )?;
                    let usm = UsmSecurityParams::decode_header(
                        raw.value.security_params.clone(),
                        raw.value.security_params_offset,
                        source,
                        decode,
                        crate::compatibility::HeaderWarnings::Defer,
                    )?;
                    Ok((raw, usm))
                })();
                // Keep the selected credentials even when classification fails.
                let (users, clock) = match &decoded {
                    Ok((raw, usm)) => {
                        let engine = &usm.value.engine_id;
                        let username = &usm.value.username;
                        self.select_input(engine, username, |users| {
                            if !raw.value.security_level().requires_auth() {
                                return false;
                            }
                            if !self.is_local_engine(engine) {
                                return true;
                            }
                            // An opaque exchange candidate can be handed to a processor
                            // on another engine. Only there can a discovery default
                            // authenticate a Trap under this attachment's local ID.
                            registration.is_some()
                                && self.trap_engine_discovery_enabled()
                                && matches!(raw.value.msg_data, RawMsgData::Encrypted(_))
                                && users.lookup_local(engine, username).is_none()
                        })
                    }
                    Err(_) => (self.snapshot(), None),
                };
                let mut prepared = Box::new(crate::v3::prepared::PreparedV3::selected(
                    message.bytes.clone(),
                    decode,
                    users,
                ));
                prepared.remote_clock = clock;
                let result = decoded.and_then(|(raw, usm)| {
                    prepared.raw = Some(raw);
                    prepared.usm = Some(usm);
                    self.classify_v3(
                        &message.bytes,
                        source,
                        registration,
                        envelope,
                        client_context,
                        buffers,
                        &mut prepared,
                    )
                });
                message.prepared = Some(prepared);
                result
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn classify_v3(
        &self,
        bytes: &Bytes,
        source: SocketAddr,
        registration: Option<&RequestRegistration>,
        envelope: Option<CorrelationEnvelope>,
        client_context: &mut bool,
        buffers: &mut super::framing::BufferPermits,
        prepared: &mut crate::v3::prepared::PreparedV3,
    ) -> Result<Option<PduType>> {
        let raw = &prepared.raw.as_ref().unwrap().value;
        let usm = &prepared.usm.as_ref().unwrap().value;
        *client_context = registration.is_some_and(|registration| {
            registration
                .classification_security
                .as_ref()
                .is_none_or(|context| {
                    context.usm.username() == &usm.username
                        && context
                            .engine_id
                            .as_ref()
                            .is_none_or(|id| id == &usm.engine_id)
                })
        });
        let users = prepared
            .selected_users
            .as_ref()
            .expect("classification selected a USM snapshot");
        prepared.client_conflict = *client_context
            && registration
                .and_then(|registration| registration.classification_security.as_ref())
                .zip(self.lookup(users, &usm.engine_id, &usm.username))
                .map(|(context, user)| {
                    user.supports_outbound_credentials(&context.usm, &usm.engine_id)
                        .map(|same| !same)
                })
                .transpose()?
                .unwrap_or(false);
        if let RawMsgData::Plaintext { data, offset } = &raw.msg_data {
            let class =
                PduPrefix::read(data.clone(), *offset, source).map(|prefix| Some(prefix.kind));
            if matches!(class, Ok(Some(kind)) if !matches!(kind, PduType::Response | PduType::Report))
            {
                prepared.client_conflict = false;
            }
            return class;
        }
        let (keys, identity) = if let Some(user) = self.lookup(users, &usm.engine_id, &usm.username)
        {
            (user.derive_keys(&usm.engine_id), user.credential_identity())
        } else if let Some(config) = registration
            .and_then(|r| r.classification_security.as_ref())
            .map(|context| &context.usm)
            .filter(|c| c.username() == &usm.username)
        {
            (
                config.derive_keys_inner(&usm.engine_id),
                config.credential_identity(),
            )
        } else {
            *client_context = registration.is_some();
            return Ok(None);
        };
        let keys = keys.map_err(|_| Error::Auth { target: source }.boxed())?;
        let envelope = envelope.ok_or_else(|| Error::Auth { target: source }.boxed())?;
        let (mut crypto, prefix) = PreparedCrypto::authenticate_and_decrypt(
            bytes,
            &bytes[..envelope.content_end],
            raw,
            usm,
            keys,
            identity,
            source,
        )?;
        // Retention is optional: one-input budgets remain usable and cache
        // admission never waits on another frame. Keep the bounded prefix.
        crypto.plaintext = crypto
            .plaintext
            .filter(|data| buffers.try_extend(data.len()));
        let class = prefix.map(|prefix| Some(prefix.kind));
        if matches!(class, Ok(Some(kind)) if !matches!(kind, PduType::Response | PduType::Report)) {
            prepared.client_conflict = false;
        }
        prepared.crypto = Some(crypto);
        class
    }
}

fn is_community_response(message: &ReceivedMessage) -> bool {
    CorrelationEnvelope::parse(&message.bytes)
        .filter(|envelope| matches!(envelope.version, Version::V1 | Version::V2c))
        .is_some_and(|envelope| {
            matches!(
                community_pdu_class(message, envelope),
                Ok(Some(PduType::Response))
            )
        })
}

fn community_pdu_class(
    message: &ReceivedMessage,
    envelope: CorrelationEnvelope,
) -> Result<Option<PduType>> {
    let mut decoder = Decoder::with_target(
        message
            .bytes
            .slice(envelope.after_version..envelope.content_end),
        message.info.peer_addr(),
    );
    decoder.read_octet_string()?; // community
    peek_pdu_class(&decoder, envelope.version)
}

fn peek_pdu_class(decoder: &Decoder<'_>, version: Version) -> Result<Option<PduType>> {
    let tag = decoder
        .peek_byte()
        .ok_or_else(|| decoder.malformed(crate::DecodeErrorKind::TruncatedData))?;
    let kind = PduType::from_tag(tag)
        .filter(|kind| crate::pdu::pdu_type_valid_for_version(*kind, version))
        .ok_or_else(|| decoder.malformed(crate::DecodeErrorKind::UnknownPduType(tag)))?;
    Ok(Some(kind))
}

async fn acquire_tcp(
    limit: Arc<Semaphore>,
    fail_fast: bool,
) -> Result<tokio::sync::OwnedSemaphorePermit> {
    if fail_fast {
        limit
            .try_acquire_owned()
            .map_err(|_| Error::Config("TCP application capacity exhausted".into()).boxed())
    } else {
        limit
            .acquire_owned()
            .await
            .map_err(|_| Error::Config("TCP application admission closed".into()).boxed())
    }
}

#[cfg(all(test, any(feature = "crypto-rustcrypto", feature = "crypto-fips")))]
#[path = "dispatch_prepared_tests.rs"]
mod prepared_tests;
