//! SNMP agent implementation (RFC 3413).
//!
//! [`Agent`] responds to GET, GETNEXT, GETBULK, and SET requests.
//!
//! # Components
//!
//! - Async [`MibHandler`] methods
//! - Application-owned whole-request SET transactions under RFC 3416
//! - Optional View-based Access Control Model (VACM, RFC 3415)
//! - Shared-port notification origination through [`Agent::notification_sender`]
//! - Read-only handlers for the snmpEngine, usmStats, and mpdStats groups; see
//!   [`BuiltinMib`]
//!
//! Preparation binds all listeners without spawning tasks. Split the prepared
//! agent with `into_parts()` to run its owned runner in an application supervisor,
//! or use `spawn()` / `spawn_on()` and retain the returned owner. Each listener has
//! an identified entry in `bound_addresses()`. UDP and TCP listeners share one
//! engine, USM state, VACM configuration, readers and SET writer.
//!
//! For caller-owned I/O, [`CommandProcessor`] provides the same application,
//! security and SET processing without listeners. `build()` requires no runtime
//! and creates no tasks; `process()` requires Tokio and retains admitted requests
//! in owned tasks. Supply original [`crate::ProcessingInput`] metadata and limits,
//! retain a [`crate::ReceiveCapacityRegistration`] for each custom endpoint, and
//! send returned Responses/Reports on the original UDP route or exact TCP session.
//! Metadata and pre-authentication context selectors do not establish identity.
//! [`CommandControl`] closes admission and observes retained work independently
//! of caller futures. Cancellation/deadline/shutdown may return before SET cleanup;
//! keep the runtime driven and drain after closing admission. Mutation drain
//! includes SET/unclassified work; full request drain also waits for retrievals.
//! A drain timeout leaves cleanup retained rather than aborting it.
//!
//! Attach a notification receiver to command listeners to receive notifications
//! and acknowledge Informs.
//! Forced runner termination closes network endpoints while admitted SET cleanup
//! stays retained; use `AgentControl::drain_mutations` to observe completion.
//!
//! # Shared UDP roles
//!
//! Pass [`SharedPort`] to [`AgentBuilder::shared_port`] to enable manager
//! exchanges on command listeners. Attach a [`crate::NotificationRoleConfig`]
//! using [`SharedPort::ManagerAndNotifications`]. [`PreparedAgent::into_parts`] returns the unique
//! consumer alongside the handle and runner. For a spawned agent, use
//! [`RunningAgent::take_notifications`]. The notification role inherits the
//! prepared engine, USM users, privacy sender state and message/security counters.
//! Configure listeners, engine identity, and USM users on the agent. Configure
//! community, admission, decoding, and delivery policies on the notification
//! builder. When the agent has USM users or an explicit USM security context,
//! the notification role requires an explicit admission policy.
//!
//! Closing the notification consumer or its attached control disables that role.
//! [`Agent::close_commands`] disables commands while notifications and exchanges
//! continue. Agent/endpoint control owns network shutdown. Public endpoint, peer
//! and control handles retain the service after ordinary Agent handles are
//! dropped; dropping a running owner still explicitly requests root shutdown.
//!
//! Shared UDP dispatch uses 64 response-classification slots and a separate
//! 4 MiB response-input budget, retained through candidate validation. Each peer
//! is limited to 1 MiB; at most 1,024 peer budgets are tracked. Each UDP endpoint
//! admits at most 1,024 registered exchanges, including retained retry windows;
//! admission waits within the exchange deadline. Application
//! classification/notification processing uses 64 slots by default (the attached
//! notification `max_processing` overrides this), and at most 4 MiB of input
//! buffers. These bounds are shared across the agent's UDP endpoints. Existing
//! command admission/buffering limits and notification delivery capacity remain
//! additional bounds. Overload can drop a message before delivery or ordinary
//! Inform acknowledgement. Classification of a colliding request transfers off
//! the response allowance.
//!
//! Add `.listener(ListenerSource::Session(TcpTransport::builder().target(peer)))` to prepare an outbound
//! connection with these same roles, or use `from_stream` for an owned connection.
//! Explicit sources suppress the default UDP bind. `tcp_sessions()` returns exact
//! live connections; their handles and controls retain the containing service.
//! A closed handle never reconnects or selects a new connection by address.
//! Both connection directions support locally initiated transactions when enabled;
//! reverse-direction transactions require explicit deployment support from the peer.
//! TCP frame, dispatch, parked candidate and write bytes share the configured
//! session/service budgets (32/64 MiB by default). Each budget reserves the largest
//! applicable send capacity for output so retained input cannot block replies.
//! Each session has one queued
//! classification frame, 16 concurrent application tasks and 32 queued writes by
//! default; maximum frame/send size is 10 MiB. Notification delivery holds bounded
//! decoded events separately. Inbound-only application admission may pause for the
//! overload timeout (default five seconds), excluding framing progress deadlines.
//! Sessions with client exchanges enabled close on application exhaustion, even
//! when no exchange is pending. TCP ordering still permits head-of-line blocking.
//!
//! Encrypted classification does not publish Reports or security state. The
//! selected application or exchange performs its own final checks. A shared USM
//! engine-ID/username binding must use compatible credentials; conflicting client
//! credentials are rejected before sending. Atomic replacement can introduce a
//! conflict with an existing exchange: conflicting Responses/Reports are safely rejected,
//! so that exchange may fail. Valid application PDUs retain application ownership
//! despite transaction-ID collisions. Caller-owned I/O can explicitly select
//! separate [`crate::UsmSecurityContext`] instances before processing; there is no
//! retry across contexts after security failure. Structural classification does
//! not replace each role's configured decode policy.
//!
//! # Example
//!
//! ```rust,no_run
//! use async_snmp::agent::Agent;
//! use async_snmp::handler::{MibHandler, RequestContext, GetResult, GetNextResult, HandlerResult, BoxFuture};
//! use async_snmp::{ListenerSource, Oid, Value, VarBind, oid};
//! use std::sync::Arc;
//!
//! // Define a simple handler for the system MIB subtree
//! struct SystemMibHandler;
//!
//! impl MibHandler for SystemMibHandler {
//!     fn get<'a>(&'a self, _ctx: &'a RequestContext, oid: &'a Oid) -> BoxFuture<'a, HandlerResult<GetResult>> {
//!         Box::pin(async move {
//!             // sysDescr.0
//!             if oid == &oid!(1, 3, 6, 1, 2, 1, 1, 1, 0) {
//!                 return Ok(GetResult::Value(Value::OctetString("My SNMP Agent".into())));
//!             }
//!             // sysObjectID.0
//!             if oid == &oid!(1, 3, 6, 1, 2, 1, 1, 2, 0) {
//!                 return Ok(GetResult::Value(Value::ObjectIdentifier(oid!(1, 3, 6, 1, 4, 1, 99999))));
//!             }
//!             Ok(GetResult::NoSuchObject)
//!         })
//!     }
//!
//!     fn get_next<'a>(&'a self, _ctx: &'a RequestContext, prefix: &'a Oid, oid: &'a Oid, before: Option<&'a Oid>) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
//!         Box::pin(async move {
//!             // Return the lexicographically next OID after the given one
//!             let sys_descr = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
//!             let sys_object_id = oid!(1, 3, 6, 1, 2, 1, 1, 2, 0);
//!
//!             if oid < &sys_descr && sys_descr.starts_with(prefix) && before.is_none_or(|bound| &sys_descr < bound) {
//!                 return Ok(GetNextResult::Value(VarBind::new(sys_descr, Value::OctetString("My SNMP Agent".into()))));
//!             }
//!             if oid < &sys_object_id && sys_object_id.starts_with(prefix) && before.is_none_or(|bound| &sys_object_id < bound) {
//!                 return Ok(GetNextResult::Value(VarBind::new(sys_object_id, Value::ObjectIdentifier(oid!(1, 3, 6, 1, 4, 1, 99999)))));
//!             }
//!             Ok(GetNextResult::EndOfMibView)
//!         })
//!     }
//! }
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<async_snmp::Error>> {
//!     let agent = Agent::builder()
//!         .listener(ListenerSource::udp("0.0.0.0:1161"))
//!         .community(b"public")
//!         .read_handler(oid!(1, 3, 6, 1, 2, 1, 1), Arc::new(SystemMibHandler))
//!         .allow_all_access()
//!         .spawn()
//!         .await?;
//!
//!     agent.join().await
//! }
//! ```

//! [`CommandProcessor`] uses the same application construction and command
//! processing without owning network resources. Its dedicated builder creates
//! no tasks; caller-owned inputs run in tracked Tokio request tasks. Custom
//! endpoints declare receive capacities through [`crate::LocalEngine`].

mod command;
pub use command::{CommandControl, CommandProcessor, CommandProcessorBuilder, CommandResponse};
mod lifecycle;
pub use lifecycle::{AgentControl, AgentRunner, AgentStatus, PreparedAgent, RunningAgent};
use lifecycle::{AgentLease, AgentNetwork};
mod builtins;
mod notification;
mod request;
mod response;
mod set_handler;
pub mod vacm;

pub use notification::{
    NotificationCredentials, NotificationRequest, NotificationSender, NotificationSenderBuilder,
    NotificationSinkId, NotificationSinkIdError, NotificationSinkSummary, NotificationUsm,
    SinkOutcome, SinkSkipReason, SinkStatus,
};
pub use vacm::{
    DuplicateVacmAccessEntry, VacmAccessIndex, VacmBuilder, VacmConfig, VacmSecurityModel, View,
    ViewSubtree,
};

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
#[cfg(test)]
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::task::{AbortHandle, JoinError, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::error::{Error, ErrorStatus, Result};
use crate::handler::{
    GetNextResult, GetResult, HandlerResult, MibHandler, RequestContext, RequestLifecycle,
    RequestTaskPhase,
};
use crate::oid::Oid;
use crate::pdu::{Pdu, PduBody, PduType, ResponsePdu};
use crate::transport::framing::BufferBudget;
use crate::transport::listener::PreparedListener;
#[cfg(test)]
use crate::transport::udp_error::UdpRecvErrorBackoff;
#[cfg(test)]
use crate::transport::udp_error::{UdpRecvErrorClass, classify_udp_recv_error};
use crate::util::{
    EmptyCommunityPolicy, PreparedAuthoritativeEngine, ValidatedAuthoritativeEngine,
    community_matches,
};
use crate::v3::SaltCounter;
use crate::v3::{AuthoritativeEngine, DesSaltState, LocalEngineHealth, PrivProtocol, UsmUserEntry};
use crate::value::Value;
use crate::varbind::VarBind;
use crate::version::Version;

/// Default maximum message size for UDP (RFC 3417 recommendation).
const DEFAULT_MAX_MESSAGE_SIZE: usize = 1472;

/// Base overhead for SNMP message encoding: the v1/v2c community wrapper plus
/// the fixed BER framing shared by every response (message and PDU sequence
/// headers, request-id / error-status / error-index integers, and, for v3, the
/// msgGlobalData, USM, and scopedPDU framing). The variable-length community
/// string (v1/v2c), variable-length v3 fields, and the auth/priv material are
/// added on top in [`AgentProcessor::response_overhead`].
const RESPONSE_OVERHEAD: usize = 100;

/// Additional v3 overhead when the message is authenticated:
/// msgAuthenticationParameters carries up to a 48-octet HMAC (SHA-512).
const V3_AUTH_OVERHEAD: usize = 48;

/// Additional v3 overhead when the message is encrypted: the 8-octet salt in
/// msgPrivacyParameters, the OCTET STRING wrapper around the encrypted
/// scopedPDU, and up to a full DES/AES block of CBC padding.
const V3_PRIV_OVERHEAD: usize = 20;

/// Maximum number of inaccessible or version-incompatible OIDs skipped while
/// advancing one GETNEXT step. The bound covers both VACM-denied candidates and
/// `Counter64` candidates that cannot be returned to SNMPv1 requesters. Reaching
/// it is an internal processing failure rather than evidence of end-of-MIB.
const MAX_GETNEXT_SKIP_ITERATIONS: usize = 1000;

/// Maximum number of independent handler GETNEXT probes in flight at once.
const MAX_CONCURRENT_GETNEXT_PROBES: usize = 16;

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    windows,
)))]
fn transient_recv_errno(_code: i32) -> bool {
    false
}

struct ActiveRequestGuard {
    inner: Arc<AgentInner>,
    task_id: u64,
    completed: bool,
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        let mut registry = self.inner.request_registry.lock().unwrap();
        let task = registry.tasks.remove(&self.task_id);
        if !self.completed && task.as_ref().is_some_and(RequestTaskControl::is_mutation) {
            registry.mutation_failed = true;
        }
        if self
            .inner
            .active_request_tasks
            .fetch_sub(1, Ordering::AcqRel)
            == 1
            && self.inner.run_orphaned.load(Ordering::Acquire)
        {
            self.inner.run_active.store(false, Ordering::Release);
        }
        drop(registry);
        self.inner.task_changed.notify_waiters();
    }
}

#[derive(Default)]
struct RequestRegistry {
    tasks: HashMap<u64, RequestTaskControl>,
    mutation_failed: bool,
}

struct RequestTaskControl {
    phase: Arc<AtomicU8>,
    abort: Option<AbortHandle>,
}

impl RequestTaskControl {
    fn is_mutation(&self) -> bool {
        let phase = self.phase.load(Ordering::Acquire);
        phase == RequestTaskPhase::Set as u8
    }

    fn is_retrieval(&self) -> bool {
        self.phase.load(Ordering::Acquire) == RequestTaskPhase::Retrieval as u8
    }
}

/// Request tasks owned by one [`AgentRunner::run`] invocation.
///
/// Each task also has an entry in the Agent-owned registry. If `run` is
/// dropped, detaching the local join handles does not lose ownership or
/// observability; the shared entry remains until the task guard exits.
struct RequestTasks {
    tasks: JoinSet<()>,
    cancel: CancellationToken,
    inner: Arc<AgentInner>,
}

impl RequestTasks {
    fn new(cancel: CancellationToken, inner: Arc<AgentInner>) -> Self {
        Self {
            tasks: JoinSet::new(),
            cancel,
            inner,
        }
    }

    fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    fn cancel(&self) {
        self.cancel.cancel();
    }

    fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    fn spawn(&mut self, phase: Arc<AtomicU8>, task: impl Future<Output = ()> + Send + 'static) {
        debug_assert_eq!(
            phase.load(Ordering::Relaxed),
            RequestTaskPhase::Unclassified as u8
        );
        let task_id = self
            .inner
            .next_request_task_id
            .fetch_add(1, Ordering::Relaxed);
        let (start_tx, start_rx) = tokio::sync::oneshot::channel();
        let activity = {
            let mut registry = self.inner.request_registry.lock().unwrap();
            registry
                .tasks
                .insert(task_id, RequestTaskControl { phase, abort: None });
            self.inner
                .active_request_tasks
                .fetch_add(1, Ordering::AcqRel);
            ActiveRequestGuard {
                inner: Arc::clone(&self.inner),
                task_id,
                completed: false,
            }
        };
        // Tokio can drop the future and its guard during spawn on a stopped runtime.
        let abort = self.tasks.spawn(async move {
            let mut activity = activity;
            if start_rx.await.is_ok() {
                task.await;
                activity.completed = true;
            }
        });
        if let Some(control) = self
            .inner
            .request_registry
            .lock()
            .unwrap()
            .tasks
            .get_mut(&task_id)
        {
            control.abort = Some(abort);
        }
        // The task stays unclassified until its abort handle has been attached.
        let _ = start_tx.send(());
    }

    async fn join_next(&mut self) -> Option<std::result::Result<(), JoinError>> {
        self.tasks.join_next().await
    }

    fn abort_retrievals(&self) {
        let aborts: Vec<_> = self
            .inner
            .request_registry
            .lock()
            .unwrap()
            .tasks
            .values()
            .filter(|task| task.is_retrieval())
            .filter_map(|task| task.abort.clone())
            .collect();
        for abort in aborts {
            abort.abort();
        }
    }
}

impl Drop for RequestTasks {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.tasks.detach_all();
    }
}

/// RFC 2576 Section 4.1.2.3: SNMPv1 has no Counter64 type, so a Counter64
/// value cannot be carried in a v1 response varbind. GET responds with
/// noSuchName; GETNEXT/GETBULK skip the offending varbind.
fn v1_rejects_counter64(version: Version, value: &Value) -> bool {
    version == Version::V1 && matches!(value, Value::Counter64(_))
}

/// Built-in MIB handler groups that the agent registers automatically.
///
/// By default, the agent registers handlers for standard SNMP MIB objects
/// (engine parameters, USM statistics, MPD statistics). Use
/// [`AgentBuilder::without_builtin_handler`] to disable specific groups
/// or [`AgentBuilder::without_builtin_handlers`] to disable all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuiltinMib {
    /// snmpEngine scalars (1.3.6.1.6.3.10.2.1).
    ///
    /// Provides snmpEngineID, snmpEngineBoots, snmpEngineTime,
    /// and snmpEngineMaxMessageSize.
    SnmpEngine,
    /// USM statistics (1.3.6.1.6.3.15.1.1).
    ///
    /// Provides the six usmStats counters (unsupportedSecLevels,
    /// notInTimeWindows, unknownUserNames, unknownEngineIDs,
    /// wrongDigests, decryptionErrors).
    UsmStats,
    /// MPD statistics (1.3.6.1.6.3.11.2.1).
    ///
    /// Provides snmpUnknownSecurityModels and snmpInvalidMsgs.
    MpdStats,
}

/// Shutdown handling for already-dispatched agent requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum AgentShutdownPolicy {
    /// Signal every request and drain handlers and response attempts without a bound.
    #[default]
    Drain,
    /// After `grace`, abort only positively classified retrieval tasks.
    ///
    /// Selecting this variant is an affirmative contract that every registered
    /// handler's GET, GETNEXT, and GETBULK futures are cancellation-safe when
    /// dropped. SET and unclassified command tasks are always drained. An
    /// attached notification role drains separately.
    AbortCancellationSafeRetrievalsAfter(Duration),
}

/// Registered handler with its OID prefix.
pub(crate) struct RegisteredHandler {
    pub(crate) prefix: Oid,
    pub(crate) handler: Arc<dyn MibHandler>,
    builtin: Option<BuiltinMib>,
    child_prefixes: Vec<Oid>,
}

impl RegisteredHandler {
    fn new(prefix: Oid, handler: Arc<dyn MibHandler>, builtin: Option<BuiltinMib>) -> Self {
        Self {
            prefix,
            handler,
            builtin,
            child_prefixes: Vec::new(),
        }
    }

    /// Even an OID inside the prefix can be its last wire-valid descendant.
    fn can_follow(&self, cursor: &Oid) -> bool {
        self.prefix > *cursor
            || (cursor.starts_with(&self.prefix)
                && (cursor.len() < crate::oid::MAX_OID_LEN
                    || cursor
                        .arcs()
                        .iter()
                        .enumerate()
                        .skip(self.prefix.len())
                        .any(|(index, &arc)| arc < Self::max_wire_arc(cursor.arcs()[0], index))))
    }

    fn max_wire_arc(first: u32, index: usize) -> u32 {
        match index {
            0 => 2,
            1 if first < 2 => 39,
            _ => u32::MAX,
        }
    }

    /// Is there a wire OID in this registration strictly between the bounds?
    fn has_gap(&self, after: &Oid, before: &Oid) -> bool {
        if after < &self.prefix || after.len() < crate::oid::MAX_OID_LEN {
            let (lower, extension) = if after < &self.prefix {
                (&self.prefix, 2usize.saturating_sub(self.prefix.len()))
            } else {
                (after, 1.max(2usize.saturating_sub(after.len())))
            };
            return lower
                .arcs()
                .iter()
                .copied()
                .chain(std::iter::repeat_n(0, extension))
                .lt(before.arcs().iter().copied());
        }
        let arcs = after.arcs();
        arcs.iter()
            .enumerate()
            .skip(self.prefix.len())
            .rfind(|&(index, &arc)| arc < Self::max_wire_arc(arcs[0], index))
            .is_some_and(|(index, &arc)| {
                arcs[..index]
                    .iter()
                    .copied()
                    .chain(std::iter::once(arc + 1))
                    .chain(std::iter::repeat_n(0, 1usize.saturating_sub(index)))
                    .lt(before.arcs().iter().copied())
            })
    }

    /// Search the owned gaps between direct child registrations.
    async fn successor(&self, ctx: &RequestContext, after: &Oid) -> HandlerResult<Option<VarBind>> {
        let mut cursor = std::borrow::Cow::Borrowed(after);
        let first_child = self
            .child_prefixes
            .partition_point(|child| child < after && !after.starts_with(child));
        for child in &self.child_prefixes[first_child..] {
            if &*cursor < child
                && self.has_gap(&cursor, child)
                && let Some(next) = self.probe(ctx, &cursor, Some(child)).await?
            {
                return Ok(Some(next));
            }
            // Advance past the whole child using its greatest wire OID
            // (RFC 2578 §3.5).
            cursor = std::borrow::Cow::Owned(Oid::new(
                child.arcs().iter().copied().chain(
                    (child.len()..crate::oid::MAX_OID_LEN)
                        .map(|index| Self::max_wire_arc(child.arcs()[0], index)),
                ),
            ));
        }
        if self.can_follow(&cursor) {
            return self.probe(ctx, &cursor, None).await;
        }
        Ok(None)
    }

    async fn probe(
        &self,
        ctx: &RequestContext,
        after: &Oid,
        before: Option<&Oid>,
    ) -> HandlerResult<Option<VarBind>> {
        let prefix = &self.prefix;
        let GetNextResult::Value(next) = self.handler.get_next(ctx, prefix, after, before).await?
        else {
            return Ok(None);
        };
        if next.oid <= *after {
            return Err(crate::handler::HandlerError::new(format!(
                "GETNEXT handler registered at {prefix} returned non-increasing OID {} after {after}",
                next.oid
            )));
        }
        if !next.oid.starts_with(prefix) || before.is_some_and(|bound| &next.oid >= bound) {
            return Err(crate::handler::HandlerError::new(format!(
                "GETNEXT handler registered at {prefix} returned unowned OID {}",
                next.oid
            )));
        }
        next.oid.validate_for_wire()?;
        Ok(Some(next))
    }
}

/// Agent authorization policy selected by the builder.
pub(crate) enum AgentAuthorization {
    Unset,
    Vacm(VacmConfig),
    InvalidVacm(DuplicateVacmAccessEntry),
    AllowAll,
    Conflict,
}

impl AgentAuthorization {
    pub(crate) fn vacm(&self) -> Option<&VacmConfig> {
        match self {
            Self::Vacm(vacm) => Some(vacm),
            Self::Unset | Self::InvalidVacm(_) | Self::AllowAll | Self::Conflict => None,
        }
    }
}

/// Builder for [`Agent`].
///
/// Configure an SNMP agent, then call [`prepare()`](AgentBuilder::prepare)
/// for an unstarted handle/runner pair or [`spawn()`](AgentBuilder::spawn)
/// for an explicitly started service owner.
///
/// # Access control
///
/// An agent with an accepted community or USM user must explicitly select
/// [`vacm()`](AgentBuilder::vacm) or
/// [`allow_all_access()`](AgentBuilder::allow_all_access). USM authentication
/// and privacy protocols are capabilities and do not establish an inbound
/// minimum security level.
///
/// # Minimal example
///
/// ```rust,no_run
/// use async_snmp::agent::Agent;
/// use async_snmp::handler::{MibHandler, RequestContext, GetResult, GetNextResult, HandlerResult, BoxFuture};
/// use async_snmp::{ListenerSource, Oid, Value, VarBind, oid};
/// use std::sync::Arc;
///
/// struct MyHandler;
/// impl MibHandler for MyHandler {
///     fn get<'a>(&'a self, _: &'a RequestContext, _: &'a Oid) -> BoxFuture<'a, HandlerResult<GetResult>> {
///         Box::pin(async { Ok(GetResult::NoSuchObject) })
///     }
///     fn get_next<'a>(&'a self, _: &'a RequestContext, _prefix: &'a Oid, _: &'a Oid, _: Option<&'a Oid>) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
///         Box::pin(async { Ok(GetNextResult::EndOfMibView) })
///     }
/// }
///
/// # async fn example() -> Result<(), Box<async_snmp::Error>> {
/// let agent = Agent::builder()
///     .listener(ListenerSource::udp("0.0.0.0:1161"))  // Use non-privileged port
///     .community(b"public")
///     .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(MyHandler))
///     .allow_all_access()
///     .spawn()
///     .await?;
/// # Ok(())
/// # }
/// ```
pub struct AgentBuilder {
    listeners: Vec<crate::transport::ListenerSource>,
    max_connections: usize,
    buffered_bytes: usize,
    overload_timeout: Duration,

    shared_port: Option<SharedPort>,
    communities: Vec<crate::Community>,
    usm_users: Vec<UsmUserEntry>,
    security_context: Option<crate::UsmSecurityContext>,
    command_contexts: HashSet<Bytes>,
    handlers: Vec<RegisteredHandler>,
    set_handler: Option<Arc<dyn crate::SetHandler>>,
    local_engine: Option<crate::LocalEngine>,
    authoritative_engine: Option<AuthoritativeEngine>,
    des_salt_state: Option<DesSaltState>,
    max_message_size: usize,
    decode_config: crate::DecodeConfig,
    max_concurrent_requests: usize,
    authorization: AgentAuthorization,
    cancel: Option<CancellationToken>,
    response_send_timeout: Duration,
    request_deadline: Option<Duration>,
    shutdown_policy: AgentShutdownPolicy,
    construction_timeout: Duration,
    disabled_builtins: HashSet<BuiltinMib>,
}

struct ValidatedAgentBuilder {
    listeners: Vec<crate::transport::ListenerSource>,
    max_connections: usize,
    buffer_budget: Arc<BufferBudget>,
    overload_timeout: Duration,
    client_exchanges: bool,
    notifications: Option<crate::notification::ValidatedNotificationRole>,
    communities: Vec<crate::Community>,
    engine: ValidatedAuthoritativeEngine,
    security_context: crate::UsmSecurityContext,
    local_engine: Option<crate::LocalEngine>,
    command_contexts: HashSet<Bytes>,
    handlers: Vec<RegisteredHandler>,
    set_handler: Option<Arc<dyn crate::SetHandler>>,
    max_message_size: usize,
    decode_config: crate::DecodeConfig,
    concurrency_limit: Arc<Semaphore>,
    authorization: AgentAuthorization,
    cancel: CancellationToken,
    response_send_timeout: Duration,
    request_deadline: Option<Duration>,
    shutdown_policy: AgentShutdownPolicy,
    construction_timeout: Duration,
    disabled_builtins: HashSet<BuiltinMib>,
    requires_privacy: bool,
    des_salt_state: Option<DesSaltState>,
}

/// Additional roles served by the command listeners' existing readers.
pub enum SharedPort {
    /// Originate exchanges and correlate their responses on these listeners.
    Manager,
    /// Receive notifications with the command engine and USM context.
    Notifications(crate::NotificationRoleConfig),
    /// Originate exchanges and receive notifications on the command port.
    ManagerAndNotifications(crate::NotificationRoleConfig),
}

impl AgentBuilder {
    /// Enable explicitly composed roles on the command service's port.
    #[must_use]
    pub fn shared_port(mut self, roles: SharedPort) -> Self {
        self.shared_port = Some(roles);
        self
    }

    /// Add a UDP endpoint or a TCP listener to the service.
    ///
    /// The first explicit source replaces the default UDP bind. To use a supplied socket
    /// in a listener set, add
    /// [`ListenerSource::udp_socket`](crate::ListenerSource::udp_socket) or
    /// [`ListenerSource::tcp_listener`](crate::ListenerSource::tcp_listener).
    #[must_use]
    pub fn listener(mut self, source: crate::transport::ListenerSource) -> Self {
        self.listeners.push(source);
        self
    }
    /// Bound simultaneous TCP connections (default 128).
    ///
    /// The limit counts accepted and configured sessions.
    #[must_use]
    pub fn max_connections(mut self, count: usize) -> Self {
        self.max_connections = count;
        self
    }
    /// Set the shared buffer budget for command listeners and sessions (default 64 MiB).
    /// The largest TCP send capacity is reserved for queued TCP writes. The
    /// remaining budget covers TCP frame assembly, dispatch, processing, and
    /// candidate validation, plus queued and active UDP command input. The
    /// minimum input budget is the maximum of all configured TCP inbound partitions
    /// and one full datagram if UDP command listeners are configured.
    /// UDP application classification and notification processing share a separate
    /// dispatch budget. UDP response candidates have their own dispatch budget.
    #[must_use]
    pub fn buffered_bytes(mut self, bytes: usize) -> Self {
        self.buffered_bytes = bytes;
        self
    }
    /// Bound intentional TCP admission pauses (default 5 seconds).
    #[must_use]
    pub fn overload_timeout(mut self, duration: Duration) -> Self {
        self.overload_timeout = duration;
        self
    }
    /// Prepare and start the owned runner on the current runtime.
    pub async fn spawn(self) -> Result<RunningAgent> {
        Ok(self.prepare().await?.spawn())
    }
    /// Prepare the agent where this future is polled, then spawn its runner
    /// on `runtime`.
    ///
    /// Preparation uses the polling Tokio runtime's timers for the construction
    /// deadline and its I/O driver to register new sockets. Supplied, registered
    /// I/O keeps its original registration. Keep the I/O runtimes alive and
    /// driven while their sockets are in use. The runner uses timers on
    /// `runtime` and registers accepted TCP streams there.
    pub async fn spawn_on(self, runtime: &tokio::runtime::Handle) -> Result<RunningAgent> {
        Ok(self.prepare().await?.spawn_on(runtime))
    }

    /// Create a builder with the default settings.
    ///
    /// Defaults:
    /// - Bind address: `0.0.0.0:161` (UDP)
    /// - Max message size: 1472 bytes (Ethernet MTU - IP/UDP headers)
    /// - Max concurrent requests: 1000
    /// - Receive buffer size: 4MB (requested from kernel)
    /// - No communities or USM users (all requests rejected)
    /// - No handlers registered
    #[must_use]
    pub fn new() -> Self {
        Self {
            listeners: Vec::new(),
            max_connections: 128,
            buffered_bytes: 64 * 1024 * 1024,
            overload_timeout: Duration::from_secs(5),
            shared_port: None,
            communities: Vec::new(),
            usm_users: Vec::new(),
            security_context: None,
            command_contexts: HashSet::new(),
            handlers: Vec::new(),
            set_handler: None,
            local_engine: None,
            authoritative_engine: None,
            des_salt_state: None,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            decode_config: crate::DecodeConfig::default(),
            max_concurrent_requests: 1000,
            authorization: AgentAuthorization::Unset,
            cancel: None,
            response_send_timeout: crate::client::DEFAULT_SEND_TIMEOUT,
            request_deadline: None,
            shutdown_policy: AgentShutdownPolicy::Drain,
            construction_timeout: crate::client::DEFAULT_CONSTRUCTION_TIMEOUT,
            disabled_builtins: HashSet::new(),
        }
    }

    /// Add an accepted community string for v1/v2c requests.
    ///
    /// Multiple communities can be added. If none are added,
    /// all v1/v2c requests are rejected.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use async_snmp::ListenerSource;
    /// use async_snmp::agent::Agent;
    ///
    /// # async fn example() -> Result<(), Box<async_snmp::Error>> {
    /// let agent = Agent::builder()
    ///     .listener(ListenerSource::udp("0.0.0.0:1161"))
    ///     .community(b"public")
    ///     .community(b"private")
    ///     .allow_all_access()
    ///     .spawn()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn community(mut self, community: impl Into<crate::Community>) -> Self {
        self.communities.push(community.into());
        self
    }

    /// Add multiple community strings.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use async_snmp::ListenerSource;
    /// use async_snmp::agent::Agent;
    ///
    /// # async fn example() -> Result<(), Box<async_snmp::Error>> {
    /// let communities = ["public", "private", "monitor"];
    /// let agent = Agent::builder()
    ///     .listener(ListenerSource::udp("0.0.0.0:1161"))
    ///     .communities(communities)
    ///     .allow_all_access()
    ///     .spawn()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn communities<I, C>(mut self, communities: I) -> Self
    where
        I: IntoIterator<Item = C>,
        C: Into<crate::Community>,
    {
        for c in communities {
            self.communities.push(c.into());
        }
        self
    }

    /// Register an inbound SNMPv3 user.
    ///
    /// Authenticated entries use final keys bound to the local engine for
    /// commands and Informs, or to the sender's engine for Traps delivered
    /// to an [attached receiver](SharedPort::Notifications). Distinct engines may
    /// share a username. Preparation rejects duplicate bindings and validates
    /// entries as a managed [`crate::UsmSecurityContext`].
    /// Use [`Self::security_context`] to share a table or replace users at runtime.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use async_snmp::{ListenerSource, Agent, AuthProtocol, AuthoritativeEngine, UsmConfig, UsmUserEntry};
    /// use std::convert::Infallible;
    ///
    /// # async fn example() -> Result<(), Box<async_snmp::Error>> {
    /// // Run this step off-device. Load only the final keys on the agent.
    /// let keys = UsmConfig::new("monitor")
    ///     .auth(AuthProtocol::Sha256, b"monitorpass123").unwrap()
    ///     .provision_localized_keys("agent-engine").unwrap();
    /// let engine = AuthoritativeEngine::install(b"agent-engine".to_vec(), |_| {
    ///     Ok::<(), Infallible>(())
    /// })?;
    /// let agent = Agent::builder()
    ///     .listener(ListenerSource::udp("0.0.0.0:1161"))
    ///     .authoritative_engine(engine)
    ///     .usm_user(UsmUserEntry::localized("monitor", keys))
    ///     .allow_all_access()
    ///     .spawn()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn usm_user(mut self, entry: UsmUserEntry) -> Self {
        self.usm_users.push(entry);
        self
    }

    /// Register a named SNMPv3 command context served by the configured handlers.
    ///
    /// The empty context is always available. Declare each additional name,
    /// including those covered by a VACM prefix rule. Handlers receive the
    /// requested name through [`RequestContext`].
    #[must_use]
    pub fn command_context(mut self, name: impl Into<Bytes>) -> Self {
        self.command_contexts.insert(name.into());
        self
    }

    /// Select shared inbound USM credentials and remote timeliness state.
    /// Conflicts with separately configured `usm_user` entries. An explicit
    /// context requires persisted local engine state and authorization even
    /// when initially empty, so later user replacement preserves prerequisites.
    #[must_use]
    pub fn security_context(mut self, context: crate::UsmSecurityContext) -> Self {
        self.security_context = Some(context);
        self
    }

    /// Share local engine identity, clock, counters and privacy-sender state.
    ///
    /// Conflicts with `authoritative_engine` or `des_salt_state` configuration.
    /// Credentials and authorization remain specific to this agent.
    #[must_use]
    pub fn local_engine(mut self, engine: crate::LocalEngine) -> Self {
        self.local_engine = Some(engine);
        self
    }

    /// Set the persisted local authoritative engine state for `SNMPv3`.
    ///
    /// An agent with USM users requires this value. Construct
    /// it with [`AuthoritativeEngine::install`] on first installation or
    /// [`AuthoritativeEngine::restart`] on later process starts. Those
    /// constructors persist the stable engine ID and startup boots counter
    /// before returning: boots 1 for installation, or the incremented stored
    /// value on restart. The retained callback also persists runtime rollover
    /// increments before they are used.
    ///
    /// ```rust,no_run
    /// use async_snmp::ListenerSource;
    /// use async_snmp::agent::Agent;
    /// use async_snmp::v3::AuthoritativeEngine;
    /// use std::convert::Infallible;
    ///
    /// # async fn example() -> Result<(), Box<async_snmp::Error>> {
    /// // Persist the engine ID and boots in durable storage in a deployed application.
    /// let engine = AuthoritativeEngine::install(b"my-engine".to_vec(), |_| {
    ///     Ok::<(), Infallible>(())
    /// })?;
    /// let agent = Agent::builder()
    ///     .listener(ListenerSource::udp("0.0.0.0:1161"))
    ///     .authoritative_engine(engine)
    ///     .community(b"public")
    ///     .allow_all_access()
    ///     .spawn()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn authoritative_engine(mut self, engine: AuthoritativeEngine) -> Self {
        self.authoritative_engine = Some(engine);
        self
    }

    /// Set durable generating-engine state for every DES/3DES response and
    /// notification sent by this agent.
    #[must_use]
    pub fn des_salt_state(mut self, state: DesSaltState) -> Self {
        self.des_salt_state = Some(state);
        self
    }

    #[cfg(test)]
    pub(crate) fn engine_id(mut self, engine_id: impl Into<Vec<u8>>) -> Self {
        let boots = self
            .authoritative_engine
            .as_ref()
            .map_or(1, AuthoritativeEngine::engine_boots);
        self.authoritative_engine = Some(AuthoritativeEngine::for_test(engine_id.into(), boots));
        self
    }

    #[cfg(test)]
    pub(crate) fn engine_boots(mut self, boots: u32) -> Self {
        let engine_id = self
            .authoritative_engine
            .as_ref()
            .map(|engine| engine.engine_id().to_vec())
            .unwrap_or_else(|| {
                crate::v3::generate_engine_id()
                    .expect("test engine ID generation")
                    .to_vec()
            });
        self.authoritative_engine = Some(AuthoritativeEngine::for_test(engine_id, boots));
        self
    }

    /// Set the maximum message size for responses.
    ///
    /// The default is 1472 octets, which fits an Ethernet MTU after IP and UDP
    /// headers. The agent truncates GETBULK responses to fit this limit.
    /// Each response also respects its concrete route send capacity. TCP
    /// response limits may exceed UDP capacity, up to the SNMP size range.
    ///
    /// For `SNMPv3` requests, the agent uses the minimum of this value
    /// and the msgMaxSize from the request. This outbound response limit is
    /// independent of the local receive capacity advertised in V3 messages.
    /// Values below the V3 advertisement minimum, including zero, are allowed:
    /// they are response/drop policy and are never copied into a V3 header.
    #[must_use]
    pub fn max_response_size(mut self, size: usize) -> Self {
        self.max_message_size = size;
        self
    }

    /// Set bounded request-decoding compatibility.
    ///
    /// The same snapshot applies to community requests and every staged V3
    /// decode. The default is [`crate::DecodeConfig::DEFAULT`].
    #[must_use]
    pub fn decode_config(mut self, config: crate::DecodeConfig) -> Self {
        self.decode_config = config;
        self
    }

    /// Set the maximum number of requests that the agent processes concurrently.
    ///
    /// The default is 1000. UDP drops are counted when admission is full.
    /// Inbound-only TCP sessions wait up to the overload deadline; sessions with
    /// client exchanges enabled close when application capacity is exhausted.
    ///
    /// This controls memory usage under high load while still allowing
    /// parallel request processing.
    ///
    /// Zero and unrepresentable semaphore limits are rejected during preparation.
    #[must_use]
    pub fn max_concurrent_requests(mut self, limit: usize) -> Self {
        self.max_concurrent_requests = limit;
        self
    }

    /// Register a MIB retrieval handler for an OID subtree.
    ///
    /// GET, GETNEXT and GETBULK use the longest matching prefix for each OID.
    /// An overlapping registration owns its entire subtree even when empty.
    /// Preparation rejects duplicate prefixes, including enabled built-ins.
    /// Every prefix must be able to contain a wire-valid OID.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use async_snmp::agent::Agent;
    /// use async_snmp::handler::{MibHandler, RequestContext, GetResult, GetNextResult, HandlerResult, BoxFuture};
    /// use async_snmp::{ListenerSource, Oid, Value, VarBind, oid};
    /// use std::sync::Arc;
    ///
    /// struct SystemHandler;
    /// impl MibHandler for SystemHandler {
    ///     fn get<'a>(&'a self, _: &'a RequestContext, oid: &'a Oid) -> BoxFuture<'a, HandlerResult<GetResult>> {
    ///         Box::pin(async move {
    ///             if oid == &oid!(1, 3, 6, 1, 2, 1, 1, 1, 0) {
    ///                 Ok(GetResult::Value(Value::OctetString("My Agent".into())))
    ///             } else {
    ///                 Ok(GetResult::NoSuchObject)
    ///             }
    ///         })
    ///     }
    ///     fn get_next<'a>(&'a self, _: &'a RequestContext, _prefix: &'a Oid, _: &'a Oid, _: Option<&'a Oid>) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
    ///         Box::pin(async { Ok(GetNextResult::EndOfMibView) })
    ///     }
    /// }
    ///
    /// # async fn example() -> Result<(), Box<async_snmp::Error>> {
    /// let agent = Agent::builder()
    ///     .listener(ListenerSource::udp("0.0.0.0:1161"))
    ///     .community(b"public")
    ///     // Register handler for system MIB subtree
    ///     .read_handler(oid!(1, 3, 6, 1, 2, 1, 1), Arc::new(SystemHandler))
    ///     .allow_all_access()
    ///     .spawn()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn read_handler(mut self, prefix: Oid, handler: Arc<dyn MibHandler>) -> Self {
        self.handlers
            .push(RegisteredHandler::new(prefix, handler, None));
        self
    }

    /// Install the application writer for all SET requests. A later call replaces it.
    /// Without a writer the application is read-only.
    pub fn set_handler(mut self, handler: Arc<dyn crate::SetHandler>) -> Self {
        self.set_handler = Some(handler);
        self
    }

    /// Configure VACM (View-based Access Control Model) using a builder function.
    ///
    /// When VACM is configured, all requests are checked against the configured
    /// access control rules. Missing groups, access rows, or views produce an
    /// `authorizationError` with error-index zero for v2c/v3. OIDs outside an
    /// existing view retain operation-specific `notInView` handling.
    ///
    /// VACM and [`allow_all_access`](Self::allow_all_access) are mutually
    /// exclusive. An explicitly empty VACM configuration is a valid deny-all
    /// policy.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use async_snmp::ListenerSource;
    /// use async_snmp::agent::{Agent, VacmBuilder};
    /// use async_snmp::handler::SecurityModel;
    /// use async_snmp::message::SecurityLevel;
    /// use async_snmp::oid;
    ///
    /// # async fn example() -> Result<(), Box<async_snmp::Error>> {
    /// let agent = Agent::builder()
    ///     .listener(ListenerSource::udp("0.0.0.0:161"))
    ///     .community(b"public")
    ///     .community(b"private")
    ///     .vacm(|v| v
    ///         .group("public", SecurityModel::V2c, "readonly_group")
    ///         .group("private", SecurityModel::V2c, "readwrite_group")
    ///         .access("readonly_group", SecurityModel::V2c, SecurityLevel::NoAuthNoPriv, |a| a
    ///             .read_view("full_view"))
    ///         .access("readwrite_group", SecurityModel::V2c, SecurityLevel::NoAuthNoPriv, |a| a
    ///             .read_view("full_view")
    ///             .write_view("write_view"))
    ///         .view("full_view", |v| v
    ///             .include(oid!(1, 3, 6, 1)))
    ///         .view("write_view", |v| v
    ///             .include(oid!(1, 3, 6, 1, 2, 1, 1))))
    ///     .spawn()
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn vacm<F>(mut self, configure: F) -> Self
    where
        F: FnOnce(VacmBuilder) -> VacmBuilder,
    {
        self.authorization = command::configure_vacm(self.authorization, configure);
        self
    }

    /// Explicitly allow every operation supported by an accepted identity.
    ///
    /// This escape hatch includes unauthenticated `noAuthNoPriv` requests that
    /// name a configured USM user. Use [`vacm`](Self::vacm) to require minimum
    /// security levels or restrict MIB views. The two selections are mutually
    /// exclusive.
    #[must_use]
    pub fn allow_all_access(mut self) -> Self {
        self.authorization = command::allow_all_access(self.authorization);
        self
    }

    /// Set a cancellation token for graceful shutdown.
    ///
    /// If not set, the agent creates its own token accessible via
    /// [`Agent::cancellation_token`].
    #[must_use]
    pub fn cancellation_token(mut self, token: CancellationToken) -> Self {
        self.cancel = Some(token);
        self
    }

    /// Set one total deadline for agent construction (default: 5 seconds).
    ///
    /// Pure configuration validation runs first. The deadline then spans listener
    /// preparation and local protocol-state setup. Expiry returns
    /// [`Error::AgentConstructionTimeout`] with the total elapsed time.
    /// [`Duration::ZERO`] is an immediate deadline.
    #[must_use]
    pub fn construction_timeout(mut self, timeout: Duration) -> Self {
        self.construction_timeout = timeout;
        self
    }

    /// Set the deadline for each agent response send.
    ///
    /// The default is five seconds. Expiry releases the request concurrency
    /// permit so stalled socket writes cannot prevent graceful shutdown.
    #[must_use]
    pub fn response_send_timeout(mut self, timeout: Duration) -> Self {
        self.response_send_timeout = timeout;
        self
    }

    /// Set an optional cooperative deadline for each inbound request.
    ///
    /// The deadline is measured from receipt, before concurrency-permit
    /// queueing, and is exposed through [`RequestContext::deadline`]. Expiry
    /// signals the request cancellation token but does not drop the handler.
    #[must_use]
    pub fn request_deadline(mut self, deadline: Option<Duration>) -> Self {
        self.request_deadline = deadline;
        self
    }

    /// Configure shutdown handling for already-dispatched requests.
    ///
    /// The default is [`AgentShutdownPolicy::Drain`]. Selecting
    /// [`AgentShutdownPolicy::AbortCancellationSafeRetrievalsAfter`] affirms
    /// that every registered retrieval handler is cancellation-safe when its
    /// future is dropped.
    #[must_use]
    pub fn shutdown_policy(mut self, policy: AgentShutdownPolicy) -> Self {
        self.shutdown_policy = policy;
        self
    }

    /// Disable a specific built-in MIB handler group.
    ///
    /// By default, the agent registers handlers for snmpEngine, USM stats,
    /// and MPD stats. Disable a group when the application provides its own
    /// handler for those OIDs.
    #[must_use]
    pub fn without_builtin_handler(mut self, mib: BuiltinMib) -> Self {
        self.disabled_builtins.insert(mib);
        self
    }

    /// Disable all built-in MIB handlers.
    ///
    /// The agent does not register internal handlers for snmpEngine, USM
    /// stats, or MPD stats. Counter accessors such as
    /// [`Agent::usm_unknown_engine_ids()`] remain available.
    #[must_use]
    pub fn without_builtin_handlers(mut self) -> Self {
        self.disabled_builtins.insert(BuiltinMib::SnmpEngine);
        self.disabled_builtins.insert(BuiltinMib::UsmStats);
        self.disabled_builtins.insert(BuiltinMib::MpdStats);
        self
    }

    /// Prepare every listener and application state without spawning tasks.
    ///
    /// Validates command authorization, handler registrations, message limits, and
    /// USM configuration before opening listeners. Services accepting USM users
    /// require a persisted [`AuthoritativeEngine`]. A failure while opening a
    /// listener or preparing the engine releases the previously opened listeners.
    pub async fn prepare(self) -> Result<PreparedAgent> {
        self.prepare_with_engine(crate::v3::generate_engine_id, SaltCounter::new)
            .await
    }

    async fn prepare_with_engine(
        self,
        generate_engine_id: impl FnOnce() -> Result<Bytes>,
        create_salt_counter: impl FnOnce() -> Result<SaltCounter>,
    ) -> Result<PreparedAgent> {
        let config = self.validate_and_normalize()?;
        let started = tokio::time::Instant::now();
        let deadline = started
            .checked_add(config.construction_timeout)
            .ok_or_else(|| {
                Error::Config(
                    "agent construction timeout exceeds the representable deadline".into(),
                )
                .boxed()
            })?;
        let timeout = || {
            Error::AgentConstructionTimeout {
                elapsed: started.elapsed(),
            }
            .boxed()
        };
        if config.construction_timeout.is_zero() {
            return Err(timeout());
        }
        let capacity = config.concurrency_limit.clone();
        let (sender, receiver) = tokio::sync::mpsc::channel(capacity.available_permits());
        let tcp = crate::transport::TcpServiceSettings {
            budget: config.buffer_budget.clone(),
            overload_timeout: config.overload_timeout,
        };
        let ingress = crate::transport::ingress::ApplicationIngress {
            #[cfg(test)]
            admission_hook: None,
            sender,
            disabled: CancellationToken::new(),
            capacity,
            budget: config.buffer_budget,
            drops: Arc::new(AtomicU64::new(0)),
        };
        let prepare = async {
            let mut listeners = Vec::with_capacity(config.listeners.len());
            for source in config.listeners {
                listeners.push(source.prepare(tcp.clone()).await?);
            }
            let network = Arc::new(AgentNetwork::new(
                &listeners,
                config.max_connections,
                ingress.drops.clone(),
            )?);

            let PreparedAuthoritativeEngine {
                authoritative_engine,
                engine_id,
                engine_boots,
            } = config.engine.prepare(generate_engine_id)?;
            let local_engine = match config.local_engine {
                Some(engine) => {
                    if config.requires_privacy {
                        engine.ensure_salt_counter(create_salt_counter)?;
                    }
                    engine
                }
                None => crate::LocalEngine::from_prepared(
                    authoritative_engine,
                    engine_id,
                    engine_boots,
                    config
                        .requires_privacy
                        .then(create_salt_counter)
                        .transpose()?
                        .map(Arc::new),
                    config.des_salt_state,
                ),
            };
            let capacity_registration =
                PreparedListener::register_receive_capacities(&mut listeners, &local_engine);
            let inner = command::prepare_application(command::ApplicationConfig {
                local_engine,
                security_context: config.security_context,
                communities: config.communities,
                handlers: config.handlers,
                set_handler: config.set_handler,
                command_contexts: config.command_contexts,
                max_message_size: config.max_message_size,
                decode_config: config.decode_config,
                concurrency_limit: config.concurrency_limit,
                authorization: config.authorization,
                command_stop: ingress.disabled.clone(),
                cancel: config.cancel,
                response_send_timeout: config.response_send_timeout,
                request_deadline: config.request_deadline,
                shutdown_policy: config.shutdown_policy,
                disabled_builtins: config.disabled_builtins,
            })?;
            Result::Ok((listeners, network, capacity_registration, inner))
        };
        let prepared = tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => return Err(timeout()),
            result = prepare => result,
        };
        // Synchronous setup can finish a poll after the timer was checked.
        if tokio::time::Instant::now() >= deadline {
            return Err(timeout());
        }
        let (mut listeners, network, capacity_registration, inner) = prepared?;
        let agent = Agent {
            inner: inner.clone(),
            network: network.clone(),
            lease: Arc::new(AgentLease::new(inner.cancel.clone())),
        };
        let (notifications, notification_role) = if let Some(role) = config.notifications {
            let (mut consumer, processor, cleanup) = role.prepare(
                inner.state.local_engine.clone(),
                inner.security_context.clone(),
                network.io.clone(),
                listeners.len(),
                None,
            );
            consumer.attach_lifetime(agent.lease.clone());
            (Some(consumer), Some((processor, cleanup)))
        } else {
            (None, None)
        };
        {
            use crate::transport::dispatch::{DispatchRoles, ListenerDispatch};
            let dispatch = if config.client_exchanges || notification_role.is_some() {
                ListenerDispatch::mixed(DispatchRoles::new(
                    Some(ingress),
                    notification_role
                        .as_ref()
                        .map(|(processor, _)| processor.clone()),
                    inner.security_context.clone(),
                    config.client_exchanges,
                    notification_role
                        .as_ref()
                        .map_or(64, |(processor, _)| processor.processing_limit()),
                ))
            } else {
                ListenerDispatch::commands(ingress, inner.security_context.clone())
            };
            let roles = Arc::new(dispatch);
            for listener in &mut listeners {
                listener.configure_dispatch(roles.clone());
            }
        }
        let mut runner =
            AgentRunner::new(inner, network, listeners, receiver, capacity_registration);
        runner.notification_role = notification_role;
        Ok(PreparedAgent {
            agent,
            runner,
            notifications,
        })
    }

    fn validate_and_normalize(mut self) -> Result<ValidatedAgentBuilder> {
        if self.security_context.is_some() && !self.usm_users.is_empty() {
            return Err(Error::Config(
                "security_context conflicts with usm_user configuration".into(),
            )
            .boxed());
        }
        let security_context_required =
            self.security_context.is_some() || !self.usm_users.is_empty();
        let (client_exchanges, notifications) = match self.shared_port.take() {
            None => (false, None),
            Some(SharedPort::Manager) => (true, None),
            Some(SharedPort::Notifications(role)) => (false, Some(role)),
            Some(SharedPort::ManagerAndNotifications(role)) => (true, Some(role)),
        };
        let notifications = notifications
            .map(|role| role.validate(security_context_required))
            .transpose()?;
        crate::transport::checked_deadline(self.response_send_timeout, "response send timeout")?;
        if let Some(deadline) = self.request_deadline {
            crate::transport::checked_deadline(deadline, "agent request deadline")?;
        }
        if let AgentShutdownPolicy::AbortCancellationSafeRetrievalsAfter(grace) =
            self.shutdown_policy
        {
            crate::transport::checked_deadline(grace, "agent shutdown grace")?;
        }

        command::validate_authorization(
            &self.authorization,
            !self.communities.is_empty() || security_context_required,
        )?;
        command::validate_read_registrations(&self.handlers, &self.disabled_builtins)?;

        if self.listeners.is_empty() {
            self.listeners.push(crate::ListenerSource::Udp(
                crate::UdpListenerSource::bind("0.0.0.0:161").recv_buffer_size(4 * 1024 * 1024),
            ));
        }
        let configured_sessions = self
            .listeners
            .iter()
            .filter(|source| matches!(source, crate::ListenerSource::Session(_)))
            .count();
        if self.listeners.len() > 32
            || configured_sessions > self.max_connections
            || self.max_connections == 0
            || self.max_connections > 65536
            || self.buffered_bytes == 0
            || self.buffered_bytes > u32::MAX as usize
            || self.buffered_bytes > Semaphore::MAX_PERMITS
        {
            return Err(Error::Config(
                "invalid listener, connection or aggregate buffer limit".into(),
            )
            .boxed());
        }
        let buffer_budget = Arc::new(BufferBudget::new(self.buffered_bytes));
        if self
            .listeners
            .iter()
            .any(|source| matches!(source, crate::ListenerSource::Udp(_)))
        {
            buffer_budget.reserve(crate::UDP_RECEIVE_BUFFER_SIZE, 0)?;
        }
        if self.overload_timeout.is_zero() {
            return Err(Error::Config("overload timeout must be nonzero".into()).boxed());
        }
        crate::transport::checked_deadline(self.overload_timeout, "listener overload timeout")?;
        if self.max_message_size > crate::message_size::MESSAGE_SIZE_MAXIMUM {
            return Err(Error::Config(
                "max_response_size exceeds the SNMP size range"
                    .to_string()
                    .into(),
            )
            .boxed());
        }
        if self.max_concurrent_requests == 0
            || self.max_concurrent_requests > Semaphore::MAX_PERMITS
        {
            return Err(
                Error::Config("max_concurrent_requests must be greater than 0".into()).boxed(),
            );
        }
        if let Some(engine) = &self.local_engine {
            if self.authoritative_engine.is_some() || self.des_salt_state.is_some() {
                return Err(Error::Config(
                    "local_engine conflicts with authoritative_engine or des_salt_state".into(),
                )
                .boxed());
            }
            self.authoritative_engine = engine.authoritative_engine().cloned();
            self.des_salt_state = engine.des_salt_state();
        }

        let local_id = self
            .authoritative_engine
            .as_ref()
            .map_or(&[][..], |engine| engine.engine_id());
        let security_context = match self.security_context {
            Some(context) => context,
            None => crate::UsmSecurityContext::new(self.usm_users)?,
        };
        security_context.validate_for_command()?;
        let users = security_context.snapshot();
        let uses_des = users.local_values(local_id).any(|user| {
            user.priv_protocol()
                .is_some_and(PrivProtocol::is_des_family)
        });
        let uses_aes = users.local_values(local_id).any(|user| {
            user.priv_protocol()
                .is_some_and(|protocol| !protocol.is_des_family())
        });
        if uses_des && self.des_salt_state.is_none() {
            return Err(Error::Config(
                "durable DES sender state is required for DES/3DES agent roles".into(),
            )
            .boxed());
        }
        if uses_des
            && let (Some(engine), Some(state)) = (&self.authoritative_engine, &self.des_salt_state)
            && engine.engine_boots() != state.engine_boots()
        {
            return Err(Error::Config(
                "DES sender boots must match the agent authoritative engine boots".into(),
            )
            .boxed());
        }
        let engine = ValidatedAuthoritativeEngine::new(
            self.authoritative_engine,
            security_context_required,
            "authoritative engine state is required for SNMPv3 agent roles",
            true,
        )?;

        for source in &self.listeners {
            source.validate_config(&buffer_budget)?;
        }
        let concurrency_limit = Arc::new(Semaphore::new(self.max_concurrent_requests));

        Ok(ValidatedAgentBuilder {
            listeners: self.listeners,
            max_connections: self.max_connections,
            buffer_budget,
            overload_timeout: self.overload_timeout,
            client_exchanges,
            notifications,
            communities: self.communities,
            engine,
            security_context,
            local_engine: self.local_engine,
            handlers: self.handlers,
            set_handler: self.set_handler,
            command_contexts: self.command_contexts,
            max_message_size: self.max_message_size,
            decode_config: self.decode_config,
            concurrency_limit,
            authorization: self.authorization,
            cancel: self.cancel.unwrap_or_default(),
            response_send_timeout: self.response_send_timeout,
            request_deadline: self.request_deadline,
            shutdown_policy: self.shutdown_policy,
            construction_timeout: self.construction_timeout,
            disabled_builtins: self.disabled_builtins,
            requires_privacy: uses_aes,
            des_salt_state: self.des_salt_state,
        })
    }
}

impl Default for AgentBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Engine state and counters shared across agent clones and (future) built-in handlers.
pub(crate) struct AgentState {
    pub(crate) local_engine: crate::LocalEngine,
    pub(crate) max_message_size: usize,
    pub(crate) decode_config: crate::DecodeConfig,
}

impl AgentState {
    pub(crate) fn authoritative_boots_time(&self) -> Result<(u32, u32)> {
        self.local_engine.current_boots_time()
    }

    #[cfg(test)]
    pub(crate) fn set_authoritative_elapsed_for_test(&self, elapsed: u64) {
        self.local_engine
            .inner
            .authoritative_elapsed_override
            .store(elapsed, Ordering::Relaxed);
    }
}

/// Inner state shared across agent clones.
pub(crate) struct AgentInner {
    command_stop: CancellationToken,
    command_admission_gate: std::sync::Mutex<()>,
    task_changed: Arc<tokio::sync::Notify>,
    pub(crate) communities: Vec<crate::Community>,
    pub(crate) security_context: crate::UsmSecurityContext,
    command_contexts: HashSet<Bytes>,
    pub(crate) handlers: Vec<RegisteredHandler>,
    pub(crate) set_handler: Option<Arc<dyn crate::SetHandler>>,
    enabled_builtins: Box<[BuiltinMib]>,
    pub(crate) state: Arc<AgentState>,
    /// Isolates SET transactions from other SETs and whole retrieval PDUs.
    command_gate: tokio::sync::RwLock<()>,
    pub(crate) concurrency_limit: Arc<Semaphore>,
    pub(crate) authorization: AgentAuthorization,
    /// Cancellation token for graceful shutdown.
    pub(crate) cancel: CancellationToken,
    /// Shared across clones to enforce one active service loop.
    pub(crate) run_active: AtomicBool,
    /// True while a dropped run future still owns live request tasks.
    run_orphaned: AtomicBool,
    /// Dispatched request tasks, including work retained after `run` is dropped.
    active_request_tasks: AtomicUsize,
    next_request_task_id: AtomicU64,
    request_registry: std::sync::Mutex<RequestRegistry>,
    pub(crate) response_send_timeout: Duration,
    request_deadline: Option<Duration>,
    shutdown_policy: AgentShutdownPolicy,
    #[cfg(test)]
    pub(crate) response_send_gate: std::sync::Mutex<Option<Arc<Semaphore>>>,
    #[cfg(test)]
    pub(crate) response_sends_started: AtomicU32,
    #[cfg(test)]
    received_datagrams: AtomicU32,
    #[cfg(test)]
    receive_errors: Arc<std::sync::Mutex<std::collections::VecDeque<std::io::Error>>>,
    #[cfg(test)]
    receive_attempts: Arc<AtomicU32>,
}

/// An SNMP agent.
///
/// Listens for and responds to GET, GETNEXT, GETBULK, and SET requests.
///
/// # Example
///
/// ```rust,no_run
/// use async_snmp::ListenerSource;
/// use async_snmp::agent::Agent;
/// use async_snmp::oid;
///
/// # async fn example() -> Result<(), Box<async_snmp::Error>> {
/// let agent = Agent::builder()
///     .listener(ListenerSource::udp("0.0.0.0:161"))
///     .community(b"public")
///     .allow_all_access()
///     .spawn()
///     .await?;
///
/// agent.join().await
/// # }
/// ```
pub struct Agent {
    pub(crate) inner: Arc<AgentInner>,
    pub(crate) network: Arc<AgentNetwork>,
    lease: Arc<AgentLease>,
}
#[derive(Clone)]
pub(crate) struct AgentProcessor {
    pub(crate) inner: Arc<AgentInner>,
}

impl Agent {
    /// Create a builder for configuring the agent.
    #[must_use]
    pub fn builder() -> AgentBuilder {
        AgentBuilder::new()
    }

    /// Identified addresses of the agent's prepared UDP endpoints, TCP listeners,
    /// and configured TCP sessions.
    pub fn bound_addresses(&self) -> &[crate::transport::BoundListener] {
        &self.network.bound
    }
    /// Disable new command processing while shared notifications and exchanges continue.
    pub fn close_commands(&self) {
        self.inner.command_stop.cancel();
    }

    /// Clone a selected UDP endpoint without creating a reader.
    pub fn udp_endpoint(&self, id: crate::EndpointId) -> Option<crate::UdpEndpoint> {
        self.network
            .udp
            .iter()
            .find(|endpoint| endpoint.endpoint_id() == id)
            .cloned()
            .map(|endpoint| endpoint.with_service_lease(self.lease.clone()))
    }
    /// Snapshot handles selecting live accepted and configured TCP sessions.
    pub fn tcp_sessions(&self) -> Vec<crate::TcpTransport> {
        self.network
            .sessions
            .lock()
            .unwrap()
            .values()
            .cloned()
            .map(|session| session.with_service_lease(self.lease.clone()))
            .collect()
    }
    #[cfg(test)]
    pub(crate) fn processor(&self) -> AgentProcessor {
        AgentProcessor {
            inner: self.inner.clone(),
        }
    }
    #[cfg(test)]
    pub fn local_addr(&self) -> SocketAddr {
        self.bound_addresses()[0].local_addr
    }

    /// Return the configured request decode configuration.
    #[must_use]
    pub fn decode_config(&self) -> crate::DecodeConfig {
        self.inner.state.decode_config
    }

    /// Prepare an originator sharing the agent's engine, VACM notify views, and
    /// cancellation token. Supply a prepared peer when building the sender.
    pub fn notification_sender(&self) -> NotificationSenderBuilder {
        let builder = NotificationSender::builder(self.local_engine())
            .cancellation_token(self.cancellation_token());
        match self.inner.authorization.vacm() {
            Some(vacm) => builder.vacm(vacm.clone()),
            None => builder,
        }
    }

    /// Shared local engine state, independent of this service's endpoints.
    pub fn local_engine(&self) -> crate::LocalEngine {
        self.inner.state.local_engine.clone()
    }

    /// Returns the local engine ID.
    ///
    /// With an [`AuthoritativeEngine`] this is the stable persisted V3
    /// identity. A community-only Agent instead has a generated process-local
    /// ID for its built-in engine objects.
    #[must_use]
    pub fn engine_id(&self) -> &[u8] {
        self.inner.state.local_engine.engine_id()
    }

    /// Return one coherent current engine boots/time pair.
    ///
    /// If engine time has wrapped, an [`AuthoritativeEngine`] persists the
    /// incremented boots value before this method returns it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::AuthoritativeEnginePersistence`] if a rollover cannot
    /// be persisted. The previously durable pair remains authoritative.
    pub fn engine_boots_time(&self) -> Result<(u32, u32)> {
        self.inner.state.authoritative_boots_time()
    }

    /// Return the Agent's current local-authoritative persistence health.
    #[must_use]
    pub fn health(&self) -> LocalEngineHealth {
        self.inner.state.local_engine.health()
    }

    /// Observe bounded, coalesced health changes.
    ///
    /// The returned watch receiver starts with the current value. Slow
    /// observers see the latest state instead of one queued item per failed
    /// packet. Recovery is published only after authoritative-state sampling
    /// succeeds on a later attempt.
    #[must_use]
    pub fn subscribe_health(&self) -> tokio::sync::watch::Receiver<LocalEngineHealth> {
        self.inner.state.local_engine.subscribe_health()
    }

    /// Initiate graceful shutdown.
    pub fn cancel(&self) {
        self.inner.cancel.cancel();
    }

    /// Returns a clone of the agent's cancellation token.
    #[must_use]
    pub fn cancellation_token(&self) -> CancellationToken {
        self.inner.cancel.clone()
    }

    /// Return the number of dispatched request tasks still owned by the agent.
    ///
    /// This includes protected SET work retained after a `run` future is
    /// dropped. The runner is single use; mutation work remains independently retained.
    #[must_use]
    pub fn active_request_count(&self) -> usize {
        self.inner.active_request_tasks.load(Ordering::Acquire)
    }

    /// Return whether a dropped `run` future left observable request work.
    #[must_use]
    pub fn has_orphaned_requests(&self) -> bool {
        self.inner.run_orphaned.load(Ordering::Acquire) && self.active_request_count() != 0
    }

    /// Returns the snmpInASNParseErrs counter value.
    ///
    /// This counter tracks ASN.1 or BER syntax errors encountered while
    /// decoding received SNMP messages. It also counts each SNMPv1 request
    /// discarded for carrying a `Counter64` value, as required by RFC 3584
    /// §4.2.2.1.
    ///
    /// OID: 1.3.6.1.2.1.11.6.0
    #[must_use]
    pub fn snmp_in_asn_parse_errs(&self) -> u32 {
        self.inner
            .state
            .local_engine
            .inner
            .snmp_in_asn_parse_errs
            .load(Ordering::Relaxed)
    }

    /// Returns the snmpInvalidMsgs counter value.
    ///
    /// This counter tracks messages with invalid msgFlags, such as
    /// privacy-without-authentication (RFC 3412 Section 7.2 Step 5d).
    ///
    /// OID: 1.3.6.1.6.3.11.2.1.2
    #[must_use]
    pub fn snmp_invalid_msgs(&self) -> u32 {
        self.inner
            .state
            .local_engine
            .inner
            .snmp_invalid_msgs
            .load(Ordering::Relaxed)
    }

    /// Returns the snmpUnknownSecurityModels counter value.
    ///
    /// This counter tracks messages with unrecognized security models
    /// (RFC 3412 Section 7.2 Step 2).
    ///
    /// OID: 1.3.6.1.6.3.11.2.1.1
    #[must_use]
    pub fn snmp_unknown_security_models(&self) -> u32 {
        self.inner
            .state
            .local_engine
            .inner
            .snmp_unknown_security_models
            .load(Ordering::Relaxed)
    }

    /// Returns the snmpSilentDrops counter value.
    ///
    /// This local engine counter tracks confirmed-class PDUs dropped because
    /// even an empty Response-PDU would exceed the maximum message size
    /// (RFC 3412 Section 7.1). It includes Informs handled by a notification
    /// receiver that shares the engine.
    ///
    /// OID: 1.3.6.1.2.1.11.30
    #[must_use]
    pub fn snmp_silent_drops(&self) -> u32 {
        self.inner
            .state
            .local_engine
            .inner
            .snmp_silent_drops
            .load(Ordering::Relaxed)
    }

    /// Returns snmpUnknownPDUHandlers for this local engine.
    #[must_use]
    pub fn snmp_unknown_pdu_handlers(&self) -> u32 {
        self.inner.state.local_engine.snmp_unknown_pdu_handlers()
    }

    /// Returns snmpUnknownContexts for command requests with undeclared context names.
    ///
    /// OID: 1.3.6.1.6.3.12.1.5
    #[must_use]
    pub fn snmp_unknown_contexts(&self) -> u32 {
        self.inner
            .state
            .local_engine
            .inner
            .snmp_unknown_contexts
            .load(Ordering::Relaxed)
    }

    /// Returns the usmStatsUnknownEngineIDs counter value.
    ///
    /// This counter tracks messages with unknown engine IDs.
    /// Incremented when a non-discovery request arrives with an engine ID that
    /// does not match the local engine (RFC 3414 Section 3.2 Step 3).
    ///
    /// OID: 1.3.6.1.6.3.15.1.1.4
    #[must_use]
    pub fn usm_unknown_engine_ids(&self) -> u32 {
        self.inner
            .state
            .local_engine
            .inner
            .usm_stats
            .unknown_engine_ids
            .load(Ordering::Relaxed)
    }

    /// Returns the usmStatsUnknownUserNames counter value.
    ///
    /// This counter tracks messages with unknown user names.
    /// Incremented when a message arrives with a user name not in the local
    /// user database (RFC 3414 Section 3.2 Step 1).
    ///
    /// OID: 1.3.6.1.6.3.15.1.1.3
    #[must_use]
    pub fn usm_unknown_usernames(&self) -> u32 {
        self.inner
            .state
            .local_engine
            .inner
            .usm_stats
            .unknown_usernames
            .load(Ordering::Relaxed)
    }

    /// Returns the usmStatsWrongDigests counter value.
    ///
    /// This counter tracks messages with incorrect authentication digests.
    /// (RFC 3414 Section 3.2 Step 6).
    ///
    /// OID: 1.3.6.1.6.3.15.1.1.5
    #[must_use]
    pub fn usm_wrong_digests(&self) -> u32 {
        self.inner
            .state
            .local_engine
            .inner
            .usm_stats
            .wrong_digests
            .load(Ordering::Relaxed)
    }

    /// Returns the usmStatsNotInTimeWindows counter value.
    ///
    /// This counter tracks messages requesting an authenticated security
    /// level that fail the time window check (RFC 3414 Section 3.2 Step 7a):
    /// engine boots mismatch, boots latched at the maximum (checked before
    /// digest verification), or message time differing from the local time
    /// by more than 150 seconds.
    ///
    /// OID: 1.3.6.1.6.3.15.1.1.2
    #[must_use]
    pub fn usm_not_in_time_windows(&self) -> u32 {
        self.inner
            .state
            .local_engine
            .inner
            .usm_stats
            .not_in_time_windows
            .load(Ordering::Relaxed)
    }

    /// Returns the usmStatsUnsupportedSecLevels counter value.
    ///
    /// This counter tracks messages where the user does not support
    /// the requested security level (e.g., auth required but user
    /// has no auth key configured). RFC 3414 Section 3.2.
    ///
    /// OID: 1.3.6.1.6.3.15.1.1.1
    #[must_use]
    pub fn usm_unsupported_sec_levels(&self) -> u32 {
        self.inner
            .state
            .local_engine
            .inner
            .usm_stats
            .unsupported_sec_levels
            .load(Ordering::Relaxed)
    }

    /// Returns the usmStatsDecryptionErrors counter value.
    ///
    /// This counter tracks messages where decryption failed (the user
    /// has a privacy key but the decrypt operation returned an error).
    /// RFC 3414 Section 3.2.
    ///
    /// OID: 1.3.6.1.6.3.15.1.1.6
    #[must_use]
    pub fn usm_decryption_errors(&self) -> u32 {
        self.inner
            .state
            .local_engine
            .inner
            .usm_stats
            .decryption_errors
            .load(Ordering::Relaxed)
    }

    /// Returns agent uptime in hundredths of a second (centiseconds).
    ///
    /// Use this in your system MIB handler to provide sysUpTime.0
    /// (1.3.6.1.2.1.1.3.0) as a `Value::TimeTicks` value.
    #[must_use]
    pub fn uptime_hundredths(&self) -> u32 {
        let elapsed = self.inner.state.local_engine.inner.engine_start.elapsed();
        let centisecs = elapsed.as_millis() / 10;
        centisecs.min(u128::from(u32::MAX)) as u32
    }

    /// Acquire lifecycle and independent mutation-drain observation.
    pub fn control(&self) -> AgentControl {
        AgentControl {
            agent: self.clone(),
        }
    }
}

fn log_handler_failure(ctx: &RequestContext, binding: usize, dropped: bool) {
    let transport = ctx.receive_info().map(|info| info.transport());
    let reason = if dropped {
        "drop_request"
    } else {
        "handler_failure"
    };
    tracing::debug!(target: "async_snmp::agent", stage = "handler", reason, binding, peer = %ctx.source(), transport = transport.map(tracing::field::debug), request_id = ctx.request_id(), message_id = ctx.message_id, pdu_type = ?ctx.pdu_type(), "command handler failed");
}

impl AgentProcessor {
    async fn send_response(
        &self,
        data: bytes::Bytes,
        route: &crate::transport::ReplyRoute,
    ) -> Result<()> {
        let started = tokio::time::Instant::now();
        let deadline = started
            .checked_add(self.inner.response_send_timeout)
            .expect("response send timeout validated by builder");
        if tokio::time::Instant::now() >= deadline {
            return Err(route.timeout_error(started));
        }
        #[cfg(test)]
        let response_send_gate = self.inner.response_send_gate.lock().unwrap().clone();
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => Err(route.timeout_error(started)),
            result = async {
                #[cfg(test)]
                self.inner.response_sends_started.fetch_add(1, Ordering::Relaxed);
                #[cfg(test)]
                if let Some(gate) = &response_send_gate {
                    gate.acquire().await.expect("test send gate remains open").forget();
                }
                route.send_before(data, deadline).await
            } => result,
        }
    }

    /// Process a single request and return the response bytes.
    ///
    /// Returns `None` if no response should be sent.
    #[cfg(test)]
    async fn handle_request(&self, data: Bytes, source: SocketAddr) -> Result<Option<Bytes>> {
        let now = tokio::time::Instant::now();
        self.handle_request_with_lifecycle(
            data,
            source,
            RequestLifecycle::new(
                now,
                now,
                None,
                CancellationToken::new(),
                Arc::new(AtomicU8::new(RequestTaskPhase::Unclassified as u8)),
            ),
        )
        .await
    }

    #[cfg(test)]
    async fn handle_request_with_lifecycle(
        &self,
        data: Bytes,
        source: SocketAddr,
        lifecycle: RequestLifecycle,
    ) -> Result<Option<Bytes>> {
        self.handle_prepared_request_with_lifecycle(data, source, lifecycle, None)
            .await
            .and_then(request::CommandReply::into_bytes)
    }

    async fn handle_processing_input_with_lifecycle(
        &self,
        input: crate::ProcessingInput,
        lifecycle: RequestLifecycle,
    ) -> Result<Option<request::CommandReply>> {
        let (packet, limits) = input.into_parts();
        let (data, info, prepared) = packet.into_prepared();
        self.handle_prepared_request_with_lifecycle(
            data,
            info.peer_addr(),
            lifecycle.with_message(info, limits),
            prepared,
        )
        .await
    }

    async fn handle_prepared_request_with_lifecycle(
        &self,
        data: Bytes,
        source: SocketAddr,
        lifecycle: RequestLifecycle,
        prepared: Option<Box<crate::v3::prepared::PreparedV3>>,
    ) -> Result<Option<request::CommandReply>> {
        let lifecycle = lifecycle.with_phase_notifier(self.inner.task_changed.clone());
        let result = self
            .handle_request_inner(data, source, lifecycle, prepared)
            .await;
        self.inner.state.local_engine.count_asn_parse_error(&result);
        result
    }

    async fn handle_request_inner(
        &self,
        data: Bytes,
        source: SocketAddr,
        lifecycle: RequestLifecycle,
        prepared: Option<Box<crate::v3::prepared::PreparedV3>>,
    ) -> Result<Option<request::CommandReply>> {
        match crate::message::peek_version(data.clone(), source)? {
            Version::V1 => self.handle_v1_with_lifecycle(data, source, lifecycle).await,
            Version::V2c => {
                self.handle_v2c_with_lifecycle(data, source, lifecycle)
                    .await
            }
            Version::V3 => {
                self.handle_prepared_v3_with_lifecycle(data, source, lifecycle, prepared)
                    .await
            }
        }
    }

    /// Validate community string using constant-time comparison.
    ///
    /// Uses constant-time comparison to prevent timing attacks that could
    /// be used to guess valid community strings character by character.
    pub(crate) fn validate_community(&self, community: &[u8]) -> bool {
        community_matches(
            &self.inner.communities,
            community,
            EmptyCommunityPolicy::Deny,
        )
    }

    /// Dispatch a retrieval PDU accepted by the command role.
    async fn dispatch_request(&self, ctx: &RequestContext, pdu: &Pdu) -> Result<Option<Pdu>> {
        // Hold read access across all bindings, including parallel GETBULK probes.
        let _guard = match self.inner.command_gate.try_read() {
            Ok(guard) => guard,
            Err(_) => tokio::select! {
                biased;
                () = ctx.cancelled() => return Ok(None),
                guard = self.inner.command_gate.read() => guard,
            },
        };
        match pdu.pdu_type() {
            PduType::GetRequest => self.handle_get(ctx, pdu).await,
            PduType::GetNextRequest => self.handle_get_next(ctx, pdu).await,
            PduType::GetBulkRequest => {
                // SNMPv1 does not support GETBULK
                if ctx.version() == Version::V1 {
                    return Ok(Some(pdu.to_error_response(
                        ctx.version(),
                        ErrorStatus::GenErr,
                        usize::from(!pdu.varbinds.is_empty()),
                    )?));
                }
                self.handle_get_bulk(ctx, pdu).await
            }
            _ => {
                // Should not happen - filtered earlier
                pdu.to_error_response(ctx.version(), ErrorStatus::GenErr, 0)
                    .map(Some)
            }
        }
    }

    /// Effective maximum response message size for a request: the smaller of
    /// the agent's configured limit and the client's advertised `msgMaxSize`
    /// (v3). v1/v2c requests carry no `msg_max_size`, so the agent limit applies.
    fn effective_max_size(&self, ctx: &RequestContext) -> usize {
        let agent_max = self
            .inner
            .state
            .max_message_size
            .min(ctx.endpoint_limits.send);
        match ctx.msg_max_size() {
            Some(client_max) => agent_max.min(client_max),
            None => agent_max,
        }
    }

    /// Upper-bound overhead (the non-varbind bytes) of the encoded Response for
    /// this request, used to budget how many varbinds fit within the size limit.
    ///
    /// For v1/v2c the fixed [`RESPONSE_OVERHEAD`] covers the community wrapper.
    /// The v3 USM/scopedPDU wrapper is materially larger and grows with the
    /// security level, so the v3 estimate adds the engine ID (carried twice, as
    /// the authoritative engine ID in the security parameters and the context
    /// engine ID in the scopedPDU), the user name, the context name, and the
    /// auth/priv material. The result is deliberately a conservative work
    /// budget that may trim later varbinds. The first candidate and the final
    /// response are decided by exact message-envelope encoding.
    fn response_overhead(&self, ctx: &RequestContext) -> usize {
        if ctx.version() != Version::V3 {
            // v1/v2c echo the request's community string in the response
            // wrapper. A long, operator-configured community can otherwise
            // push the encoded Response past the size limit after
            // response_fits has already accepted it.
            return RESPONSE_OVERHEAD + ctx.security_name().len();
        }
        let mut overhead = RESPONSE_OVERHEAD
            + 2 * self.inner.state.local_engine.engine_id().len()
            + ctx.security_name().len()
            + ctx.context_name().len();
        if ctx.security_level().requires_auth() {
            overhead += V3_AUTH_OVERHEAD;
        }
        if ctx.security_level().requires_priv() {
            overhead += V3_PRIV_OVERHEAD;
        }
        overhead
    }

    /// Handle GET request.
    async fn handle_get(&self, ctx: &RequestContext, pdu: &Pdu) -> Result<Option<Pdu>> {
        let mut response_varbinds = Vec::with_capacity(pdu.varbinds.len());

        for (index, vb) in pdu.varbinds.iter().enumerate() {
            let result = match self.get_binding(ctx, &vb.oid).await.and_then(|result| {
                if let GetResult::Value(value) = &result {
                    value.validate_varbind_octet_string(ctx.version())?;
                }
                Ok(result)
            }) {
                Ok(result) => result,
                Err(err) if err.is_drop_request() => {
                    log_handler_failure(ctx, index + 1, true);
                    return Ok(None);
                }
                Err(_) => {
                    // RFC 3416 Section 4.2.1: a varbind whose processing
                    // fails yields a genErr Response naming its index.
                    log_handler_failure(ctx, index + 1, false);
                    return Ok(Some(pdu.to_error_response(
                        ctx.version(),
                        ErrorStatus::GenErr,
                        index + 1,
                    )?));
                }
            };

            let response_value = match result {
                GetResult::Value(v) => {
                    if v1_rejects_counter64(ctx.version(), &v) {
                        return Ok(Some(pdu.to_error_response(
                            ctx.version(),
                            ErrorStatus::NoSuchName,
                            index + 1,
                        )?));
                    }
                    v
                }
                GetResult::NoSuchObject => {
                    // v1 returns noSuchName error, v2c/v3 returns NoSuchObject exception
                    if ctx.version() == Version::V1 {
                        return Ok(Some(pdu.to_error_response(
                            ctx.version(),
                            ErrorStatus::NoSuchName,
                            index + 1,
                        )?));
                    }
                    Value::NoSuchObject
                }
                GetResult::NoSuchInstance => {
                    // v1 returns noSuchName error, v2c/v3 returns NoSuchInstance exception
                    if ctx.version() == Version::V1 {
                        return Ok(Some(pdu.to_error_response(
                            ctx.version(),
                            ErrorStatus::NoSuchName,
                            index + 1,
                        )?));
                    }
                    Value::NoSuchInstance
                }
            };

            response_varbinds.push(VarBind::new(vb.oid.clone(), response_value));
        }

        Ok(Some(
            ResponsePdu::success(ctx.version(), pdu.request_id, response_varbinds)?.into_raw(),
        ))
    }

    /// Handle GETNEXT request.
    async fn handle_get_next(&self, ctx: &RequestContext, pdu: &Pdu) -> Result<Option<Pdu>> {
        let mut response_varbinds = Vec::with_capacity(pdu.varbinds.len());

        for (index, vb) in pdu.varbinds.iter().enumerate() {
            // Try to find the next OID from any handler, skipping OIDs denied by
            // VACM. RFC 3413 classifies GETNEXT as Read-Class and requires
            // continuing the walk until an accessible OID is found.
            let next = match self.get_next_accessible_oid(ctx, &vb.oid).await {
                Ok(next) => next,
                Err(err) if err.is_drop_request() => {
                    log_handler_failure(ctx, index + 1, true);
                    return Ok(None);
                }
                Err(_) => {
                    log_handler_failure(ctx, index + 1, false);
                    return Ok(Some(pdu.to_error_response(
                        ctx.version(),
                        ErrorStatus::GenErr,
                        index + 1,
                    )?));
                }
            };

            if let Some(next_vb) = next {
                response_varbinds.push(next_vb);
            } else {
                // v1 returns noSuchName, v2c/v3 returns endOfMibView
                if ctx.version() == Version::V1 {
                    return Ok(Some(pdu.to_error_response(
                        ctx.version(),
                        ErrorStatus::NoSuchName,
                        index + 1,
                    )?));
                }
                response_varbinds.push(VarBind::new(vb.oid.clone(), Value::EndOfMibView));
            }
        }

        Ok(Some(
            ResponsePdu::success(ctx.version(), pdu.request_id, response_varbinds)?.into_raw(),
        ))
    }

    /// Handle GETBULK request.
    ///
    /// Per RFC 3416 Section 4.2.3, if the response would exceed the message
    /// size limit, we return fewer variable bindings rather than all of them.
    async fn handle_get_bulk(&self, ctx: &RequestContext, pdu: &Pdu) -> Result<Option<Pdu>> {
        let PduBody::GetBulk {
            non_repeaters,
            max_repetitions,
        } = &pdu.body
        else {
            unreachable!("GETBULK handler requires a typed GETBULK body");
        };
        let non_repeaters = usize::try_from(*non_repeaters).unwrap_or(0);
        let max_repetitions = *max_repetitions;

        let mut response_varbinds = Vec::new();
        let mut current_size: usize = self.response_overhead(ctx);
        let max_size = self.effective_max_size(ctx);

        // Helper to check if we can add a varbind
        let can_add = |vb: &VarBind, current_size: usize| -> bool {
            current_size + vb.encoded_size() <= max_size
        };

        // Handle non-repeaters (first N varbinds get one GETNEXT each)
        for (index, vb) in pdu.varbinds.iter().take(non_repeaters).enumerate() {
            let next = match self.get_next_accessible_oid(ctx, &vb.oid).await {
                Ok(next) => next,
                Err(err) if err.is_drop_request() => {
                    log_handler_failure(ctx, index + 1, true);
                    return Ok(None);
                }
                Err(_) => {
                    // RFC 3416 Section 4.2.3: error-index names the varbind in
                    // the received request.
                    log_handler_failure(ctx, index + 1, false);
                    return Ok(Some(pdu.to_error_response(
                        ctx.version(),
                        ErrorStatus::GenErr,
                        index + 1,
                    )?));
                }
            };

            let next_vb = match next {
                Some(next_vb) => next_vb,
                None => VarBind::new(vb.oid.clone(), Value::EndOfMibView),
            };

            if !can_add(&next_vb, current_size) {
                if response_varbinds.is_empty() {
                    // The budget is deliberately conservative and therefore
                    // cannot determine whether the first binding fits. Keep it
                    // for an exact check before falling back to empty success.
                    response_varbinds.push(next_vb);
                }
                // RFC 3416 Section 4.2.3: truncation removes variable bindings
                // from the END of the positional set. All repeaters are
                // positionally after every non-repeater, so once a non-repeater
                // is dropped, no later binding may appear. Return the
                // non-repeater prefix collected so far without running the
                // repeater loop (falling through would emit repeater varbinds
                // into the dropped non-repeater's slot).
                return Ok(Some(
                    ResponsePdu::success(ctx.version(), pdu.request_id, response_varbinds)?
                        .into_raw(),
                ));
            }

            current_size += next_vb.encoded_size();
            response_varbinds.push(next_vb);
        }

        // Handle repeaters
        if non_repeaters < pdu.varbinds.len() {
            let repeaters = &pdu.varbinds[non_repeaters..];
            let mut current_oids: Vec<Oid> = repeaters.iter().map(|vb| vb.oid.clone()).collect();
            let mut all_done = vec![false; repeaters.len()];

            'outer: for _ in 0..max_repetitions {
                let mut row_complete = true;
                for (i, oid) in current_oids.iter_mut().enumerate() {
                    let next_vb = if all_done[i] {
                        VarBind::new(oid.clone(), Value::EndOfMibView)
                    } else {
                        let next = match self.get_next_accessible_oid(ctx, oid).await {
                            Ok(next) => next,
                            Err(err) if err.is_drop_request() => {
                                log_handler_failure(ctx, non_repeaters + i + 1, true);
                                return Ok(None);
                            }
                            Err(_) => {
                                // error-index refers to the repeater's position
                                // in the received request, whatever the
                                // repetition it failed on (RFC 3416
                                // Section 4.2.3).
                                log_handler_failure(ctx, non_repeaters + i + 1, false);
                                return Ok(Some(pdu.to_error_response(
                                    ctx.version(),
                                    ErrorStatus::GenErr,
                                    non_repeaters + i + 1,
                                )?));
                            }
                        };

                        if let Some(next_vb) = next {
                            *oid = next_vb.oid.clone();
                            row_complete = false;
                            next_vb
                        } else {
                            all_done[i] = true;
                            VarBind::new(oid.clone(), Value::EndOfMibView)
                        }
                    };

                    // Check the conservative work budget before adding. If this
                    // is the first binding, retain it so the exact envelope
                    // finalizer decides whether the candidate or empty success
                    // fits, or whether the response must be silently dropped.
                    if !can_add(&next_vb, current_size) {
                        if response_varbinds.is_empty() {
                            response_varbinds.push(next_vb);
                        }
                        break 'outer;
                    }

                    current_size += next_vb.encoded_size();
                    response_varbinds.push(next_vb);
                }

                if row_complete {
                    break;
                }
            }
        }

        Ok(Some(
            ResponsePdu::success(ctx.version(), pdu.request_id, response_varbinds)?.into_raw(),
        ))
    }

    /// Read a GET binding. For an invalid built-in scalar instance, RFC 3416
    /// §4.2.1 uses the visibility of the object prefix to distinguish the two
    /// exceptions. The scalar's canonical .0 instance establishes visibility.
    async fn get_binding(&self, ctx: &RequestContext, oid: &Oid) -> HandlerResult<GetResult> {
        let vacm = self.inner.authorization.vacm();
        let visible = |oid: &Oid| vacm.is_none_or(|vacm| vacm.check_access(ctx.read_view(), oid));
        let handler = if visible(oid) {
            self.find_handler(oid)
        } else {
            None
        };
        let builtin_instance = || {
            self.inner
                .enabled_builtins
                .iter()
                .find_map(|mib| mib.missing_scalar_instance(oid))
        };
        let instance = match (ctx.version(), handler) {
            (Version::V1, Some(handler)) => return handler.handler.get(ctx, oid).await,
            (Version::V1, None) => None,
            (_, Some(handler)) => match handler.builtin {
                Some(mib) => match mib.missing_scalar_instance(oid) {
                    Some(instance) => Some(instance),
                    None => return handler.handler.get(ctx, oid).await,
                },
                None => {
                    let result = handler.handler.get(ctx, oid).await?;
                    if matches!(result, GetResult::Value(_)) {
                        return Ok(result);
                    }
                    let Some(instance) = builtin_instance() else {
                        return Ok(result);
                    };
                    Some(instance)
                }
            },
            // VACM denied the requested OID or no handler claimed it.
            (_, None) => builtin_instance(),
        };

        if instance.as_ref().is_some_and(visible) {
            Ok(GetResult::NoSuchInstance)
        } else {
            Ok(GetResult::NoSuchObject)
        }
    }

    /// Find the handler for a given OID.
    pub(crate) fn find_handler(&self, oid: &Oid) -> Option<&RegisteredHandler> {
        // Handlers are sorted by prefix length (longest first)
        self.inner
            .handlers
            .iter()
            .find(|handler| oid.starts_with(&handler.prefix))
    }

    /// Find the next OID accessible under VACM, skipping denied OIDs by
    /// continuing the walk. Returns None when end-of-MIB is reached or all
    /// remaining candidates are denied. A handler processing failure
    /// propagates as Err; the caller sends genErr or honors an explicit drop marker.
    async fn get_next_accessible_oid(
        &self,
        ctx: &RequestContext,
        from_oid: &Oid,
    ) -> HandlerResult<Option<VarBind>> {
        let mut search_from = from_oid.clone();
        for _ in 0..MAX_GETNEXT_SKIP_ITERATIONS {
            let candidate = self.get_next_oid(ctx, &search_from).await?;
            match candidate {
                None => return Ok(None),
                Some(ref next_vb) => {
                    if v1_rejects_counter64(ctx.version(), &next_vb.value) {
                        search_from = next_vb.oid.clone();
                        continue;
                    }
                    if let Some(vacm) = self.inner.authorization.vacm()
                        && !vacm.check_access(ctx.read_view(), &next_vb.oid)
                    {
                        search_from = next_vb.oid.clone();
                        continue;
                    }
                    next_vb.value.validate_varbind_octet_string(ctx.version())?;
                    return Ok(candidate);
                }
            }
        }
        tracing::trace!(
            target: "async_snmp::agent",
            from = %from_oid,
            cap = MAX_GETNEXT_SKIP_ITERATIONS,
            "GETNEXT inaccessible/version-incompatible candidate skip cap reached"
        );
        Err(crate::handler::HandlerError::new(
            "GETNEXT candidate skip cap reached",
        ))
    }

    /// Get the next owned OID from registrations that can follow the cursor.
    async fn get_next_oid(
        &self,
        ctx: &RequestContext,
        oid: &Oid,
    ) -> HandlerResult<Option<VarBind>> {
        let handlers: Vec<_> = self
            .inner
            .handlers
            .iter()
            .filter(|handler| handler.can_follow(oid))
            .collect();
        let mut best_result: Option<VarBind> = None;
        let mut completed = std::iter::repeat_with(|| None)
            .take(handlers.len())
            .collect::<Vec<_>>();
        let mut next_to_start = 0;
        let mut next_to_process = 0;
        let mut probes = FuturesUnordered::new();
        let probe = |index: usize| {
            let handler = handlers[index];
            async move { (index, handler.successor(ctx, oid).await) }
        };

        while next_to_start < handlers.len() && probes.len() < MAX_CONCURRENT_GETNEXT_PROBES {
            probes.push(probe(next_to_start));
            next_to_start += 1;
        }

        while let Some((index, result)) = probes.next().await {
            completed[index] = Some(result);

            while let Some(result) = completed[next_to_process].take() {
                if let Some(next) = result? {
                    match &best_result {
                        None => best_result = Some(next),
                        Some(current) if next.oid < current.oid => best_result = Some(next),
                        _ => {}
                    }
                }
                next_to_process += 1;
                if next_to_process == handlers.len() {
                    break;
                }
            }

            while next_to_start < handlers.len() && probes.len() < MAX_CONCURRENT_GETNEXT_PROBES {
                probes.push(probe(next_to_start));
                next_to_start += 1;
            }
        }

        debug_assert_eq!(next_to_process, handlers.len());
        Ok(best_result)
    }
}

impl Clone for Agent {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            network: self.network.clone(),
            lease: self.lease.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use crate::handler::{
        BoxFuture, GetNextResult, GetResult, HandlerError, HandlerResult, MibHandler,
        RequestContext, SecurityModel, SetFailure, SetHandler, SetRequest, SetResult,
    };
    use crate::message::SecurityLevel;
    use crate::oid;

    #[tokio::test]
    async fn decoding_policy_defaults_strict_preset_and_targeted_override() {
        let (default, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .prepare()
            .await
            .unwrap()
            .into_parts();
        assert_eq!(default.decode_config(), crate::DecodeConfig::DEFAULT);

        let mut targeted = crate::DecodeConfig::STRICT;
        targeted.empty_counter64_as_zero = true;
        let (configured, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .decode_config(targeted)
            .prepare()
            .await
            .unwrap()
            .into_parts();
        assert_eq!(configured.decode_config(), targeted);
    }

    struct TestHandler;

    impl MibHandler for TestHandler {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0) {
                    return Ok(GetResult::Value(Value::Integer(42)));
                }
                if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0) {
                    return Ok(GetResult::Value(Value::OctetString(Bytes::from_static(
                        b"test",
                    ))));
                }
                Ok(GetResult::NoSuchObject)
            })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                let oid1 = oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0);
                let oid2 = oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0);

                if oid < &oid1 {
                    return Ok(GetNextResult::Value(VarBind::new(oid1, Value::Integer(42))));
                }
                if oid < &oid2 {
                    return Ok(GetNextResult::Value(VarBind::new(
                        oid2,
                        Value::OctetString(Bytes::from_static(b"test")),
                    )));
                }
                Ok(GetNextResult::EndOfMibView)
            })
        }
    }

    type RequestObservation = (
        tokio::time::Instant,
        tokio::time::Instant,
        Option<tokio::time::Instant>,
        bool,
    );
    type RequestObservations = Arc<std::sync::Mutex<Vec<RequestObservation>>>;

    struct BlockingGetHandler {
        started: Arc<Semaphore>,
        release: Arc<Semaphore>,
        observe_cancellation: bool,
        observations: RequestObservations,
    }

    impl MibHandler for BlockingGetHandler {
        fn get<'a>(
            &'a self,
            ctx: &'a RequestContext,
            _oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                self.started.add_permits(1);
                if self.observe_cancellation {
                    ctx.cancelled().await;
                } else {
                    self.release
                        .acquire()
                        .await
                        .expect("blocking GET release remains open")
                        .forget();
                }
                self.observations.lock().unwrap().push((
                    ctx.received_at(),
                    ctx.admitted_at(),
                    ctx.deadline(),
                    ctx.is_cancelled(),
                ));
                Ok(GetResult::Value(Value::Integer(42)))
            })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            _oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async { Ok(GetNextResult::EndOfMibView) })
        }
    }

    fn encoded_get(request_id: i32) -> Bytes {
        crate::message::CommunityMessage::new(
            crate::CommunityVersion::V2c,
            Bytes::from_static(b"public"),
            Pdu::get_request(request_id, &[oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)]),
        )
        .unwrap()
        .encode()
        .unwrap()
    }

    #[derive(Clone, Copy)]
    enum ProtectedSetMode {
        Undo,
        Finalize,
    }

    struct ProtectedSetHandler {
        mode: ProtectedSetMode,
        cleanup_started: Arc<Semaphore>,
        release_cleanup: Arc<Semaphore>,
        calls: Arc<std::sync::Mutex<Vec<(&'static str, Oid)>>>,
    }

    impl SetHandler for ProtectedSetHandler {
        fn set<'a>(&'a self, request: SetRequest<'a>) -> BoxFuture<'a, SetResult> {
            Box::pin(async move {
                let bindings: Vec<_> = request.bindings().collect();
                self.calls.lock().unwrap().extend(
                    bindings
                        .iter()
                        .map(|binding| ("commit", binding.oid().clone())),
                );
                let cleanup = match self.mode {
                    ProtectedSetMode::Undo => "undo",
                    ProtectedSetMode::Finalize => "finalize",
                };
                for binding in bindings.iter().rev() {
                    self.calls
                        .lock()
                        .unwrap()
                        .push((cleanup, binding.oid().clone()));
                    if binding.index().get() == 2 {
                        self.cleanup_started.add_permits(1);
                        self.release_cleanup.acquire().await.unwrap().forget();
                    }
                }
                if matches!(self.mode, ProtectedSetMode::Undo) {
                    Err(SetFailure::RolledBack {
                        index: Some(bindings[1].index()),
                        cause: Box::new(std::io::Error::other("test assignment failed")),
                    })
                } else {
                    Ok(())
                }
            })
        }
    }

    fn protected_set_oid(index: u32) -> Oid {
        oid!(1, 3, 6, 1, 4, 1, 99999, index, 0)
    }

    fn encoded_set(request_id: i32) -> Bytes {
        crate::message::CommunityMessage::new(
            crate::CommunityVersion::V2c,
            Bytes::from_static(b"public"),
            Pdu::standard(
                crate::pdu::StandardPduType::SetRequest,
                request_id,
                0,
                0,
                vec![
                    VarBind::new(protected_set_oid(1), Value::Integer(1)),
                    VarBind::new(protected_set_oid(2), Value::Integer(2)),
                ],
            ),
        )
        .unwrap()
        .encode()
        .unwrap()
    }

    async fn run_protected_set_shutdown(mode: ProtectedSetMode) -> (i32, Vec<(&'static str, Oid)>) {
        let cleanup_started = Arc::new(Semaphore::new(0));
        let release_cleanup = Arc::new(Semaphore::new(0));
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let grace = Duration::from_millis(10);
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .set_handler(Arc::new(ProtectedSetHandler {
                mode,
                cleanup_started: cleanup_started.clone(),
                release_cleanup: release_cleanup.clone(),
                calls: calls.clone(),
            }))
            .without_builtin_handlers()
            .shutdown_policy(AgentShutdownPolicy::AbortCancellationSafeRetrievalsAfter(
                grace,
            ))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let run = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&encoded_set(41), agent.local_addr())
            .await
            .unwrap();
        cleanup_started.acquire().await.unwrap().forget();

        agent.cancel();
        tokio::time::sleep(grace + Duration::from_millis(20)).await;
        assert!(!run.is_finished());
        assert_eq!(agent.active_request_count(), 1);
        assert_eq!(agent.inner.request_registry.lock().unwrap().tasks.len(), 1);

        release_cleanup.add_permits(1);
        let mut response = [0_u8; 2048];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut response))
                .await
                .expect("protected SET response was not attempted")
                .unwrap();
        let response = crate::message::CommunityMessage::decode(
            Bytes::copy_from_slice(&response[..len]),
            crate::DecodeConfig::default(),
        )
        .unwrap()
        .value;
        let (error_status, _) = response.pdu().standard().unwrap().error_fields().unwrap();
        tokio::time::timeout(Duration::from_secs(1), run)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(agent.active_request_count(), 0);
        assert!(
            agent
                .inner
                .request_registry
                .lock()
                .unwrap()
                .tasks
                .is_empty()
        );
        wait_for_run_state(&agent, false).await;

        let calls = calls.lock().unwrap().clone();
        (error_status, calls)
    }

    fn test_ctx() -> RequestContext {
        crate::test_support::request_context(PduType::GetRequest)
    }

    async fn wait_for_run_state(agent: &Agent, expected: bool) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while agent.inner.run_active.load(Ordering::Acquire) != expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("agent run state did not change");
    }

    #[tokio::test]
    async fn cloned_agent_observes_the_owned_runner() {
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(TestHandler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let run = tokio::spawn(runner.run());
        let cloned = agent.clone();
        wait_for_run_state(&cloned, true).await;
        assert_eq!(cloned.control().status(), AgentStatus::Running);

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let request = crate::message::CommunityMessage::new(
            crate::CommunityVersion::V2c,
            Bytes::from_static(b"public"),
            Pdu::get_request(7, &[oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)]),
        )
        .unwrap()
        .encode()
        .unwrap();
        client.send_to(&request, agent.local_addr()).await.unwrap();
        let mut response = [0_u8; 2048];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut response))
                .await
                .expect("agent runner did not respond")
                .unwrap();
        let decoded = crate::message::CommunityMessage::decode(
            Bytes::copy_from_slice(&response[..len]),
            crate::DecodeConfig::default(),
        )
        .unwrap()
        .value;
        let response_pdu = decoded.pdu().standard().unwrap();
        assert_eq!(response_pdu.request_id, 7);
        assert_eq!(response_pdu.error_fields(), Some((0, 0)));

        cloned.control().request_shutdown();
        run.await.unwrap().unwrap();
        assert_eq!(agent.control().status(), AgentStatus::Stopped);
    }

    #[test]
    fn receive_error_classification_and_backoff_are_bounded() {
        assert_eq!(
            classify_udp_recv_error(&std::io::Error::from(std::io::ErrorKind::InvalidData)),
            UdpRecvErrorClass::DatagramLocal
        );
        assert_eq!(
            classify_udp_recv_error(&std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
            UdpRecvErrorClass::Transient
        );
        assert_eq!(
            classify_udp_recv_error(&std::io::Error::from(std::io::ErrorKind::NetworkDown)),
            UdpRecvErrorClass::Transient
        );
        assert_eq!(
            classify_udp_recv_error(&std::io::Error::from(std::io::ErrorKind::InvalidInput)),
            UdpRecvErrorClass::Fatal
        );
        assert_eq!(
            classify_udp_recv_error(&std::io::Error::other("unclassified socket failure")),
            UdpRecvErrorClass::Fatal
        );

        let mut backoff = UdpRecvErrorBackoff::default();
        for _ in 0..16 {
            backoff.advance();
        }
        assert_eq!(backoff.current(), Duration::from_millis(100));
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
    ))]
    #[test]
    fn receive_error_classification_treats_enobufs_as_transient() {
        assert_eq!(
            classify_udp_recv_error(&std::io::Error::from_raw_os_error(libc::ENOBUFS)),
            UdpRecvErrorClass::Transient
        );
    }

    #[tokio::test]
    async fn recoverable_receive_errors_do_not_stop_agent() {
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(TestHandler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        {
            let mut errors = agent.inner.receive_errors.lock().unwrap();
            errors.push_back(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "injected datagram metadata failure",
            ));
            errors.push_back(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        }
        let run = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;

        let request = crate::message::CommunityMessage::new(
            crate::CommunityVersion::V2c,
            Bytes::from_static(b"public"),
            Pdu::get_request(17, &[oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)]),
        )
        .unwrap()
        .encode()
        .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&request, agent.local_addr()).await.unwrap();
        let mut response = [0_u8; 2048];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut response))
                .await
                .expect("agent stopped after a recoverable receive error")
                .unwrap();
        let response = crate::message::CommunityMessage::decode(
            Bytes::copy_from_slice(&response[..len]),
            crate::DecodeConfig::default(),
        )
        .unwrap()
        .value;
        assert_eq!(response.pdu().standard().unwrap().request_id, 17);

        agent.cancel();
        run.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn fatal_receive_error_stops_agent() {
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        agent
            .inner
            .receive_errors
            .lock()
            .unwrap()
            .push_back(std::io::Error::from(std::io::ErrorKind::InvalidInput));

        let bound = agent.bound_addresses()[0];
        let error = runner.run().await.unwrap_err();
        assert!(matches!(agent.control().status(), AgentStatus::Failed(_)));
        let Error::Listener {
            endpoint_id,
            transport,
            local_addr,
            source,
        } = *error
        else {
            panic!("fatal receive error lost its listener identity");
        };
        assert_eq!(endpoint_id, bound.endpoint_id);
        assert_eq!(transport, bound.transport);
        assert_eq!(local_addr, bound.local_addr);
        let Error::Network { source, .. } = *source else {
            panic!("fatal receive error lost its network classification");
        };
        assert_eq!(source.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_interrupts_receive_error_backoff() {
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        agent
            .inner
            .receive_errors
            .lock()
            .unwrap()
            .push_back(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        let before = tokio::time::Instant::now();
        let run = tokio::spawn(runner.run());
        while agent.inner.receive_attempts.load(Ordering::Relaxed) == 0 {
            tokio::task::yield_now().await;
        }

        agent.cancel();
        run.await.unwrap().unwrap();
        assert_eq!(tokio::time::Instant::now(), before);
    }

    #[tokio::test]
    async fn stalled_response_send_does_not_block_graceful_shutdown() {
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(TestHandler))
            .without_builtin_handlers()
            .max_concurrent_requests(1)
            .response_send_timeout(Duration::from_millis(20))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        *agent.inner.response_send_gate.lock().unwrap() = Some(Arc::new(Semaphore::new(0)));
        let run = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let request = crate::message::CommunityMessage::new(
            crate::CommunityVersion::V2c,
            Bytes::from_static(b"public"),
            Pdu::get_request(7, &[oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)]),
        )
        .unwrap()
        .encode()
        .unwrap();
        client.send_to(&request, agent.local_addr()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while agent.inner.response_sends_started.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        agent.cancel();
        tokio::time::timeout(Duration::from_secs(1), run)
            .await
            .expect("graceful shutdown remained blocked on response send")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn managed_set_send_timeout_logs_once_and_keeps_committed_value() {
        #[derive(Default)]
        struct WritableOctets(std::sync::Mutex<Bytes>);

        impl MibHandler for WritableOctets {
            fn get<'a>(
                &'a self,
                _: &'a RequestContext,
                _: &'a Oid,
            ) -> BoxFuture<'a, HandlerResult<GetResult>> {
                Box::pin(async move {
                    Ok(GetResult::Value(Value::OctetString(
                        self.0.lock().unwrap().clone(),
                    )))
                })
            }
            fn get_next<'a>(
                &'a self,
                _: &'a RequestContext,
                _prefix: &'a Oid,
                _: &'a Oid,
                _before: Option<&'a Oid>,
            ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
                Box::pin(async { Ok(GetNextResult::EndOfMibView) })
            }
        }

        impl SetHandler for WritableOctets {
            fn set<'a>(&'a self, request: SetRequest<'a>) -> BoxFuture<'a, SetResult> {
                Box::pin(async move {
                    let binding = request.bindings().next().unwrap();
                    let Value::OctetString(value) = binding.value() else {
                        return Err(binding.reject(crate::SetValidationError::WrongType));
                    };
                    *self.0.lock().unwrap() = value.clone();
                    Ok(())
                })
            }
        }

        let (log, _guard) = crate::util::capture_traces();
        let storage = Arc::new(WritableOctets::default());
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"reply-trace-community".as_slice())
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), storage.clone())
            .set_handler(storage)
            .without_builtin_handlers()
            .max_concurrent_requests(1)
            .response_send_timeout(Duration::from_millis(20))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        *agent.inner.response_send_gate.lock().unwrap() = Some(Arc::new(Semaphore::new(0)));
        let run = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let value = Value::OctetString(Bytes::from_static(b"reply-trace-private-value"));
        let oid = protected_set_oid(1);
        let encode = |pdu| {
            crate::message::CommunityMessage::v2c("reply-trace-community", pdu)
                .unwrap()
                .encode()
                .unwrap()
        };
        let request = encode(Pdu::set_request(
            73,
            vec![VarBind::new(oid.clone(), value.clone())],
        ));
        peer.send_to(&request, agent.local_addr()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !std::fs::read_to_string(log.path())
                .unwrap()
                .contains("command reply failed")
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();

        *agent.inner.response_send_gate.lock().unwrap() = None;
        peer.send_to(&encode(Pdu::get_request(74, &[oid])), agent.local_addr())
            .await
            .unwrap();
        let mut reply = [0; 2048];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut reply))
            .await
            .unwrap()
            .unwrap();
        let response = crate::message::CommunityMessage::decode(
            Bytes::copy_from_slice(&reply[..len]),
            crate::DecodeConfig::STRICT,
        )
        .unwrap()
        .value
        .into_pdu()
        .unwrap();
        assert_eq!(response.request_id(), 74);
        assert_eq!(response.varbinds()[0].value, value);
        agent.cancel();
        run.await.unwrap().unwrap();

        let output = std::fs::read_to_string(log.path()).unwrap();
        let failures: Vec<_> = output
            .lines()
            .filter(|line| line.contains("command reply failed"))
            .collect();
        let [failure] = failures.as_slice() else {
            panic!("expected one managed reply failure, got {failures:?}")
        };
        for field in [
            "DEBUG",
            "stage=\"send\"",
            "SET committed",
            "timeout after",
            "transport=Udp",
            "request_id=73",
        ] {
            assert!(failure.contains(field), "missing {field}: {failure}");
        }
        assert!(failure.contains(&peer.local_addr().unwrap().to_string()));
        assert!(!output.contains("reply-trace-community"));
        assert!(!output.contains("reply-trace-private-value"));
    }

    #[tokio::test]
    async fn cooperative_get_observes_shutdown_cancellation() {
        let started = Arc::new(Semaphore::new(0));
        let observations = Arc::new(std::sync::Mutex::new(Vec::new()));
        let handler = BlockingGetHandler {
            started: started.clone(),
            release: Arc::new(Semaphore::new(0)),
            observe_cancellation: true,
            observations: observations.clone(),
        };
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(handler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let run = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&encoded_get(1), agent.local_addr())
            .await
            .unwrap();
        started.acquire().await.unwrap().forget();

        agent.cancel();
        run.await.unwrap().unwrap();
        let observations = observations.lock().unwrap();
        assert_eq!(observations.len(), 1);
        assert!(observations[0].3);
    }

    #[tokio::test(start_paused = true)]
    async fn udp_overload_drops_before_admission_and_preserves_admitted_deadline() {
        let started = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let observations = Arc::new(std::sync::Mutex::new(Vec::new()));
        let handler = BlockingGetHandler {
            started: started.clone(),
            release: release.clone(),
            observe_cancellation: false,
            observations: observations.clone(),
        };
        let budget = Duration::from_millis(20);
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(handler))
            .without_builtin_handlers()
            .max_concurrent_requests(1)
            .request_deadline(Some(budget))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let run = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&encoded_get(1), agent.local_addr())
            .await
            .unwrap();
        started.acquire().await.unwrap().forget();
        client
            .send_to(&encoded_get(2), agent.local_addr())
            .await
            .unwrap();
        while agent.control().overload_drops() == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(agent.active_request_count(), 1);
        tokio::time::advance(budget + Duration::from_millis(1)).await;
        release.add_permits(1);
        tokio::time::timeout(Duration::from_secs(1), async {
            while observations.lock().unwrap().len() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let queued = {
            let observations = observations.lock().unwrap();
            observations[0]
        };
        assert_eq!(queued.2, queued.0.checked_add(budget));
        assert!(queued.1 >= queued.0);
        assert!(queued.3);
        agent.cancel();
        run.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn default_shutdown_drains_blocked_retrieval() {
        let started = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let handler = BlockingGetHandler {
            started: started.clone(),
            release: release.clone(),
            observe_cancellation: false,
            observations: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(handler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let mut run = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&encoded_get(1), agent.local_addr())
            .await
            .unwrap();
        started.acquire().await.unwrap().forget();
        agent.cancel();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut run)
                .await
                .is_err()
        );
        assert_eq!(agent.active_request_count(), 1);
        release.add_permits(1);
        run.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn bounded_retrieval_abort_releases_request_permit() {
        let started = Arc::new(Semaphore::new(0));
        let handler = BlockingGetHandler {
            started: started.clone(),
            release: Arc::new(Semaphore::new(0)),
            observe_cancellation: false,
            observations: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(handler))
            .without_builtin_handlers()
            .max_concurrent_requests(1)
            .shutdown_policy(AgentShutdownPolicy::AbortCancellationSafeRetrievalsAfter(
                Duration::from_millis(10),
            ))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let run = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&encoded_get(1), agent.local_addr())
            .await
            .unwrap();
        started.acquire().await.unwrap().forget();
        agent.cancel();
        tokio::time::timeout(Duration::from_secs(1), run)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(agent.active_request_count(), 0);
        assert_eq!(agent.inner.concurrency_limit.available_permits(), 1);
        agent
            .control()
            .drain_mutations(Duration::ZERO)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn bounded_retrieval_policy_drains_set_undo_after_shutdown_grace() {
        let (status, calls) = run_protected_set_shutdown(ProtectedSetMode::Undo).await;
        assert_eq!(status, ErrorStatus::CommitFailed.as_i32());
        assert_eq!(
            calls,
            vec![
                ("commit", protected_set_oid(1)),
                ("commit", protected_set_oid(2)),
                ("undo", protected_set_oid(2)),
                ("undo", protected_set_oid(1)),
            ]
        );
    }

    #[tokio::test]
    async fn bounded_retrieval_policy_drains_set_finalize_after_shutdown_grace() {
        let (status, calls) = run_protected_set_shutdown(ProtectedSetMode::Finalize).await;
        assert_eq!(status, ErrorStatus::NoError.as_i32());
        assert_eq!(
            calls,
            vec![
                ("commit", protected_set_oid(1)),
                ("commit", protected_set_oid(2)),
                ("finalize", protected_set_oid(2)),
                ("finalize", protected_set_oid(1)),
            ]
        );
    }

    #[tokio::test]
    async fn interrupted_runner_keeps_live_request_observable() {
        let started = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let handler = BlockingGetHandler {
            started: started.clone(),
            release: release.clone(),
            observe_cancellation: false,
            observations: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(handler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let run = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&encoded_get(1), agent.local_addr())
            .await
            .unwrap();
        started.acquire().await.unwrap().forget();
        run.abort();
        assert!(run.await.unwrap_err().is_cancelled());
        assert_eq!(agent.active_request_count(), 1);
        assert!(agent.has_orphaned_requests());
        assert_eq!(agent.control().status(), AgentStatus::Interrupted);

        release.add_permits(1);
        tokio::time::timeout(Duration::from_secs(1), async {
            while agent.active_request_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        wait_for_run_state(&agent, false).await;
    }

    #[tokio::test]
    async fn zero_response_timeout_emits_no_agent_response() {
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(TestHandler))
            .without_builtin_handlers()
            .response_send_timeout(Duration::ZERO)
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let run = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let request = crate::message::CommunityMessage::new(
            crate::CommunityVersion::V2c,
            Bytes::from_static(b"public"),
            Pdu::get_request(8, &[oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)]),
        )
        .unwrap()
        .encode()
        .unwrap();
        client.send_to(&request, agent.local_addr()).await.unwrap();
        let mut response = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(25), client.recv_from(&mut response))
                .await
                .is_err()
        );
        agent.cancel();
        run.await.unwrap().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn wildcard_agent_reply_uses_kernel_selected_source() {
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("0.0.0.0:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(TestHandler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let destination = SocketAddr::from(([127, 0, 0, 2], agent.local_addr().port()));
        let run_task = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;

        let request = crate::message::CommunityMessage::new(
            crate::CommunityVersion::V2c,
            Bytes::from_static(b"public"),
            Pdu::get_request(7, &[oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)]),
        )
        .unwrap()
        .encode()
        .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&request, destination).await.unwrap();

        let mut response = [0_u8; 2048];
        let (_, source) =
            tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut response))
                .await
                .expect("wildcard agent did not respond")
                .unwrap();
        let route = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        route.connect(client.local_addr().unwrap()).await.unwrap();
        assert_eq!(source.ip(), route.local_addr().unwrap().ip());
        assert_eq!(source.port(), destination.port());

        agent.cancel();
        run_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn dropping_the_run_future_interrupts_the_agent() {
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let timed_out = tokio::time::timeout(Duration::from_millis(10), runner.run()).await;
        assert!(timed_out.is_err());
        wait_for_run_state(&agent, false).await;

        assert_eq!(agent.control().status(), AgentStatus::Interrupted);
        assert!(agent.control().is_shutdown());
    }

    #[tokio::test]
    async fn aborting_the_runner_task_interrupts_the_agent() {
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let task = tokio::spawn(runner.run());
        wait_for_run_state(&agent, true).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        wait_for_run_state(&agent, false).await;

        assert_eq!(agent.control().status(), AgentStatus::Interrupted);
        assert!(agent.control().is_shutdown());
    }

    #[test]
    fn test_agent_builder_defaults() {
        let builder = AgentBuilder::new();
        assert!(builder.listeners.is_empty());
        assert!(builder.communities.is_empty());
        assert!(builder.usm_users.is_empty());
        assert!(builder.handlers.is_empty());
    }

    #[test]
    fn test_agent_builder_community() {
        let builder = AgentBuilder::new()
            .community(b"public")
            .community(b"private");
        assert_eq!(builder.communities.len(), 2);
    }

    #[test]
    fn test_agent_builder_communities() {
        let builder = AgentBuilder::new().communities(["public", "private"]);
        assert_eq!(builder.communities.len(), 2);
    }

    #[test]
    fn test_agent_builder_handler() {
        let builder =
            AgentBuilder::new().read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(TestHandler));
        assert_eq!(builder.handlers.len(), 1);
    }

    #[tokio::test]
    async fn agent_without_writer_rejects_nonempty_set() {
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community("public")
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts()
            .0;
        let reply = agent
            .processor()
            .handle_request(encoded_set(17), "127.0.0.1:1161".parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let pdu = crate::message::CommunityMessage::decode(reply, crate::DecodeConfig::DEFAULT)
            .unwrap()
            .value
            .into_pdu()
            .unwrap();
        assert_eq!(
            pdu.error_fields(),
            Some((ErrorStatus::NotWritable.as_i32(), 1))
        );
    }

    #[tokio::test]
    async fn test_test_handler_get() {
        let handler = TestHandler;
        let ctx = test_ctx();

        // Existing OID
        let result = handler
            .get(&ctx, &oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0))
            .await
            .unwrap();
        assert!(matches!(result, GetResult::Value(Value::Integer(42))));

        // Non-existing OID
        let result = handler
            .get(&ctx, &oid!(1, 3, 6, 1, 4, 1, 99999, 99, 0))
            .await
            .unwrap();
        assert!(matches!(result, GetResult::NoSuchObject));
    }

    #[tokio::test]
    async fn test_test_handler_get_next() {
        let handler = TestHandler;
        let prefix = oid!(1, 3, 6, 1, 4, 1, 99999);
        let ctx = crate::test_support::request_context(PduType::GetNextRequest);

        // Before first OID
        let next = handler
            .get_next(&ctx, &prefix, &oid!(1, 3, 6, 1, 4, 1, 99999), None)
            .await
            .unwrap();
        assert!(next.is_value());
        if let GetNextResult::Value(vb) = next {
            assert_eq!(vb.oid, oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0));
        }

        // Between OIDs
        let next = handler
            .get_next(&ctx, &prefix, &oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0), None)
            .await
            .unwrap();
        assert!(next.is_value());
        if let GetNextResult::Value(vb) = next {
            assert_eq!(vb.oid, oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0));
        }

        // After last OID
        let next = handler
            .get_next(&ctx, &prefix, &oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0), None)
            .await
            .unwrap();
        assert!(next.is_end_of_mib_view());
    }

    struct SerialProbeHandler {
        id: &'static str,
        candidates: Vec<Oid>,
        error: Option<&'static str>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
        order: Arc<std::sync::Mutex<Vec<&'static str>>>,
        release: Option<Arc<tokio::sync::Notify>>,
        dropped: Option<Arc<std::sync::atomic::AtomicBool>>,
    }

    impl MibHandler for SerialProbeHandler {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async { Ok(GetResult::NoSuchObject) })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            prefix: &'a Oid,
            oid: &'a Oid,
            before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                struct DropSignal(Option<Arc<std::sync::atomic::AtomicBool>>);

                impl Drop for DropSignal {
                    fn drop(&mut self) {
                        if let Some(dropped) = &self.0 {
                            dropped.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                }

                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.order.lock().unwrap().push(self.id);
                let _drop_signal = DropSignal(self.dropped.clone());
                if let Some(release) = &self.release {
                    release.notified().await;
                }
                if let Some(message) = self.error {
                    return Err(HandlerError::new(message));
                }
                Ok(self
                    .candidates
                    .iter()
                    .find(|candidate| {
                        *candidate > oid
                            && candidate.starts_with(prefix)
                            && before.is_none_or(|bound| *candidate < bound)
                    })
                    .cloned()
                    .map(|next| GetNextResult::Value(VarBind::new(next, Value::Integer(1))))
                    .unwrap_or(GetNextResult::EndOfMibView))
            })
        }
    }

    fn serial_probe(
        id: &'static str,
        candidates: Vec<Oid>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
        order: Arc<std::sync::Mutex<Vec<&'static str>>>,
    ) -> SerialProbeHandler {
        SerialProbeHandler {
            id,
            candidates,
            error: None,
            calls,
            order,
            release: None,
            dropped: None,
        }
    }

    struct TableReader(crate::handler::OidTable<Value>);

    impl MibHandler for TableReader {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                Ok(self
                    .0
                    .get(oid)
                    .cloned()
                    .map_or(GetResult::NoSuchObject, GetResult::Value))
            })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            prefix: &'a Oid,
            after: &'a Oid,
            before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                Ok(self
                    .0
                    .iter()
                    .find(|(oid, _)| {
                        *oid > after
                            && oid.starts_with(prefix)
                            && before.is_none_or(|bound| *oid < bound)
                    })
                    .map_or(GetNextResult::EndOfMibView, |(oid, value)| {
                        GetNextResult::Value(VarBind::new(oid.clone(), value.clone()))
                    }))
            })
        }
    }

    #[tokio::test]
    async fn get_and_walk_share_subtree_ownership() {
        let root = oid!(1, 3, 6, 1, 4, 1, 99_999);
        let parent = root.child(1);
        let child = parent.child(2);
        let empty = parent.child(3);
        let grandchild = empty.child(2);
        let other = root.child(2);
        let first = parent.child(1);
        let second = child.clone(); // The child owns its prefix itself.
        let third = grandchild.child(1);
        let fourth = parent.child(4);
        let last = other.child(1);
        let hidden = empty.child(1);
        let parent_reader = Arc::new(TableReader(
            [
                (first.clone(), Value::Integer(1)),
                (second.clone(), Value::Integer(-2)),
                (hidden.clone(), Value::Integer(-3)),
                (third.clone(), Value::Integer(-3)),
                (fourth.clone(), Value::Integer(4)),
                (last.clone(), Value::Integer(5)),
            ]
            .into_iter()
            .collect(),
        ));
        let nested_reader = Arc::new(TableReader(
            [
                (second.clone(), Value::Integer(2)),
                (third.clone(), Value::Integer(3)),
            ]
            .into_iter()
            .collect(),
        ));
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .without_builtin_handlers()
            .read_handler(parent, parent_reader.clone())
            .read_handler(child, nested_reader.clone())
            .read_handler(
                empty,
                Arc::new(TableReader(crate::handler::OidTable::new())),
            )
            .read_handler(grandchild, nested_reader)
            .read_handler(other, parent_reader)
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let processor = agent.processor();
        let get = crate::test_support::request_context(PduType::GetRequest);
        let next = crate::test_support::request_context(PduType::GetNextRequest);
        let bulk = crate::test_support::request_context(PduType::GetBulkRequest);
        let expected = [first, second, third, fourth, last]
            .into_iter()
            .zip(1..=5)
            .map(|(oid, value)| VarBind::new(oid, Value::Integer(value)))
            .collect::<Vec<_>>();
        let mut cursor = &root;
        for binding in &expected {
            let request = Pdu::get_next_request(7, std::slice::from_ref(cursor));
            let response = processor
                .dispatch_request(&next, &request)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.varbinds, std::slice::from_ref(binding));
            let request = Pdu::get_request(8, std::slice::from_ref(&binding.oid));
            let response = processor
                .dispatch_request(&get, &request)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.varbinds, std::slice::from_ref(binding));
            cursor = &binding.oid;
        }

        let request = Pdu::get_bulk(9, 0, 5, vec![VarBind::new(root, Value::Null)]).unwrap();
        let response = processor
            .dispatch_request(&bulk, &request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.varbinds, expected);

        let request = Pdu::get_request(10, std::slice::from_ref(&hidden));
        let response = processor
            .dispatch_request(&get, &request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response.varbinds,
            [VarBind::new(hidden, Value::NoSuchObject)]
        );
    }

    #[tokio::test]
    async fn walk_skips_shadowed_builtin_value_before_reading_it() {
        let engine = crate::AuthoritativeEngine::with_rollover_persistence_failure_for_test(
            b"shadowed-engine-clock".as_slice(),
        );
        engine.set_elapsed_for_test(0);
        let group = Oid::from_slice(BuiltinMib::SnmpEngine.prefix());
        let boots = group.child(2).child(0);
        let time_object = group.child(3);
        let time = time_object.child(0);
        let expected = VarBind::new(time.clone(), Value::Integer(42));
        let reader = Arc::new(TableReader(
            [(time.clone(), expected.value.clone())]
                .into_iter()
                .collect(),
        ));
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .allow_all_access()
            .authoritative_engine(engine.clone())
            .read_handler(time.clone(), reader)
            .prepare()
            .await
            .unwrap()
            .into_parts();
        engine.set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);

        let processor = agent.processor();
        let requests = [
            Pdu::get_request(1, std::slice::from_ref(&time)),
            Pdu::get_next_request(2, std::slice::from_ref(&boots)),
            Pdu::get_next_request(3, &[time_object]),
            Pdu::get_bulk(4, 0, 1, vec![VarBind::new(boots, Value::Null)]).unwrap(),
        ];
        for request in requests {
            let ctx = crate::test_support::request_context(request.pdu_type());
            let response = processor
                .dispatch_request(&ctx, &request)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.varbinds, std::slice::from_ref(&expected));
        }
    }

    #[tokio::test]
    async fn read_registration_rejects_duplicate_prefixes() {
        let prefix = Oid::from_slice(BuiltinMib::SnmpEngine.prefix());
        let reader = Arc::new(TestHandler);

        let result = CommandProcessor::builder()
            .read_handler(prefix.clone(), reader.clone())
            .build();
        assert!(
            matches!(result, Err(error) if error.to_string().contains("duplicate read handler prefix"))
        );

        let result = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .without_builtin_handler(BuiltinMib::SnmpEngine)
            .read_handler(prefix.clone(), reader.clone())
            .read_handler(prefix.clone(), reader.clone())
            .prepare_with_engine(
                || panic!("engine ID must not be generated"),
                || panic!("privacy salt must not be created"),
            )
            .await;
        assert!(
            matches!(result, Err(error) if error.to_string().contains("duplicate read handler prefix"))
        );

        let result = CommandProcessor::builder()
            .without_builtin_handler(BuiltinMib::SnmpEngine)
            .read_handler(prefix, reader)
            .build();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn read_registration_requires_a_wire_valid_subtree() {
        let reader = Arc::new(TestHandler);
        for prefix in [
            Oid::from_slice(&[3]),
            Oid::from_slice(&[1, 40]),
            Oid::from_slice(&[0; crate::oid::MAX_OID_LEN + 1]),
        ] {
            let socketless = CommandProcessor::builder()
                .read_handler(prefix.clone(), reader.clone())
                .build();
            let managed = Agent::builder()
                .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                .read_handler(prefix.clone(), reader.clone())
                .prepare()
                .await;
            for error in [socketless.err(), managed.err()] {
                let error = error.expect("a prefix with no wire OIDs must fail preparation");
                assert!(matches!(
                    *error,
                    Error::Config(message)
                        if message.starts_with(&format!("invalid read handler prefix {prefix} ("))
                ));
            }
        }

        CommandProcessor::builder()
            .read_handler(Oid::from_slice(&[]), reader.clone())
            .read_handler(Oid::from_slice(&[0]), reader.clone())
            .read_handler(Oid::from_slice(&[1]), reader.clone())
            .read_handler(Oid::from_slice(&[2]), reader.clone())
            .read_handler(Oid::from_slice(&[2, u32::MAX]), reader.clone())
            .read_handler(Oid::from_slice(&[0; crate::oid::MAX_OID_LEN]), reader)
            .build()
            .unwrap();
    }

    #[tokio::test]
    async fn get_next_prunes_subtrees_that_cannot_follow_the_cursor() {
        let root = oid!(1, 3, 6, 1, 4, 1, 99_999);
        let failure = root.child(1);
        let drop = failure.child(1);
        let last = Oid::new(drop.arcs().iter().copied().chain(std::iter::repeat_n(
            u32::MAX,
            crate::oid::MAX_OID_LEN - drop.len(),
        )));
        let sibling = root.child(2);
        let next = sibling.child(1);
        let calls = Arc::new(AtomicUsize::new(0));
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .without_builtin_handlers()
            .read_handler(
                failure.child(0),
                Arc::new(SerialProbeHandler {
                    error: Some("unexpected call"),
                    ..serial_probe("failure", Vec::new(), calls.clone(), Default::default())
                }),
            )
            .read_handler(drop, Arc::new(CountingDropHandler(calls.clone())))
            .read_handler(
                sibling,
                Arc::new(TableReader(
                    [(next.clone(), Value::Integer(1))].into_iter().collect(),
                )),
            )
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let processor = agent.processor();
        let next_ctx = crate::test_support::request_context(PduType::GetNextRequest);
        let bulk_ctx = crate::test_support::request_context(PduType::GetBulkRequest);
        for (ctx, request) in [
            (
                next_ctx,
                Pdu::get_next_request(7, std::slice::from_ref(&last)),
            ),
            (
                bulk_ctx,
                Pdu::get_bulk(8, 0, 1, vec![VarBind::new(last, Value::Null)]).unwrap(),
            ),
        ] {
            let response = processor
                .dispatch_request(&ctx, &request)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                response.varbinds,
                [VarBind::new(next.clone(), Value::Integer(1))]
            );
        }
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    struct FixedNextHandler {
        candidate: Oid,
    }

    impl MibHandler for FixedNextHandler {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async { Ok(GetResult::NoSuchObject) })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            _oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                Ok(GetNextResult::Value(VarBind::new(
                    self.candidate.clone(),
                    Value::Integer(1),
                )))
            })
        }
    }

    #[tokio::test]
    async fn get_next_rejects_non_increasing_and_unowned_candidates() {
        let ctx = crate::test_support::request_context(PduType::GetNextRequest);
        let cases = [
            (
                "non-increasing OID",
                oid!(1, 3, 6, 1, 4, 1, 500),
                oid!(1, 3, 6, 1, 4, 1, 500, 1),
                oid!(1, 3, 6, 1, 4, 1, 500, 1),
            ),
            (
                "unowned OID",
                oid!(1, 3, 6, 1, 4, 1, 500),
                oid!(1, 3, 6, 1, 4, 1, 500),
                oid!(1, 3, 6, 1, 4, 1, 600, 1),
            ),
        ];

        for (expected_error, prefix, cursor, candidate) in cases {
            let (agent, _runner, _) = Agent::builder()
                .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                .community(b"public")
                .without_builtin_handlers()
                .read_handler(prefix, Arc::new(FixedNextHandler { candidate }))
                .allow_all_access()
                .prepare()
                .await
                .unwrap()
                .into_parts();

            let error = agent
                .processor()
                .get_next_oid(&ctx, &cursor)
                .await
                .unwrap_err();
            assert!(error.message().contains(expected_error));

            let request = Pdu::standard(
                crate::pdu::StandardPduType::GetNextRequest,
                9,
                0,
                0,
                vec![VarBind::new(cursor, Value::Null)],
            );
            let response = agent
                .processor()
                .dispatch_request(&ctx, &request)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                response.error_fields(),
                Some((ErrorStatus::GenErr.as_i32(), 1))
            );
            assert_eq!(response.varbinds, request.varbinds);
        }
    }

    #[tokio::test]
    async fn get_next_starts_independent_probes_and_selects_errors_in_handler_order() {
        use std::sync::atomic::Ordering;

        let prefix = oid!(1, 3, 6, 1, 4, 1, 200);
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let later_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Notify::new());
        let first = SerialProbeHandler {
            release: Some(release.clone()),
            error: Some("first failure"),
            ..serial_probe(
                "first",
                vec![prefix.child(1)],
                first_calls.clone(),
                order.clone(),
            )
        };
        let later = SerialProbeHandler {
            error: Some("later failure"),
            ..serial_probe("later", Vec::new(), later_calls.clone(), order.clone())
        };
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .without_builtin_handlers()
            .read_handler(prefix.child(1), Arc::new(first))
            .read_handler(prefix.child(2), Arc::new(later))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let task =
            tokio::spawn(async move { agent.processor().get_next_oid(&test_ctx(), &prefix).await });

        tokio::time::timeout(Duration::from_secs(1), async {
            while first_calls.load(Ordering::SeqCst) == 0 || later_calls.load(Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(first_calls.load(Ordering::SeqCst), 1);
        assert_eq!(later_calls.load(Ordering::SeqCst), 1);
        assert!(!task.is_finished());

        release.notify_waiters();
        let error = task.await.unwrap().unwrap_err();
        assert_eq!(error.message(), "first failure");
        assert_eq!(order.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn get_next_returns_deterministic_error_without_waiting_for_later_probe() {
        use std::sync::atomic::Ordering;

        let prefix = oid!(1, 3, 6, 1, 4, 1, 250);
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let later_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first_release = Arc::new(tokio::sync::Notify::new());
        let later_release = Arc::new(tokio::sync::Notify::new());
        let later_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let first = SerialProbeHandler {
            release: Some(first_release.clone()),
            error: Some("first failure"),
            ..serial_probe("first", Vec::new(), first_calls.clone(), order.clone())
        };
        let later = SerialProbeHandler {
            release: Some(later_release),
            dropped: Some(later_dropped.clone()),
            ..serial_probe("later", Vec::new(), later_calls.clone(), order.clone())
        };
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .without_builtin_handlers()
            .read_handler(prefix.child(1), Arc::new(first))
            .read_handler(prefix.child(2), Arc::new(later))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let task =
            tokio::spawn(async move { agent.processor().get_next_oid(&test_ctx(), &prefix).await });

        tokio::time::timeout(Duration::from_secs(1), async {
            while first_calls.load(Ordering::SeqCst) == 0 || later_calls.load(Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        first_release.notify_waiters();

        let error = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.message(), "first failure");
        assert!(later_dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn cancelled_get_bulk_drops_all_in_flight_probes() {
        use std::sync::atomic::Ordering;

        let prefix = oid!(1, 3, 6, 1, 4, 1, 300);
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let later_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let later_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release = Arc::new(tokio::sync::Notify::new());
        let first = SerialProbeHandler {
            release: Some(release.clone()),
            dropped: Some(first_dropped.clone()),
            ..serial_probe("first", Vec::new(), first_calls.clone(), order.clone())
        };
        let later = SerialProbeHandler {
            release: Some(release),
            dropped: Some(later_dropped.clone()),
            ..serial_probe("later", Vec::new(), later_calls.clone(), order.clone())
        };
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .without_builtin_handlers()
            .read_handler(prefix.child(1), Arc::new(first))
            .read_handler(prefix.child(2), Arc::new(later))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let ctx = crate::test_support::request_context(PduType::GetBulkRequest);
        let pdu = Pdu::get_bulk(9, 0, 2, vec![VarBind::new(prefix, Value::Null)]).unwrap();

        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                agent.processor().dispatch_request(&ctx, &pdu)
            )
            .await
            .is_err()
        );
        assert_eq!(first_calls.load(Ordering::SeqCst), 1);
        assert_eq!(later_calls.load(Ordering::SeqCst), 1);
        assert!(first_dropped.load(Ordering::SeqCst));
        assert!(later_dropped.load(Ordering::SeqCst));
        assert_eq!(order.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn get_next_probe_concurrency_is_bounded() {
        use std::sync::atomic::Ordering;

        let prefix = oid!(1, 3, 6, 1, 4, 1, 350);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let release = Arc::new(tokio::sync::Notify::new());
        let mut builder = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .without_builtin_handlers();
        for index in 0..=MAX_CONCURRENT_GETNEXT_PROBES {
            builder = builder.read_handler(
                prefix.child(index as u32),
                Arc::new(SerialProbeHandler {
                    release: Some(release.clone()),
                    ..serial_probe("probe", Vec::new(), calls.clone(), order.clone())
                }),
            );
        }
        let (agent, _runner, _) = builder
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let task =
            tokio::spawn(async move { agent.processor().get_next_oid(&test_ctx(), &prefix).await });

        tokio::time::timeout(Duration::from_secs(1), async {
            while calls.load(Ordering::SeqCst) < MAX_CONCURRENT_GETNEXT_PROBES {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), MAX_CONCURRENT_GETNEXT_PROBES);

        release.notify_waiters();
        tokio::time::timeout(Duration::from_secs(1), async {
            while calls.load(Ordering::SeqCst) <= MAX_CONCURRENT_GETNEXT_PROBES {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            MAX_CONCURRENT_GETNEXT_PROBES + 1
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn get_next_refills_probe_window_without_batch_barriers() {
        use std::sync::atomic::Ordering;

        let prefix = oid!(1, 3, 6, 1, 4, 1, 375);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let first_release = Arc::new(tokio::sync::Notify::new());
        let last_release = Arc::new(tokio::sync::Notify::new());
        let mut builder = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .without_builtin_handlers()
            .read_handler(
                prefix.child(0),
                Arc::new(SerialProbeHandler {
                    release: Some(first_release),
                    ..serial_probe("first", Vec::new(), calls.clone(), order.clone())
                }),
            );
        for index in 1..MAX_CONCURRENT_GETNEXT_PROBES {
            builder = builder.read_handler(
                prefix.child(index as u32),
                Arc::new(serial_probe(
                    "fast",
                    Vec::new(),
                    calls.clone(),
                    order.clone(),
                )),
            );
        }
        builder = builder.read_handler(
            prefix.child(MAX_CONCURRENT_GETNEXT_PROBES as u32),
            Arc::new(SerialProbeHandler {
                release: Some(last_release),
                ..serial_probe("last", Vec::new(), calls.clone(), order.clone())
            }),
        );
        let (agent, _runner, _) = builder
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let task =
            tokio::spawn(async move { agent.processor().get_next_oid(&test_ctx(), &prefix).await });

        tokio::time::timeout(Duration::from_secs(1), async {
            while calls.load(Ordering::SeqCst) <= MAX_CONCURRENT_GETNEXT_PROBES {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            MAX_CONCURRENT_GETNEXT_PROBES + 1
        );
        assert!(!task.is_finished());

        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    // Serves .99999.1.0 and fails everything past it, simulating a backing
    // store that is reachable for the first object and down for the rest.
    struct FailingBackendHandler;

    impl MibHandler for FailingBackendHandler {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0) {
                    return Ok(GetResult::Value(Value::Integer(1)));
                }
                Err(HandlerError::new("backing store unavailable"))
            })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                let first = oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0);
                if oid < &first {
                    return Ok(GetNextResult::Value(VarBind::new(first, Value::Integer(1))));
                }
                Err(HandlerError::new("backing store unavailable"))
            })
        }
    }

    async fn failing_backend_agent() -> PreparedAgent {
        AgentBuilder::new()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(
                oid!(1, 3, 6, 1, 4, 1, 99999),
                Arc::new(FailingBackendHandler),
            )
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_get_handler_error_maps_to_generr() {
        let (agent, _runner, _) = failing_backend_agent().await.into_parts();
        let ctx = test_ctx();

        // First varbind succeeds, second hits the failing backend: RFC 3416
        // Section 4.2.1 requires genErr with error-index of the failing varbind
        // and the request varbinds echoed.
        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetRequest,
            1,
            0,
            0,
            vec![
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0), Value::Null),
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0), Value::Null),
            ],
        );

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response.error_fields(),
            Some((ErrorStatus::GenErr.as_i32(), 2))
        );
        assert_eq!(response.varbinds.len(), 2);
        assert_eq!(response.varbinds[0].oid, pdu.varbinds[0].oid);
    }

    #[tokio::test]
    async fn test_get_v1_handler_error_maps_to_generr() {
        let (agent, _runner, _) = failing_backend_agent().await.into_parts();
        let ctx = crate::test_support::community_request_context(
            crate::CommunityVersion::V1,
            PduType::GetRequest,
        );

        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetRequest,
            2,
            0,
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0),
                Value::Null,
            )],
        );

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response.error_fields(),
            Some((ErrorStatus::GenErr.as_i32(), 1))
        );
    }

    #[tokio::test]
    async fn test_getnext_handler_error_maps_to_generr() {
        let (agent, _runner, _) = failing_backend_agent().await.into_parts();
        let ctx = crate::test_support::request_context(PduType::GetNextRequest);

        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetNextRequest,
            3,
            0,
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
                Value::Null,
            )],
        );

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response.error_fields(),
            Some((ErrorStatus::GenErr.as_i32(), 1))
        );
    }

    #[tokio::test]
    async fn test_getbulk_handler_error_maps_to_generr() {
        let (agent, _runner, _) = failing_backend_agent().await.into_parts();
        let ctx = crate::test_support::request_context(PduType::GetBulkRequest);

        // Non-repeater resolves to .1.0; the repeater's first GETNEXT fails.
        // error-index refers to the varbind position in the received request
        // (RFC 3416 Section 4.2.3), here 2, regardless of repetition count.
        let pdu = Pdu::get_bulk(
            4,
            1,
            5,
            vec![
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999), Value::Null),
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0), Value::Null),
            ],
        )
        .unwrap();

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response.error_fields(),
            Some((ErrorStatus::GenErr.as_i32(), 2))
        );
    }

    struct OversizedOctetStringHandler {
        first: Oid,
        second: Oid,
        value: Value,
    }

    impl MibHandler for OversizedOctetStringHandler {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                let value = if oid == &self.first {
                    Value::Integer(1)
                } else {
                    self.value.clone()
                };
                Ok(GetResult::Value(value))
            })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                let next = if oid < &self.first {
                    GetNextResult::Value(VarBind::new(self.first.clone(), Value::Integer(1)))
                } else if oid < &self.second {
                    GetNextResult::Value(VarBind::new(self.second.clone(), self.value.clone()))
                } else {
                    GetNextResult::EndOfMibView
                };
                Ok(next)
            })
        }
    }

    #[tokio::test]
    async fn oversized_handler_octet_strings_produce_indexed_generr_for_retrieval_pdus() {
        use crate::message::{CommunityMessage, Message};

        let engine_id = b"oversized-handler-engine";
        let source = "127.0.0.1:9999".parse().unwrap();
        let prefix = oid!(1, 3, 6, 1, 4, 1, 99999);
        let first = prefix.child(1);
        let second = prefix.child(2);
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community("public")
            .engine_id(engine_id.to_vec())
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("user")))
            .read_handler(
                prefix.clone(),
                Arc::new(OversizedOctetStringHandler {
                    first: first.clone(),
                    second: second.clone(),
                    value: Value::OctetString(vec![0; 65_536].into()),
                }),
            )
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let bulk = || vec![VarBind::null(prefix.clone()), VarBind::null(first.clone())];
        let requests = [
            Pdu::get_request(1, &[first.clone(), second]),
            Pdu::get_next_request(2, &[prefix.clone(), first.clone()]),
            Pdu::get_bulk(3, 2, 0, bulk()).unwrap(),
            Pdu::get_bulk(4, 1, 2, bulk()).unwrap(),
        ];
        for version in [Version::V2c, Version::V3] {
            for request in &requests {
                let wire = if version == Version::V2c {
                    CommunityMessage::v2c("public", request.clone())
                        .unwrap()
                        .encode()
                        .unwrap()
                } else {
                    crate::v3::encode::encode_v3_message(
                        request,
                        1,
                        engine_id,
                        1,
                        0,
                        &crate::UsmConfig::new("user"),
                        None,
                        None,
                        None,
                        None,
                        true,
                        crate::UDP_RECEIVE_LIMITS.advertised(),
                    )
                    .unwrap()
                    .into()
                };
                let response = agent
                    .processor()
                    .handle_request(wire, source)
                    .await
                    .unwrap()
                    .unwrap();
                let message = Message::decode(response, crate::DecodeConfig::STRICT)
                    .unwrap()
                    .value;
                let pdu = message.pdu().unwrap();
                assert_eq!(pdu.request_id(), request.request_id());
                assert_eq!(pdu.error_fields(), Some((ErrorStatus::GenErr.as_i32(), 2)));
                assert_eq!(pdu.varbinds, request.varbinds);
            }
        }
    }

    struct DropBackendHandler;

    impl MibHandler for DropBackendHandler {
        fn get<'a>(
            &'a self,
            ctx: &'a RequestContext,
            oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                FailingBackendHandler
                    .get(ctx, oid)
                    .await
                    .map_err(|err| HandlerError::drop_request(err.message().to_owned()))
            })
        }

        fn get_next<'a>(
            &'a self,
            ctx: &'a RequestContext,
            prefix: &'a Oid,
            oid: &'a Oid,
            before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                FailingBackendHandler
                    .get_next(ctx, prefix, oid, before)
                    .await
                    .map_err(|err| HandlerError::drop_request(err.message().to_owned()))
            })
        }
    }

    #[tokio::test]
    async fn handler_drop_discards_the_entire_request() {
        use crate::message::{CommunityMessage, MsgFlags, MsgGlobalData, ScopedPdu, V3Message};
        use crate::v3::UsmSecurityParams;
        let root = oid!(1, 3, 6, 1, 4, 1, 99999);
        let first = root.child(1).child(0);
        let oids = [first.clone(), first.child(1)];
        let binding = |oid: Oid| vec![VarBind::new(oid, Value::Null)];
        let requests = [
            (Pdu::get_request(1, &oids), 2),
            (Pdu::get_next_request(2, &oids), 1),
            (Pdu::get_bulk(3, 1, 2, binding(first.clone())).unwrap(), 1),
            (Pdu::get_bulk(4, 0, 2, binding(first)).unwrap(), 1),
            // The first repetition succeeds; the second must discard its result.
            (Pdu::get_bulk(5, 0, 2, binding(root.clone())).unwrap(), 1),
        ];
        for drop in [false, true] {
            let handler: Arc<dyn MibHandler> = if drop {
                Arc::new(DropBackendHandler)
            } else {
                Arc::new(FailingBackendHandler)
            };
            let (agent, _runner, _) = AgentBuilder::new()
                .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                .community(b"public")
                .authoritative_engine(AuthoritativeEngine::for_test(
                    b"handler-drop-engine".to_vec(),
                    1,
                ))
                .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("user")))
                .without_builtin_handlers()
                .allow_all_access()
                .read_handler(root.clone(), handler)
                .prepare()
                .await
                .unwrap()
                .into_parts();
            for version in [Version::V1, Version::V2c, Version::V3] {
                for (pdu, index) in &requests {
                    if version == Version::V1 && pdu.pdu_type() == PduType::GetBulkRequest {
                        continue;
                    }
                    let message = match version {
                        Version::V1 => CommunityMessage::v1("public", pdu.clone())
                            .unwrap()
                            .encode()
                            .unwrap(),
                        Version::V2c => CommunityMessage::v2c("public", pdu.clone())
                            .unwrap()
                            .encode()
                            .unwrap(),
                        Version::V3 => {
                            let global = MsgGlobalData::new(
                                pdu.request_id,
                                crate::UDP_RECEIVE_LIMITS.advertised(),
                                MsgFlags::new(SecurityLevel::NoAuthNoPriv, true),
                            )
                            .unwrap();
                            let usm = UsmSecurityParams::new(
                                Bytes::copy_from_slice(agent.engine_id()),
                                1,
                                0,
                                Bytes::from_static(b"user"),
                            )
                            .unwrap();
                            let scoped = ScopedPdu::new(
                                Bytes::copy_from_slice(agent.engine_id()),
                                Bytes::new(),
                                pdu.clone(),
                            );
                            V3Message::new(global, usm.encode().unwrap(), scoped)
                                .unwrap()
                                .encode()
                                .unwrap()
                        }
                    };
                    let response = agent
                        .processor()
                        .handle_request(message, "127.0.0.1:9999".parse().unwrap())
                        .await
                        .unwrap();
                    if drop {
                        assert!(
                            response.is_none(),
                            "{version:?}: request {}",
                            pdu.request_id
                        );
                    } else {
                        let response = match version {
                            Version::V1 | Version::V2c => CommunityMessage::decode(
                                response.unwrap(),
                                crate::DecodeConfig::default(),
                            )
                            .unwrap()
                            .value
                            .pdu()
                            .standard()
                            .unwrap()
                            .clone(),
                            Version::V3 => {
                                V3Message::decode(response.unwrap(), crate::DecodeConfig::default())
                                    .unwrap()
                                    .value
                                    .pdu()
                                    .unwrap()
                                    .clone()
                            }
                        };
                        assert_eq!(
                            response.error_fields(),
                            Some((ErrorStatus::GenErr.as_i32(), *index))
                        );
                        assert_eq!(response.varbinds, pdu.varbinds);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn handler_drop_udp_silence_cleanup_and_recovery() {
        use crate::message::CommunityMessage;
        use std::time::Duration;
        let root = oid!(1, 3, 6, 1, 4, 1, 99999);
        let first = root.child(1).child(0);
        let calls = Arc::new(AtomicUsize::new(0));
        let (agent, runner, _) = AgentBuilder::new()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .allow_all_access()
            .max_concurrent_requests(1)
            .without_builtin_handlers()
            .read_handler(root.clone(), Arc::new(CountingDropHandler(calls.clone())))
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let task = tokio::spawn(runner.run());
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 4096];
        for version in [Version::V1, Version::V2c] {
            let requests = [
                (Pdu::get_request(1, &[first.clone(), first.child(1)]), 2),
                (Pdu::get_next_request(2, std::slice::from_ref(&first)), 1),
                (
                    Pdu::get_bulk(3, 0, 2, vec![VarBind::new(root.clone(), Value::Null)]).unwrap(),
                    2,
                ),
            ];
            for (request, expected_calls) in requests {
                if version == Version::V1 && request.pdu_type() == PduType::GetBulkRequest {
                    continue;
                }
                calls.store(0, Ordering::Relaxed);
                let msg = match version {
                    Version::V1 => CommunityMessage::v1("public", request),
                    _ => CommunityMessage::v2c("public", request),
                }
                .unwrap()
                .encode()
                .unwrap();
                socket.send_to(&msg, agent.local_addr()).await.unwrap();
                // Observe dispatch and task completion before checking for silence.
                tokio::time::timeout(Duration::from_secs(1), async {
                    while calls.load(Ordering::Relaxed) < expected_calls
                        || agent.active_request_count() != 0
                    {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("suppressed request must finish");
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut buf))
                        .await
                        .is_err()
                );
                assert_eq!(agent.active_request_count(), 0);
                assert_eq!(agent.snmp_silent_drops(), 0);
            }
        }
        let good = CommunityMessage::v2c("public", Pdu::get_request(9, &[first]))
            .unwrap()
            .encode()
            .unwrap();
        socket.send_to(&good, agent.local_addr()).await.unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(1), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let decoded = CommunityMessage::decode(
            Bytes::copy_from_slice(&buf[..len]),
            crate::DecodeConfig::default(),
        )
        .unwrap()
        .value;
        assert_eq!(decoded.pdu().standard().unwrap().request_id, 9);
        assert_eq!(
            decoded.pdu().standard().unwrap().varbinds[0].value,
            Value::Integer(1)
        );
        agent.cancellation_token().cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(agent.active_request_count(), 0);
    }

    struct CountingDropHandler(Arc<AtomicUsize>);

    impl MibHandler for CountingDropHandler {
        fn get<'a>(
            &'a self,
            ctx: &'a RequestContext,
            oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            DropBackendHandler.get(ctx, oid)
        }
        fn get_next<'a>(
            &'a self,
            ctx: &'a RequestContext,
            prefix: &'a Oid,
            oid: &'a Oid,
            before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            DropBackendHandler.get_next(ctx, prefix, oid, before)
        }
    }

    #[tokio::test]
    async fn handler_drop_respects_get_access_checks_and_propagates_during_walk_skip() {
        use crate::message::CommunityMessage;
        let root = oid!(1, 3, 6, 1, 4, 1, 99999);
        let first = root.child(1).child(0);
        let calls = Arc::new(AtomicUsize::new(0));
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .without_builtin_handlers()
            .read_handler(root.clone(), Arc::new(CountingDropHandler(calls.clone())))
            .vacm(|v| {
                v.group("public", SecurityModel::V2c, "readers")
                    .access(
                        "readers",
                        SecurityModel::V2c,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.read_view("restricted"),
                    )
                    .view("restricted", |v| v.include(root.child(2)))
            })
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let requests = [
            Pdu::get_request(1, &[first]),
            Pdu::get_next_request(2, std::slice::from_ref(&root)),
            Pdu::get_bulk(3, 1, 2, vec![VarBind::new(root.clone(), Value::Null)]).unwrap(),
            Pdu::get_bulk(4, 0, 2, vec![VarBind::new(root, Value::Null)]).unwrap(),
        ];
        for (i, pdu) in requests.into_iter().enumerate() {
            calls.store(0, Ordering::Relaxed);
            let msg = CommunityMessage::v2c("public", pdu)
                .unwrap()
                .encode()
                .unwrap();
            let response = agent
                .processor()
                .handle_request(msg, "127.0.0.1:9999".parse().unwrap())
                .await
                .unwrap();
            if i == 0 {
                let decoded =
                    CommunityMessage::decode(response.unwrap(), crate::DecodeConfig::default())
                        .unwrap()
                        .value;
                assert_eq!(
                    decoded.pdu().standard().unwrap().varbinds[0].value,
                    Value::NoSuchObject
                );
                assert_eq!(calls.load(Ordering::Relaxed), 0);
            } else {
                assert!(response.is_none());
                assert_eq!(
                    calls.load(Ordering::Relaxed),
                    2,
                    "denied candidate then marker"
                );
            }
        }
    }

    #[tokio::test]
    async fn handler_drop_from_unrelated_registration_suppresses_walk() {
        let root = oid!(1, 3, 6, 1, 4, 1, 99999);
        let cursor = root.child(1).child(0);
        for drop_first in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            // Prefix length controls registration processing order.
            let drop_prefix = if drop_first {
                oid!(1, 3, 6, 1, 4, 1, 100000, 1)
            } else {
                oid!(1, 3, 6, 1, 4, 100000)
            };
            let (agent, _runner, _) = Agent::builder()
                .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                .community(b"public")
                .without_builtin_handlers()
                .allow_all_access()
                .read_handler(root.clone(), Arc::new(FiveOidHandler))
                .read_handler(drop_prefix, Arc::new(CountingDropHandler(calls.clone())))
                .prepare()
                .await
                .unwrap()
                .into_parts();
            for version in [Version::V1, Version::V2c, Version::V3] {
                calls.store(0, Ordering::Relaxed);
                let ctx =
                    crate::test_support::request_context_for_version(version, PduType::GetRequest);
                // GET only uses the matching handler and succeeds.
                assert!(
                    agent
                        .processor()
                        .dispatch_request(&ctx, &Pdu::get_request(1, std::slice::from_ref(&cursor)))
                        .await
                        .unwrap()
                        .is_some()
                );
                assert_eq!(
                    calls.load(Ordering::Relaxed),
                    0,
                    "GET must use only its matching handler"
                );
                let ctx = crate::test_support::request_context_for_version(
                    version,
                    PduType::GetNextRequest,
                );
                assert!(
                    agent
                        .processor()
                        .dispatch_request(
                            &ctx,
                            &Pdu::get_next_request(2, std::slice::from_ref(&cursor))
                        )
                        .await
                        .unwrap()
                        .is_none()
                );
                assert_eq!(calls.load(Ordering::Relaxed), 1);
                if version != Version::V1 {
                    calls.store(0, Ordering::Relaxed);
                    let ctx = crate::test_support::request_context_for_version(
                        version,
                        PduType::GetBulkRequest,
                    );
                    let request =
                        Pdu::get_bulk(3, 0, 2, vec![VarBind::new(cursor.clone(), Value::Null)])
                            .unwrap();
                    assert!(
                        agent
                            .processor()
                            .dispatch_request(&ctx, &request)
                            .await
                            .unwrap()
                            .is_none()
                    );
                    assert_eq!(calls.load(Ordering::Relaxed), 1);
                }
            }
        }
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[tokio::test]
    async fn handler_drop_v3_udp_all_security_levels() {
        use std::time::Duration;
        let root = oid!(1, 3, 6, 1, 4, 1, 99999);
        let first = root.child(1).child(0);
        let calls = Arc::new(AtomicUsize::new(0));
        let (agent, runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .without_builtin_handlers()
            .allow_all_access()
            .max_concurrent_requests(1)
            .authoritative_engine(AuthoritativeEngine::for_test(
                b"handler-drop-engine".to_vec(),
                1,
            ))
            .usm_user(crate::UsmUserEntry::localized(
                "user",
                crate::UsmConfig::new("user")
                    .auth_priv(
                        crate::AuthProtocol::Sha256,
                        b"authentication-password",
                        crate::PrivProtocol::Aes128,
                        b"privacy-password",
                    )
                    .unwrap()
                    .provision_localized_keys(b"handler-drop-engine".as_slice())
                    .unwrap(),
            ))
            .read_handler(root.clone(), Arc::new(CountingDropHandler(calls.clone())))
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let task = tokio::spawn(runner.run());
        for level in [
            SecurityLevel::NoAuthNoPriv,
            SecurityLevel::AuthNoPriv,
            SecurityLevel::AuthPriv,
        ] {
            let config = crate::UsmConfig::new("user");
            let auth: crate::Auth = match level {
                SecurityLevel::NoAuthNoPriv => config.into(),
                SecurityLevel::AuthNoPriv => config
                    .auth(crate::AuthProtocol::Sha256, "authentication-password")
                    .unwrap()
                    .into(),
                SecurityLevel::AuthPriv => config
                    .auth_priv(
                        crate::AuthProtocol::Sha256,
                        "authentication-password",
                        crate::PrivProtocol::Aes128,
                        "privacy-password",
                    )
                    .unwrap()
                    .into(),
            };
            let client = crate::Client::builder(agent.local_addr().to_string(), auth)
                .request_timeout(Duration::from_millis(250))
                .retry(crate::Retry::none())
                .connect()
                .await
                .unwrap();
            calls.store(0, Ordering::Relaxed);
            // Establish discovery, time synchronization, and a working good path first.
            assert_eq!(
                client.get(&first).await.unwrap().varbinds[0].value,
                Value::Integer(1)
            );
            let results = [
                client
                    .get_many(&[first.clone(), first.child(1)])
                    .await
                    .map(|_| ()),
                client.get_next(&first).await.map(|_| ()),
                client
                    .get_bulk(std::slice::from_ref(&first), 1, 2)
                    .await
                    .map(|_| ()),
                client
                    .get_bulk(std::slice::from_ref(&first), 0, 2)
                    .await
                    .map(|_| ()),
                client
                    .get_bulk(std::slice::from_ref(&root), 0, 2)
                    .await
                    .map(|_| ()),
            ];
            for result in results {
                let error = result.unwrap_err();
                assert_eq!(
                    error.kind(),
                    crate::ErrorKind::Timeout,
                    "{level:?}: {error:?}"
                );
            }
            assert_eq!(
                calls.load(Ordering::Relaxed),
                8,
                "{level:?}: all drop cases dispatched"
            );
            assert_eq!(
                client.get(&first).await.unwrap().varbinds[0].value,
                Value::Integer(1)
            );
            assert_eq!(calls.load(Ordering::Relaxed), 9);
        }
        agent.cancellation_token().cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(agent.active_request_count(), 0);
        assert_eq!(agent.snmp_silent_drops(), 0);
    }

    // FiveOidHandler has OIDs at .99999.{1,2,3,4,5}.0 with integer values 1-5.
    struct FiveOidHandler;

    impl MibHandler for FiveOidHandler {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                for i in 1u16..=5 {
                    if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, i.into(), 0) {
                        return Ok(GetResult::Value(Value::Integer(i.into())));
                    }
                }
                Ok(GetResult::NoSuchObject)
            })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                for i in 1u32..=5 {
                    let candidate = oid!(1, 3, 6, 1, 4, 1, 99999, i, 0);
                    if oid < &candidate {
                        return Ok(GetNextResult::Value(VarBind::new(
                            candidate,
                            Value::Integer(i as i32),
                        )));
                    }
                }
                Ok(GetNextResult::EndOfMibView)
            })
        }
    }

    /// Build an agent bound to a random port for testing, with a VACM view
    /// that only permits reading OIDs under .99999.2 and .99999.4 (odd OIDs
    /// 1, 3, 5 are denied). This exercises the VACM walk-past logic.
    async fn test_agent_with_restricted_vacm() -> PreparedAgent {
        Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(FiveOidHandler))
            .vacm(|v| {
                v.group("public", SecurityModel::V2c, "readers")
                    .access(
                        "readers",
                        SecurityModel::V2c,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.read_view("restricted"),
                    )
                    .view("restricted", |v| {
                        v.include(oid!(1, 3, 6, 1, 4, 1, 99999, 2))
                            .include(oid!(1, 3, 6, 1, 4, 1, 99999, 4))
                    })
            })
            .prepare()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_getbulk_vacm_filters_inaccessible_oids() {
        let (agent, _runner, _) = test_agent_with_restricted_vacm().await.into_parts();

        let ctx = crate::test_support::with_vacm_views(
            crate::test_support::request_context(PduType::GetBulkRequest),
            Bytes::from_static(b"restricted"),
            Bytes::new(),
        );

        // GETBULK starting before the handler prefix, requesting up to 10 repeats.
        // The handler has OIDs {1,2,3,4,5}.0 but only {2,4} are in the view.
        // The walk must skip denied OIDs and continue, returning both 2 and 4.
        let pdu = Pdu::get_bulk(
            1,
            0,
            10,
            vec![VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999), Value::Null)],
        )
        .unwrap();

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();

        // Collect the OIDs returned (excluding EndOfMibView sentinels)
        let returned_oids: Vec<&Oid> = response
            .varbinds
            .iter()
            .filter(|vb| !matches!(vb.value, Value::EndOfMibView))
            .map(|vb| &vb.oid)
            .collect();

        // Both accessible OIDs must appear - the walk must not stop at the first one
        assert!(
            returned_oids.contains(&&oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0)),
            "expected .99999.2.0 in response, got: {returned_oids:?}"
        );
        assert!(
            returned_oids.contains(&&oid!(1, 3, 6, 1, 4, 1, 99999, 4, 0)),
            "expected .99999.4.0 in response (walk must continue past denied OIDs), got: {returned_oids:?}"
        );

        // Denied OIDs must not appear
        for &oid in &[
            &oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
            &oid!(1, 3, 6, 1, 4, 1, 99999, 3, 0),
            &oid!(1, 3, 6, 1, 4, 1, 99999, 5, 0),
        ] {
            assert!(
                !returned_oids.contains(&oid),
                "GETBULK returned OID outside read view: {oid:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_getbulk_non_repeaters_vacm_filtered() {
        let (agent, _runner, _) = test_agent_with_restricted_vacm().await.into_parts();

        let ctx = crate::test_support::with_vacm_views(
            crate::test_support::request_context(PduType::GetBulkRequest),
            Bytes::from_static(b"restricted"),
            Bytes::new(),
        );

        // GETBULK with non_repeaters=2, max_repetitions=0.
        // First varbind starts before the subtree: walks past denied .99999.1.0
        // and returns the first accessible .99999.2.0.
        // Second varbind starts at .99999.4.0 (the last accessible OID): walks
        // to .99999.5.0 (denied) and then hits end-of-MIB, returning EndOfMibView.
        let pdu = Pdu::get_bulk(
            2,
            2,
            0,
            vec![
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999), Value::Null),
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 4, 0), Value::Null),
            ],
        )
        .unwrap();

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();

        // First non-repeater skips denied .99999.1.0 and returns accessible .99999.2.0
        assert_eq!(
            response.varbinds[0].oid,
            oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0)
        );
        assert!(matches!(response.varbinds[0].value, Value::Integer(2)));

        // Second non-repeater walks to .99999.5.0 (denied), then end-of-MIB
        assert_eq!(response.varbinds[1].value, Value::EndOfMibView);
    }

    /// Handler exposing an effectively unbounded range of OIDs under
    /// .99999.1.<n>, counting every `get_next` call. Used to exercise the
    /// GETNEXT candidate skip cap.
    struct CountingRangeHandler {
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl MibHandler for CountingRangeHandler {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move { Ok(GetResult::NoSuchObject) })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            _oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                // Nth call returns .99999.1.N; N strictly increases each call, so
                // the returned OID is always greater than the previous one (the
                // current search cursor), keeping the walk monotonically advancing.
                let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                let next = Oid::from_slice(&[1, 3, 6, 1, 4, 1, 99999, 1]).child(n as u32);
                Ok(GetNextResult::Value(VarBind::new(next, Value::Integer(1))))
            })
        }
    }

    // Regression: cap exhaustion is a processing failure, not end-of-MIB.
    #[tokio::test]
    async fn test_getnext_vacm_denied_range_is_capped() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(
                oid!(1, 3, 6, 1, 4, 1, 99999),
                Arc::new(CountingRangeHandler {
                    calls: calls.clone(),
                }),
            )
            // View includes an unrelated subtree only, so every OID the handler
            // returns under .99999 is denied.
            .vacm(|v| {
                v.group("public", SecurityModel::V2c, "readers")
                    .access(
                        "readers",
                        SecurityModel::V2c,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.read_view("restricted"),
                    )
                    .view("restricted", |v| v.include(oid!(1, 3, 6, 1, 4, 1, 88888)))
            })
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let ctx = crate::test_support::with_vacm_views(
            crate::test_support::request_context(PduType::GetNextRequest),
            Bytes::from_static(b"restricted"),
            Bytes::new(),
        );

        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetNextRequest,
            1,
            0,
            0,
            vec![VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999), Value::Null)],
        );

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            response.error_fields(),
            Some((ErrorStatus::GenErr.as_i32(), 1))
        );

        let total = calls.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(total, MAX_GETNEXT_SKIP_ITERATIONS);
    }

    struct Counter64RangeHandler {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        unbounded: bool,
    }

    impl MibHandler for Counter64RangeHandler {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async { Ok(GetResult::NoSuchObject) })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            _oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                if !self.unbounded && n > 1 {
                    return Ok(GetNextResult::EndOfMibView);
                }
                let next = Oid::from_slice(&[1, 3, 6, 1, 4, 1, 99999, 1]).child(n as u32);
                Ok(GetNextResult::Value(VarBind::new(
                    next,
                    Value::Counter64(n as u64),
                )))
            })
        }
    }

    async fn counter64_range_agent(
        unbounded: bool,
    ) -> (PreparedAgent, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let agent = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(
                oid!(1, 3, 6, 1, 4, 1, 99999),
                Arc::new(Counter64RangeHandler {
                    calls: calls.clone(),
                    unbounded,
                }),
            )
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap();
        (agent, calls)
    }

    #[tokio::test]
    async fn test_v1_counter64_skip_cap_is_gen_err() {
        let (prepared, calls) = counter64_range_agent(true).await;
        let (agent, _runner, _) = prepared.into_parts();
        let ctx = crate::test_support::community_request_context(
            crate::CommunityVersion::V1,
            PduType::GetNextRequest,
        );
        let pdu = Pdu::get_next_request(1, &[oid!(1, 3, 6, 1, 4, 1, 99999)]);

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response.error_fields(),
            Some((ErrorStatus::GenErr.as_i32(), 1))
        );
        assert_eq!(calls.load(Ordering::SeqCst), MAX_GETNEXT_SKIP_ITERATIONS);
    }

    #[tokio::test]
    async fn test_v1_counter64_skip_reaching_actual_eom_is_not_cap_failure() {
        let (prepared, calls) = counter64_range_agent(false).await;
        let (agent, _runner, _) = prepared.into_parts();
        let ctx = crate::test_support::community_request_context(
            crate::CommunityVersion::V1,
            PduType::GetNextRequest,
        );
        let pdu = Pdu::get_next_request(1, &[oid!(1, 3, 6, 1, 4, 1, 99999)]);

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response.error_fields(),
            Some((ErrorStatus::NoSuchName.as_i32(), 1))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    // TestHandler with three OIDs: .99999.1.0, .99999.2.0, .99999.3.0
    struct ThreeOidHandler;

    impl MibHandler for ThreeOidHandler {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0) {
                    return Ok(GetResult::Value(Value::Integer(1)));
                }
                if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0) {
                    return Ok(GetResult::Value(Value::Integer(2)));
                }
                if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 3, 0) {
                    return Ok(GetResult::Value(Value::Integer(3)));
                }
                Ok(GetResult::NoSuchObject)
            })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                let oid1 = oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0);
                let oid2 = oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0);
                let oid3 = oid!(1, 3, 6, 1, 4, 1, 99999, 3, 0);

                if oid < &oid1 {
                    return Ok(GetNextResult::Value(VarBind::new(oid1, Value::Integer(1))));
                }
                if oid < &oid2 {
                    return Ok(GetNextResult::Value(VarBind::new(oid2, Value::Integer(2))));
                }
                if oid < &oid3 {
                    return Ok(GetNextResult::Value(VarBind::new(oid3, Value::Integer(3))));
                }
                Ok(GetNextResult::EndOfMibView)
            })
        }
    }

    /// Build an agent with `ThreeOidHandler` and a VACM view that includes
    /// .99999.1 and .99999.3 but excludes .99999.2.
    async fn test_agent_with_gap_vacm() -> PreparedAgent {
        Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(ThreeOidHandler))
            .vacm(|v| {
                v.group("public", SecurityModel::V2c, "readers")
                    .access(
                        "readers",
                        SecurityModel::V2c,
                        SecurityLevel::NoAuthNoPriv,
                        |a| a.read_view("gap"),
                    )
                    .view("gap", |v| {
                        v.include(oid!(1, 3, 6, 1, 4, 1, 99999, 1))
                            .include(oid!(1, 3, 6, 1, 4, 1, 99999, 3))
                    })
            })
            .prepare()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_getnext_vacm_skips_inaccessible_continues_walk() {
        // GETNEXT must continue past denied OIDs to find the next accessible one.
        // .99999.2.0 is excluded from the view; .99999.3.0 is included.
        // GETNEXT from .99999.1.0 should skip .99999.2.0 and return .99999.3.0.
        let (agent, _runner, _) = test_agent_with_gap_vacm().await.into_parts();

        let ctx = crate::test_support::with_vacm_views(
            crate::test_support::request_context(PduType::GetNextRequest),
            Bytes::from_static(b"gap"),
            Bytes::new(),
        );

        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetNextRequest,
            1,
            0,
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
                Value::Null,
            )],
        );

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.varbinds.len(), 1);
        assert_eq!(
            response.varbinds[0].oid,
            oid!(1, 3, 6, 1, 4, 1, 99999, 3, 0),
            "GETNEXT should skip denied .99999.2.0 and return accessible .99999.3.0"
        );
        assert!(matches!(response.varbinds[0].value, Value::Integer(3)));
    }

    #[tokio::test]
    async fn test_getnext_vacm_all_remaining_denied_returns_end_of_mib() {
        // When all remaining OIDs are denied, GETNEXT should return EndOfMibView.
        // Start at .99999.4.0 (the last accessible OID). The only OID after it
        // is .99999.5.0 which is denied, so the walk reaches end-of-MIB.
        let (agent, _runner, _) = test_agent_with_restricted_vacm().await.into_parts();

        let ctx = crate::test_support::with_vacm_views(
            crate::test_support::request_context(PduType::GetNextRequest),
            Bytes::from_static(b"restricted"),
            Bytes::new(),
        );

        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetNextRequest,
            1,
            0,
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 4, 0),
                Value::Null,
            )],
        );

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.varbinds.len(), 1);
        assert_eq!(
            response.varbinds[0].value,
            Value::EndOfMibView,
            "GETNEXT should return EndOfMibView when all remaining OIDs are denied"
        );
    }

    #[tokio::test]
    async fn test_getbulk_without_vacm_returns_all_oids() {
        // Sanity check: without VACM, both OIDs should be returned
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(TestHandler))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let ctx = crate::test_support::request_context(PduType::GetBulkRequest);

        let pdu = Pdu::get_bulk(
            1,
            0,
            10,
            vec![VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999), Value::Null)],
        )
        .unwrap();

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();

        // Both OIDs should appear
        assert!(
            response
                .varbinds
                .iter()
                .any(|vb| vb.oid == oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0))
        );
        assert!(
            response
                .varbinds
                .iter()
                .any(|vb| vb.oid == oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0))
        );
    }

    #[tokio::test]
    async fn test_v1_getbulk_rejected() {
        // SNMPv1 does not support GETBULK. Should return GenErr.
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(TestHandler))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let ctx = crate::test_support::community_request_context(
            crate::CommunityVersion::V1,
            PduType::GetBulkRequest,
        );

        let pdu = Pdu::get_bulk(
            1,
            0,
            10,
            vec![VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999), Value::Null)],
        )
        .unwrap();

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response.error_fields().map(|(status, _)| status),
            Some(ErrorStatus::GenErr.as_i32()),
            "v1 GETBULK should be rejected"
        );
    }

    /// Handler returning Counter64 at .99999.1.0, Integer at .99999.2.0
    struct Counter64Handler;

    impl MibHandler for Counter64Handler {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0) {
                    return Ok(GetResult::Value(Value::Counter64(1_000_000_000_000)));
                }
                if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0) {
                    return Ok(GetResult::Value(Value::Integer(42)));
                }
                Ok(GetResult::NoSuchObject)
            })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                let oid1 = oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0);
                let oid2 = oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0);

                if oid < &oid1 {
                    return Ok(GetNextResult::Value(VarBind::new(
                        oid1,
                        Value::Counter64(1_000_000_000_000),
                    )));
                }
                if oid < &oid2 {
                    return Ok(GetNextResult::Value(VarBind::new(oid2, Value::Integer(42))));
                }
                Ok(GetNextResult::EndOfMibView)
            })
        }
    }

    async fn test_agent_with_counter64() -> PreparedAgent {
        Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(Counter64Handler))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_v1_get_filters_counter64() {
        // RFC 2576 Section 4.1.2.3: Counter64 not valid in v1 GET responses.
        // Should return noSuchName for the Counter64 varbind.
        let (agent, _runner, _) = test_agent_with_counter64().await.into_parts();

        let ctx = crate::test_support::community_request_context(
            crate::CommunityVersion::V1,
            PduType::GetRequest,
        );

        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetRequest,
            1,
            0,
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
                Value::Null,
            )],
        );

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            response.error_fields().map(|(status, _)| status),
            Some(ErrorStatus::NoSuchName.as_i32()),
            "v1 GET of Counter64 should return noSuchName"
        );
    }

    #[tokio::test]
    async fn test_v2c_get_allows_counter64() {
        // v2c should return Counter64 normally
        let (agent, _runner, _) = test_agent_with_counter64().await.into_parts();

        let ctx = test_ctx(); // v2c by default

        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetRequest,
            1,
            0,
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
                Value::Null,
            )],
        );

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.error_fields(), Some((0, 0)));
        assert!(matches!(response.varbinds[0].value, Value::Counter64(_)));
    }

    #[tokio::test]
    async fn test_getbulk_respects_v3_msg_max_size() {
        // When msg_max_size is set (V3 request), GETBULK should limit the
        // response to fit within min(agent_max, client_msg_max_size).
        // The agent has a large max_message_size, but the client advertises
        // a small msgMaxSize that can only fit a few varbinds.
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .max_response_size(65507) // agent allows large responses
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(FiveOidHandler))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        // First, get the full response with the largest UDP msgMaxSize.
        let ctx_unlimited = crate::test_support::usm_request_context_with(
            Bytes::from_static(b"user"),
            SecurityLevel::NoAuthNoPriv,
            Bytes::new(),
            "127.0.0.1:12345".parse().unwrap(),
            1,
            PduType::GetBulkRequest,
            65_507,
        );

        let pdu = Pdu::get_bulk(
            1,
            0,
            10,
            vec![VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999), Value::Null)],
        )
        .unwrap();

        let full_response = agent
            .processor()
            .dispatch_request(&ctx_unlimited, &pdu)
            .await
            .unwrap()
            .unwrap();
        let full_count = full_response
            .varbinds
            .iter()
            .filter(|vb| !matches!(vb.value, Value::EndOfMibView))
            .count();
        assert!(
            full_count >= 3,
            "expected at least 3 data varbinds without limit, got {full_count}"
        );

        // Now set a small msg_max_size that limits the response.
        // RESPONSE_OVERHEAD is 100, and each varbind for OIDs like
        // .1.3.6.1.4.1.99999.N.0 with Integer value is ~22 bytes.
        // Set msg_max_size to fit overhead + ~2 varbinds but not all 5.
        let ctx_limited = crate::test_support::usm_request_context_with(
            Bytes::from_static(b"user"),
            SecurityLevel::NoAuthNoPriv,
            Bytes::new(),
            "127.0.0.1:12345".parse().unwrap(),
            1,
            PduType::GetBulkRequest,
            150,
        );

        let limited_response = agent
            .processor()
            .dispatch_request(&ctx_limited, &pdu)
            .await
            .unwrap()
            .unwrap();
        let limited_count = limited_response
            .varbinds
            .iter()
            .filter(|vb| !matches!(vb.value, Value::EndOfMibView))
            .count();

        assert!(
            limited_count < full_count,
            "V3 msg_max_size should limit response: got {limited_count} varbinds (unlimited: {full_count})"
        );
        assert!(
            limited_count > 0,
            "should still return at least one varbind"
        );
    }

    #[tokio::test]
    async fn test_response_overhead_scales_with_v3_security_level() {
        // A 17-octet engine ID is carried twice (authoritative + context).
        let engine_id = vec![0x11u8; 17];
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .engine_id(engine_id.clone())
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        // v1/v2c: base overhead plus the echoed community string, unaffected by
        // the security level field.
        let v2c = test_ctx();
        assert_eq!(
            agent.processor().response_overhead(&v2c),
            RESPONSE_OVERHEAD + v2c.security_name().len()
        );

        let username = Bytes::from_static(b"user");
        let variable = 2 * engine_id.len() + username.len(); // context name empty

        let noauth = crate::test_support::usm_request_context(
            SecurityLevel::NoAuthNoPriv,
            PduType::GetRequest,
        );
        assert_eq!(
            agent.processor().response_overhead(&noauth),
            RESPONSE_OVERHEAD + variable
        );

        let authnopriv = crate::test_support::usm_request_context(
            SecurityLevel::AuthNoPriv,
            PduType::GetRequest,
        );
        assert_eq!(
            agent.processor().response_overhead(&authnopriv),
            RESPONSE_OVERHEAD + variable + V3_AUTH_OVERHEAD
        );

        let authpriv =
            crate::test_support::usm_request_context(SecurityLevel::AuthPriv, PduType::GetRequest);
        assert_eq!(
            agent.processor().response_overhead(&authpriv),
            RESPONSE_OVERHEAD + variable + V3_AUTH_OVERHEAD + V3_PRIV_OVERHEAD
        );

        // Overhead is monotonic in the wrapper cost.
        assert!(
            agent.processor().response_overhead(&v2c)
                < agent.processor().response_overhead(&noauth)
        );
        assert!(
            agent.processor().response_overhead(&noauth)
                < agent.processor().response_overhead(&authnopriv)
        );
        assert!(
            agent.processor().response_overhead(&authnopriv)
                < agent.processor().response_overhead(&authpriv)
        );
    }

    #[tokio::test]
    async fn test_response_overhead_counts_community_length() {
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        // A long, operator-configured community is echoed in the v1/v2c
        // response wrapper and must be reflected in GETBULK's early budget.
        let short = test_ctx();
        let long = crate::test_support::community_request_context_with(
            crate::CommunityVersion::V2c,
            crate::Community::from(vec![b'x'; 200]),
            "127.0.0.1:12345".parse().unwrap(),
            1,
            PduType::GetRequest,
        );

        assert_eq!(
            agent.processor().response_overhead(&long)
                - agent.processor().response_overhead(&short),
            long.security_name().len() - short.security_name().len()
        );
    }

    #[tokio::test]
    async fn test_getbulk_authpriv_budgets_for_wrapper() {
        // For the same effective response limit, an authPriv v3 request must
        // reserve more space for the USM/scopedPDU wrapper than a v2c request,
        // so it fits strictly fewer varbinds. Under the old fixed overhead both
        // budgeted identically and the authPriv Response could exceed the limit.
        let limit = 200;
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .max_response_size(limit)
            .engine_id(vec![0x11u8; 17])
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(FiveOidHandler))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let pdu = Pdu::get_bulk(
            1,
            0,
            10,
            vec![VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999), Value::Null)],
        )
        .unwrap();

        // A limit large enough to expose the difference: v2c fits more varbinds
        // than authPriv because authPriv's overhead is larger.
        let v2c = crate::test_support::request_context(PduType::GetBulkRequest);
        let v2c_count = agent
            .processor()
            .dispatch_request(&v2c, &pdu)
            .await
            .unwrap()
            .unwrap()
            .varbinds
            .iter()
            .filter(|vb| !matches!(vb.value, Value::EndOfMibView))
            .count();

        let authpriv = crate::test_support::usm_request_context_with(
            Bytes::from_static(b"user"),
            SecurityLevel::AuthPriv,
            Bytes::new(),
            "127.0.0.1:12345".parse().unwrap(),
            1,
            PduType::GetBulkRequest,
            limit,
        );
        let authpriv_count = agent
            .processor()
            .dispatch_request(&authpriv, &pdu)
            .await
            .unwrap()
            .unwrap()
            .varbinds
            .iter()
            .filter(|vb| !matches!(vb.value, Value::EndOfMibView))
            .count();

        assert!(
            authpriv_count < v2c_count,
            "authPriv should budget fewer varbinds than v2c for the same \
             msgMaxSize: authpriv={authpriv_count}, v2c={v2c_count}"
        );
    }

    // Handler with two large non-repeater values under .99999.1.0 and
    // .99999.2.0, and a small repeater value under .99999.9.0.
    struct MixedSizeHandler;

    impl MibHandler for MixedSizeHandler {
        fn get<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)
                    || oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0)
                {
                    return Ok(GetResult::Value(Value::OctetString(Bytes::from(vec![
                        0xAB;
                        200
                    ]))));
                }
                if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 9, 0) {
                    return Ok(GetResult::Value(Value::Integer(7)));
                }
                Ok(GetResult::NoSuchObject)
            })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                let big1 = oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0);
                let big2 = oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0);
                let small = oid!(1, 3, 6, 1, 4, 1, 99999, 9, 0);
                if oid < &big1 {
                    return Ok(GetNextResult::Value(VarBind::new(
                        big1,
                        Value::OctetString(Bytes::from(vec![0xAB; 200])),
                    )));
                }
                if oid < &big2 {
                    return Ok(GetNextResult::Value(VarBind::new(
                        big2,
                        Value::OctetString(Bytes::from(vec![0xAB; 200])),
                    )));
                }
                if oid < &small {
                    return Ok(GetNextResult::Value(VarBind::new(small, Value::Integer(7))));
                }
                Ok(GetNextResult::EndOfMibView)
            })
        }
    }

    #[tokio::test]
    async fn test_getbulk_dropped_non_repeater_omits_repeaters() {
        // RFC 3416 Section 4.2.3: truncation removes variable bindings from the
        // END of the positional set. Repeaters are positionally after all
        // non-repeaters, so if a non-repeater does not fit, no repeater binding
        // may appear in the response. Regression test for the fall-through bug
        // where a dropped non-repeater let repeater varbinds bleed into its slot.
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .max_response_size(65507)
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(MixedSizeHandler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        // Size the limit so the first (big) non-repeater fits, the second (big)
        // does not, but a small repeater varbind WOULD fit if it were reached.
        let big_vb = VarBind::new(
            oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
            Value::OctetString(Bytes::from(vec![0xAB; 200])),
        );
        let small_vb = VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 9, 0), Value::Integer(7));
        let max = RESPONSE_OVERHEAD + big_vb.encoded_size() + small_vb.encoded_size();

        let ctx = crate::test_support::usm_request_context_with(
            Bytes::from_static(b"user"),
            SecurityLevel::NoAuthNoPriv,
            Bytes::new(),
            "127.0.0.1:12345".parse().unwrap(),
            1,
            PduType::GetBulkRequest,
            max,
        );

        let pdu = Pdu::get_bulk(
            1,
            2,
            2,
            vec![
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 1), Value::Null),
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 2), Value::Null),
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 9), Value::Null),
            ],
        )
        .unwrap();

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();

        // Only the first non-repeater fit; the response is exactly that prefix.
        assert_eq!(
            response.varbinds.len(),
            1,
            "expected exactly the non-repeater prefix, got {:?}",
            response
                .varbinds
                .iter()
                .map(|vb| &vb.oid)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            response.varbinds[0].oid,
            oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)
        );
        // The repeater varbind must not have bled into the dropped slot.
        assert!(
            !response
                .varbinds
                .iter()
                .any(|vb| vb.oid == oid!(1, 3, 6, 1, 4, 1, 99999, 9, 0)),
            "repeater varbind leaked into response after a dropped non-repeater"
        );
    }

    #[tokio::test]
    async fn test_getbulk_first_non_repeater_survives_conservative_budget() {
        // The dispatch-layer budget is only an optimization. Its first
        // candidate must survive for exact message-envelope finalization.
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .max_response_size(65507)
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(MixedSizeHandler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        // Below RESPONSE_OVERHEAD, so even the first varbind cannot fit.
        let ctx = crate::test_support::usm_request_context_with(
            Bytes::from_static(b"user"),
            SecurityLevel::NoAuthNoPriv,
            Bytes::new(),
            "127.0.0.1:12345".parse().unwrap(),
            1,
            PduType::GetBulkRequest,
            RESPONSE_OVERHEAD - 1,
        );

        let pdu = Pdu::get_bulk(
            1,
            2,
            2,
            vec![
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 1), Value::Null),
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 2), Value::Null),
                VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 9), Value::Null),
            ],
        )
        .unwrap();

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(response.error_fields(), Some((0, 0)));
        assert_eq!(response.varbinds.len(), 1);
    }

    #[tokio::test]
    async fn test_getbulk_first_repeater_survives_conservative_budget() {
        // The first repeater candidate likewise reaches exact envelope
        // finalization rather than letting the estimate select tooBig.
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .max_response_size(65507)
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(MixedSizeHandler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        // The first repeater get_next from .99999.1 returns big1 (200-byte
        // OctetString). Size the limit above RESPONSE_OVERHEAD (so this is not
        // the trivial below-overhead case) but below what big1 needs, so big1
        // is the first varbind and does not fit.
        let big_vb = VarBind::new(
            oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
            Value::OctetString(Bytes::from(vec![0xAB; 200])),
        );
        let max = RESPONSE_OVERHEAD + big_vb.encoded_size() - 1;

        let ctx = crate::test_support::usm_request_context_with(
            Bytes::from_static(b"user"),
            SecurityLevel::NoAuthNoPriv,
            Bytes::new(),
            "127.0.0.1:12345".parse().unwrap(),
            1,
            PduType::GetBulkRequest,
            max,
        );

        let pdu = Pdu::get_bulk(
            1,
            0,
            5,
            vec![VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 1), Value::Null)],
        )
        .unwrap();

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(response.error_fields(), Some((0, 0)));
        assert_eq!(response.varbinds.len(), 1);
    }

    #[tokio::test]
    async fn test_getbulk_msg_max_size_none_uses_agent_max() {
        // Without msg_max_size (v1/v2c), the agent's own max_message_size is used.
        // With a large agent max, all 5 OIDs should be returned.
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .max_response_size(65507)
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(FiveOidHandler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let ctx = crate::test_support::request_context(PduType::GetBulkRequest);

        let pdu = Pdu::get_bulk(
            1,
            0,
            10,
            vec![VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999), Value::Null)],
        )
        .unwrap();

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        let data_count = response
            .varbinds
            .iter()
            .filter(|vb| !matches!(vb.value, Value::EndOfMibView))
            .count();
        assert_eq!(
            data_count, 5,
            "all 5 OIDs should be returned without msg_max_size limit"
        );
    }

    #[tokio::test]
    async fn test_v1_getnext_skips_counter64() {
        // RFC 2576 Section 4.1.2.3: Counter64 skipped in v1 GETNEXT.
        // Walking from .99999 should skip the Counter64 at .99999.1.0
        // and return the Integer at .99999.2.0.
        let (agent, _runner, _) = test_agent_with_counter64().await.into_parts();

        let ctx = crate::test_support::community_request_context(
            crate::CommunityVersion::V1,
            PduType::GetNextRequest,
        );

        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetNextRequest,
            1,
            0,
            0,
            vec![VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999), Value::Null)],
        );

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.error_fields(), Some((0, 0)), "should succeed");
        assert_eq!(
            response.varbinds[0].oid,
            oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0),
            "should skip Counter64 and return next non-Counter64 OID"
        );
        assert!(matches!(response.varbinds[0].value, Value::Integer(42)));
    }

    #[test]
    fn test_engine_time_no_overflow() {
        // Normal operation: elapsed < MAX_ENGINE_TIME, boots stays at base
        let (boots, time) = crate::v3::compute_engine_boots_time(1, 1000);
        assert_eq!(boots, 1);
        assert_eq!(time, 1000);
    }

    #[test]
    fn test_engine_time_zero_elapsed() {
        let (boots, time) = crate::v3::compute_engine_boots_time(1, 0);
        assert_eq!(boots, 1);
        assert_eq!(time, 0);
    }

    #[test]
    fn test_engine_time_just_below_max() {
        let max = crate::v3::MAX_ENGINE_TIME;
        let (boots, time) = crate::v3::compute_engine_boots_time(1, u64::from(max) - 1);
        assert_eq!(boots, 1);
        assert_eq!(time, max - 1);
    }

    #[test]
    fn test_engine_time_at_max_is_representable() {
        let max = crate::v3::MAX_ENGINE_TIME;
        let (boots, time) = crate::v3::compute_engine_boots_time(1, u64::from(max));
        assert_eq!(boots, 1);
        assert_eq!(time, max);
    }

    #[test]
    fn test_engine_time_wraps_after_max() {
        let max = crate::v3::MAX_ENGINE_TIME;
        let (boots, time) = crate::v3::compute_engine_boots_time(1, u64::from(max) + 1);
        assert_eq!(boots, 2);
        assert_eq!(time, 0);
    }

    #[test]
    fn test_engine_time_past_max() {
        // 500 seconds into the second complete 31-bit cycle.
        let cycle = u64::from(crate::v3::MAX_ENGINE_TIME) + 1;
        let (boots, time) = crate::v3::compute_engine_boots_time(1, cycle + 500);
        assert_eq!(boots, 2);
        assert_eq!(time, 500);
    }

    #[test]
    fn test_engine_time_multiple_wraps() {
        // Three full cycles
        let cycle = u64::from(crate::v3::MAX_ENGINE_TIME) + 1;
        let elapsed = cycle * 3 + 42;
        let (boots, time) = crate::v3::compute_engine_boots_time(1, elapsed);
        assert_eq!(boots, 4, "base 1 + 3 wraps = 4");
        assert_eq!(time, 42);
    }

    #[test]
    fn test_engine_time_boots_capped_at_max() {
        // If enough wraps happen that boots would exceed MAX_ENGINE_TIME, cap it
        let max = crate::v3::MAX_ENGINE_TIME;
        let cycle = u64::from(max) + 1;
        let elapsed = cycle * u64::from(max); // way more wraps than max allows
        let (boots, _time) = crate::v3::compute_engine_boots_time(1, elapsed);
        assert_eq!(boots, max, "boots should be capped at MAX_ENGINE_TIME");
    }

    #[test]
    fn test_engine_time_base_boots_preserved() {
        // A non-1 base boots (e.g. from persistence) is respected
        let cycle = u64::from(crate::v3::MAX_ENGINE_TIME) + 1;
        let (boots, time) = crate::v3::compute_engine_boots_time(5, cycle + 100);
        assert_eq!(boots, 6, "base 5 + 1 wrap = 6");
        assert_eq!(time, 100);
    }

    #[test]
    fn test_engine_time_high_base_boots_capped() {
        // Base boots near MAX_ENGINE_TIME with a wrap should cap
        let max = crate::v3::MAX_ENGINE_TIME;
        let cycle = u64::from(max) + 1;
        let (boots, _time) = crate::v3::compute_engine_boots_time(max - 1, cycle * 2);
        assert_eq!(boots, max, "should cap at MAX_ENGINE_TIME, not overflow");
    }

    #[tokio::test]
    async fn test_authoritative_engine_builder() {
        let engine = AuthoritativeEngine::install(b"test-agent-engine".to_vec(), |_| {
            Ok::<(), std::convert::Infallible>(())
        })
        .unwrap();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .authoritative_engine(engine)
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        assert_eq!(agent.engine_boots_time().unwrap().0, 1);
        assert_eq!(agent.engine_id(), b"test-agent-engine");
    }

    #[tokio::test]
    async fn authoritative_persistence_health_coalesces_failures_and_recovers() {
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let engine = AuthoritativeEngine::install(b"health-agent-engine".to_vec(), move |_| {
            match callback_calls.fetch_add(1, Ordering::Relaxed) {
                0 | 3.. => Ok(()),
                _ => Err(std::io::Error::other("persistence unavailable")),
            }
        })
        .unwrap();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .authoritative_engine(engine.clone())
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let mut health = agent.subscribe_health();
        engine.set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);

        assert_eq!(agent.health(), LocalEngineHealth::Healthy);
        assert_eq!(
            agent.engine_boots_time().unwrap_err().kind(),
            crate::ErrorKind::AuthoritativeEnginePersistence
        );
        assert_eq!(
            agent.engine_boots_time().unwrap_err().kind(),
            crate::ErrorKind::AuthoritativeEnginePersistence
        );
        assert!(health.has_changed().unwrap());
        assert!(matches!(
            agent.health(),
            LocalEngineHealth::AuthoritativePersistenceDegraded {
                consecutive_failures: 2,
                operation: crate::AuthoritativeEnginePersistenceOperation::EngineTimeRollover,
                previous_engine_boots: Some(1),
                attempted_engine_boots: 2,
            }
        ));
        health.borrow_and_update();
        assert!(!health.has_changed().unwrap());

        assert_eq!(agent.engine_boots_time().unwrap(), (2, 0));
        health.changed().await.unwrap();
        assert_eq!(*health.borrow_and_update(), LocalEngineHealth::Healthy);
        assert_eq!(agent.health(), LocalEngineHealth::Healthy);
    }

    #[tokio::test]
    async fn persistence_outage_fails_v3_closed_while_community_requests_continue() {
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let engine = AuthoritativeEngine::install(b"mixed-agent-engine".to_vec(), move |_| {
            if callback_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::other("persistence unavailable"))
            }
        })
        .unwrap();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("user")))
            .authoritative_engine(engine.clone())
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(TestHandler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        engine.set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);

        let discovery =
            crate::message::V3Message::discovery_request(9, crate::UDP_RECEIVE_LIMITS.advertised())
                .unwrap()
                .encode()
                .unwrap();
        let source = "127.0.0.1:9999".parse().unwrap();
        assert_eq!(
            agent
                .processor()
                .handle_request(discovery.clone(), source)
                .await
                .unwrap_err()
                .kind(),
            crate::ErrorKind::AuthoritativeEnginePersistence
        );

        for version in [Version::V1, Version::V2c] {
            let community_version = match version {
                Version::V1 => crate::CommunityVersion::V1,
                Version::V2c => crate::CommunityVersion::V2c,
                Version::V3 => unreachable!(),
            };
            let request = crate::message::CommunityMessage::new(
                community_version,
                Bytes::from_static(b"public"),
                Pdu::get_request(7, &[oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)]),
            )
            .unwrap()
            .encode()
            .unwrap();
            assert!(
                agent
                    .processor()
                    .handle_request(request, source)
                    .await
                    .unwrap()
                    .is_some(),
                "{version:?} service stopped during V3 persistence outage"
            );
        }

        assert_eq!(
            agent
                .processor()
                .handle_request(discovery, source)
                .await
                .unwrap_err()
                .kind(),
            crate::ErrorKind::AuthoritativeEnginePersistence
        );
        assert!(matches!(
            agent.health(),
            LocalEngineHealth::AuthoritativePersistenceDegraded {
                consecutive_failures: 2,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn inbound_identities_require_explicit_authorization_before_bind() {
        let result = Agent::builder()
            .listener(crate::ListenerSource::udp("not a socket address"))
            .community(b"public")
            .prepare()
            .await;
        let error = result.err().expect("missing Agent policy must fail");
        assert!(matches!(
            *error,
            Error::Config(ref message) if message.contains("requires vacm() or allow_all_access()")
        ));

        let result = Agent::builder()
            .listener(crate::ListenerSource::udp("not a socket address"))
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("user")))
            .prepare()
            .await;
        let error = result.err().expect("missing Agent policy must fail");
        assert!(matches!(
            *error,
            Error::Config(ref message) if message.contains("requires vacm() or allow_all_access()")
        ));
    }

    #[tokio::test]
    async fn conflicting_agent_authorization_selections_are_rejected() {
        for result in [
            Agent::builder()
                .listener(crate::ListenerSource::udp("not a socket address"))
                .allow_all_access()
                .vacm(|vacm| vacm)
                .prepare()
                .await,
            Agent::builder()
                .listener(crate::ListenerSource::udp("not a socket address"))
                .vacm(|vacm| vacm)
                .allow_all_access()
                .prepare()
                .await,
        ] {
            let error = result.err().expect("conflicting policies must fail");
            assert!(matches!(
                *error,
                Error::Config(ref message) if message.contains("mutually exclusive")
            ));
        }
    }

    #[tokio::test]
    async fn duplicate_vacm_access_rows_are_rejected_before_bind() {
        let result = Agent::builder()
            .listener(crate::ListenerSource::udp("not a socket address"))
            .community(b"public")
            .vacm(|vacm| {
                vacm.access(
                    "group",
                    SecurityModel::V2c,
                    SecurityLevel::NoAuthNoPriv,
                    |entry| entry.read_view("first"),
                )
                .access(
                    "group",
                    SecurityModel::V2c,
                    SecurityLevel::NoAuthNoPriv,
                    |entry| entry.context_match_prefix().read_view("duplicate"),
                )
            })
            .prepare()
            .await;
        let error = result.err().expect("duplicate access row must fail");
        assert!(matches!(
            *error,
            Error::Config(ref message) if message.contains("duplicate VACM access entry")
        ));
    }

    #[tokio::test]
    async fn empty_vacm_is_an_explicit_deny_all_policy() {
        let _prepared = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .vacm(|vacm| vacm)
            .prepare()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_v3_agent_requires_authoritative_engine_before_bind() {
        let result = Agent::builder()
            .listener(crate::ListenerSource::udp("not a socket address"))
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("user")))
            .allow_all_access()
            .prepare()
            .await;

        let err = result.err().expect("expected build to fail");
        assert!(matches!(
            *err,
            Error::Config(ref message)
                if message.contains("authoritative engine state is required")
        ));
    }

    #[tokio::test]
    async fn trap_engine_discovery_context_is_rejected_before_agent_setup() {
        let context = crate::UsmSecurityContext::with_trap_engine_discovery([], 1).unwrap();
        let engine = AuthoritativeEngine::with_rollover_persistence_failure_for_test(
            b"test-agent-engine".to_vec(),
        );
        let error = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .security_context(context)
            .authoritative_engine(engine)
            .allow_all_access()
            .prepare_with_engine(
                || panic!("engine ID generator must not run"),
                || panic!("salt generator must not run"),
            )
            .await
            .err()
            .expect("command agents must reject Trap engine discovery");
        assert!(matches!(
            *error,
            Error::Config(ref message) if message.as_ref() == "managed command applications require a managed USM context"
        ));
    }

    #[tokio::test]
    async fn test_invalid_bind_precedes_authoritative_engine_persistence() {
        let engine = AuthoritativeEngine::with_rollover_persistence_failure_for_test(
            b"test-agent-engine".to_vec(),
        );
        let result = Agent::builder()
            .listener(crate::ListenerSource::udp("not a socket address"))
            .community(b"public")
            .authoritative_engine(engine)
            .allow_all_access()
            .prepare()
            .await;

        let err = result.err().expect("expected build to fail");
        assert!(matches!(
            *err,
            Error::Config(ref message) if message.contains("invalid bind address")
        ));
    }

    #[tokio::test]
    async fn test_authoritative_engine_persistence_failure_releases_socket() {
        let reservation = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bind_addr = reservation.local_addr().unwrap();
        drop(reservation);
        let engine = AuthoritativeEngine::with_rollover_persistence_failure_for_test(
            b"test-agent-engine".to_vec(),
        );

        let error = Agent::builder()
            .listener(crate::ListenerSource::udp(bind_addr.to_string()))
            .community(b"public")
            .authoritative_engine(engine)
            .allow_all_access()
            .prepare()
            .await
            .err()
            .expect("authoritative persistence must fail");

        assert_eq!(
            error.kind(),
            crate::ErrorKind::AuthoritativeEnginePersistence
        );
        let persistence = error
            .authoritative_engine_persistence()
            .expect("Agent must preserve the persistence failure");
        assert_eq!(
            persistence.operation(),
            crate::AuthoritativeEnginePersistenceOperation::EngineTimeRollover
        );
        assert_eq!(persistence.previous_engine_boots(), Some(1));
        assert_eq!(persistence.attempted_engine_boots(), 2);
        assert_eq!(
            persistence
                .downcast_source_ref::<std::io::Error>()
                .expect("concrete callback error")
                .kind(),
            std::io::ErrorKind::Other
        );
        assert!(error.to_string().contains("storage unavailable"));
        let _rebound = UdpSocket::bind(bind_addr).await.unwrap();
    }

    #[tokio::test]
    async fn test_agent_community_matching_preserves_deny_empty_policy() {
        let (empty, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .prepare()
            .await
            .unwrap()
            .into_parts();
        assert!(!empty.processor().validate_community(b"public"));
        assert!(!empty.processor().validate_community(b""));
        assert!(empty.inner.state.local_engine.salt_counter().is_none());

        let (configured, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .communities([b"public".as_slice(), b"monitor"])
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        assert!(configured.processor().validate_community(b"public"));
        assert!(configured.processor().validate_community(b"monitor"));
        assert!(configured.inner.state.local_engine.salt_counter().is_none());
        for community in [b"private".as_slice(), b"pub", b"publicx", b""] {
            assert!(!configured.processor().validate_community(community));
        }
    }

    #[tokio::test]
    async fn test_invalid_usm_user_is_rejected_before_bind() {
        let result = Agent::builder()
            .listener(crate::ListenerSource::udp("not a socket address"))
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("")))
            .allow_all_access()
            .prepare()
            .await;

        let err = result.err().expect("expected build to fail");
        assert!(matches!(
            *err,
            Error::Config(ref message) if message.contains("USM username")
        ));
    }

    #[tokio::test]
    async fn test_subminimum_response_cap_is_not_an_advertised_capacity() {
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .max_response_size(0)
            .without_builtin_handlers()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        assert_eq!(agent.inner.state.max_message_size, 0);
        assert_eq!(
            agent.inner.state.local_engine.receive_capacity().unwrap(),
            1472
        );
    }

    #[tokio::test]
    async fn max_response_size_above_snmp_range_is_rejected() {
        let max_snmp_message_size = i32::MAX as usize;
        let result = Agent::builder()
            .listener(crate::ListenerSource::udp("not a socket address"))
            .max_response_size(max_snmp_message_size + 1)
            .prepare()
            .await;

        let err = result.err().expect("expected build to fail");
        match *err {
            Error::Config(message) => assert!(message.contains("max_response_size")),
            other => panic!("expected max_response_size configuration error, got {other}"),
        }
    }

    #[tokio::test]
    async fn test_zero_max_concurrent_requests_rejected() {
        // A zero-permit concurrency limit would never grant a permit and wedge
        // the agent on the first packet, so the builder must reject it.
        let result = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .max_concurrent_requests(0)
            .allow_all_access()
            .prepare()
            .await;

        let err = result.err().expect("expected build to fail");
        assert!(matches!(*err, Error::Config(_)));
    }

    #[tokio::test]
    async fn invalid_response_send_timeout_precedes_bind() {
        let error = Agent::builder()
            .listener(crate::ListenerSource::udp("not a socket address"))
            .response_send_timeout(Duration::MAX)
            .prepare()
            .await
            .err()
            .expect("invalid timeout must fail");
        assert!(matches!(
            *error,
            Error::Config(ref message) if message.contains("response send timeout")
        ));
    }

    fn unavailable_engine_id() -> Result<Bytes> {
        Err(Error::RandomSource {
            source: getrandom::Error::UNEXPECTED,
        }
        .boxed())
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    fn unavailable_salt_counter() -> Result<SaltCounter> {
        Err(Error::RandomSource {
            source: getrandom::Error::UNEXPECTED,
        }
        .boxed())
    }

    #[tokio::test(start_paused = true)]
    async fn startup_deadline_precedes_a_late_local_setup_error() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bind_addr = socket.local_addr().unwrap();
        let timeout = Duration::from_micros(200);
        let error = Agent::builder()
            .listener(crate::ListenerSource::udp_socket(socket, 1472, 1472))
            .construction_timeout(timeout)
            .prepare_with_engine(
                || {
                    // Let the deadline pass inside one synchronous poll.
                    tokio::time::resume();
                    std::thread::sleep(timeout);
                    unavailable_engine_id()
                },
                || panic!("salt generator must not run after engine entropy failure"),
            )
            .await
            .err()
            .expect("agent construction expired");

        assert!(
            matches!(*error, Error::AgentConstructionTimeout { elapsed } if elapsed >= timeout)
        );
        UdpSocket::bind(bind_addr).await.unwrap();
    }

    #[tokio::test]
    async fn engine_id_entropy_failure_releases_socket() {
        let reservation = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bind_addr = reservation.local_addr().unwrap();
        drop(reservation);

        let error = Agent::builder()
            .listener(crate::ListenerSource::udp(bind_addr.to_string()))
            .prepare_with_engine(unavailable_engine_id, || {
                panic!("salt generator must not run after engine entropy failure")
            })
            .await
            .err()
            .expect("injected engine entropy must fail");

        assert_eq!(error.kind(), crate::ErrorKind::RandomSource);
        let _rebound = UdpSocket::bind(bind_addr).await.unwrap();
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[tokio::test]
    async fn privacy_salt_entropy_failure_releases_socket() {
        let reservation = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bind_addr = reservation.local_addr().unwrap();
        drop(reservation);

        let error = Agent::builder()
            .listener(crate::ListenerSource::udp(bind_addr.to_string()))
            .authoritative_engine(AuthoritativeEngine::for_test(
                b"test-agent-engine".to_vec(),
                1,
            ))
            .usm_user(crate::UsmUserEntry::localized(
                "private",
                crate::UsmConfig::new("private")
                    .auth_priv(
                        crate::AuthProtocol::Sha256,
                        b"authentication-password",
                        crate::PrivProtocol::Aes128,
                        b"privacy-password",
                    )
                    .unwrap()
                    .provision_localized_keys(b"test-agent-engine".as_slice())
                    .unwrap(),
            ))
            .allow_all_access()
            .prepare_with_engine(
                || panic!("configured engine must avoid engine ID generation"),
                unavailable_salt_counter,
            )
            .await
            .err()
            .expect("injected salt entropy must fail");

        assert_eq!(error.kind(), crate::ErrorKind::RandomSource);
        let _rebound = UdpSocket::bind(bind_addr).await.unwrap();
    }

    #[tokio::test]
    async fn test_engine_boots_default() {
        // Default engine_boots is 1
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        assert_eq!(agent.engine_boots_time().unwrap().0, 1);
    }

    #[tokio::test]
    async fn test_usm_counter_accessors_default_zero() {
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        assert_eq!(agent.usm_unsupported_sec_levels(), 0);
        assert_eq!(agent.usm_decryption_errors(), 0);
    }

    #[test]
    fn test_builtin_mib_without_single() {
        let builder = AgentBuilder::new().without_builtin_handler(BuiltinMib::UsmStats);
        assert!(builder.disabled_builtins.contains(&BuiltinMib::UsmStats));
        assert!(!builder.disabled_builtins.contains(&BuiltinMib::SnmpEngine));
        assert!(!builder.disabled_builtins.contains(&BuiltinMib::MpdStats));
    }

    #[test]
    fn test_builtin_mib_without_all() {
        let builder = AgentBuilder::new().without_builtin_handlers();
        assert!(builder.disabled_builtins.contains(&BuiltinMib::SnmpEngine));
        assert!(builder.disabled_builtins.contains(&BuiltinMib::UsmStats));
        assert!(builder.disabled_builtins.contains(&BuiltinMib::MpdStats));
    }

    #[tokio::test]
    async fn test_uptime_hundredths() {
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let uptime = agent.uptime_hundredths();
        assert!(
            uptime < 100,
            "uptime should be less than 1 second, got {uptime}"
        );

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let uptime2 = agent.uptime_hundredths();
        assert!(uptime2 > uptime, "uptime should increase after delay");
    }

    #[tokio::test]
    async fn test_builtin_handlers_registered_by_default() {
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let ctx = test_ctx();

        // snmpEngineMaxMessageSize.0 should be queryable
        let processor = agent.processor();
        let handler = processor
            .find_handler(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 4, 0))
            .expect("snmpEngine handler should be registered");
        let get_result = handler
            .handler
            .get(&ctx, &oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 4, 0))
            .await
            .unwrap();
        assert!(matches!(get_result, GetResult::Value(Value::Integer(_))));

        // usmStatsWrongDigests.0 should be queryable
        let processor = agent.processor();
        let handler = processor
            .find_handler(&oid!(1, 3, 6, 1, 6, 3, 15, 1, 1, 5, 0))
            .expect("USM stats handler should be registered");
        let get_result = handler
            .handler
            .get(&ctx, &oid!(1, 3, 6, 1, 6, 3, 15, 1, 1, 5, 0))
            .await
            .unwrap();
        assert!(matches!(get_result, GetResult::Value(Value::Counter32(0))));

        // snmpUnknownSecurityModels.0 should be queryable
        let processor = agent.processor();
        let handler = processor
            .find_handler(&oid!(1, 3, 6, 1, 6, 3, 11, 2, 1, 1, 0))
            .expect("MPD stats handler should be registered");
        let get_result = handler
            .handler
            .get(&ctx, &oid!(1, 3, 6, 1, 6, 3, 11, 2, 1, 1, 0))
            .await
            .unwrap();
        assert!(matches!(get_result, GetResult::Value(Value::Counter32(0))));
    }

    #[tokio::test]
    async fn builtin_scalar_get_exceptions_follow_canonical_instance_visibility() {
        use crate::message::CommunityMessage;

        let mibs = [
            (BuiltinMib::SnmpEngine, 5),
            (BuiltinMib::UsmStats, 7),
            (BuiltinMib::MpdStats, 4),
        ];
        for view in ["unrestricted", "hide-instance", "instance-only"] {
            let builder = Agent::builder()
                .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                .community("public");
            let builder = if view == "unrestricted" {
                builder.allow_all_access()
            } else {
                builder.vacm(|vacm| {
                    vacm.group("public", SecurityModel::V2c, "readers")
                        .access(
                            "readers",
                            SecurityModel::V2c,
                            SecurityLevel::NoAuthNoPriv,
                            |access| access.read_view(view),
                        )
                        .view(view, |mut read| {
                            for (mib, _) in mibs {
                                let prefix = Oid::from_slice(mib.prefix());
                                let instance = prefix.child(1).child(0);
                                read = if view == "hide-instance" {
                                    read.include(prefix).exclude(instance)
                                } else {
                                    read.include(instance)
                                };
                            }
                            read
                        })
                })
            };
            let (agent, _runner, _) = builder.prepare().await.unwrap().into_parts();
            let processor = agent.processor();
            let source = "127.0.0.1:161".parse().unwrap();
            let exchange = |pdu: Pdu| {
                let processor = &processor;
                async move {
                    let request = CommunityMessage::v2c("public", pdu)
                        .unwrap()
                        .encode()
                        .unwrap();
                    let response = processor
                        .handle_request(request, source)
                        .await
                        .unwrap()
                        .unwrap();
                    CommunityMessage::decode(response, crate::DecodeConfig::STRICT)
                        .unwrap()
                        .value
                        .into_pdu()
                        .unwrap()
                }
            };

            let expected_missing = if view == "hide-instance" {
                Value::NoSuchObject
            } else {
                Value::NoSuchInstance
            };
            for (mib, unknown_column) in mibs {
                let prefix = Oid::from_slice(mib.prefix());
                let object = prefix.child(1);
                let unknown = prefix.child(unknown_column);
                let queries = [
                    object.clone(),
                    object.child(1),
                    object.child(0).child(1),
                    object.child(1).child(0),
                    unknown.clone(),
                    unknown.child(0),
                    unknown.child(1),
                    object.child(0),
                ];
                let response = exchange(Pdu::get_request(7, &queries)).await;
                assert_eq!(
                    response.error_fields(),
                    Some((ErrorStatus::NoError.as_i32(), 0))
                );
                for (binding, oid) in response.varbinds.iter().zip(&queries) {
                    assert_eq!(&binding.oid, oid);
                }
                assert_eq!(response.varbinds.len(), queries.len());
                for binding in &response.varbinds[..4] {
                    assert_eq!(binding.value, expected_missing, "{view} {}", binding.oid);
                }
                for binding in &response.varbinds[4..7] {
                    assert_eq!(binding.value, Value::NoSuchObject, "{view} {}", binding.oid);
                }
                let value = &response.varbinds[7].value;
                if view == "hide-instance" {
                    assert_eq!(value, &Value::NoSuchObject);
                } else {
                    assert!(!value.is_exception());
                }

                let next = exchange(Pdu::get_next_request(8, std::slice::from_ref(&object))).await;
                let bulk =
                    exchange(Pdu::get_bulk(9, 0, 1, vec![VarBind::null(object)]).unwrap()).await;
                let next_column = if view == "hide-instance" { 2 } else { 1 };
                for response in [next, bulk] {
                    assert_eq!(response.varbinds.len(), 1);
                    assert_eq!(response.varbinds[0].oid, prefix.child(next_column).child(0));
                    assert!(!response.varbinds[0].value.is_exception());
                }
            }
        }
    }

    #[tokio::test]
    async fn builtin_get_only_honors_drop_for_the_requested_oid() {
        use crate::message::CommunityMessage;

        let object = Oid::from_slice(BuiltinMib::SnmpEngine.prefix()).child(1);
        let instance = object.child(0);
        let missing = object.child(1);
        for (custom_prefix, visible, expected, expected_calls) in [
            (
                missing.clone(),
                Some(instance.clone()),
                Some(Value::NoSuchInstance),
                0,
            ),
            (missing.clone(), Some(missing.clone()), None, 1),
            (
                instance.clone(),
                Some(instance.clone()),
                Some(Value::NoSuchInstance),
                0,
            ),
            (
                instance.clone(),
                Some(missing.clone()),
                Some(Value::NoSuchObject),
                0,
            ),
            (instance.clone(), None, Some(Value::NoSuchInstance), 0),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let builder = Agent::builder()
                .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                .community("public")
                .read_handler(
                    custom_prefix.clone(),
                    Arc::new(CountingDropHandler(calls.clone())),
                );
            let builder = if let Some(ref visible) = visible {
                builder.vacm(|vacm| {
                    vacm.group("public", SecurityModel::V2c, "readers")
                        .access(
                            "readers",
                            SecurityModel::V2c,
                            SecurityLevel::NoAuthNoPriv,
                            |access| access.read_view("instance"),
                        )
                        .view("instance", |view| view.include(visible.clone()))
                })
            } else {
                builder.allow_all_access()
            };
            let (agent, _runner, _) = builder.prepare().await.unwrap().into_parts();
            let request = CommunityMessage::v2c(
                "public",
                Pdu::get_request(1, std::slice::from_ref(&missing)),
            )
            .unwrap()
            .encode()
            .unwrap();
            let response = agent
                .processor()
                .handle_request(request, "127.0.0.1:161".parse().unwrap())
                .await
                .unwrap();
            if let Some(expected) = expected {
                let response =
                    CommunityMessage::decode(response.unwrap(), crate::DecodeConfig::STRICT)
                        .unwrap()
                        .value
                        .into_pdu()
                        .unwrap();
                assert_eq!(response.varbinds, [VarBind::new(missing.clone(), expected)]);
            } else {
                assert!(
                    response.is_none(),
                    "the custom handler dropped this request"
                );
            }
            assert_eq!(calls.load(Ordering::Relaxed), expected_calls);
            if custom_prefix == instance && visible.as_ref().is_none_or(|oid| oid == &instance) {
                let mut ctx = test_ctx();
                ctx.set_vacm_access("readers".into(), "instance".into(), Bytes::new());
                let error = agent
                    .processor()
                    .get_binding(&ctx, &instance)
                    .await
                    .unwrap_err();
                assert!(error.is_drop_request());
                assert_eq!(calls.load(Ordering::Relaxed), 1);
            }
        }
    }

    #[tokio::test]
    async fn builtin_get_exception_uses_scalar_visibility_without_reading_it() {
        use crate::message::CommunityMessage;

        struct Override {
            oid: Oid,
            calls: AtomicUsize,
            result: std::result::Result<GetResult, &'static str>,
        }

        impl MibHandler for Override {
            fn get<'a>(
                &'a self,
                _: &'a RequestContext,
                oid: &'a Oid,
            ) -> BoxFuture<'a, HandlerResult<GetResult>> {
                assert_eq!(oid, &self.oid);
                self.calls.fetch_add(1, Ordering::Relaxed);
                Box::pin(async { self.result.clone().map_err(HandlerError::new) })
            }

            fn get_next<'a>(
                &'a self,
                _: &'a RequestContext,
                _prefix: &'a Oid,
                _: &'a Oid,
                _before: Option<&'a Oid>,
            ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
                Box::pin(async { Ok(GetNextResult::EndOfMibView) })
            }
        }

        let object = Oid::from_slice(BuiltinMib::SnmpEngine.prefix()).child(1);
        let instance = object.child(0);
        let missing = object.child(1);
        let other = oid!(1, 3, 6, 1, 4, 1, 99999, 90, 0);
        for (custom_oid, visible, result, expected) in [
            (
                &instance,
                None,
                Ok(GetResult::Value(Value::Integer(42))),
                Some(Value::NoSuchInstance),
            ),
            (
                &instance,
                Some(&instance),
                Ok(GetResult::Value(Value::Integer(42))),
                Some(Value::NoSuchInstance),
            ),
            (
                &instance,
                Some(&missing),
                Ok(GetResult::Value(Value::Integer(42))),
                Some(Value::NoSuchObject),
            ),
            (
                &instance,
                None,
                Ok(GetResult::NoSuchObject),
                Some(Value::NoSuchInstance),
            ),
            (
                &instance,
                None,
                Ok(GetResult::NoSuchInstance),
                Some(Value::NoSuchInstance),
            ),
            (
                &instance,
                None,
                Err("backing store unavailable"),
                Some(Value::NoSuchInstance),
            ),
            (&missing, None, Err("backing store unavailable"), None),
            (
                &missing,
                None,
                Ok(GetResult::NoSuchObject),
                Some(Value::NoSuchInstance),
            ),
            (
                &missing,
                Some(&instance),
                Ok(GetResult::NoSuchObject),
                Some(Value::NoSuchInstance),
            ),
            (
                &missing,
                Some(&missing),
                Ok(GetResult::NoSuchObject),
                Some(Value::NoSuchObject),
            ),
            (
                &missing,
                Some(&object),
                Ok(GetResult::NoSuchInstance),
                Some(Value::NoSuchInstance),
            ),
            (
                &missing,
                Some(&missing),
                Ok(GetResult::NoSuchInstance),
                Some(Value::NoSuchObject),
            ),
            (
                &missing,
                None,
                Ok(GetResult::Value(Value::Integer(42))),
                Some(Value::Integer(42)),
            ),
        ] {
            let expected_calls = usize::from(
                *custom_oid == missing && visible.is_none_or(|oid| custom_oid.starts_with(oid)),
            );
            let handler = Arc::new(Override {
                oid: custom_oid.clone(),
                calls: AtomicUsize::new(0),
                result,
            });
            let builder = Agent::builder()
                .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                .community("public")
                .read_handler(custom_oid.clone(), handler.clone())
                .read_handler(
                    other.clone(),
                    Arc::new(Override {
                        oid: other.clone(),
                        calls: AtomicUsize::new(0),
                        result: Ok(GetResult::NoSuchInstance),
                    }),
                );
            let builder = if let Some(visible) = visible {
                builder.vacm(|vacm| {
                    vacm.group("public", SecurityModel::V2c, "readers")
                        .access(
                            "readers",
                            SecurityModel::V2c,
                            SecurityLevel::NoAuthNoPriv,
                            |access| access.read_view("instance"),
                        )
                        .view("instance", |view| view.include(visible.clone()))
                })
            } else {
                builder.allow_all_access()
            };
            let (agent, _runner, _) = builder.prepare().await.unwrap().into_parts();
            let request = Pdu::get_request(1, &[other.clone(), missing.clone()]);
            let encoded = CommunityMessage::v2c("public", request.clone())
                .unwrap()
                .encode()
                .unwrap();
            let response = agent
                .processor()
                .handle_request(encoded, "127.0.0.1:161".parse().unwrap())
                .await
                .unwrap()
                .unwrap();
            let response = CommunityMessage::decode(response, crate::DecodeConfig::STRICT)
                .unwrap()
                .value
                .into_pdu()
                .unwrap();
            if let Some(expected) = expected {
                assert_eq!(response.error_fields(), Some((0, 0)));
                let expected_other = if visible.is_none() {
                    Value::NoSuchInstance
                } else {
                    Value::NoSuchObject
                };
                assert_eq!(
                    response.varbinds[0],
                    VarBind::new(other.clone(), expected_other)
                );
                assert_eq!(
                    response.varbinds[1],
                    VarBind::new(missing.clone(), expected)
                );
            } else {
                assert_eq!(
                    response.error_fields(),
                    Some((ErrorStatus::GenErr.as_i32(), 2))
                );
                assert_eq!(response.varbinds, request.varbinds);
            }
            assert_eq!(handler.calls.load(Ordering::Relaxed), expected_calls);

            if *custom_oid == instance && visible.is_none_or(|oid| oid == &instance) {
                let mut ctx = test_ctx();
                ctx.set_vacm_access("readers".into(), "instance".into(), Bytes::new());
                let actual = agent.processor().get_binding(&ctx, &instance).await;
                assert_eq!(
                    actual.map_err(|error| error.message().to_owned()),
                    handler.result.clone().map_err(str::to_owned)
                );
                assert_eq!(handler.calls.load(Ordering::Relaxed), 1);
            }
        }
    }

    #[tokio::test]
    async fn v1_builtin_scalar_get_failures_return_indexed_no_such_name() {
        use crate::message::CommunityMessage;

        let prefix = Oid::from_slice(BuiltinMib::SnmpEngine.prefix());
        let instance = prefix.child(1).child(0);
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community("public")
            .vacm(|vacm| {
                vacm.group("public", SecurityModel::V1, "readers")
                    .access(
                        "readers",
                        SecurityModel::V1,
                        SecurityLevel::NoAuthNoPriv,
                        |access| access.read_view("read"),
                    )
                    .view("read", |view| {
                        view.include(prefix.clone()).exclude(instance.clone())
                    })
            })
            .prepare()
            .await
            .unwrap()
            .into_parts();
        for missing in [prefix.child(1), prefix.child(5).child(1), instance] {
            let request = Pdu::get_request(7, &[prefix.child(2).child(0), missing]);
            let wire = CommunityMessage::v1("public", request.clone())
                .unwrap()
                .encode()
                .unwrap();
            let response = agent
                .processor()
                .handle_request(wire, "127.0.0.1:161".parse().unwrap())
                .await
                .unwrap()
                .unwrap();
            let pdu = CommunityMessage::decode(response, crate::DecodeConfig::STRICT)
                .unwrap()
                .value
                .into_pdu()
                .unwrap();
            assert_eq!(
                pdu.error_fields(),
                Some((ErrorStatus::NoSuchName.as_i32(), 2))
            );
            assert_eq!(pdu.varbinds, request.varbinds);
        }
    }

    #[tokio::test]
    async fn test_builtin_handlers_disabled() {
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        assert!(
            agent
                .processor()
                .find_handler(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0))
                .is_none()
        );
        assert!(
            agent
                .processor()
                .find_handler(&oid!(1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0))
                .is_none()
        );
        assert!(
            agent
                .processor()
                .find_handler(&oid!(1, 3, 6, 1, 6, 3, 11, 2, 1, 1, 0))
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_builtin_handler_selective_disable() {
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .without_builtin_handler(BuiltinMib::UsmStats)
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        assert!(
            agent
                .processor()
                .find_handler(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0))
                .is_some()
        );
        assert!(
            agent
                .processor()
                .find_handler(&oid!(1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0))
                .is_none()
        );
        assert!(
            agent
                .processor()
                .find_handler(&oid!(1, 3, 6, 1, 6, 3, 11, 2, 1, 1, 0))
                .is_some()
        );
    }

    // Build an agent whose effective response size limit only fits a couple of
    // varbinds, used to exercise the RFC 3416 tooBig paths for GET/GETNEXT.
    async fn small_limit_agent() -> PreparedAgent {
        Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .max_response_size(80)
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(FiveOidHandler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
    }

    fn five_varbinds() -> Vec<VarBind> {
        (1u32..=5)
            .map(|i| VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, i, 0), Value::Null))
            .collect()
    }

    async fn finalized_community_response(agent: &Agent, version: Version, pdu: Pdu) -> Pdu {
        let community_version = match version {
            Version::V1 => crate::CommunityVersion::V1,
            Version::V2c => crate::CommunityVersion::V2c,
            Version::V3 => unreachable!(),
        };
        let request =
            crate::message::CommunityMessage::new(community_version, b"public".as_slice(), pdu)
                .unwrap()
                .encode()
                .unwrap();
        let bytes = match version {
            Version::V1 => {
                agent
                    .processor()
                    .handle_v1(request, "127.0.0.1:161".parse().unwrap())
                    .await
            }
            Version::V2c => {
                agent
                    .processor()
                    .handle_v2c(request, "127.0.0.1:161".parse().unwrap())
                    .await
            }
            Version::V3 => unreachable!(),
        }
        .unwrap()
        .unwrap();
        crate::message::CommunityMessage::decode(bytes, crate::DecodeConfig::default())
            .unwrap()
            .value
            .pdu()
            .standard()
            .unwrap()
            .clone()
    }

    #[tokio::test]
    async fn test_get_too_big_returns_toobig_response() {
        let (agent, _runner, _) = small_limit_agent().await.into_parts();

        // GET for all five OIDs; the response cannot fit within the 150-byte
        // effective limit, so RFC 3416 Section 4.2.1 requires a tooBig Response.
        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetRequest,
            1,
            0,
            0,
            five_varbinds(),
        );

        let response = finalized_community_response(&agent, Version::V2c, pdu).await;
        assert_eq!(
            response.error_fields(),
            Some((ErrorStatus::TooBig.as_i32(), 0))
        );
        assert!(response.varbinds.is_empty());
    }

    #[tokio::test]
    async fn test_v1_exact_size_overrides_conservative_estimate() {
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .max_response_size(150)
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(FiveOidHandler))
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        // The old conservative estimate selected tooBig here. Exact envelope
        // encoding shows that the normal response fits.
        let request_varbinds = five_varbinds();
        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetRequest,
            1,
            0,
            0,
            request_varbinds.clone(),
        );

        let response = finalized_community_response(&agent, Version::V1, pdu.clone()).await;
        assert_eq!(response.error_fields(), Some((0, 0)));
        assert_eq!(response.varbinds.len(), request_varbinds.len());

        let v2c_response = finalized_community_response(&agent, Version::V2c, pdu).await;
        assert_eq!(v2c_response.error_fields(), Some((0, 0)));
        assert_eq!(v2c_response.varbinds.len(), request_varbinds.len());
    }

    #[tokio::test]
    async fn test_get_within_limit_returns_response() {
        let (agent, _runner, _) = small_limit_agent().await.into_parts();
        let ctx = test_ctx();

        // A single varbind fits comfortably; the tooBig check must not fire.
        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetRequest,
            1,
            0,
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
                Value::Null,
            )],
        );

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.error_fields(), Some((0, 0)));
        assert_eq!(response.varbinds.len(), 1);
        assert!(matches!(response.varbinds[0].value, Value::Integer(1)));
    }

    #[tokio::test]
    async fn test_getnext_too_big_returns_toobig_response() {
        let (agent, _runner, _) = small_limit_agent().await.into_parts();

        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetNextRequest,
            1,
            0,
            0,
            five_varbinds(),
        );

        let response = finalized_community_response(&agent, Version::V2c, pdu).await;
        assert_eq!(
            response.error_fields(),
            Some((ErrorStatus::TooBig.as_i32(), 0))
        );
        assert!(response.varbinds.is_empty());
    }

    #[tokio::test]
    async fn test_getnext_within_limit_returns_response() {
        let (agent, _runner, _) = small_limit_agent().await.into_parts();
        let ctx = crate::test_support::request_context(PduType::GetNextRequest);

        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::GetNextRequest,
            1,
            0,
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
                Value::Null,
            )],
        );

        let response = agent
            .processor()
            .dispatch_request(&ctx, &pdu)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.error_fields(), Some((0, 0)));
        assert_eq!(response.varbinds.len(), 1);
        assert_eq!(
            response.varbinds[0].oid,
            oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0)
        );
    }
}
