//! Caller-owned command I/O and retained request ownership.

use super::*;

/// Application-only configuration for a [`CommandProcessor`].
/// Building creates no sockets, DNS requests, workers or background tasks and
/// does not require a Tokio runtime. Processing uses owned Tokio request tasks.
pub struct CommandProcessorBuilder {
    local_engine: Option<crate::LocalEngine>,
    security_context: Option<crate::UsmSecurityContext>,
    communities: Vec<crate::Community>,
    command_contexts: HashSet<Bytes>,
    handlers: Vec<RegisteredHandler>,
    set_handler: Option<Arc<dyn crate::SetHandler>>,
    authorization: AgentAuthorization,
    max_response_size: usize,
    decode_config: crate::DecodeConfig,
    max_concurrent_requests: usize,
    request_deadline: Option<Duration>,
    disabled_builtins: HashSet<BuiltinMib>,
}

impl Default for CommandProcessorBuilder {
    fn default() -> Self {
        Self {
            local_engine: None,
            security_context: None,
            communities: Vec::new(),
            command_contexts: HashSet::new(),
            handlers: Vec::new(),
            set_handler: None,
            authorization: AgentAuthorization::Unset,
            max_response_size: crate::MESSAGE_SIZE_MAXIMUM,
            decode_config: crate::DecodeConfig::DEFAULT,
            max_concurrent_requests: 64,
            request_deadline: None,
            disabled_builtins: HashSet::new(),
        }
    }
}

impl CommandProcessorBuilder {
    /// Share authoritative identity, clock, counters and privacy sender state.
    pub fn local_engine(mut self, engine: crate::LocalEngine) -> Self {
        self.local_engine = Some(engine);
        self
    }

    /// Select inbound credentials and their atomic runtime replacements.
    /// Even an initially empty explicit context requires a persisted local
    /// engine and an explicit access policy.
    pub fn security_context(mut self, context: crate::UsmSecurityContext) -> Self {
        self.security_context = Some(context);
        self
    }

    /// Accept this v1/v2c cleartext community. With no communities configured,
    /// community requests are rejected.
    pub fn community(mut self, community: impl Into<crate::Community>) -> Self {
        self.communities.push(community.into());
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

    /// Register a retrieval handler for an OID subtree.
    ///
    /// GET, GETNEXT and GETBULK use the longest matching prefix for each OID.
    /// An overlapping registration owns its entire subtree even when empty.
    /// Preparation rejects duplicate prefixes, including enabled built-ins.
    /// Every prefix must be able to contain a wire-valid OID.
    /// See [`MibHandler::scalar_objects`] for GET exceptions under VACM.
    pub fn read_handler(mut self, prefix: Oid, handler: Arc<dyn MibHandler>) -> Self {
        self.handlers.push(RegisteredHandler::new(prefix, handler));
        self
    }

    /// Install the application writer for all SET requests. A later call replaces it.
    /// Without a writer the application is read-only.
    pub fn set_handler(mut self, handler: Arc<dyn crate::SetHandler>) -> Self {
        self.set_handler = Some(handler);
        self
    }

    /// Configure VACM; it conflicts with unrestricted access.
    pub fn vacm(mut self, configure: impl FnOnce(VacmBuilder) -> VacmBuilder) -> Self {
        self.authorization = configure_vacm(self.authorization, configure);
        self
    }

    /// Explicitly allow operations from accepted identities, including
    /// unauthenticated USM messages. Conflicts with VACM.
    pub fn allow_all_access(mut self) -> Self {
        self.authorization = allow_all_access(self.authorization);
        self
    }

    /// Local encoded-response policy; input and peer limits still apply.
    pub fn max_response_size(mut self, size: usize) -> Self {
        self.max_response_size = size;
        self
    }

    /// Select bounded request-decoding compatibility.
    pub fn decode_config(mut self, config: crate::DecodeConfig) -> Self {
        self.decode_config = config;
        self
    }

    /// Bound admitted owned requests across clones (default: 64). Callers wait
    /// for capacity before admission; cancellation before admission starts no work.
    pub fn max_concurrent_requests(mut self, limit: usize) -> Self {
        self.max_concurrent_requests = limit;
        self
    }

    /// Absolute request budget from input receipt, including admission wait.
    /// Expiry returns a timeout and signals cooperative cancellation without
    /// aborting admitted mutation cleanup.
    pub fn request_deadline(mut self, timeout: Option<Duration>) -> Self {
        self.request_deadline = timeout;
        self
    }

    /// Omit one built-in engine/statistics MIB handler.
    pub fn without_builtin_handler(mut self, mib: BuiltinMib) -> Self {
        self.disabled_builtins.insert(mib);
        self
    }

    /// Omit every built-in engine/statistics MIB handler.
    pub fn without_builtin_handlers(mut self) -> Self {
        self.disabled_builtins.extend([
            BuiltinMib::SnmpEngine,
            BuiltinMib::UsmStats,
            BuiltinMib::MpdStats,
        ]);
        self
    }

    /// Prepare shared command application state without network or task creation.
    /// Use [`CommandProcessor::endpoint`] for each caller-owned transport.
    pub fn build(self) -> Result<CommandProcessor> {
        let has_security_context = self.security_context.is_some();
        validate_authorization(
            &self.authorization,
            !self.communities.is_empty() || has_security_context,
        )?;
        let scalar_objects = validate_read_registrations(&self.handlers, &self.disabled_builtins)?;
        if self.max_response_size > crate::MESSAGE_SIZE_MAXIMUM {
            return Err(
                Error::Config("max_response_size exceeds the SNMP size range".into()).boxed(),
            );
        }
        if self.max_concurrent_requests == 0
            || self.max_concurrent_requests > Semaphore::MAX_PERMITS
        {
            return Err(Error::Config(
                "max_concurrent_requests must be nonzero and representable".into(),
            )
            .boxed());
        }
        if let Some(timeout) = self.request_deadline {
            crate::transport::checked_deadline(timeout, "command request deadline")?;
        }
        if has_security_context
            && self
                .local_engine
                .as_ref()
                .and_then(crate::LocalEngine::authoritative_engine)
                .is_none()
        {
            return Err(Error::Config(
                "persisted local engine state is required for a USM command processor".into(),
            )
            .boxed());
        }
        let local_engine = match self.local_engine {
            Some(engine) => engine,
            None => crate::LocalEngine::from_prepared(
                None,
                crate::v3::generate_engine_id()?,
                1,
                None,
                None,
            ),
        };
        let inner = prepare_application(ApplicationConfig {
            local_engine,
            security_context: self.security_context.unwrap_or_default(),
            communities: self.communities,
            handlers: self.handlers,
            scalar_objects,
            set_handler: self.set_handler,
            command_contexts: self.command_contexts,
            authorization: self.authorization,
            max_message_size: self.max_response_size,
            decode_config: self.decode_config,
            concurrency_limit: Arc::new(Semaphore::new(self.max_concurrent_requests)),
            command_stop: CancellationToken::new(),
            cancel: CancellationToken::new(),
            request_deadline: self.request_deadline,
            disabled_builtins: self.disabled_builtins,
            response_send_timeout: crate::client::DEFAULT_SEND_TIMEOUT,
            shutdown_policy: AgentShutdownPolicy::Drain,
        })?;
        let lease = Arc::new(ApplicationLease {
            inner: inner.clone(),
        });
        Ok(CommandProcessor {
            core: AgentProcessor { inner },
            lease,
        })
    }
}

/// Socketless v1/v2c/v3 command responder sharing the managed Agent's handlers,
/// VACM, security processing and exact response finalization.
///
/// Create a [`CommandEndpoint`] with [`Self::endpoint`] for each transport.
/// All endpoints and processor clones share the command gate, admission limit
/// and tracked request registry.
/// Concurrent retrievals may wait for a SET to complete.
/// Each admitted request runs in an owned Tokio task. Dropping its caller future,
/// reaching a deadline or requesting shutdown signals cancellation but retains
/// the SET callback through completion while the runtime remains alive.
/// Runtime teardown or process failure cannot guarantee asynchronous cleanup.
/// Use [`CommandControl::request_shutdown`] before bounded
/// [`CommandControl::drain_mutations`] or [`CommandControl::drain_requests`].
/// The first waits for SET/unclassified work; the second also waits for retrievals.
/// Neither timeout aborts retained work. Processing does not deduplicate retries
/// or promise exactly-once SET execution. Returned bytes still require caller I/O.
#[derive(Clone)]
pub struct CommandProcessor {
    core: AgentProcessor,
    lease: Arc<ApplicationLease>,
}

struct ApplicationLease {
    inner: Arc<AgentInner>,
}
impl Drop for ApplicationLease {
    fn drop(&mut self) {
        close_application(&self.inner);
    }
}

/// One encoded Response or Report and its original input metadata.
/// Bytes have not been sent; the caller owns reply routing and transport I/O.
pub struct CommandResponse {
    /// Exactly finalized complete encoded SNMP Response or Report.
    pub bytes: Bytes,
    /// Original input metadata and reception identity.
    pub receive_info: crate::ReceivedMessageInfo,
    set_outcome: Option<crate::SetOutcome>,
}
impl std::fmt::Debug for CommandResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandResponse")
            .field("encoded_len", &self.bytes.len())
            .field("receive_info", &self.receive_info)
            .field("set_outcome", &self.set_outcome)
            .finish()
    }
}

impl CommandResponse {
    /// The outcome reported by the SET callback, when a writer ran.
    #[must_use]
    pub fn set_outcome(&self) -> Option<&crate::SetOutcome> {
        self.set_outcome.as_ref()
    }
}

impl CommandProcessor {
    /// Configure a command application independently of any transport.
    pub fn builder() -> CommandProcessorBuilder {
        CommandProcessorBuilder::default()
    }

    /// Shared local engine reporting the minimum registered receive capacity.
    pub fn local_engine(&self) -> crate::LocalEngine {
        self.core.inner.state.local_engine.clone()
    }

    /// Observe application admission and retained work without owning network I/O.
    pub fn control(&self) -> CommandControl {
        CommandControl {
            inner: self.core.inner.clone(),
            _lease: self.lease.clone(),
        }
    }

    /// Register a caller-owned endpoint with fixed receive and send limits.
    ///
    /// Use the same ID when constructing [`crate::ReceivedMessageInfo`] for
    /// packets from this endpoint. Create a new endpoint when its limits change.
    /// Registration needs no runtime and creates no sockets or tasks.
    pub fn endpoint(
        &self,
        id: crate::EndpointId,
        limits: crate::ProcessingLimits,
    ) -> CommandEndpoint {
        let capacity = self
            .local_engine()
            .register_receive_capacity(limits.receive().advertised());
        CommandEndpoint {
            processor: self.clone(),
            id,
            limits,
            capacity: std::sync::Mutex::new(Some(Arc::new(capacity))),
        }
    }
}

/// One caller-owned transport serving a [`CommandProcessor`].
///
/// Share this handle across requests. Dropping it or calling [`Self::close`]
/// closes admission for this endpoint alone. Admitted work retains the
/// registration through cleanup, including after caller cancellation.
#[must_use = "retain the endpoint while serving commands"]
pub struct CommandEndpoint {
    processor: CommandProcessor,
    id: crate::EndpointId,
    limits: crate::ProcessingLimits,
    capacity: std::sync::Mutex<Option<Arc<crate::ReceiveCapacityRegistration>>>,
}

impl CommandEndpoint {
    /// Identity to use in receive metadata for this endpoint.
    pub fn endpoint_id(&self) -> crate::EndpointId {
        self.id
    }

    /// Stop admitting requests without cancelling admitted work. A caller
    /// already waiting for a permit rechecks closure when the permit arrives.
    pub fn close(&self) {
        self.capacity.lock().unwrap().take();
    }

    /// Process one complete packet on the current Tokio runtime. The packet
    /// must identify this endpoint and fit its receive limits. Metadata is
    /// supplied by the caller and does not authenticate the sender.
    ///
    /// Returns a Response or Report for the caller to send, or `None` if the
    /// packet requires no response or was rejected. Cancellation, a deadline
    /// or shutdown can return before cleanup completes. Use [`CommandControl`]
    /// to observe completion separately.
    pub async fn process(&self, packet: crate::ReceivedPacket) -> Result<Option<CommandResponse>> {
        tokio::runtime::Handle::try_current().map_err(|_| {
            Error::Config("command processing requires an active Tokio runtime".into()).boxed()
        })?;
        let info = packet.info();
        if info.endpoint_id() != self.id {
            return Err(
                Error::Config("packet belongs to a different command endpoint".into()).boxed(),
            );
        }
        let input = crate::ProcessingInput::new(packet, self.limits)?;
        let endpoint_closed = || Error::Config("command endpoint is closed".into()).boxed();
        if self.capacity.lock().unwrap().is_none() {
            return Err(endpoint_closed());
        }
        let core = &self.processor.core;
        let deadline = core
            .inner
            .request_deadline
            .map(|timeout| {
                info.received_at().checked_add(timeout).ok_or_else(|| {
                    Error::Config("command deadline exceeds the input clock range".into()).boxed()
                })
            })
            .transpose()?;
        let timeout = || {
            Error::Timeout(crate::Timeout::new(
                info.peer_addr(),
                info.received_at().elapsed(),
                0,
            ))
            .boxed()
        };
        let closed = || Error::Config("command application admission is closed".into()).boxed();
        let permit = if let Some(deadline) = deadline {
            tokio::select! { biased;
                () = core.inner.command_stop.cancelled() => return Err(closed()),
                () = tokio::time::sleep_until(deadline) => return Err(timeout()),
                permit = core.inner.concurrency_limit.clone().acquire_owned() => permit.map_err(|_| closed())?,
            }
        } else {
            tokio::select! { biased;
                () = core.inner.command_stop.cancelled() => return Err(closed()),
                permit = core.inner.concurrency_limit.clone().acquire_owned() => permit.map_err(|_| closed())?,
            }
        };
        let cancellation = core.inner.cancel.child_token();
        let mut tasks = RequestTasks::new(cancellation.clone(), core.inner.clone());
        let (sender, result) = tokio::sync::oneshot::channel();
        {
            let _admission = core.inner.command_admission_gate.lock().unwrap();
            if core.inner.command_stop.is_cancelled() {
                return Err(closed());
            }
            if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
                return Err(timeout());
            }
            // Take a share only after waiting. A retained request keeps the
            // registration alive but cannot admit work after close().
            let capacity = self
                .capacity
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(endpoint_closed)?;
            let phase = Arc::new(AtomicU8::new(RequestTaskPhase::Unclassified as u8));
            let lifecycle = RequestLifecycle::new(
                info.received_at(),
                tokio::time::Instant::now(),
                deadline,
                cancellation.clone(),
                phase.clone(),
            );
            let core = core.clone();
            let task_cancel = cancellation.clone();
            tasks.spawn(phase, move || async move {
                let (_permit, _capacity) = (permit, capacity);
                let request = core.handle_processing_input_with_lifecycle(input, lifecycle);
                tokio::pin!(request);
                let outcome = if let Some(deadline) = deadline {
                    tokio::select! { biased;
                        () = tokio::time::sleep_until(deadline) => { task_cancel.cancel(); request.await },
                        result = &mut request => result,
                    }
                } else { request.await };
                let _ = sender.send(outcome.and_then(|reply| {
                    reply.map(|reply| reply.encoded.map(|(bytes, set_outcome)| CommandResponse {
                        bytes,
                        receive_info: info,
                        set_outcome,
                    })).transpose()
                }));
            });
        }
        let result = if let Some(deadline) = deadline {
            tokio::select! { biased;
                () = core.inner.command_stop.cancelled() => return Err(closed()),
                () = tokio::time::sleep_until(deadline) => return Err(timeout()),
                result = result => result,
            }
        } else {
            tokio::select! { biased;
                () = core.inner.command_stop.cancelled() => return Err(closed()),
                result = result => result,
            }
        };
        match tasks.join_next().await {
            Some(Ok(())) => result
                .map_err(|_| Error::Config("command task ended without a result".into()).boxed())?,
            Some(Err(error)) if error.is_panic() => {
                Err(Error::Config("command task panicked".into()).boxed())
            }
            Some(Err(_)) => Err(Error::Config("command task was cancelled".into()).boxed()),
            None => Err(Error::Config("command task ownership was lost".into()).boxed()),
        }
    }
}

/// Application control independent of caller futures and network lifetimes.
/// `is_shutdown` reports closed admission; it does not establish cleanup completion.
#[derive(Clone)]
pub struct CommandControl {
    inner: Arc<AgentInner>,
    _lease: Arc<ApplicationLease>,
}
impl CommandControl {
    /// Close admission and signal cancellation; retained work remains owned.
    pub fn request_shutdown(&self) {
        close_application(&self.inner);
    }
    /// Whether admission has been closed, including last-public-handle shutdown.
    pub fn is_shutdown(&self) -> bool {
        self.inner.command_stop.is_cancelled()
    }
    /// Registered requests, including work not yet classified as retrieval or SET.
    pub fn outstanding_requests(&self) -> usize {
        self.inner.request_registry.lock().unwrap().tasks.len()
    }
    /// Positively classified SET work; unclassified requests are also included
    /// by drain methods even though this statistic does not count them.
    pub fn outstanding_mutations(&self) -> usize {
        outstanding_mutations(&self.inner)
    }
    /// Wait for SET/unclassified work after closing admission. Timeout never
    /// aborts cleanup. A classified mutation task that panics or is interrupted
    /// before completion causes the drain to return an error.
    pub async fn drain_mutations(&self, timeout: Duration) -> Result<()> {
        self.drain(timeout, false).await
    }
    /// Wait for every registered request after closing admission, including
    /// retrieval handlers that have not cooperatively completed. An interrupted
    /// or panicking classified mutation causes the drain to return an error.
    pub async fn drain_requests(&self, timeout: Duration) -> Result<()> {
        self.drain(timeout, true).await
    }
    /// Close admission, then perform a bounded full request drain.
    pub async fn shutdown(&self, timeout: Duration) -> Result<()> {
        self.request_shutdown();
        self.drain_requests(timeout).await
    }
    async fn drain(&self, timeout: Duration, all: bool) -> Result<()> {
        if !self.is_shutdown() {
            return Err(
                Error::Config("close command admission before draining requests".into()).boxed(),
            );
        }
        let deadline = crate::transport::checked_deadline(timeout, "command drain timeout")?;
        drain_retained(&self.inner, deadline, all).await
    }
}

fn close_application(inner: &AgentInner) {
    let _admission = inner.command_admission_gate.lock().unwrap();
    inner.command_stop.cancel();
    inner.cancel.cancel();
}

pub(super) fn outstanding_mutations(inner: &AgentInner) -> usize {
    inner
        .request_registry
        .lock()
        .unwrap()
        .tasks
        .values()
        .filter(|task| task.is_mutation())
        .count()
}

pub(super) async fn drain_retained(
    inner: &AgentInner,
    deadline: std::time::Instant,
    all: bool,
) -> Result<()> {
    loop {
        let notified = inner.task_changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let (outstanding, mutation_failed) = {
            let registry = inner.request_registry.lock().unwrap();
            (
                registry
                    .tasks
                    .values()
                    .any(|task| all || !task.is_retrieval()),
                registry.mutation_failed,
            )
        };
        if !outstanding {
            if mutation_failed {
                return Err(Error::Config("retained mutation cleanup failed".into()).boxed());
            }
            return Ok(());
        }
        tokio::time::timeout_at(deadline.into(), notified)
            .await
            .map_err(|_| {
                Error::Config("mutation drain deadline expired; cleanup remains retained".into())
                    .boxed()
            })?;
    }
}

pub(super) fn validate_authorization(
    authorization: &AgentAuthorization,
    has_identities: bool,
) -> Result<()> {
    if matches!(authorization, AgentAuthorization::Conflict) {
        return Err(Error::Config(
            "VACM and unrestricted Agent access are mutually exclusive".into(),
        )
        .boxed());
    }
    if let AgentAuthorization::InvalidVacm(error) = authorization {
        return Err(Error::Config(error.to_string().into()).boxed());
    }
    if has_identities && matches!(authorization, AgentAuthorization::Unset) {
        return Err(Error::Config(
            "an Agent with inbound identities requires vacm() or allow_all_access()".into(),
        )
        .boxed());
    }
    Ok(())
}

pub(super) fn configure_vacm(
    authorization: AgentAuthorization,
    configure: impl FnOnce(VacmBuilder) -> VacmBuilder,
) -> AgentAuthorization {
    match authorization {
        AgentAuthorization::Unset
        | AgentAuthorization::Vacm(_)
        | AgentAuthorization::InvalidVacm(_) => match configure(VacmBuilder::new()).build() {
            Ok(config) => AgentAuthorization::Vacm(Arc::new(config)),
            Err(error) => AgentAuthorization::InvalidVacm(error),
        },
        AgentAuthorization::AllowAll | AgentAuthorization::Conflict => AgentAuthorization::Conflict,
    }
}

pub(super) fn allow_all_access(authorization: AgentAuthorization) -> AgentAuthorization {
    match authorization {
        AgentAuthorization::Unset | AgentAuthorization::AllowAll => AgentAuthorization::AllowAll,
        _ => AgentAuthorization::Conflict,
    }
}

pub(super) struct ApplicationConfig {
    pub local_engine: crate::LocalEngine,
    pub security_context: crate::UsmSecurityContext,
    pub communities: Vec<crate::Community>,
    pub handlers: Vec<RegisteredHandler>,
    pub scalar_objects: Box<[Oid]>,
    pub set_handler: Option<Arc<dyn crate::SetHandler>>,
    pub command_contexts: HashSet<Bytes>,
    pub authorization: AgentAuthorization,
    pub max_message_size: usize,
    pub decode_config: crate::DecodeConfig,
    pub concurrency_limit: Arc<Semaphore>,
    pub command_stop: CancellationToken,
    pub cancel: CancellationToken,
    pub request_deadline: Option<Duration>,
    pub disabled_builtins: HashSet<BuiltinMib>,
    pub response_send_timeout: Duration,
    pub shutdown_policy: AgentShutdownPolicy,
}

const BUILTIN_MIBS: [BuiltinMib; 3] = [
    BuiltinMib::SnmpEngine,
    BuiltinMib::UsmStats,
    BuiltinMib::MpdStats,
];

/// Validate ownership and index scalar objects before binding any listeners.
pub(super) fn validate_read_registrations(
    handlers: &[RegisteredHandler],
    disabled_builtins: &HashSet<BuiltinMib>,
) -> Result<Box<[Oid]>> {
    let mut objects = Vec::new();
    let mut prefixes = HashSet::with_capacity(handlers.len() + BUILTIN_MIBS.len());
    for mib in BUILTIN_MIBS {
        if !disabled_builtins.contains(&mib) {
            prefixes.insert(mib.prefix());
            // Enabled standard objects remain known even when a custom
            // registration provides an individual instance's value.
            let prefix = Oid::from_slice(mib.prefix());
            objects.extend((1..=mib.scalar_count()).map(|column| prefix.child(column)));
        }
    }
    for handler in handlers {
        let prefix = &handler.prefix;
        // A one-arc prefix is valid if it can be extended to a wire OID.
        let validation = match prefix.arcs() {
            &[first] => Oid::from_slice(&[first, 0]).validate_all(),
            _ => prefix.validate_all(),
        };
        validation.map_err(|error| {
            Error::Config(format!("invalid read handler prefix {prefix} ({error})").into()).boxed()
        })?;
        if !prefixes.insert(prefix.arcs()) {
            return Err(
                Error::Config(format!("duplicate read handler prefix {prefix}").into()).boxed(),
            );
        }
    }

    for handler in handlers {
        let prefix = &handler.prefix;
        for object in handler.handler.scalar_objects(prefix) {
            let instance = object.child(0);
            object
                .validate_for_wire()
                .and_then(|_| instance.validate_for_wire())
                .map_err(|error| {
                    Error::Config(format!("invalid scalar object {object} ({error})").into())
                        .boxed()
                })?;
            if !instance.starts_with(prefix) {
                return Err(Error::Config(
                    format!("scalar instance {instance} outside read handler prefix {prefix}")
                        .into(),
                )
                .boxed());
            }
            // The longest registration owning .0 supplies its declaration.
            if !(prefix.len() + 1..=instance.len())
                .any(|len| prefixes.contains(&instance.arcs()[..len]))
            {
                objects.push(object);
            }
        }
    }
    objects.sort_unstable();
    objects.dedup();
    for [first, second] in objects.array_windows() {
        if second.starts_with(first) {
            return Err(Error::Config(
                format!("nested scalar objects {first} and {second}").into(),
            )
            .boxed());
        }
    }
    Ok(objects.into_boxed_slice())
}

pub(super) fn prepare_application(mut config: ApplicationConfig) -> Result<Arc<AgentInner>> {
    let local_engine = config.local_engine;
    let security_context = config
        .security_context
        .attach(&local_engine, false, false)?;
    let state = Arc::new(AgentState {
        local_engine,
        max_message_size: config.max_message_size,
        decode_config: config.decode_config,
    });

    for mib in BUILTIN_MIBS {
        if config.disabled_builtins.contains(&mib) {
            continue;
        }
        let handler: Arc<dyn MibHandler> = match mib {
            BuiltinMib::SnmpEngine => Arc::new(builtins::SnmpEngineHandler {
                state: Arc::clone(&state),
            }),
            BuiltinMib::UsmStats => Arc::new(builtins::UsmStatsHandler {
                state: Arc::clone(&state),
            }),
            BuiltinMib::MpdStats => Arc::new(builtins::MpdStatsHandler {
                state: Arc::clone(&state),
            }),
        };
        config.handlers.push(RegisteredHandler::new(
            Oid::from_slice(mib.prefix()),
            handler,
        ));
    }

    // Sort handlers by prefix length (longest first) for matching
    config
        .handlers
        .sort_by_key(|h| std::cmp::Reverse(h.prefix.len()));
    let registrations: HashMap<_, _> = config
        .handlers
        .iter()
        .enumerate()
        .map(|(index, handler)| (handler.prefix.arcs(), index))
        .collect();

    // Record the nearest registered parent. Skipping its direct children
    // also skips their descendants without probing the parent again.
    let parents: Vec<_> = config
        .handlers
        .iter()
        .map(|handler| {
            let arcs = handler.prefix.arcs();
            (0..arcs.len())
                .rev()
                .find_map(|len| registrations.get(&arcs[..len]).copied())
        })
        .collect();
    drop(registrations);
    for (index, parent) in parents.into_iter().enumerate() {
        if let Some(parent) = parent {
            let prefix = config.handlers[index].prefix.clone();
            config.handlers[parent].child_prefixes.push(prefix);
        }
    }
    for handler in &mut config.handlers {
        handler.child_prefixes.sort_unstable();
    }

    Ok(Arc::new(AgentInner {
        command_stop: config.command_stop,
        command_admission_gate: std::sync::Mutex::new(()),
        task_changed: Arc::new(tokio::sync::Notify::new()),
        communities: config.communities,
        security_context,
        scalar_objects: config.scalar_objects,
        handlers: config.handlers,
        set_handler: config.set_handler,
        command_contexts: config.command_contexts,
        state,
        command_gate: tokio::sync::RwLock::new(()),
        concurrency_limit: config.concurrency_limit,
        authorization: config.authorization,
        cancel: config.cancel,
        run_orphaned: AtomicBool::new(false),
        active_request_tasks: AtomicUsize::new(0),
        next_request_task_id: AtomicU64::new(1),
        request_registry: std::sync::Mutex::new(RequestRegistry::default()),
        response_send_timeout: config.response_send_timeout,
        request_deadline: config.request_deadline,
        shutdown_policy: config.shutdown_policy,
        #[cfg(test)]
        response_send_gate: std::sync::Mutex::new(None),
        #[cfg(test)]
        response_sends_started: AtomicU32::new(0),
        #[cfg(test)]
        received_datagrams: AtomicU32::new(0),
        #[cfg(test)]
        receive_errors: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
        #[cfg(test)]
        receive_attempts: Arc::new(AtomicU32::new(0)),
    }))
}

#[cfg(test)]
#[path = "scalar_tests.rs"]
mod scalar_tests;
