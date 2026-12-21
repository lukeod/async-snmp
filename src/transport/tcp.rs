//! Session-owned TCP framing, correlation and serialized complete-message writes.
//!
//! A session has one reader and one writer, driven by its owned [`TcpRunner`].
//! Requests register before entering the bounded write queue and validate
//! responses in their own futures. Cancellation removes a registration without
//! dropping the reader. Started writes finish under their original deadline or
//! close the session; messages never interleave. There is no reconnect or replay.
//!
//! [`TcpTransportBuilder::prepare`] performs setup without spawning. Supplied
//! streams retain their original Tokio registration and socket options. Explicit
//! spawn conveniences return a [`RunningTcpSession`] owner. `connect` conveniences
//! retain their task with the public session lifetime and expose [`TcpControl`].
//!
//! To adopt an existing connection, see [`TcpTransportBuilder::from_stream`].

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, DropGuard};

use super::framing::{BerFramer, BufferBudget};
use super::udp_core::UdpCore;
use super::{Candidate, CorrelationEnvelope, RequestRegistration, RequestTransport};
use crate::client::{ConstructionDeadline, IntoTarget, Target};
use crate::error::{ConstructionStage, Error, Result};
use crate::message_size::ReceiveLimits;

const DEFAULT_MAX_MESSAGE_SIZE: usize = 10 * 1024 * 1024;

/// Service-wide limits carried by both accepted and configured TCP sessions.
#[derive(Clone, Debug)]
pub(crate) struct TcpServiceSettings {
    pub(crate) budget: Arc<BufferBudget>,
    pub(crate) overload_timeout: Duration,
}

#[derive(Clone)]
pub(crate) struct TcpSessionSettings {
    pub(crate) service: TcpServiceSettings,
    pub(crate) application: Arc<Semaphore>,
}

/// TCP frame, queue and execution limits. Limits are per session; listener
/// supervisors additionally bound the number and aggregate capacity of sessions.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TcpOptions {
    /// Maximum complete incoming frame and advertised receive size; default 10 MiB.
    pub receive_capacity: usize,
    /// Maximum exact outgoing message size; default 10 MiB.
    pub send_capacity: usize,
    /// Concurrent exchanges on a standalone manager connection (default 64).
    /// Waiting consumes the exchange deadline. Listener sessions never initiate exchanges.
    pub max_in_flight: usize,
    /// Inbound application tasks per accepted/configured session; default 16.
    pub max_application_in_flight: usize,
    /// Complete writes waiting for the writer; default 32.
    pub write_queue_capacity: usize,
    /// Aggregate buffered inbound/outbound bytes, including parked and validating
    /// candidates; default 32 MiB. Accepted caller-owned results are excluded.
    /// Reserves `send_capacity` for outgoing messages; the remainder is inbound.
    /// Must accommodate `receive_capacity + send_capacity`.
    pub max_buffered_bytes: usize,
    /// Complete a started BER header within this duration; default 5 seconds.
    pub header_timeout: Duration,
    /// Complete a declared BER body within this duration; default 30 seconds.
    pub body_timeout: Duration,
    /// Total queue/write budget for send-only operations, and upper bound for
    /// individual writes; default 5 seconds. Exchange deadlines may be shorter.
    pub write_timeout: Duration,
}
impl Default for TcpOptions {
    fn default() -> Self {
        Self {
            receive_capacity: DEFAULT_MAX_MESSAGE_SIZE,
            send_capacity: DEFAULT_MAX_MESSAGE_SIZE,
            max_in_flight: 64,
            max_application_in_flight: 16,
            write_queue_capacity: 32,
            max_buffered_bytes: 32 * 1024 * 1024,
            header_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(5),
        }
    }
}
impl TcpOptions {
    pub(crate) fn validate(&self) -> Result<ReceiveLimits> {
        let limits = ReceiveLimits::tcp(self.receive_capacity)
            .map_err(|error| Error::Config(error.to_string().into()).boxed())?;
        if self.max_application_in_flight == 0
            || self.max_application_in_flight > Semaphore::MAX_PERMITS
            || self.max_in_flight == 0
            || self.max_in_flight > Semaphore::MAX_PERMITS
            || self.write_queue_capacity == 0
            || self.write_queue_capacity > Semaphore::MAX_PERMITS
        {
            return Err(Error::Config(
                "TCP concurrency and queue capacities must be nonzero and representable".into(),
            )
            .boxed());
        }
        if self.max_buffered_bytes > u32::MAX as usize
            || self.max_buffered_bytes > Semaphore::MAX_PERMITS
            || self
                .receive_capacity
                .checked_add(self.send_capacity)
                .is_none_or(|sum| self.max_buffered_bytes < sum)
        {
            return Err(Error::Config(
                "TCP buffered-byte capacity must fit semaphore accounting and both message limits"
                    .into(),
            )
            .boxed());
        }
        for (duration, name) in [
            (self.header_timeout, "TCP header timeout"),
            (self.body_timeout, "TCP body timeout"),
            (self.write_timeout, "TCP write timeout"),
        ] {
            if duration.is_zero() {
                return Err(Error::Config(format!("{name} must be nonzero").into()).boxed());
            }
            tcp_deadline(duration, name)?;
        }
        Ok(limits)
    }

    fn session_budget(&self) -> Result<Arc<BufferBudget>> {
        let budget = Arc::new(BufferBudget::new(self.max_buffered_bytes));
        self.reserve_buffer_budget(&budget)?;
        Ok(budget)
    }

    pub(super) fn reserve_buffer_budget(&self, budget: &BufferBudget) -> Result<()> {
        budget.reserve(
            self.max_buffered_bytes - self.send_capacity,
            self.send_capacity,
        )
    }
}

/// Prepare a connected or accepted TCP session. A supplied stream conflicts
/// with target, connect timeout and pre-connect socket configuration.
#[derive(Debug, Default)]
pub struct TcpTransportBuilder {
    observation: super::observation::Observation,
    target: Option<SocketAddr>,
    stream: Option<TcpStream>,
    socket: Option<TcpSocket>,
    connect_timeout: Option<Duration>,
    options: TcpOptions,
    service: Option<TcpServiceSettings>,
    endpoint_id: Option<crate::EndpointId>,
}
impl TcpTransportBuilder {
    /// Observe this session with bounded metadata events and aggregate I/O counters.
    #[must_use]
    pub fn observer(mut self, observer: super::TransportObserver) -> Self {
        self.observation = super::observation::Observation(Some(observer));
        self
    }
    pub(crate) fn observation(mut self, observation: super::observation::Observation) -> Self {
        self.observation = observation;
        self
    }

    pub(crate) fn managed(
        mut self,
        service: TcpServiceSettings,
        endpoint_id: crate::EndpointId,
    ) -> Self {
        self.service = Some(service);
        self.endpoint_id = Some(endpoint_id);
        self
    }

    /// Create default configuration.
    pub fn new() -> Self {
        Self::default()
    }
    /// Configure an outbound connection target.
    #[must_use]
    pub fn target(mut self, target: SocketAddr) -> Self {
        self.target = Some(target);
        self
    }
    /// Adopt a connected Tokio TCP stream.
    ///
    /// Use this method when your application already opened the connection or
    /// accepted it on a listener. The session runner takes over reading and
    /// writing the stream. It keeps the stream's socket options and Tokio I/O
    /// registration. Keep the original I/O runtime running, including when you
    /// use [`Self::spawn_on`] to run the session on a different runtime.
    ///
    /// Give a managed service a listener with
    /// [`crate::ListenerSource::tcp_listener`] if it should accept connections.
    /// To configure a socket and have this builder connect it, use
    /// [`Self::from_socket`].
    ///
    /// # Example
    ///
    /// Send an Inform on an existing stream connected to a receiver that accepts
    /// the `public` community over TCP.
    ///
    /// ```rust,no_run
    /// use async_snmp::{Auth, ClientBuilder, TcpTransport, oid};
    /// use tokio::net::TcpStream;
    ///
    /// async fn send_inform(stream: TcpStream) -> async_snmp::Result<()> {
    ///     let session = TcpTransport::builder().from_stream(stream).spawn().await?;
    ///     let client = ClientBuilder::new(Auth::v2c("public"))
    ///         .with_peer(session.transport())?;
    ///     let cold_start = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    ///     client.send_inform(&cold_start, 0, vec![]).await?;
    ///     session.shutdown().await
    /// }
    /// ```
    #[must_use]
    pub fn from_stream(mut self, stream: TcpStream) -> Self {
        self.stream = Some(stream);
        self
    }
    /// Adopt a Tokio TCP socket before connecting it.
    ///
    /// Use this method to set the local bind address or socket options for an
    /// outbound connection. Set the remote address with [`Self::target`] or
    /// pass a resolved address to [`Self::connect_until`].
    /// Preparation connects the socket and registers the resulting stream with
    /// the Tokio I/O runtime that polls [`Self::prepare`]. If you already have
    /// a connection, pass its stream to [`Self::from_stream`].
    #[must_use]
    pub fn from_socket(mut self, socket: TcpSocket) -> Self {
        self.socket = Some(socket);
        self
    }
    /// Configure all session limits.
    #[must_use]
    pub fn options(mut self, options: TcpOptions) -> Self {
        self.options = options;
        self
    }
    /// Bound initial connection establishment.
    #[must_use]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }
    /// Set complete incoming frame size and SNMPv3 receive advertisement.
    #[must_use]
    pub fn receive_capacity(mut self, size: usize) -> Self {
        self.options.receive_capacity = size;
        self
    }
    /// Set exact outgoing message capacity.
    #[must_use]
    pub fn send_capacity(mut self, size: usize) -> Self {
        self.options.send_capacity = size;
        self
    }
    /// Bound concurrent exchanges.
    #[must_use]
    pub fn max_in_flight(mut self, count: usize) -> Self {
        self.options.max_in_flight = count;
        self
    }
    /// Bound the writer queue.
    #[must_use]
    pub fn write_queue_capacity(mut self, count: usize) -> Self {
        self.options.write_queue_capacity = count;
        self
    }
    /// Bound owned message bytes across reads, candidates and writes.
    #[must_use]
    pub fn max_buffered_bytes(mut self, bytes: usize) -> Self {
        self.options.max_buffered_bytes = bytes;
        self
    }
    /// Bound completion of a started BER header.
    #[must_use]
    pub fn header_timeout(mut self, timeout: Duration) -> Self {
        self.options.header_timeout = timeout;
        self
    }
    /// Bound completion of a declared BER body.
    #[must_use]
    pub fn body_timeout(mut self, timeout: Duration) -> Self {
        self.options.body_timeout = timeout;
        self
    }
    /// Bound individual writes and default send-only operations.
    #[must_use]
    pub fn write_timeout(mut self, timeout: Duration) -> Self {
        self.options.write_timeout = timeout;
        self
    }

    pub(crate) fn validate_config(
        &self,
        shared_budget: Option<&BufferBudget>,
    ) -> Result<(ReceiveLimits, Option<Instant>)> {
        let connect_deadline = self
            .connect_timeout
            .map(|duration| tcp_deadline(duration, "TCP connect timeout"))
            .transpose()?;
        let limits = self.options.validate()?;
        if let Some(budget) = shared_budget {
            self.options.reserve_buffer_budget(budget)?;
        }
        if self.stream.is_some() {
            if self.target.is_some() || self.socket.is_some() || self.connect_timeout.is_some() {
                return Err(Error::Config(
                    "supplied TCP stream conflicts with target, socket or connect timeout".into(),
                )
                .boxed());
            }
        } else if self.target.is_none() {
            return Err(Error::Config("TCP target or connected stream is required".into()).boxed());
        }
        Ok((limits, connect_deadline))
    }

    /// Validate and establish initial resources, without creating background tasks.
    /// Packaging a registered supplied stream requires no entered Tokio runtime.
    pub async fn prepare(mut self) -> Result<PreparedTcpSession> {
        let started = Instant::now();
        let (limits, connect_deadline) =
            self.validate_config(self.service.as_ref().map(|service| service.budget.as_ref()))?;
        let budget = self.options.session_budget()?;
        let stream = if let Some(stream) = self.stream.take() {
            stream
        } else {
            let target = self.target.expect("validated outbound TCP target");
            let connect = connect_stream(target, self.socket.take());
            if let Some(deadline) = connect_deadline {
                if Instant::now() >= deadline {
                    return Err(construction_timeout(target, started));
                }
                match tokio::time::timeout_at(deadline, connect).await {
                    Ok(result) if Instant::now() < deadline => result?,
                    _ => return Err(construction_timeout(target, started)),
                }
            } else {
                connect.await?
            }
        };
        self.prepare_stream(stream, limits, budget)
    }

    fn prepare_stream(
        &self,
        stream: TcpStream,
        limits: ReceiveLimits,
        budget: Arc<BufferBudget>,
    ) -> Result<PreparedTcpSession> {
        let unknown = "0.0.0.0:0".parse().unwrap();
        let target = stream.peer_addr().map_err(|source| {
            Error::Network {
                target: unknown,
                source,
            }
            .boxed()
        })?;
        let local_addr = stream
            .local_addr()
            .map_err(|source| Error::Network { target, source }.boxed())?;
        let (writes, receiver) = mpsc::channel(self.options.write_queue_capacity);
        let state = Arc::new(SessionState {
            observation: self.observation.clone(),
            endpoint_id: self.endpoint_id.unwrap_or_default(),
            session_id: crate::SessionId::new(),
            target,
            local_addr,
            receive_limits: limits,
            options: self.options.clone(),
            role: match self.service.clone() {
                Some(service) => SessionRole::Listener(TcpSessionSettings {
                    service,
                    application: Arc::new(Semaphore::new(self.options.max_application_in_flight)),
                }),
                None => SessionRole::Manager {
                    core: Arc::new(
                        UdpCore::for_stream().with_observation(self.observation.clone()),
                    ),
                    in_flight: Semaphore::new(self.options.max_in_flight),
                },
            },
            shutdown: CancellationToken::new(),
            complete: CancellationToken::new(),
            admission: Mutex::new(SessionAdmission {
                open: true,
                receive_capacity: None,
            }),
            status: Mutex::new(TcpStatus::Prepared),
            terminal_error: Mutex::new(None),
            budget,
            #[cfg(test)]
            stall_write_after: Default::default(),
        });
        let transport = TcpTransport {
            inner: Arc::new(TcpTransportInner {
                _lease: state.shutdown.clone().drop_guard(),
                state: state.clone(),
                writes,
                task: tokio::sync::Mutex::new(None),
            }),
        };
        let weak_transport = Arc::downgrade(&transport.inner);
        Ok(PreparedTcpSession {
            transport,
            runner: TcpRunner {
                stream,
                writes: receiver,
                cleanup: SessionCleanup(state),
                transport: weak_transport,
                dispatch: None,
            },
        })
    }
    /// Prepare and explicitly spawn the session on the current runtime.
    pub async fn spawn(self) -> Result<RunningTcpSession> {
        Ok(self.prepare().await?.spawn())
    }
    /// Prepare the session where this future is polled, then spawn its runner
    /// on `runtime`.
    ///
    /// Connecting registers the resulting stream with the polling Tokio
    /// runtime's I/O driver, including when a pre-connect socket is supplied.
    /// A configured connect timeout also uses timers on that runtime. A
    /// supplied connected stream keeps its existing registration. Keep the
    /// stream's I/O runtime alive and driven while the session is in use.
    /// The runner uses framing and write timers on `runtime`.
    pub async fn spawn_on(self, runtime: &tokio::runtime::Handle) -> Result<RunningTcpSession> {
        Ok(self.prepare().await?.spawn_on(runtime))
    }
    /// Connect and retain the driver with the public session lifetime. Its result
    /// is observable through the returned handle's control.
    pub async fn connect(self, target: SocketAddr) -> Result<TcpTransport> {
        Ok(self.target(target).spawn().await?.into_managed())
    }

    /// Connect in resolver order under one absolute Tokio deadline.
    ///
    /// Strings without a port use 161. A resolved address gets one attempt.
    /// The first successful session retains its driver like [`Self::connect`]
    /// and never reconnects. Cancellation or expiry stops waiting, though a
    /// system lookup may still run to completion.
    ///
    /// # Errors
    ///
    /// Invalid options or a preset [`Self::target`], [`Self::connect_timeout`]
    /// or [`Self::from_stream`] yield [`Error::Config`] before lookup or I/O.
    /// A [`Self::from_socket`] socket can only be used with a resolved address.
    /// For a hostname, select one address with [`Target::resolve_until`] first.
    ///
    /// See [`Target::resolve_until`] for resolution errors. If every connection
    /// fails, this returns the last error. [`Error::ConstructionTimeout`] takes
    /// precedence when resolution or an attempt completes at or after the deadline.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use async_snmp::TcpTransport;
    /// use tokio::time::{Duration, Instant};
    ///
    /// # async fn example() -> async_snmp::Result<()> {
    /// let deadline = Instant::now() + Duration::from_secs(2);
    /// let transport = TcpTransport::builder()
    ///     .receive_capacity(65_536)
    ///     .send_capacity(8_192)
    ///     .connect_until("router.example", deadline)
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn connect_until(
        mut self,
        target: impl IntoTarget,
        deadline: Instant,
    ) -> Result<TcpTransport> {
        let target = target.into_target(Some(161))?;
        let deadline = ConstructionDeadline::at(&target, deadline);
        if self.target.is_some() || self.connect_timeout.is_some() || self.stream.is_some() {
            return Err(Error::Config(
                "connect_until conflicts with a preset TCP target, connect timeout or stream"
                    .into(),
            )
            .boxed());
        }
        if self.socket.is_some() && !target.is_resolved() {
            return Err(
                Error::Config("a supplied TCP socket requires a resolved address".into()).boxed(),
            );
        }
        let limits = self.options.validate()?;
        let budget = self.options.session_budget()?;
        let mut socket = self.socket.take();
        let session = deadline
            .connect_tcp_with(Target::lookup_host, |address| {
                let connect = connect_stream(address, socket.take());
                async { self.prepare_stream(connect.await?, limits, budget.clone()) }
            })
            .await?;
        Ok(session.spawn().into_managed())
    }
}

async fn connect_stream(target: SocketAddr, socket: Option<TcpSocket>) -> Result<TcpStream> {
    match socket {
        Some(socket) => socket.connect(target).await,
        None => TcpStream::connect(target).await,
    }
    .map_err(|source| Error::Network { target, source }.boxed())
}

/// Cloneable handle to exactly one TCP session, whether accepted or connected.
/// A closed handle never connects again or selects another session by address.
#[derive(Clone)]
pub struct TcpTransport {
    inner: Arc<TcpTransportInner>,
}
struct TcpTransportInner {
    state: Arc<SessionState>,
    writes: mpsc::Sender<WriteCommand>,
    task: tokio::sync::Mutex<Option<JoinHandle<Result<()>>>>,
    _lease: DropGuard,
}
struct SessionState {
    observation: super::observation::Observation,
    endpoint_id: crate::EndpointId,
    session_id: crate::SessionId,
    target: SocketAddr,
    local_addr: SocketAddr,
    receive_limits: ReceiveLimits,
    options: TcpOptions,
    role: SessionRole,
    shutdown: CancellationToken,
    complete: CancellationToken,
    admission: Mutex<SessionAdmission>,
    status: Mutex<TcpStatus>,
    terminal_error: Mutex<Option<Arc<Error>>>,
    budget: Arc<BufferBudget>,
    #[cfg(test)]
    stall_write_after: std::sync::OnceLock<usize>,
}

enum SessionRole {
    Manager {
        core: Arc<UdpCore>,
        in_flight: Semaphore,
    },
    Listener(TcpSessionSettings),
}

struct SessionAdmission {
    open: bool,
    receive_capacity: Option<crate::ReceiveCapacityRegistration>,
}

impl SessionState {
    fn close(&self) {
        {
            let mut admission = self.admission.lock().unwrap();
            admission.open = false;
            drop(admission.receive_capacity.take());
        }
        self.shutdown.cancel();
        if let SessionRole::Manager { core, .. } = &self.role {
            core.close();
        }
    }
    fn closed_error(&self) -> Box<Error> {
        self.terminal_failure().unwrap_or_else(|| {
            Error::Closed {
                target: self.target,
            }
            .boxed()
        })
    }
    fn terminal_failure(&self) -> Option<Box<Error>> {
        self.terminal_error.lock().unwrap().as_ref().map(|source| {
            Error::SharedOperation {
                source: source.clone(),
            }
            .boxed()
        })
    }
    fn record_failure(&self, source: Box<Error>) {
        // Admission and I/O can fail concurrently. Publish the first cause
        // before waking any senders waiting for this session.
        self.terminal_error.lock().unwrap().get_or_insert_with(|| {
            Arc::new(Error::Session {
                endpoint_id: self.endpoint_id,
                session_id: self.session_id,
                local_addr: self.local_addr,
                peer_addr: self.target,
                source,
            })
        });
    }
    fn fail(&self, source: Box<Error>) {
        self.record_failure(source);
        self.close();
    }

    fn interrupted_join(&self) -> Box<Error> {
        Error::Network {
            target: self.target,
            source: std::io::Error::new(std::io::ErrorKind::Interrupted, "TCP runner interrupted"),
        }
        .boxed()
    }

    fn join_result(&self, result: std::result::Result<Result<()>, JoinError>) -> Result<()> {
        match result {
            Ok(result) => result,
            Err(error) if error.is_cancelled() => Err(self.interrupted_join()),
            Err(error) => {
                *self.status.lock().unwrap() = TcpStatus::Failed(error.to_string().into());
                Err(Error::Network {
                    target: self.target,
                    source: std::io::Error::other(error),
                }
                .boxed())
            }
        }
    }
}
struct SessionCleanup(Arc<SessionState>);
impl Drop for SessionCleanup {
    fn drop(&mut self) {
        self.0.close();
        let mut status = self.0.status.lock().unwrap();
        if matches!(*status, TcpStatus::Prepared | TcpStatus::Running) {
            *status = TcpStatus::Interrupted;
        }
        self.0.complete.cancel();
    }
}

/// Coalesced session status, independent of response consumption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpStatus {
    /// Prepared, with an unpolled runner.
    Prepared,
    /// Reader and writer are being driven.
    Running,
    /// The runner completed normally, including clean peer EOF.
    Stopped,
    /// The runner was dropped before completing, including task cancellation.
    Interrupted,
    /// Terminal framing or socket failure, or a panic reported by joining.
    Failed(Arc<str>),
}

/// Prepared session and its unstarted, single-use runner.
#[must_use = "drive or drop the runner"]
pub struct PreparedTcpSession {
    transport: TcpTransport,
    runner: TcpRunner,
}
impl PreparedTcpSession {
    /// Separate public lifetime ownership from driver ownership.
    pub fn into_parts(self) -> (TcpTransport, TcpRunner) {
        (self.transport, self.runner)
    }
    /// Spawn and retain a running owner.
    pub fn spawn(self) -> RunningTcpSession {
        self.spawn_on(&tokio::runtime::Handle::current())
    }
    /// Spawn without migrating the supplied stream's Tokio registration.
    pub fn spawn_on(self, runtime: &tokio::runtime::Handle) -> RunningTcpSession {
        let (transport, runner) = self.into_parts();
        RunningTcpSession {
            transport,
            task: Some(runtime.spawn(runner.run())),
        }
    }
}

/// Owned session driver. Its reader and writer are polled concurrently by one
/// supervisor future; there are no detached child tasks. Cleanup is owned before
/// `run` is polled, so abort or unpolled drop wakes pending exchanges.
#[must_use = "drive or drop the runner"]
pub struct TcpRunner {
    stream: TcpStream,
    writes: mpsc::Receiver<WriteCommand>,
    cleanup: SessionCleanup,
    transport: std::sync::Weak<TcpTransportInner>,
    pub(super) dispatch: Option<Arc<super::dispatch::ListenerDispatch>>,
}
impl TcpRunner {
    // A configured session can close independently of its supervising service.
    pub(crate) fn register_receive_capacity(&self, engine: &crate::LocalEngine) {
        let state = &self.cleanup.0;
        state.admission.lock().unwrap().receive_capacity =
            Some(engine.register_receive_capacity(state.receive_limits.advertised()));
    }

    /// Drive complete-message reads and serialized writes until terminal shutdown.
    /// The runtime owning the socket registration must remain alive and driven.
    pub async fn run(self) -> Result<()> {
        let Self {
            stream,
            writes,
            cleanup,
            transport,
            dispatch,
        } = self;
        let state = &cleanup.0;
        *state.status.lock().unwrap() = TcpStatus::Running;
        let (read, write) = stream.into_split();
        // The dispatcher owns admitted notifications. Keep it alive if the
        // writer fails or the session closes while an ACK is pending.
        let mut dispatcher = JoinSet::new();
        let result = tokio::select! {
            biased;
            () = state.shutdown.cancelled() => Ok(()),
            result = read_loop(read, state, transport, dispatch, &mut dispatcher) => result,
            result = write_loop(write, writes, state) => result,
        };
        match result {
            Ok(()) => state.close(),
            Err(source) => state.fail(source),
        }
        if let Some(Err(error)) = dispatcher.join_next().await {
            state.fail(dispatch_error(error));
        }
        if let Some(error) = state.terminal_failure() {
            *state.status.lock().unwrap() = TcpStatus::Failed(Arc::from(error.to_string()));
            Err(error)
        } else {
            *state.status.lock().unwrap() = TcpStatus::Stopped;
            Ok(())
        }
    }
}

/// Running session owner. Drop requests shutdown; join observes its result.
#[must_use = "dropping the running owner requests shutdown"]
pub struct RunningTcpSession {
    transport: TcpTransport,
    task: Option<JoinHandle<Result<()>>>,
}
impl std::ops::Deref for RunningTcpSession {
    type Target = TcpTransport;
    fn deref(&self) -> &TcpTransport {
        &self.transport
    }
}
impl Drop for RunningTcpSession {
    fn drop(&mut self) {
        if self.task.is_some() {
            self.transport.control().request_shutdown();
        }
    }
}
impl RunningTcpSession {
    /// Clone a handle selecting this exact session.
    pub fn transport(&self) -> TcpTransport {
        self.transport.clone()
    }
    /// Access retained task status or abort it.
    pub fn task(&self) -> &JoinHandle<Result<()>> {
        self.task.as_ref().expect("running task retained")
    }
    /// Join without initiating shutdown.
    pub async fn join(mut self) -> Result<()> {
        let result = self.task.as_mut().expect("running task retained").await;
        self.task.take();
        self.transport.inner.state.join_result(result)
    }
    /// Request shutdown and join the driver.
    pub async fn shutdown(self) -> Result<()> {
        self.control().request_shutdown();
        self.join().await
    }
    fn into_managed(mut self) -> TcpTransport {
        *self
            .transport
            .inner
            .task
            .try_lock()
            .expect("new session task slot") = self.task.take();
        self.transport.clone()
    }
}

/// Cloneable lifecycle authority for one session.
///
/// An agent or notification receiver continues running when an accepted or
/// configured session ends, even if it was the only connection. The service
/// removes the session from its live list. Retain a control before starting
/// the service to observe a configured peer's early disconnect. [`Self::join`]
/// reports that session's outcome. Applications decide whether to reconnect.
#[derive(Clone)]
pub struct TcpControl {
    transport: TcpTransport,
    service_lease: Option<Arc<dyn Send + Sync>>,
}
impl TcpControl {
    pub(crate) fn with_service_lease(mut self, lease: Arc<dyn Send + Sync>) -> Self {
        self.service_lease = Some(lease);
        self
    }

    /// Identity of this connection, unique within the process.
    pub fn session_id(&self) -> crate::SessionId {
        self.transport.session_id()
    }

    /// Identity of the listener or configured endpoint.
    pub fn endpoint_id(&self) -> crate::EndpointId {
        self.transport.endpoint_id()
    }

    /// Local address of this connection.
    pub fn local_addr(&self) -> SocketAddr {
        self.transport.local_addr()
    }

    /// Remote address of this connection.
    pub fn peer_addr(&self) -> SocketAddr {
        self.transport.peer_addr()
    }

    /// Advertised and accepted input sizes.
    pub fn receive_limits(&self) -> ReceiveLimits {
        self.transport.receive_limits()
    }

    /// Maximum encoded message size for writes.
    pub fn send_capacity(&self) -> usize {
        self.transport.send_capacity()
    }

    #[cfg(test)]
    pub(crate) fn test_stall_write_after(&self, bytes: usize) {
        self.transport
            .inner
            .state
            .stall_write_after
            .set(bytes)
            .unwrap();
    }

    /// Request terminal shutdown without waiting for an unpolled runner.
    pub fn request_shutdown(&self) {
        self.transport.inner.state.close();
    }
    /// Whether shutdown has been requested or the driver terminated.
    pub fn is_shutdown(&self) -> bool {
        self.transport.inner.state.shutdown.is_cancelled()
    }
    /// Observe current driver state.
    pub fn status(&self) -> TcpStatus {
        self.transport.inner.state.status.lock().unwrap().clone()
    }
    /// Wait for driver completion. An unstarted runner must be driven or dropped.
    pub async fn wait_closed(&self) {
        self.transport.inner.state.complete.cancelled().await;
    }
    /// Request shutdown and wait for completion.
    pub async fn shutdown(&self) {
        self.request_shutdown();
        self.wait_closed().await;
    }
    /// Join a driver retained by a connect convenience; explicit owners expose
    /// their own `join`. Errors remain visible in status after a previous join.
    /// An interrupted runner reports an I/O interruption on every join.
    pub async fn join(&self) -> Result<()> {
        let state = &self.transport.inner.state;
        let mut task = self.transport.inner.task.lock().await;
        if let Some(join) = task.as_mut() {
            let result = join.await;
            task.take();
            state.join_result(result)
        } else {
            drop(task);
            self.wait_closed().await;
            match self.status() {
                TcpStatus::Interrupted => Err(state.interrupted_join()),
                TcpStatus::Failed(message) => Err(state.terminal_failure().unwrap_or_else(|| {
                    Error::Network {
                        target: state.target,
                        source: std::io::Error::other(message.to_string()),
                    }
                    .boxed()
                })),
                _ => Ok(()),
            }
        }
    }
}

impl TcpTransport {
    #[cfg(feature = "agent")]
    pub(super) fn closed_token(&self) -> CancellationToken {
        self.inner.state.shutdown.clone()
    }

    /// Address of the prepared peer.
    pub fn peer_addr(&self) -> SocketAddr {
        RequestTransport::peer_addr(self)
    }

    /// Bound local address of this peer's endpoint.
    pub fn local_addr(&self) -> SocketAddr {
        RequestTransport::local_addr(self)
    }

    /// Advertised and accepted input sizes for this peer.
    pub fn receive_limits(&self) -> ReceiveLimits {
        RequestTransport::receive_limits(self)
    }

    /// Exact encoded-send limit for this peer.
    pub fn send_capacity(&self) -> usize {
        RequestTransport::send_capacity(self)
    }

    pub(crate) fn observation(&self) -> &super::observation::Observation {
        &self.inner.state.observation
    }
    /// Configure a session from an outbound target or an owned stream.
    pub fn builder() -> TcpTransportBuilder {
        TcpTransportBuilder::new()
    }
    /// Connect with a driver retained for the public session lifetime.
    pub async fn connect(target: SocketAddr) -> Result<Self> {
        Self::builder().connect(target).await
    }
    /// Connect under a construction deadline.
    pub async fn connect_timeout(target: SocketAddr, timeout: Duration) -> Result<Self> {
        Self::builder()
            .connect_timeout(timeout)
            .connect(target)
            .await
    }
    /// Connect a configured socket and retain its driver. To drive it yourself,
    /// use `builder().from_socket(socket).target(target).prepare()`.
    pub async fn from_socket(
        socket: TcpSocket,
        target: SocketAddr,
        options: TcpOptions,
    ) -> Result<Self> {
        Self::builder()
            .from_socket(socket)
            .target(target)
            .options(options)
            .spawn()
            .await
            .map(RunningTcpSession::into_managed)
    }
    /// Identity of this connection; reconnects always have a different identity.
    pub fn session_id(&self) -> crate::SessionId {
        self.inner.state.session_id
    }
    /// Identity of the owning transport endpoint.
    pub fn endpoint_id(&self) -> crate::EndpointId {
        self.inner.state.endpoint_id
    }
    /// Acquire session-wide shutdown and result observation authority.
    pub fn control(&self) -> TcpControl {
        TcpControl {
            transport: self.clone(),
            service_lease: None,
        }
    }

    async fn before<T>(
        &self,
        deadline: Instant,
        future: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        let state = &self.inner.state;
        let started = Instant::now();
        if state.shutdown.is_cancelled() {
            return Err(state.closed_error());
        }
        if Instant::now() >= deadline {
            return Err(timeout_error(state.target, started.elapsed()));
        }
        tokio::select! {
            biased;
            result = future => result,
            () = state.shutdown.cancelled() => Err(state.closed_error()),
            () = tokio::time::sleep_until(deadline) => Err(timeout_error(state.target, started.elapsed())),
        }
    }

    pub(crate) async fn write_before(&self, data: bytes::Bytes, deadline: Instant) -> Result<()> {
        let state = &self.inner.state;
        let started = Instant::now();
        crate::message_size::enforce_outbound_size(data.len(), state.options.send_capacity)?;
        let cancelled = CancellationToken::new();
        let _cancel_on_drop = cancelled.clone().drop_guard();
        self.before(deadline, async {
            // Reserve a queue slot and byte budget before transferring encoded storage.
            let slot = self
                .inner
                .writes
                .clone()
                .reserve_owned()
                .await
                .map_err(|_| state.closed_error())?;
            let budget = state
                .budget
                .outbound
                .clone()
                .acquire_many_owned(data.len() as u32)
                .await
                .map_err(|_| state.closed_error())?;
            let shared = if let SessionRole::Listener(session) = &state.role {
                Some(
                    session
                        .service
                        .budget
                        .outbound
                        .clone()
                        .acquire_many_owned(data.len() as u32)
                        .await
                        .map_err(|_| state.closed_error())?,
                )
            } else {
                None
            };
            let buffers = super::framing::BufferPermits {
                _local: budget,
                _shared: shared,
            };
            let (complete, result) = oneshot::channel();
            {
                let admission = state.admission.lock().unwrap();
                if !admission.open || state.shutdown.is_cancelled() {
                    return Err(state.closed_error());
                }
                if Instant::now() >= deadline {
                    return Err(timeout_error(state.target, started.elapsed()));
                }
                slot.send(WriteCommand {
                    bytes: data,
                    _buffers: buffers,
                    started,
                    deadline,
                    cancelled,
                    complete,
                });
            }
            match result.await {
                Ok(result) => result,
                Err(_) => {
                    state.shutdown.cancelled().await;
                    Err(state.closed_error())
                }
            }
        })
        .await
    }
}

impl RequestTransport for TcpTransport {
    async fn closed(&self) -> Box<Error> {
        self.inner.state.shutdown.cancelled().await;
        self.inner.state.closed_error()
    }

    async fn send(&self, data: bytes::Bytes) -> Result<()> {
        self.send_with_timeout(data, self.inner.state.options.write_timeout)
            .await
    }
    async fn send_with_timeout(&self, data: bytes::Bytes, duration: Duration) -> Result<()> {
        let deadline = tcp_deadline(duration, "TCP send timeout")?;
        self.write_before(data, deadline).await
    }
    async fn request_with<T, F>(
        &self,
        data: bytes::Bytes,
        registration: RequestRegistration,
        validate: F,
    ) -> Result<T>
    where
        T: Send,
        F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
    {
        let started = Instant::now();
        let result = async {
            let state = &self.inner.state;
            crate::message_size::enforce_outbound_size(data.len(), state.options.send_capacity)?;
            let SessionRole::Manager { core, in_flight } = &state.role else {
                return Err(
                    Error::Config("TCP listener sessions cannot initiate requests".into()).boxed(),
                );
            };
            let deadline = registration.send_deadline;
            let _permit = self
                .before(deadline, async {
                    in_flight.acquire().await.map_err(|_| state.closed_error())
                })
                .await?;
            let registration = {
                let admission = state.admission.lock().unwrap();
                if !admission.open || state.shutdown.is_cancelled() {
                    return Err(state.closed_error());
                }
                core.register(registration, state.target, true)?
            };
            self.write_before(data, deadline).await?;
            // The core offers queued complete responses before closure, permitting a
            // final response followed immediately by EOF or a read failure to complete.
            let result = core
                .wait_for_response_with(&registration, state.target, validate)
                .await;
            result.map_err(|error| {
                if matches!(*error, Error::Closed { .. }) {
                    state.closed_error()
                } else {
                    error
                }
            })
        }
        .await;
        result.map_err(|error| {
            if error.kind() == crate::ErrorKind::Timeout {
                timeout_error(self.peer_addr(), started.elapsed())
            } else {
                error
            }
        })
    }

    fn peer_addr(&self) -> SocketAddr {
        self.inner.state.target
    }
    fn local_addr(&self) -> SocketAddr {
        self.inner.state.local_addr
    }
    fn is_reliable(&self) -> bool {
        true
    }
    fn receive_limits(&self) -> ReceiveLimits {
        self.inner.state.receive_limits
    }
    fn send_capacity(&self) -> usize {
        self.inner.state.options.send_capacity
    }
}

struct WriteCommand {
    bytes: Bytes,
    _buffers: super::framing::BufferPermits,
    started: Instant,
    deadline: Instant,
    cancelled: CancellationToken,
    complete: oneshot::Sender<Result<()>>,
}

async fn read_loop(
    mut read: tokio::net::tcp::OwnedReadHalf,
    state: &Arc<SessionState>,
    transport: std::sync::Weak<TcpTransportInner>,
    roles: Option<Arc<super::dispatch::ListenerDispatch>>,
    dispatcher: &mut JoinSet<()>,
) -> Result<()> {
    let mut framer = BerFramer::new(
        state.receive_limits.accepted(),
        state.options.header_timeout,
        state.options.body_timeout,
        state.budget.inbound.clone(),
    );
    // One queued complete frame, one classifier and one frame under construction.
    // All retain the original session/global byte permits. Protocol work runs
    // in an owned worker, independently from the framing reader and writer.
    let dispatch = if let SessionRole::Listener(session) = &state.role {
        framer = framer.with_shared_budget(
            session.service.budget.inbound.clone(),
            session.service.overload_timeout,
        );
        let roles = roles.ok_or_else(|| {
            Error::Config("managed TCP dispatch is not configured".into()).boxed()
        })?;
        let (sender, receiver) = mpsc::channel(1);
        dispatcher.spawn(dispatch_loop(
            state.clone(),
            session.clone(),
            roles,
            receiver,
        ));
        Some(sender)
    } else {
        None
    };
    loop {
        let frame = tokio::select! { biased;
            joined = dispatcher.join_next(), if !dispatcher.is_empty() => return dispatch_result(joined),
            frame = framer.next(&mut read, state.target) => frame,
        };
        let super::framing::ReceivedFrame {
            bytes: frame,
            permit,
        } = match frame {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(error) => {
                // Record the cause before draining. Admission can time out
                // during the drain, and earlier frames may still need replies.
                state.record_failure(error);
                break;
            }
        };
        let info = crate::ReceivedMessageInfo::tcp(
            state.endpoint_id,
            state.session_id,
            state.local_addr,
            state.target,
            Instant::now(),
            frame.len(),
        );
        state.observation.received(info);
        if let Some(dispatch) = &dispatch {
            let Some(inner) = transport.upgrade() else {
                return Ok(());
            };
            let message = super::ReceivedMessage::tcp(frame, info, TcpTransport { inner });
            tokio::select! { biased;
                joined = dispatcher.join_next() => return dispatch_result(joined),
                sent = dispatch.send((message, permit)) => { if sent.is_err() { return dispatch_result(dispatcher.join_next().await); } }
            }
        } else if let SessionRole::Manager { core, .. } = &state.role {
            if let Some(envelope) = CorrelationEnvelope::parse(&frame)
                && let Some(id) = envelope.request_id(&frame)
            {
                core.deliver_parsed_buffered(
                    id,
                    envelope,
                    crate::ReceivedPacket::new(frame, info),
                    permit,
                );
            } else {
                state
                    .observation
                    .disposition(info, super::MessageDisposition::Malformed);
                core.note_malformed();
                super::trace_missing_correlation_identity(&frame, info);
            }
        }
    }
    // Drain complete listener frames before closing the session.
    drop(dispatch);
    if !dispatcher.is_empty() {
        dispatch_result(dispatcher.join_next().await)?;
    }
    Ok(())
}

async fn dispatch_loop(
    state: Arc<SessionState>,
    session: TcpSessionSettings,
    roles: Arc<super::dispatch::ListenerDispatch>,
    mut receiver: mpsc::Receiver<(super::ReceivedMessage, super::framing::BufferPermits)>,
) {
    let mut tasks = JoinSet::new();
    let admit = async {
        loop {
            tokio::select! {
                biased;
                Some(joined) = tasks.join_next(), if !tasks.is_empty() => joined.map_err(dispatch_error)?,
                message = receiver.recv() => {
                    let Some((message, permit)) = message else { return Ok(()); };
                    roles.dispatch_tcp(message, permit, &session, &mut tasks).await?;
                }
            }
        }
    };
    tokio::select! {
        biased;
        () = state.shutdown.cancelled() => {},
        result = admit => if let Err(error) = result { state.fail(error); },
    }
    drop(receiver);
    // Stop pending admission on closure, but finish each reserved event with
    // its ACK outcome. An aborted runner drops both task sets instead.
    while let Some(joined) = tasks.join_next().await {
        if let Err(error) = joined {
            state.fail(dispatch_error(error));
        }
    }
}

fn dispatch_error(error: JoinError) -> Box<Error> {
    Error::Config(format!("TCP dispatch task failed: {error}").into()).boxed()
}

fn dispatch_result(joined: Option<std::result::Result<(), JoinError>>) -> Result<()> {
    joined
        .ok_or_else(|| Error::Config("TCP dispatcher stopped".into()).boxed())?
        .map_err(dispatch_error)
}

async fn write_loop(
    write: tokio::net::tcp::OwnedWriteHalf,
    mut receiver: mpsc::Receiver<WriteCommand>,
    state: &SessionState,
) -> Result<()> {
    'commands: while let Some(command) = receiver.recv().await {
        if command.cancelled.is_cancelled() {
            continue;
        }
        let deadline = command
            .deadline
            .min(Instant::now() + state.options.write_timeout);
        if Instant::now() >= deadline {
            let _ = command
                .complete
                .send(Err(timeout_error(state.target, command.started.elapsed())));
            continue;
        }
        let write_limit = command.bytes.len();
        #[cfg(test)]
        let write_limit = state
            .stall_write_after
            .get()
            .map_or(write_limit, |limit| write_limit.min(*limit));
        let mut offset = 0;
        while offset < command.bytes.len() {
            let writable = write.writable();
            #[cfg(test)]
            let writable = async {
                if offset == write_limit {
                    std::future::pending::<()>().await;
                }
                writable.await
            };
            let ready = tokio::select! {
                biased;
                () = command.cancelled.cancelled(), if offset == 0 => continue 'commands,
                result = tokio::time::timeout_at(deadline, writable) => result,
            };
            match ready {
                Ok(Ok(())) => {}
                Ok(Err(source)) => {
                    return Err(Error::Network {
                        target: state.target,
                        source,
                    }
                    .boxed());
                }
                Err(_) if offset == 0 => {
                    let _ = command.complete.send(Err(timeout_error(
                        state.target,
                        state.options.write_timeout,
                    )));
                    continue 'commands;
                }
                Err(_) => return Err(timeout_error(state.target, command.started.elapsed())),
            }
            let admission = state.admission.lock().unwrap();
            if !admission.open || state.shutdown.is_cancelled() {
                return Ok(());
            }
            if offset == 0 && command.cancelled.is_cancelled() {
                break;
            }
            if Instant::now() >= deadline {
                if offset == 0 {
                    let _ = command.complete.send(Err(timeout_error(
                        state.target,
                        state.options.write_timeout,
                    )));
                    continue 'commands;
                }
                return Err(timeout_error(state.target, command.started.elapsed()));
            }
            match write.try_write(&command.bytes[offset..write_limit]) {
                Ok(0) => {
                    return Err(Error::Network {
                        target: state.target,
                        source: std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "TCP frame write returned zero",
                        ),
                    }
                    .boxed());
                }
                Ok(written) => offset += written,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(source) => {
                    return Err(Error::Network {
                        target: state.target,
                        source,
                    }
                    .boxed());
                }
            }
        }
        if offset == command.bytes.len() {
            state.observation.sent(super::SentMessageInfo {
                endpoint_id: state.endpoint_id,
                session_id: Some(state.session_id),
                transport: super::TransportKind::Tcp,
                local_addr: state.local_addr,
                peer_addr: state.target,
                sent_at: Instant::now(),
                sent_len: offset,
            });
            let _ = command.complete.send(Ok(()));
        }
    }
    Ok(())
}

fn tcp_deadline(duration: Duration, description: &str) -> Result<Instant> {
    Instant::now().checked_add(duration).ok_or_else(|| {
        Error::Config(format!("{description} exceeds the representable deadline").into()).boxed()
    })
}
fn timeout_error(target: SocketAddr, elapsed: Duration) -> Box<Error> {
    Error::Timeout(crate::Timeout::new(target, elapsed, 0)).boxed()
}
fn construction_timeout(target: SocketAddr, started: Instant) -> Box<Error> {
    Error::ConstructionTimeout {
        target: target.into(),
        stage: ConstructionStage::Connect,
        elapsed: started.elapsed(),
    }
    .boxed()
}
#[cfg(test)]
#[path = "tcp_tests.rs"]
mod tests;
