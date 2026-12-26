//! Request ownership shared by built-in datagrams and application message I/O.

use super::udp_core::{UdpCore, UdpRegistration};
use super::{
    Candidate, CorrelationEnvelope, EndpointId, ProcessingLimits, ReceivedMessageInfo,
    ReceivedPacket, RequestRegistration, RequestTransport, SessionId, session_peer_matches,
};
use crate::{Error, Result};
use bytes::Bytes;
use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Weak},
};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, DropGuard};

/// Moves complete messages for a manager. One supervised driver calls `receive`.
///
/// Sends for independent requests may run concurrently. A cancelled send must
/// leave the adapter usable or close the connection. Stream adapters own framing
/// and must finish a partially written message or close that session.
pub trait MessageIo: Send + Sync {
    /// Transmit a complete encoded message to the selected peer.
    ///
    /// The manager stops polling a pending send on timeout, shutdown or reader
    /// failure. The adapter owns any I/O that outlives the send future. A cancelled
    /// send can leave the outcome of a remote SET unknown.
    ///
    /// During a datagram retry, the manager waits for the send to complete
    /// before validating queued replies to earlier attempts. A blocked retry
    /// can time out with a reply queued or resend a SET the peer already applied.
    fn send(&self, peer: SocketAddr, bytes: Bytes) -> impl Future<Output = Result<()>> + Send;

    /// Receive a complete message and its actual peer address.
    fn receive(&self) -> impl Future<Output = Result<(Bytes, SocketAddr)>> + Send;

    /// Select the local IPv4 originator for a high-level SNMPv1 Trap to this peer.
    /// Return the local unicast address to encode, or `0.0.0.0` for a non-IPv4 transport.
    /// The default requires the caller to specify the header via [`crate::Client::send_v1_trap`].
    fn notification_source_ipv4(&self, _peer: SocketAddr) -> Result<Ipv4Addr> {
        Err(Error::Config(
            "SNMPv1 Trap requires an originator address from the message adapter or send_v1_trap"
                .into(),
        )
        .boxed())
    }
}

/// Library-owned registration and peer selection for an application's I/O.
pub struct MessageManager<I> {
    owners: Arc<DropGuard>,
    inner: Arc<ManagerInner<I>>,
}

struct ManagerInner<I> {
    // Only the driver and active sends own the adapter. Idle handles survive shutdown.
    io: Weak<I>,
    local: SocketAddr,
    endpoint: EndpointId,
    session: Option<(SessionId, SocketAddr)>,
    limits: ProcessingLimits,
    requests: Arc<Semaphore>,
    core: Arc<UdpCore>,
    closed: CancellationToken,
}

/// The sole reader of an application's manager I/O. Dropping it closes its peers.
#[must_use = "run the reader to receive responses"]
pub struct MessageDriver<I> {
    io: Arc<I>,
    inner: Arc<ManagerInner<I>>,
}

/// A target attached to a manager using complete-message I/O.
pub struct MessagePeer<I> {
    owners: Arc<DropGuard>,
    inner: Arc<ManagerInner<I>>,
    target: SocketAddr,
    strict: bool,
}

impl<I> Clone for MessagePeer<I> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            owners: self.owners.clone(),
            target: self.target,
            strict: self.strict,
        }
    }
}

impl<I: MessageIo> MessageManager<I> {
    /// Prepare an unconnected message endpoint. Each receive supplies the actual peer.
    ///
    /// Waiting for a reply during backoff occupies one `max_inflight` slot.
    /// Community requests reacquire a slot for each retry. SNMPv3 retains
    /// the slot across timeout retries. A protocol correction starts a new exchange.
    pub fn datagrams(
        io: I,
        local: SocketAddr,
        limits: ProcessingLimits,
        max_inflight: usize,
    ) -> Result<(Self, MessageDriver<I>)> {
        if limits.receive.advertised().as_usize() > crate::MAX_UDP_PAYLOAD
            || limits.send > crate::MAX_UDP_PAYLOAD
            || limits.receive.accepted() > crate::message_size::UDP_RECEIVE_BUFFER_SIZE
        {
            return Err(
                Error::Config("datagram message limits exceed UDP capacity".into()).boxed(),
            );
        }
        Self::prepare(io, local, None, limits, max_inflight)
    }

    /// Prepare a connected reliable endpoint. Every received frame must come from this peer.
    /// IPv6 peer comparison ignores flow information and preserves meaningful scope IDs.
    pub fn session(
        io: I,
        local: SocketAddr,
        peer: SocketAddr,
        limits: ProcessingLimits,
        max_inflight: usize,
    ) -> Result<(Self, MessageDriver<I>)> {
        Self::prepare(
            io,
            local,
            Some((SessionId::new(), peer)),
            limits,
            max_inflight,
        )
    }

    fn prepare(
        io: I,
        local: SocketAddr,
        session: Option<(SessionId, SocketAddr)>,
        limits: ProcessingLimits,
        max_inflight: usize,
    ) -> Result<(Self, MessageDriver<I>)> {
        if max_inflight == 0 || max_inflight > Semaphore::MAX_PERMITS {
            return Err(Error::Config("manager request capacity is out of range".into()).boxed());
        }
        let io = Arc::new(io);
        let inner = Arc::new(ManagerInner {
            io: Arc::downgrade(&io),
            local,
            endpoint: EndpointId::new(),
            session,
            limits,
            requests: Arc::new(Semaphore::new(max_inflight)),
            core: Arc::new(if session.is_some() {
                UdpCore::for_stream()
            } else {
                UdpCore::new()
            }),
            closed: CancellationToken::new(),
        });
        Ok((
            Self {
                owners: Arc::new(inner.closed.clone().drop_guard()),
                inner: inner.clone(),
            },
            MessageDriver { inner, io },
        ))
    }

    /// Prepare a target before starting the reader.
    pub fn peer(&self, target: SocketAddr) -> Result<MessagePeer<I>> {
        if self
            .inner
            .session
            .is_some_and(|(_, peer)| !session_peer_matches(peer, target))
        {
            return Err(Error::Config("target differs from the connected session".into()).boxed());
        }
        Ok(MessagePeer {
            owners: self.owners.clone(),
            inner: self.inner.clone(),
            target,
            strict: self.inner.session.is_some(),
        })
    }

    /// Request shutdown of the reader and all outstanding work.
    /// After the reader exits and active sends return, idle peers and clients
    /// can remain alive while the adapter and its resources are dropped.
    pub fn close(&self) {
        self.inner.close();
    }
}
impl<I> ManagerInner<I> {
    fn close(&self) {
        self.closed.cancel();
        self.core.close();
    }
}
impl<I> Drop for MessageDriver<I> {
    fn drop(&mut self) {
        self.inner.close();
    }
}
impl<I: MessageIo> MessageDriver<I> {
    /// Read and correlate complete messages until closed or the adapter reports failure.
    ///
    /// On reader failure, requests already waiting for a response can still
    /// validate queued messages within their deadline. A request whose send
    /// is still pending can return [`Error::Closed`] even if a reply was queued.
    pub async fn run(self) -> Result<()> {
        let inner = &self.inner;
        loop {
            tokio::task::consume_budget().await;
            let (data, peer) = tokio::select! {
                biased;
                () = inner.closed.cancelled() => return Ok(()),
                packet = self.io.receive() => packet?,
            };

            let now = Instant::now();
            let info = match inner.session {
                Some((id, expected)) if session_peer_matches(expected, peer) => {
                    ReceivedMessageInfo::tcp(inner.endpoint, id, inner.local, peer, now, data.len())
                }
                Some(_) => {
                    return Err(Error::Config(
                        "received frame from a different session peer".into(),
                    )
                    .boxed());
                }
                None => ReceivedMessageInfo::udp(
                    inner.endpoint,
                    inner.local,
                    peer,
                    None,
                    now,
                    data.len(),
                ),
            };
            if data.len() > inner.limits.receive.accepted() {
                inner.core.note_malformed();
                continue;
            }
            deliver(&inner.core, data, info);
        }
    }
}

pub(super) fn deliver(core: &UdpCore, data: Bytes, info: ReceivedMessageInfo) -> bool {
    if let Some(envelope) = CorrelationEnvelope::parse(&data)
        && let Some(id) = envelope.request_id(&data)
    {
        core.deliver_parsed(id, envelope, data, info);
        true
    } else {
        core.note_malformed();
        super::trace_missing_correlation_identity(&data, info);
        false
    }
}

impl<I> MessagePeer<I> {
    fn io(&self) -> Result<Arc<I>> {
        if !self.inner.closed.is_cancelled()
            && let Some(io) = self.inner.io.upgrade()
        {
            return Ok(io);
        }
        Err(Error::Closed {
            target: self.target,
        }
        .boxed())
    }

    /// Require datagram responses from the configured peer for polling and discovery.
    /// Inform exchanges and sessions always require the configured peer.
    #[must_use]
    pub fn strict_source(mut self, strict: bool) -> Self {
        self.strict = strict || self.inner.session.is_some();
        self
    }
}

impl<I: MessageIo> RequestTransport for MessagePeer<I> {
    fn allows_off_target_responses(&self) -> bool {
        !self.strict
    }

    async fn closed(&self) -> Box<Error> {
        self.inner.closed.cancelled().await;
        Error::Closed {
            target: self.target,
        }
        .boxed()
    }
    fn peer_addr(&self) -> SocketAddr {
        self.target
    }
    fn local_addr(&self) -> SocketAddr {
        self.inner.local
    }
    fn notification_source_ipv4(&self) -> Result<Ipv4Addr> {
        self.io()?.notification_source_ipv4(self.target)
    }
    fn is_reliable(&self) -> bool {
        self.inner.session.is_some()
    }
    fn receive_limits(&self) -> crate::ReceiveLimits {
        self.inner.limits.receive
    }
    fn send_capacity(&self) -> usize {
        self.inner.limits.send
    }
    async fn send(&self, data: Bytes) -> Result<()> {
        crate::message_size::enforce_outbound_size(data.len(), self.send_capacity())?;
        tokio::select! {
            biased;
            error = self.closed() => Err(error),
            result = async { self.io()?.send(self.target, data).await } => result,
        }
    }
    async fn request_with<T, F>(
        &self,
        data: Bytes,
        registration: RequestRegistration,
        validate: F,
    ) -> Result<T>
    where
        T: Send,
        F: FnMut(ReceivedPacket) -> Result<Candidate<T>> + Send,
    {
        crate::message_size::enforce_outbound_size(data.len(), self.send_capacity())?;
        let slot = Exchange {
            core: &self.inner.core,
            requests: &self.inner.requests,
            closed: &self.inner.closed,
            target: self.target,
            strict: self.strict,
        }
        .send_registered(registration, async {
            self.io()?.send(self.target, data).await
        })
        .await?;
        slot.wait_for_response_with(self.target, validate).await
    }
}

pub(super) struct Exchange<'a> {
    pub core: &'a Arc<UdpCore>,
    pub requests: &'a Arc<Semaphore>,
    pub closed: &'a CancellationToken,
    pub target: SocketAddr,
    pub strict: bool,
}

impl Exchange<'_> {
    pub async fn send_registered(
        &self,
        request: RequestRegistration,
        send: impl Future<Output = Result<()>>,
    ) -> Result<UdpRegistration> {
        let started = Instant::now();
        let deadline = request.send_deadline;
        let permit = if request
            .correlation_window
            .as_ref()
            .is_some_and(|window| window.is_registered())
        {
            None
        } else {
            Some(tokio::select! {
                biased;
                () = self.closed.cancelled() => {
                    return Err(Error::Closed { target: self.target }.boxed());
                }
                () = tokio::time::sleep_until(deadline) => {
                    return Err(Error::Timeout(crate::Timeout::new(self.target, started.elapsed(), 0)).boxed());
                }
                permit = self.requests.clone().acquire_owned() => permit.expect("request admission stays open"),
            })
        };
        let slot = self
            .core
            .register_admitted(request, self.target, self.strict, permit)?;
        let send = super::exchange::send_before_deadline(deadline, send, || {
            slot.timeout_error(self.target)
        });
        tokio::select! {
            biased;
            () = self.closed.cancelled() => {
                return Err(Error::Closed { target: self.target }.boxed());
            }
            result = send => result?,
        }
        Ok(slot)
    }
}
