use super::*;

pub(super) async fn send_before_deadline(
    deadline: tokio::time::Instant,
    send: impl Future<Output = Result<()>>,
    expired: impl Fn() -> Box<Error>,
) -> Result<()> {
    tokio::pin!(send);
    // An I/O wakeup can precede the timer tick even after the deadline.
    // Check before each poll that could write, including the first.
    let send = std::future::poll_fn(|cx| {
        if tokio::time::Instant::now() >= deadline {
            std::task::Poll::Ready(Err(expired()))
        } else {
            send.as_mut().poll(cx)
        }
    });
    tokio::time::timeout_at(deadline, send)
        .await
        .unwrap_or_else(|_| Err(expired()))
}

/// Internal interface between the SNMP client and a prepared manager peer.
pub(crate) trait RequestTransport: Send + Sync {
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
            let deadline = tokio::time::Instant::now()
                .checked_add(timeout)
                .ok_or_else(|| {
                    Error::Config(
                        "transport send timeout exceeds the representable deadline".into(),
                    )
                    .boxed()
                })?;
            send_before_deadline(deadline, self.send(data), || {
                Error::Timeout(crate::Timeout::new(self.peer_addr(), timeout, 0)).boxed()
            })
            .await
        }
    }

    /// Send owned encoded request data and wait until the validator accepts a response.
    ///
    /// This is the required complete request/response extension hook. The
    /// implementation must install the primary identity and every alias before
    /// sending, finish admission and writing by the send deadline,
    /// retain candidates through the registration’s response deadline, and remove all registration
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

    /// Wait for endpoint shutdown while the client is between transport operations.
    /// Test peers without an endpoint lifecycle can remain pending.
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

    /// Check the selected originator without probing local interfaces or routes.
    fn trap_v1_address(&self) -> Result<crate::TrapV1Address> {
        let source = self.notification_source_ipv4()?;
        if source.is_multicast() || source.is_broadcast() {
            return Err(
                Error::Config("SNMPv1 Trap originator cannot be a group address".into()).boxed(),
            );
        }
        Ok(crate::TrapV1Address::Originator(source))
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
