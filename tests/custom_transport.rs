use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_snmp::DecodeConfig;
use async_snmp::{
    Auth, Candidate, Client, ClientConfig, CommunityResponsePolicy, CommunityVersion,
    CorrelationRejection, Error, Oid, RequestRegistration, RequestTransport, ResponseIdentity,
    Retry,
};
use bytes::Bytes;
use tokio::sync::oneshot;

fn deadline_after(timeout: Duration) -> tokio::time::Instant {
    tokio::time::Instant::now() + timeout
}

#[derive(Clone)]
struct ExternalTransport {
    inner: Arc<ExternalTransportInner>,
}

struct ExternalTransportInner {
    endpoint_id: async_snmp::EndpointId,
    peer: SocketAddr,
    local: SocketAddr,
    replies: Mutex<VecDeque<(Bytes, SocketAddr)>>,
    deadlines_armed: AtomicUsize,
    identity_rejections: AtomicUsize,
    validator_calls: AtomicUsize,
}

impl ExternalTransport {
    fn new(peer: SocketAddr, replies: Vec<(Bytes, SocketAddr)>) -> Self {
        Self {
            inner: Arc::new(ExternalTransportInner {
                endpoint_id: async_snmp::EndpointId::new(),
                peer,
                local: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                replies: Mutex::new(replies.into()),
                deadlines_armed: AtomicUsize::new(0),
                identity_rejections: AtomicUsize::new(0),
                validator_calls: AtomicUsize::new(0),
            }),
        }
    }

    fn check_send_capacity(&self, size: usize) -> async_snmp::Result<()> {
        let limit = self.send_capacity();
        if size > limit {
            return Err(Error::OutboundMessageTooLarge { size, limit }.boxed());
        }
        Ok(())
    }
}

impl RequestTransport for ExternalTransport {
    async fn send(&self, data: bytes::Bytes) -> async_snmp::Result<()> {
        self.check_send_capacity(data.len())
    }

    async fn request_with<T, F>(
        &self,
        data: bytes::Bytes,
        registration: RequestRegistration,
        mut validate: F,
    ) -> async_snmp::Result<T>
    where
        T: Send,
        F: FnMut(async_snmp::ReceivedPacket) -> async_snmp::Result<Candidate<T>> + Send,
    {
        self.check_send_capacity(data.len())?;
        self.inner.deadlines_armed.fetch_add(1, Ordering::Relaxed);
        let started = tokio::time::Instant::now();
        let deadline = registration.deadline();
        tokio::time::timeout_at(deadline, self.send(data))
            .await
            .map_err(|_| {
                Error::Timeout(async_snmp::Timeout::new(
                    self.inner.peer,
                    started.elapsed(),
                    0,
                ))
                .boxed()
            })??;

        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Timeout(async_snmp::Timeout::new(
                    self.inner.peer,
                    started.elapsed(),
                    0,
                ))
                .boxed());
            }

            let Some((data, source)) = self.inner.replies.lock().unwrap().pop_front() else {
                return Err(Error::Timeout(async_snmp::Timeout::new(
                    self.inner.peer,
                    started.elapsed(),
                    0,
                ))
                .boxed());
            };
            if data.len() > self.receive_limits().accepted() {
                continue;
            }
            if matches!(
                registration.evaluate_response_identity(&data, source == self.inner.peer),
                ResponseIdentity::Reject(_)
            ) {
                self.inner
                    .identity_rejections
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }

            self.inner.validator_calls.fetch_add(1, Ordering::Relaxed);
            let info = async_snmp::ReceivedMessageInfo::udp(
                self.inner.endpoint_id,
                self.local_addr(),
                source,
                None,
                tokio::time::Instant::now(),
                data.len(),
            );
            match validate(async_snmp::ReceivedPacket::new(data, info))? {
                Candidate::Accept(value) => return Ok(value),
                Candidate::Reject => continue,
            }
        }
    }

    fn peer_addr(&self) -> SocketAddr {
        self.inner.peer
    }

    fn local_addr(&self) -> SocketAddr {
        self.inner.local
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn receive_limits(&self) -> async_snmp::ReceiveLimits {
        async_snmp::UDP_RECEIVE_LIMITS
    }

    fn send_capacity(&self) -> usize {
        async_snmp::MAX_UDP_PAYLOAD
    }
}

#[derive(Clone)]
struct ImmediateResponseTransport {
    inner: Arc<ImmediateResponseTransportInner>,
}

struct ImmediateResponseTransportInner {
    endpoint_id: async_snmp::EndpointId,
    peer: SocketAddr,
    local: SocketAddr,
    response: Bytes,
    pending: Mutex<Option<oneshot::Sender<(Bytes, SocketAddr)>>>,
    unmatched_responses: AtomicUsize,
}

struct ImmediateResponseRegistration {
    inner: Arc<ImmediateResponseTransportInner>,
}

impl Drop for ImmediateResponseRegistration {
    fn drop(&mut self) {
        self.inner.pending.lock().unwrap().take();
    }
}

impl ImmediateResponseTransport {
    fn new(peer: SocketAddr, response: Bytes) -> Self {
        Self {
            inner: Arc::new(ImmediateResponseTransportInner {
                endpoint_id: async_snmp::EndpointId::new(),
                peer,
                local: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                response,
                pending: Mutex::new(None),
                unmatched_responses: AtomicUsize::new(0),
            }),
        }
    }
}

impl RequestTransport for ImmediateResponseTransport {
    async fn send(&self, _data: bytes::Bytes) -> async_snmp::Result<()> {
        let Some(pending) = self.inner.pending.lock().unwrap().take() else {
            self.inner
                .unmatched_responses
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        pending
            .send((self.inner.response.clone(), self.inner.peer))
            .map_err(|_| Error::Config("custom transport registration closed".into()).boxed())
    }

    async fn request_with<T, F>(
        &self,
        data: bytes::Bytes,
        registration: RequestRegistration,
        mut validate: F,
    ) -> async_snmp::Result<T>
    where
        T: Send,
        F: FnMut(async_snmp::ReceivedPacket) -> async_snmp::Result<Candidate<T>> + Send,
    {
        let (sender, receiver) = oneshot::channel();
        assert!(self.inner.pending.lock().unwrap().replace(sender).is_none());
        let _registration = ImmediateResponseRegistration {
            inner: Arc::clone(&self.inner),
        };
        let started = tokio::time::Instant::now();
        let deadline = registration.deadline();
        tokio::time::timeout_at(deadline, self.send(data))
            .await
            .map_err(|_| {
                Error::Timeout(async_snmp::Timeout::new(
                    self.inner.peer,
                    started.elapsed(),
                    0,
                ))
                .boxed()
            })??;
        let (data, source) = tokio::time::timeout_at(deadline, receiver)
            .await
            .map_err(|_| {
                Error::Timeout(async_snmp::Timeout::new(
                    self.inner.peer,
                    started.elapsed(),
                    0,
                ))
                .boxed()
            })?
            .map_err(|_| Error::Config("custom transport response closed".into()).boxed())?;

        assert!(!matches!(
            registration.evaluate_response_identity(&data, source == self.inner.peer),
            ResponseIdentity::Reject(_)
        ));
        let info = async_snmp::ReceivedMessageInfo::udp(
            self.inner.endpoint_id,
            self.local_addr(),
            source,
            None,
            tokio::time::Instant::now(),
            data.len(),
        );
        match validate(async_snmp::ReceivedPacket::new(data, info))? {
            Candidate::Accept(value) => Ok(value),
            Candidate::Reject => Err(Error::MalformedResponse {
                target: self.inner.peer,
            }
            .boxed()),
        }
    }

    fn peer_addr(&self) -> SocketAddr {
        self.inner.peer
    }

    fn local_addr(&self) -> SocketAddr {
        self.inner.local
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn receive_limits(&self) -> async_snmp::ReceiveLimits {
        async_snmp::UDP_RECEIVE_LIMITS
    }

    fn send_capacity(&self) -> usize {
        usize::MAX
    }
}

fn v2c_response(request_id: u8, community: &[u8]) -> Bytes {
    let pdu = [
        0xa2, 0x0b, 0x02, 0x01, request_id, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00,
    ];
    let outer_len = 3 + 2 + community.len() + pdu.len();
    assert!(outer_len < 128);
    assert!(community.len() < 128);

    let mut packet = Vec::with_capacity(outer_len + 2);
    packet.extend_from_slice(&[0x30, outer_len as u8, 0x02, 0x01, 0x01]);
    packet.extend_from_slice(&[0x04, community.len() as u8]);
    packet.extend_from_slice(community);
    packet.extend_from_slice(&pdu);
    Bytes::from(packet)
}

fn v3_identity(msg_id: u8) -> Bytes {
    Bytes::from(vec![
        0x30, 0x08, 0x02, 0x01, 0x03, 0x30, 0x03, 0x02, 0x01, msg_id,
    ])
}

#[tokio::test]
async fn complete_exchange_registers_before_an_immediate_response() {
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 161));
    let response = v2c_response(6, b"public");
    let transport = ImmediateResponseTransport::new(peer, response.clone());
    let registration = RequestRegistration::community(
        6,
        deadline_after(Duration::from_millis(50)),
        CommunityVersion::V2c,
        Bytes::from_static(b"public"),
        CommunityResponsePolicy::Exact,
    );

    let received = transport
        .request_with(
            bytes::Bytes::from_static(b"request"),
            registration,
            |packet| {
                let (data, source) = packet.into_parts();
                Ok(Candidate::Accept((data, source)))
            },
        )
        .await
        .unwrap();

    assert_eq!(received.0, response);
    assert_eq!(received.1.peer_addr(), peer);
    assert_eq!(received.1.received_len(), response.len());
    assert_eq!(received.1.endpoint_id(), transport.inner.endpoint_id);
    assert_eq!(
        transport.inner.unmatched_responses.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        transport.send_capacity(),
        usize::MAX,
        "existing custom transports remain effectively unbounded by default"
    );
}

#[derive(Clone)]
struct ReadyReceiveTransport {
    sends: Arc<AtomicUsize>,
    error: bool,
}

impl RequestTransport for ReadyReceiveTransport {
    async fn send(&self, _data: bytes::Bytes) -> async_snmp::Result<()> {
        self.sends.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn request_with<T, F>(
        &self,
        _data: bytes::Bytes,
        _registration: RequestRegistration,
        _validate: F,
    ) -> async_snmp::Result<T>
    where
        T: Send,
        F: FnMut(async_snmp::ReceivedPacket) -> async_snmp::Result<Candidate<T>> + Send,
    {
        if self.error {
            Err(Error::Config("immediate receive error".into()).boxed())
        } else {
            std::future::pending().await
        }
    }

    fn peer_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 161))
    }

    fn local_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn receive_limits(&self) -> async_snmp::ReceiveLimits {
        async_snmp::UDP_RECEIVE_LIMITS
    }

    fn send_capacity(&self) -> usize {
        usize::MAX
    }
}

#[tokio::test]
async fn complete_exchange_can_return_local_error_without_sending() {
    let sends = Arc::new(AtomicUsize::new(0));
    let transport = ReadyReceiveTransport {
        sends: sends.clone(),
        error: true,
    };

    let error = transport
        .request_with(
            bytes::Bytes::from_static(b"request"),
            RequestRegistration::v3(1, deadline_after(Duration::from_secs(1))),
            |packet| Ok(Candidate::Accept(packet.into_parts())),
        )
        .await
        .unwrap_err();

    assert!(matches!(*error, Error::Config(_)));
    assert_eq!(sends.load(Ordering::Relaxed), 0);
}

#[derive(Clone, Copy)]
struct SlowExchangeTransport;

impl RequestTransport for SlowExchangeTransport {
    async fn send(&self, _data: bytes::Bytes) -> async_snmp::Result<()> {
        tokio::time::sleep(Duration::from_secs(4)).await;
        Ok(())
    }

    async fn request_with<T, F>(
        &self,
        data: bytes::Bytes,
        registration: RequestRegistration,
        _validate: F,
    ) -> async_snmp::Result<T>
    where
        T: Send,
        F: FnMut(async_snmp::ReceivedPacket) -> async_snmp::Result<Candidate<T>> + Send,
    {
        let started = tokio::time::Instant::now();
        tokio::time::timeout_at(registration.deadline(), async {
            self.send(data).await?;
            std::future::pending::<async_snmp::Result<T>>().await
        })
        .await
        .unwrap_or_else(|_| {
            Err(Error::Timeout(async_snmp::Timeout::new(
                self.peer_addr(),
                started.elapsed(),
                0,
            ))
            .boxed())
        })
    }

    fn peer_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 161))
    }

    fn local_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn receive_limits(&self) -> async_snmp::ReceiveLimits {
        async_snmp::UDP_RECEIVE_LIMITS
    }

    fn send_capacity(&self) -> usize {
        usize::MAX
    }
}

#[tokio::test(start_paused = true)]
async fn complete_exchange_deadline_includes_send_and_receive() {
    let request = SlowExchangeTransport.request_with(
        bytes::Bytes::from_static(b"request"),
        RequestRegistration::v3(1, deadline_after(Duration::from_secs(5))),
        |packet| Ok(Candidate::Accept(packet.into_parts())),
    );
    tokio::pin!(request);
    assert!(futures::poll!(request.as_mut()).is_pending());

    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(futures::poll!(request.as_mut()).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;

    let error = request.await.unwrap_err();
    assert!(matches!(
        *error,
        Error::Timeout(timeout) if timeout.retries() == 0 && timeout.elapsed() == Duration::from_secs(5)
    ));
}

#[derive(Clone)]
struct FiniteCapacityTransport {
    receive_starts: Arc<AtomicUsize>,
    sends: Arc<AtomicUsize>,
}

impl RequestTransport for FiniteCapacityTransport {
    async fn send(&self, data: bytes::Bytes) -> async_snmp::Result<()> {
        if data.len() > self.send_capacity() {
            return Err(Error::OutboundMessageTooLarge {
                size: data.len(),
                limit: self.send_capacity(),
            }
            .boxed());
        }
        self.sends.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn request_with<T, F>(
        &self,
        data: bytes::Bytes,
        _registration: RequestRegistration,
        _validate: F,
    ) -> async_snmp::Result<T>
    where
        T: Send,
        F: FnMut(async_snmp::ReceivedPacket) -> async_snmp::Result<Candidate<T>> + Send,
    {
        if data.len() > self.send_capacity() {
            return Err(Error::OutboundMessageTooLarge {
                size: data.len(),
                limit: self.send_capacity(),
            }
            .boxed());
        }
        self.receive_starts.fetch_add(1, Ordering::Relaxed);
        self.send(data).await?;
        Err(Error::Config("receive started".into()).boxed())
    }

    fn peer_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 161))
    }

    fn local_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn send_capacity(&self) -> usize {
        4
    }

    fn receive_limits(&self) -> async_snmp::ReceiveLimits {
        async_snmp::UDP_RECEIVE_LIMITS
    }
}

#[tokio::test]
async fn complete_exchange_rejects_capacity_before_receive_setup() {
    let transport = FiniteCapacityTransport {
        receive_starts: Arc::new(AtomicUsize::new(0)),
        sends: Arc::new(AtomicUsize::new(0)),
    };
    let registration = RequestRegistration::v3(1, deadline_after(Duration::from_secs(1)));

    let error = transport
        .request_with(
            bytes::Bytes::from_static(b"12345"),
            registration,
            |packet| {
                let (data, source) = packet.into_parts();
                Ok(Candidate::Accept((data, source)))
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        *error,
        Error::OutboundMessageTooLarge { size: 5, limit: 4 }
    ));
    assert_eq!(transport.receive_starts.load(Ordering::Relaxed), 0);
    assert_eq!(transport.sends.load(Ordering::Relaxed), 0);
}

#[derive(Clone, Copy)]
struct PendingSendTransport;

impl RequestTransport for PendingSendTransport {
    async fn send(&self, _data: bytes::Bytes) -> async_snmp::Result<()> {
        std::future::pending().await
    }

    async fn request_with<T, F>(
        &self,
        _data: bytes::Bytes,
        _registration: RequestRegistration,
        _validate: F,
    ) -> async_snmp::Result<T>
    where
        T: Send,
        F: FnMut(async_snmp::ReceivedPacket) -> async_snmp::Result<Candidate<T>> + Send,
    {
        panic!("receive is unused by the standalone-send test")
    }

    fn peer_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 161))
    }

    fn local_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn receive_limits(&self) -> async_snmp::ReceiveLimits {
        async_snmp::UDP_RECEIVE_LIMITS
    }

    fn send_capacity(&self) -> usize {
        usize::MAX
    }
}

#[tokio::test(start_paused = true)]
async fn custom_transport_inherits_bounded_standalone_send() {
    let mut send = Box::pin(PendingSendTransport.send_with_timeout(
        bytes::Bytes::from_static(b"notification"),
        Duration::from_secs(5),
    ));
    assert!(futures::poll!(send.as_mut()).is_pending());

    tokio::time::advance(Duration::from_secs(5)).await;
    let error = send.await.unwrap_err();
    assert!(matches!(
        *error,
        Error::Timeout(timeout) if timeout.retries() == 0 && timeout.elapsed() == Duration::from_secs(5)
    ));
}

#[tokio::test]
async fn zero_standalone_send_timeout_is_immediate() {
    let error = PendingSendTransport
        .send_with_timeout(bytes::Bytes::from_static(b"notification"), Duration::ZERO)
        .await
        .unwrap_err();
    assert!(matches!(
        *error,
        Error::Timeout(timeout) if timeout.retries() == 0 && timeout.elapsed().is_zero()
    ));
}

#[tokio::test]
async fn unrepresentable_standalone_send_timeout_is_rejected() {
    let error = PendingSendTransport
        .send_with_timeout(bytes::Bytes::from_static(b"notification"), Duration::MAX)
        .await
        .unwrap_err();
    assert!(matches!(*error, Error::Config(_)));
}

#[tokio::test]
async fn custom_transport_enforces_identity_policies_and_keeps_one_deadline() {
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 161));
    let other = SocketAddr::from(([127, 0, 0, 2], 161));
    let timeout = Duration::from_secs(1);

    let exact = ExternalTransport::new(
        peer,
        vec![
            (v2c_response(7, b"rewritten"), peer),
            (v2c_response(7, b"public"), other),
            (v2c_response(7, b"public"), peer),
        ],
    );
    let registration = RequestRegistration::community(
        7,
        deadline_after(timeout),
        CommunityVersion::V2c,
        Bytes::from_static(b"public"),
        CommunityResponsePolicy::Exact,
    );
    let mut candidates = 0;
    let accepted = exact
        .request_with(
            bytes::Bytes::from_static(b"request"),
            registration,
            |packet| {
                let (_, source) = packet.into_parts();
                candidates += 1;
                if candidates == 1 {
                    Ok(Candidate::Reject)
                } else {
                    Ok(Candidate::Accept(source))
                }
            },
        )
        .await
        .unwrap();
    assert_eq!(accepted.peer_addr(), peer);
    assert_eq!(candidates, 2);
    assert_eq!(exact.inner.deadlines_armed.load(Ordering::Relaxed), 1);
    assert_eq!(exact.inner.identity_rejections.load(Ordering::Relaxed), 1);
    assert_eq!(exact.inner.validator_calls.load(Ordering::Relaxed), 2);

    let target_only = ExternalTransport::new(
        peer,
        vec![
            (v2c_response(8, b"rewritten"), other),
            (v2c_response(8, b"rewritten"), peer),
        ],
    );
    let accepted = target_only
        .request_with(
            bytes::Bytes::from_static(b"request"),
            RequestRegistration::community(
                8,
                deadline_after(timeout),
                CommunityVersion::V2c,
                Bytes::from_static(b"public"),
                CommunityResponsePolicy::AllowMismatchFromTarget,
            ),
            |packet| Ok(Candidate::Accept(packet.into_parts())),
        )
        .await
        .unwrap();
    assert_eq!(accepted.1.peer_addr(), peer);
    assert_eq!(
        target_only
            .inner
            .identity_rejections
            .load(Ordering::Relaxed),
        1
    );

    let any_source = ExternalTransport::new(peer, vec![(v2c_response(9, b"rewritten"), other)]);
    let accepted = any_source
        .request_with(
            bytes::Bytes::from_static(b"request"),
            RequestRegistration::community(
                9,
                deadline_after(timeout),
                CommunityVersion::V2c,
                Bytes::from_static(b"public"),
                CommunityResponsePolicy::AllowMismatchFromAnySource,
            ),
            |packet| Ok(Candidate::Accept(packet.into_parts())),
        )
        .await
        .unwrap();
    assert_eq!(accepted.1.peer_addr(), other);
    assert_eq!(
        any_source.inner.identity_rejections.load(Ordering::Relaxed),
        0
    );
}

#[test]
fn response_identity_covers_protocols_ids_and_malformed_envelopes() {
    let v3 = RequestRegistration::v3(11, deadline_after(Duration::from_secs(1)))
        .with_aliases([10])
        .unwrap();

    // Identity matching intentionally stops before security/scoped-PDU checks:
    // this minimal but correctly nested outer identity remains a candidate.
    assert_eq!(
        v3.evaluate_response_identity(&v3_identity(11), true),
        ResponseIdentity::Match
    );
    assert_eq!(
        v3.evaluate_response_identity(&v3_identity(10), false),
        ResponseIdentity::Match
    );
    assert_eq!(
        v3.evaluate_response_identity(&v3_identity(12), true),
        ResponseIdentity::Reject(CorrelationRejection::IdentifierMismatch)
    );
    assert_eq!(
        v3.evaluate_response_identity(&v2c_response(11, b"public"), true),
        ResponseIdentity::Reject(CorrelationRejection::VersionMismatch)
    );

    // The apparent msgID is outside the zero-length msgGlobalData SEQUENCE.
    let malformed_v3 = [0x30, 0x08, 0x02, 0x01, 0x03, 0x30, 0x00, 0x02, 0x01, 0x0b];
    assert_eq!(
        v3.evaluate_response_identity(&malformed_v3, true),
        ResponseIdentity::Reject(CorrelationRejection::MissingIdentifier)
    );

    let v2c = RequestRegistration::community(
        7,
        deadline_after(Duration::from_secs(1)),
        CommunityVersion::V2c,
        Bytes::from_static(b"public"),
        CommunityResponsePolicy::Exact,
    )
    .with_aliases([6])
    .unwrap();
    assert_eq!(
        v2c.evaluate_response_identity(&v2c_response(7, b"public"), false),
        ResponseIdentity::Match
    );
    assert_eq!(
        v2c.evaluate_response_identity(&v2c_response(6, b"public"), true),
        ResponseIdentity::Match
    );
    assert_eq!(
        v2c.evaluate_response_identity(&v2c_response(8, b"public"), true),
        ResponseIdentity::Reject(CorrelationRejection::IdentifierMismatch)
    );

    let mut v1_packet = v2c_response(7, b"public").to_vec();
    v1_packet[4] = 0;
    assert_eq!(
        v2c.evaluate_response_identity(&v1_packet, true),
        ResponseIdentity::Reject(CorrelationRejection::VersionMismatch)
    );
    let v1 = RequestRegistration::community(
        7,
        deadline_after(Duration::from_secs(1)),
        CommunityVersion::V1,
        Bytes::from_static(b"public"),
        CommunityResponsePolicy::Exact,
    );
    assert_eq!(
        v1.evaluate_response_identity(&v1_packet, true),
        ResponseIdentity::Match
    );

    // The apparent request-id is outside the zero-length PDU.
    let malformed_v2c = [
        0x30, 0x10, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa2, 0x00,
        0x02, 0x01, 0x07,
    ];
    assert_eq!(
        v2c.evaluate_response_identity(&malformed_v2c, true),
        ResponseIdentity::Reject(CorrelationRejection::MissingIdentifier)
    );

    // Shallow correlation strips redundant sign octets before inspecting the
    // numeric width. Full decoding decides whether the padding is acceptable.
    let padded_id = [
        0x30, 0x14, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa2, 0x07,
        0x02, 0x05, 0x00, 0x00, 0x00, 0x00, 0x07,
    ];
    assert_eq!(
        v2c.evaluate_response_identity(&padded_id, true),
        ResponseIdentity::Match
    );

    // A genuine over-width value must not wrap to a matching ID.
    let mut overlong_id = padded_id;
    overlong_id[17] = 1;
    assert_eq!(
        v2c.evaluate_response_identity(&overlong_id, true),
        ResponseIdentity::Reject(CorrelationRejection::MissingIdentifier)
    );
}

#[derive(Clone)]
struct RegistrationPolicyProbe {
    policies: Arc<Mutex<Vec<DecodeConfig>>>,
}

impl RequestTransport for RegistrationPolicyProbe {
    async fn send(&self, _data: bytes::Bytes) -> async_snmp::Result<()> {
        Ok(())
    }

    async fn request_with<T, F>(
        &self,
        _data: bytes::Bytes,
        registration: RequestRegistration,
        _validate: F,
    ) -> async_snmp::Result<T>
    where
        T: Send,
        F: FnMut(async_snmp::ReceivedPacket) -> async_snmp::Result<Candidate<T>> + Send,
    {
        self.policies
            .lock()
            .unwrap()
            .push(registration.decode_config());
        Err(Error::Config("policy captured".into()).boxed())
    }

    fn peer_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 161))
    }

    fn local_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn receive_limits(&self) -> async_snmp::ReceiveLimits {
        async_snmp::UDP_RECEIVE_LIMITS
    }

    fn send_capacity(&self) -> usize {
        usize::MAX
    }
}

#[tokio::test]
async fn custom_transport_observes_client_decode_config_in_registration() {
    let policies = Arc::new(Mutex::new(Vec::new()));
    let transport = RegistrationPolicyProbe {
        policies: Arc::clone(&policies),
    };
    let mut config = ClientConfig::default();
    config.auth = Auth::v2c("public");
    config.decode_config = DecodeConfig::STRICT;
    config.retry = Retry::none();
    let client = Client::new(transport, config).unwrap();

    let error = client
        .get(&Oid::from_slice(&[1, 3, 6, 1, 2, 1, 1, 1, 0]))
        .await
        .unwrap_err();

    assert!(matches!(*error, Error::Config(ref message) if message.as_ref() == "policy captured"));
    assert_eq!(*policies.lock().unwrap(), vec![DecodeConfig::STRICT]);
}
