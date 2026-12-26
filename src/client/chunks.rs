//! Lazy streams for chunked fixed-cardinality operations.

use std::future::Future;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use futures_core::Stream;

use crate::error::{Error, ErrorStatus, Result};
use crate::oid::Oid;
#[cfg(test)]
use crate::pdu::Pdu;
use crate::pdu::{PduType, RequestPdu};
#[cfg(test)]
use crate::transport::RequestTransport;

use super::response_shape::{RequestShape, classify};
use super::{Client, DecodedResponse, FixedCardinalityOperation, FixedCardinalityResponse};

/// One successful wire-level leaf of a chunked GET or GETNEXT operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedCardinalityChunk {
    /// Range of original request OIDs covered by this leaf.
    pub request_range: Range<usize>,
    /// Range occupied by this leaf in the concatenated successful responses.
    pub response_range: Range<usize>,
    /// Bindings and shape diagnostics for this leaf.
    ///
    /// Anomaly request and response indices are global to the original chunked
    /// operation. Metadata includes accepted inputs from split requests since
    /// the preceding successful leaf, such as `tooBig` responses and discovery
    /// Reports received before an outbound size check failed.
    pub response: FixedCardinalityResponse,
}

/// Terminal failure from a chunked GET or GETNEXT operation.
#[derive(Debug, thiserror::Error)]
#[error(
    "{operation:?} request range {failed_request_range:?} failed after completing {completed_request_count} request OIDs and {completed_response_count} response bindings: {source}"
)]
pub struct FixedCardinalityChunkError {
    /// Operation that was being performed.
    pub operation: FixedCardinalityOperation,
    /// Number of original request OIDs covered by successful leaves.
    pub completed_request_count: usize,
    /// Number of response bindings produced by successful leaves.
    pub completed_response_count: usize,
    /// Exact wire-level leaf range whose request failed.
    ///
    /// For a [binding-specific SNMP error](crate::SnmpErrorLocation::Binding),
    /// index 1 identifies the OID at `failed_request_range.start` in the
    /// caller's input. Each transmitted request starts counting at 1.
    pub failed_request_range: Range<usize>,
    /// Original request, protocol, response-shape, or transport failure.
    #[source]
    pub source: Box<Error>,
}

type PendingResponse = Pin<Box<dyn Future<Output = Result<DecodedResponse>> + Send>>;

/// Lazy sequential stream of wire-level GET or GETNEXT response leaves.
///
/// A successful item is emitted for each request that reaches the wire and
/// succeeds. If an agent returns `tooBig` or local outbound-size enforcement
/// rejects a multi-OID request, the affected range is bisected and successful
/// child leaves are emitted independently. The corresponding error on a
/// single-OID range is terminal. The stream performs no prefetch: it starts at
/// most one request while being polled and does not start the next request until
/// the caller polls again after an item is yielded.
///
/// A terminal error is emitted once, after which the stream is fused. Its
/// source retains any recovered response metadata not already emitted with a
/// successful leaf.
#[must_use = "streams do nothing unless polled"]
pub struct FixedCardinalityChunkStream<T: crate::ManagerPeer> {
    client: Client<T>,
    oids: Arc<[Oid]>,
    operation: FixedCardinalityOperation,
    // Leaves run left to right, so completed_request_count is always the
    // next start. Only bisected requests need explicit end positions.
    split_ends: Vec<usize>,
    pending: Option<(Range<usize>, PendingResponse)>,
    completed_request_count: usize,
    completed_response_count: usize,
    deferred_metadata: super::ResponseMetadata,
    done: bool,
}

impl<T: crate::ManagerPeer + 'static> FixedCardinalityChunkStream<T> {
    pub(crate) fn new(
        client: &Client<T>,
        oids: &[Oid],
        operation: FixedCardinalityOperation,
    ) -> Result<Self> {
        for oid in oids {
            oid.validate_for_wire()?;
        }

        Ok(Self {
            client: client.clone(),
            oids: Arc::from(oids),
            operation,
            split_ends: Vec::new(),
            pending: None,
            completed_request_count: 0,
            completed_response_count: 0,
            deferred_metadata: super::ResponseMetadata::default(),
            done: false,
        })
    }

    /// Returns the next successful leaf or the single terminal error.
    pub async fn next(
        &mut self,
    ) -> Option<std::result::Result<FixedCardinalityChunk, FixedCardinalityChunkError>> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }

    pub(crate) async fn collect_response(mut self) -> Result<FixedCardinalityResponse> {
        let mut response = match self.next().await {
            Some(Ok(chunk)) => chunk.response,
            Some(Err(error)) => return Err(error.source),
            None => return Ok(FixedCardinalityResponse::empty(self.operation)),
        };

        while let Some(item) = self.next().await {
            match item {
                Ok(chunk) => {
                    response.response_extend(chunk.response);
                }
                Err(error) => {
                    let mut source = error.source;
                    if let Error::ResponseShape {
                        response: failed_response,
                        ..
                    } = &mut *source
                    {
                        let mut complete_response = response;
                        complete_response.response_extend(std::mem::replace(
                            failed_response.as_mut(),
                            FixedCardinalityResponse::empty(self.operation),
                        ));
                        **failed_response = complete_response;
                    } else {
                        source = source.with_prior_response_metadata(&response.metadata);
                    }
                    return Err(source);
                }
            }
        }

        Ok(response)
    }

    fn next_request(&mut self) -> Option<(Range<usize>, PendingResponse)> {
        let start = self.completed_request_count;
        if start == self.oids.len() {
            self.done = true;
            return None;
        }
        let end = self.split_ends.pop().unwrap_or_else(|| {
            start
                .saturating_add(self.client.inner.config.max_oids_per_request)
                .min(self.oids.len())
        });
        let client = self.client.clone();
        let oids = Arc::clone(&self.oids);
        let operation = self.operation;
        let pending = Box::pin(async move {
            let request_range = start..end;
            let request_id = client.next_request_id();
            let pdu = match operation {
                FixedCardinalityOperation::Get => {
                    RequestPdu::get(client.version(), request_id, &oids[request_range])?.into_raw()
                }
                FixedCardinalityOperation::GetNext => {
                    RequestPdu::get_next(client.version(), request_id, &oids[request_range])?
                        .into_raw()
                }
                FixedCardinalityOperation::Set => {
                    unreachable!("SET does not use the chunk stream")
                }
            };
            client.send_request(pdu).await
        });
        Some((start..end, pending))
    }

    fn terminal_error(
        &mut self,
        failed_request_range: Range<usize>,
        mut source: Box<Error>,
    ) -> FixedCardinalityChunkError {
        source = source.with_prior_response_metadata(&self.deferred_metadata);
        self.deferred_metadata = super::ResponseMetadata::default();
        self.done = true;
        self.split_ends.clear();
        FixedCardinalityChunkError {
            operation: self.operation,
            completed_request_count: self.completed_request_count,
            completed_response_count: self.completed_response_count,
            failed_request_range,
            source,
        }
    }
}

impl FixedCardinalityResponse {
    fn response_extend(&mut self, response: Self) {
        debug_assert_eq!(self.operation, response.operation);
        self.varbinds.extend(response.varbinds);
        self.anomalies.extend(response.anomalies);
        self.metadata.append(response.metadata);
    }
}

impl<T: crate::ManagerPeer + 'static> Stream for FixedCardinalityChunkStream<T> {
    type Item = std::result::Result<FixedCardinalityChunk, FixedCardinalityChunkError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }

        loop {
            if this.pending.is_none() {
                this.pending = this.next_request();
            }
            let Some((_, pending)) = &mut this.pending else {
                return Poll::Ready(None);
            };
            let result = ready!(pending.as_mut().poll(cx));
            let (request_range, _) = this
                .pending
                .take()
                .expect("just polled the pending request");

            match result {
                Ok(decoded) => {
                    let pdu = decoded.pdu;
                    debug_assert_eq!(pdu.pdu_type(), PduType::Response);
                    let response_range = this.completed_response_count
                        ..this.completed_response_count + pdu.varbinds.len();
                    let request = match this.operation {
                        FixedCardinalityOperation::Get => {
                            RequestShape::Get(&this.oids[request_range.clone()])
                        }
                        FixedCardinalityOperation::GetNext => {
                            RequestShape::GetNext(&this.oids[request_range.clone()])
                        }
                        FixedCardinalityOperation::Set => {
                            unreachable!("SET does not use the chunk stream")
                        }
                    };
                    let mut response = classify(
                        this.client.version(),
                        request,
                        pdu.varbinds,
                        request_range.start,
                        response_range.start,
                    );
                    response.metadata = std::mem::take(&mut this.deferred_metadata);
                    response.metadata.append(decoded.metadata);

                    let response = match this.client.apply_response_shape_policy(response) {
                        Ok(response) => response,
                        Err(source) => {
                            let error = this.terminal_error(request_range, source);
                            return Poll::Ready(Some(Err(error)));
                        }
                    };

                    this.completed_request_count += request_range.len();
                    this.completed_response_count = response_range.end;
                    return Poll::Ready(Some(Ok(FixedCardinalityChunk {
                        request_range,
                        response_range,
                        response,
                    })));
                }
                Err(source) => {
                    let split_at = (request_range.len() > 1)
                        .then(|| request_range.start + request_range.len() / 2);
                    match source.exchange_source() {
                        Error::Snmp {
                            status: ErrorStatus::TooBig,
                            ..
                        } => {
                            tracing::debug!(target: "async_snmp::client", { peer = %this.client.peer_addr(), snmp.batch_size = request_range.len(), snmp.split_at = split_at, snmp.limit_source = "remote_too_big" }, "agent tooBig response");
                        }
                        Error::OutboundMessageTooLarge { size, limit } => {
                            tracing::debug!(target: "async_snmp::client", { peer = %this.client.peer_addr(), snmp.batch_size = request_range.len(), snmp.split_at = split_at, snmp.encoded_size = size, snmp.outbound_limit = limit, snmp.limit_source = "local_outbound" }, "local outbound limit exceeded");
                        }
                        _ => {
                            let error = this.terminal_error(request_range, source);
                            return Poll::Ready(Some(Err(error)));
                        }
                    }
                    let Some(middle) = split_at else {
                        let error = this.terminal_error(request_range, source);
                        return Poll::Ready(Some(Err(error)));
                    };
                    if let Some(metadata) = source.response_metadata().cloned() {
                        this.deferred_metadata.append(metadata);
                    }
                    // Pop the left child before its right sibling.
                    this.split_ends.push(request_range.end);
                    this.split_ends.push(middle);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{ClientConfig, ResponseShapeAnomaly, ResponseShapePolicy, Retry};
    use crate::message::CommunityMessage;
    use crate::transport::RequestRegistration;
    use crate::value::Value;
    use crate::varbind::VarBind;
    use bytes::Bytes;
    use std::assert_matches;
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Duration, timeout};

    #[derive(Clone)]
    enum Action {
        Echo,
        EchoWithSuffix(usize),
        Response(Vec<VarBind>),
        GenErr { index: i32, varbinds: Vec<VarBind> },
        TooBig,
        TooBigWithSuffix(usize),
        Fail,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RequestRecord {
        pdu_type: PduType,
        oids: Vec<Oid>,
    }

    struct PendingRequest {
        request_id: i32,
        record: RequestRecord,
    }

    #[derive(Clone)]
    struct ScriptTransport {
        actions: Arc<Mutex<VecDeque<Action>>>,
        pending: Arc<Mutex<VecDeque<PendingRequest>>>,
        records: Arc<Mutex<Vec<RequestRecord>>>,
        sends: Arc<AtomicUsize>,
        allocations: Arc<AtomicUsize>,
        send_capacity: usize,
    }

    impl ScriptTransport {
        fn new(actions: impl IntoIterator<Item = Action>) -> Self {
            Self {
                actions: Arc::new(Mutex::new(actions.into_iter().collect())),
                pending: Arc::new(Mutex::new(VecDeque::new())),
                records: Arc::new(Mutex::new(Vec::new())),
                sends: Arc::new(AtomicUsize::new(0)),
                allocations: Arc::new(AtomicUsize::new(0)),
                send_capacity: crate::MAX_UDP_PAYLOAD,
            }
        }

        fn with_send_capacity(mut self, send_capacity: usize) -> Self {
            self.send_capacity = send_capacity;
            self
        }

        fn records(&self) -> Vec<RequestRecord> {
            self.records.lock().unwrap().clone()
        }
    }

    impl ScriptTransport {
        fn recv(
            &self,
            _registration: RequestRegistration,
        ) -> impl Future<Output = Result<(Bytes, std::net::SocketAddr)>> + Send {
            let action = self
                .actions
                .lock()
                .unwrap()
                .pop_front()
                .expect("missing scripted action");
            let pending = self
                .pending
                .lock()
                .unwrap()
                .pop_front()
                .expect("missing pending request");
            let peer = self.peer_addr();

            async move {
                if matches!(action, Action::Fail) {
                    return Err(Error::Closed { target: peer }.boxed());
                }

                let suffix_length = match action {
                    Action::EchoWithSuffix(length) | Action::TooBigWithSuffix(length) => length,
                    _ => 0,
                };
                let pdu = match action {
                    Action::Echo | Action::EchoWithSuffix(_) => {
                        let varbinds = pending
                            .record
                            .oids
                            .into_iter()
                            .map(|oid| {
                                let response_oid = match pending.record.pdu_type {
                                    PduType::GetNextRequest => oid.child(0),
                                    _ => oid,
                                };
                                VarBind::new(response_oid, Value::Integer(1))
                            })
                            .collect();
                        Pdu::response(pending.request_id, 0, 0, varbinds)
                    }
                    Action::Response(varbinds) => Pdu::response(pending.request_id, 0, 0, varbinds),
                    Action::GenErr { index, varbinds } => Pdu::response(
                        pending.request_id,
                        ErrorStatus::GenErr.as_i32(),
                        index,
                        varbinds,
                    ),
                    Action::TooBig | Action::TooBigWithSuffix(_) => Pdu::response(
                        pending.request_id,
                        ErrorStatus::TooBig.as_i32(),
                        0,
                        Vec::new(),
                    ),
                    Action::Fail => unreachable!(),
                };
                let message = CommunityMessage::v2c(Bytes::from_static(b"public"), pdu).unwrap();
                let mut encoded = message.encode().unwrap().to_vec();
                encoded.extend(std::iter::repeat_n(0xa5, suffix_length));
                Ok((Bytes::from(encoded), peer))
            }
        }
    }

    impl RequestTransport for ScriptTransport {
        fn send(&self, data: bytes::Bytes) -> impl Future<Output = Result<()>> + Send {
            self.sends.fetch_add(1, Ordering::Relaxed);
            let message = CommunityMessage::decode(
                Bytes::copy_from_slice(&data),
                crate::DecodeConfig::default(),
            )
            .unwrap()
            .value;
            let pdu = message.pdu().standard().unwrap();
            let record = RequestRecord {
                pdu_type: pdu.pdu_type(),
                oids: pdu
                    .varbinds
                    .iter()
                    .map(|varbind| varbind.oid.clone())
                    .collect(),
            };
            self.records.lock().unwrap().push(record.clone());
            self.pending.lock().unwrap().push_back(PendingRequest {
                request_id: pdu.request_id,
                record,
            });
            async { Ok(()) }
        }

        fn request_with<T, F>(
            &self,
            data: bytes::Bytes,
            registration: RequestRegistration,
            validate: F,
        ) -> impl Future<Output = Result<T>> + Send
        where
            T: Send,
            F: FnMut(crate::ReceivedPacket) -> Result<crate::transport::Candidate<T>> + Send,
        {
            crate::transport::request_with_scripted(
                self,
                data,
                registration,
                move |registration| {
                    futures_util::stream::once(async move { self.recv(registration).await })
                },
                validate,
            )
        }

        fn peer_addr(&self) -> std::net::SocketAddr {
            "127.0.0.1:161".parse().unwrap()
        }

        fn local_addr(&self) -> std::net::SocketAddr {
            "127.0.0.1:0".parse().unwrap()
        }

        fn alloc_request_id(&self) -> i32 {
            self.allocations.fetch_add(1, Ordering::Relaxed) as i32 + 1
        }

        fn is_reliable(&self) -> bool {
            true
        }

        fn send_capacity(&self) -> usize {
            self.send_capacity
        }

        fn receive_limits(&self) -> crate::ReceiveLimits {
            crate::UDP_RECEIVE_LIMITS
        }
    }

    fn test_oids(count: u32) -> Vec<Oid> {
        (0..count)
            .map(|index| Oid::from_slice(&[1, 3, 6, 1, 4, 1, 999, index]))
            .collect()
    }

    fn trailing_lengths(metadata: &crate::client::ResponseMetadata) -> Vec<usize> {
        metadata
            .decode_anomalies()
            .map(|anomaly| match anomaly {
                crate::DecodeAnomaly::TrailingBytes {
                    original_length, ..
                } => *original_length,
                other => panic!("expected trailing-byte anomaly, got {other:?}"),
            })
            .collect()
    }

    fn client(
        transport: ScriptTransport,
        max_oids_per_request: usize,
        response_shape_policy: ResponseShapePolicy,
    ) -> Client<ScriptTransport> {
        Client::new(
            transport,
            ClientConfig {
                auth: crate::Auth::v2c("public"),
                retry: Retry::none(),
                max_oids_per_request,
                response_shape_policy,
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn stream_is_lazy_and_applies_backpressure() {
        let transport = ScriptTransport::new([Action::Echo, Action::Echo]);
        let client = client(transport.clone(), 2, ResponseShapePolicy::Compatible);
        let oids = test_oids(4);
        let mut stream = client.get_many_chunks(&oids).unwrap();

        assert_eq!(transport.allocations.load(Ordering::Relaxed), 0);
        assert_eq!(transport.sends.load(Ordering::Relaxed), 0);

        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.request_range, 0..2);
        assert_eq!(transport.sends.load(Ordering::Relaxed), 1);
        assert_eq!(transport.records().len(), 1);

        let second = stream.next().await.unwrap().unwrap();
        assert_eq!(second.request_range, 2..4);
        assert_eq!(transport.sends.load(Ordering::Relaxed), 2);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn nested_splits_finish_before_the_next_batch() {
        let transport = ScriptTransport::new([
            Action::TooBig, // 0..5
            Action::TooBig, // 0..2
            Action::Echo,
            Action::Echo,
            Action::Echo,
            Action::Echo,
            Action::Echo,
        ]);
        let client = client(transport.clone(), 5, ResponseShapePolicy::Compatible);
        let oids = test_oids(12);
        let mut stream = client.get_many_chunks(&oids).unwrap();
        for range in [0..1, 1..2, 2..5, 5..10, 10..12] {
            let chunk = stream.next().await.unwrap().unwrap();
            assert_eq!(chunk.request_range, range);
            assert_eq!(chunk.response_range, range);
        }
        assert!(stream.next().await.is_none());
        assert_eq!(
            transport
                .records()
                .into_iter()
                .map(|r| r.oids)
                .collect::<Vec<_>>(),
            [0..5, 0..2, 0..1, 1..2, 2..5, 5..10, 10..12].map(|range| oids[range].to_vec())
        );
    }

    #[tokio::test]
    async fn stream_owns_the_client_after_the_original_is_dropped() {
        let transport = ScriptTransport::new([Action::Echo]);
        let client = client(transport.clone(), 2, ResponseShapePolicy::Compatible);
        let oids = test_oids(2);
        let mut stream = client.get_many_chunks(&oids).unwrap();

        drop(client);

        let chunk = stream.next().await.unwrap().unwrap();
        assert_eq!(chunk.request_range, 0..2);
        assert_eq!(transport.sends.load(Ordering::Relaxed), 1);
        assert!(stream.next().await.is_none());
    }

    #[test]
    fn every_oid_is_validated_before_any_request_can_start() {
        let transport = ScriptTransport::new([]);
        let client = client(transport.clone(), 1, ResponseShapePolicy::Compatible);
        let mut oids = test_oids(3);
        oids[2] = Oid::empty();

        let error = client
            .get_many_chunks(&oids)
            .err()
            .expect("invalid OID must reject stream construction");
        assert_matches!(*error, Error::InvalidOid(_));
        assert_eq!(transport.allocations.load(Ordering::Relaxed), 0);
        assert_eq!(transport.sends.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn later_chunk_failure_reports_progress_and_fuses() {
        let transport = ScriptTransport::new([Action::Echo, Action::Fail, Action::Echo]);
        let client = client(transport, 2, ResponseShapePolicy::Compatible);
        let mut stream = client.get_many_chunks(&test_oids(6)).unwrap();

        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.request_range, 0..2);
        let error = stream.next().await.unwrap().unwrap_err();
        assert_eq!(error.operation, FixedCardinalityOperation::Get);
        assert_eq!(error.completed_request_count, 2);
        assert_eq!(error.completed_response_count, 2);
        assert_eq!(error.failed_request_range, 2..4);
        assert_matches!(*error.source, Error::Closed { .. });
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn too_big_emits_successful_leaves_and_reports_right_child_failure() {
        let transport = ScriptTransport::new([Action::TooBig, Action::Echo, Action::Fail]);
        let client = client(transport.clone(), 4, ResponseShapePolicy::Compatible);
        let mut stream = client.get_next_many_chunks(&test_oids(4)).unwrap();

        let left = stream.next().await.unwrap().unwrap();
        assert_eq!(left.request_range, 0..2);
        assert_eq!(left.response_range, 0..2);
        assert_eq!(left.response.operation, FixedCardinalityOperation::GetNext);

        let error = stream.next().await.unwrap().unwrap_err();
        assert_eq!(error.operation, FixedCardinalityOperation::GetNext);
        assert_eq!(error.completed_request_count, 2);
        assert_eq!(error.completed_response_count, 2);
        assert_eq!(error.failed_request_range, 2..4);
        assert_matches!(*error.source, Error::Closed { .. });
        assert_eq!(
            transport
                .records()
                .into_iter()
                .map(|record| record.oids.len())
                .collect::<Vec<_>>(),
            [4, 2, 2]
        );
    }

    #[tokio::test]
    async fn too_big_metadata_is_carried_once_into_successful_children_and_aggregate() {
        let actions = [
            Action::TooBigWithSuffix(1),
            Action::EchoWithSuffix(2),
            Action::EchoWithSuffix(3),
        ];
        let stream_client = client(
            ScriptTransport::new(actions.clone()),
            4,
            ResponseShapePolicy::Compatible,
        );
        let mut stream = stream_client.get_many_chunks(&test_oids(4)).unwrap();

        let left = stream.next().await.unwrap().unwrap();
        assert_eq!(trailing_lengths(&left.response.metadata), [1, 2]);
        let history = &left.response.metadata.received_messages;
        assert_eq!(history[0].error_status, Some(ErrorStatus::TooBig));
        assert_eq!(history[1].error_status, Some(ErrorStatus::NoError));
        let right = stream.next().await.unwrap().unwrap();
        assert_eq!(trailing_lengths(&right.response.metadata), [3]);

        let aggregate_client = client(
            ScriptTransport::new(actions),
            4,
            ResponseShapePolicy::Compatible,
        );
        let aggregate = aggregate_client.get_many(&test_oids(4)).await.unwrap();
        assert_eq!(trailing_lengths(&aggregate.metadata), [1, 2, 3]);
    }

    #[tokio::test]
    async fn strict_first_child_failure_keeps_parent_and_child_metadata_once() {
        let oids = test_oids(4);
        for operation in [
            FixedCardinalityOperation::Get,
            FixedCardinalityOperation::GetNext,
        ] {
            let transport =
                ScriptTransport::new([Action::TooBigWithSuffix(1), Action::Response(vec![])]);
            let client = client(transport, 4, ResponseShapePolicy::Strict);
            let mut stream = FixedCardinalityChunkStream::new(&client, &oids, operation).unwrap();

            let error = stream.next().await.unwrap().unwrap_err();
            assert_eq!(error.failed_request_range, 0..2);
            let Error::ResponseShape { response, .. } = *error.source else {
                panic!("strict anomaly must retain its response");
            };
            let history = &response.metadata.received_messages;
            assert_eq!(history.len(), 2);
            assert_eq!(history[0].error_status, Some(ErrorStatus::TooBig));
            assert_eq!(history[1].error_status, Some(ErrorStatus::NoError));
            assert_eq!(trailing_lengths(&response.metadata), [1]);
            assert!(stream.next().await.is_none());
        }
    }

    #[tokio::test]
    async fn split_get_error_identifies_the_binding_in_the_failed_child() {
        let oids = test_oids(4);
        let actions = [
            Action::TooBigWithSuffix(1),
            Action::EchoWithSuffix(2),
            Action::GenErr {
                index: 1,
                varbinds: vec![VarBind::null(oids[0].clone())],
            },
        ];
        let stream_client = client(
            ScriptTransport::new(actions.clone()),
            4,
            ResponseShapePolicy::Strict,
        );
        let mut stream = stream_client.get_many_chunks(&oids).unwrap();
        let left = stream.next().await.unwrap().unwrap();
        assert_eq!(left.request_range, 0..2);
        assert_eq!(trailing_lengths(&left.response.metadata), [1, 2]);

        let right = stream.next().await.unwrap().unwrap_err();
        assert_eq!(right.failed_request_range, 2..4);
        let leaf_metadata = right.source.response_metadata().unwrap();
        assert_eq!(leaf_metadata.received_messages.len(), 1);

        let aggregate_client = client(
            ScriptTransport::new(actions),
            4,
            ResponseShapePolicy::Strict,
        );
        let aggregate = aggregate_client.get_many(&oids).await.unwrap_err();
        for error in [&right.source, &aggregate] {
            assert!(
                matches!(
                    error.as_ref(),
                    Error::Snmp {
                        status: ErrorStatus::GenErr,
                        location: crate::SnmpErrorLocation::Binding { index, oid },
                        ..
                    } if index.get() == 1 && **oid == oids[2]
                ),
                "{error:?}"
            );
        }
        let metadata = aggregate.response_metadata().unwrap();
        assert_eq!(
            metadata
                .received_messages
                .iter()
                .map(|m| m.error_status)
                .collect::<Vec<_>>(),
            [
                Some(ErrorStatus::TooBig),
                Some(ErrorStatus::NoError),
                Some(ErrorStatus::GenErr)
            ]
        );
        assert_eq!(trailing_lengths(metadata), [1, 2]);
    }

    #[tokio::test]
    async fn too_big_metadata_is_carried_once_into_terminal_child_failure() {
        let transport = ScriptTransport::new([Action::TooBigWithSuffix(1), Action::Fail]);
        let client = client(transport, 4, ResponseShapePolicy::Compatible);
        let mut stream = client.get_many_chunks(&test_oids(4)).unwrap();

        let error = stream.next().await.unwrap().unwrap_err();
        assert_eq!(error.source.kind(), crate::ErrorKind::Closed);
        assert_matches!(error.source.exchange_source(), Error::Closed { .. });
        assert_eq!(
            trailing_lengths(error.source.response_metadata().unwrap()),
            [1]
        );
    }

    #[tokio::test]
    async fn too_big_metadata_merges_into_terminal_snmp_error_without_wrapper() {
        let transport =
            ScriptTransport::new([Action::TooBigWithSuffix(1), Action::TooBigWithSuffix(2)]);
        let client = client(transport, 2, ResponseShapePolicy::Compatible);
        let mut stream = client.get_many_chunks(&test_oids(2)).unwrap();

        let error = stream.next().await.unwrap().unwrap_err();
        assert_matches!(
            error.source.as_ref(),
            Error::Snmp {
                status: ErrorStatus::TooBig,
                ..
            }
        );
        assert_eq!(
            trailing_lengths(error.source.response_metadata().unwrap()),
            [1, 2]
        );
    }

    #[tokio::test]
    async fn local_outbound_limit_bisects_splittable_get_before_send() {
        let oids = test_oids(4);
        let two_oid_size = CommunityMessage::v2c(
            Bytes::from_static(b"public"),
            Pdu::get_request(1, &oids[..2]),
        )
        .unwrap()
        .encode()
        .unwrap()
        .len();
        let four_oid_size =
            CommunityMessage::v2c(Bytes::from_static(b"public"), Pdu::get_request(1, &oids))
                .unwrap()
                .encode()
                .unwrap()
                .len();
        assert!(four_oid_size > two_oid_size);

        let transport =
            ScriptTransport::new([Action::Echo, Action::Echo]).with_send_capacity(two_oid_size);
        let client = client(transport.clone(), 4, ResponseShapePolicy::Compatible);
        let response = client.get_many(&oids).await.unwrap();

        assert_eq!(response.varbinds.len(), 4);
        assert_eq!(transport.sends.load(Ordering::Relaxed), 2);
        assert_eq!(
            transport
                .records()
                .into_iter()
                .map(|record| record.oids.len())
                .collect::<Vec<_>>(),
            [2, 2],
            "the oversized four-OID parent must not reach transport send"
        );
    }

    #[tokio::test]
    async fn local_outbound_limit_bisects_splittable_get_next_before_send() {
        let oids = test_oids(4);
        let two_oid_size = CommunityMessage::v2c(
            Bytes::from_static(b"public"),
            Pdu::get_next_request(1, &oids[..2]),
        )
        .unwrap()
        .encode()
        .unwrap()
        .len();

        let transport =
            ScriptTransport::new([Action::Echo, Action::Echo]).with_send_capacity(two_oid_size);
        let client = client(transport.clone(), 4, ResponseShapePolicy::Compatible);
        let response = client.get_next_many(&oids).await.unwrap();

        assert_eq!(response.operation, FixedCardinalityOperation::GetNext);
        assert_eq!(response.varbinds.len(), 4);
        assert_eq!(transport.sends.load(Ordering::Relaxed), 2);
        assert!(
            transport
                .records()
                .iter()
                .all(|record| record.pdu_type == PduType::GetNextRequest)
        );
        assert_eq!(
            transport
                .records()
                .into_iter()
                .map(|record| record.oids.len())
                .collect::<Vec<_>>(),
            [2, 2]
        );
    }

    #[tokio::test]
    async fn remote_too_big_on_singleton_is_terminal() {
        let transport = ScriptTransport::new([Action::TooBig]);
        let client = client(transport.clone(), 1, ResponseShapePolicy::Compatible);
        let mut stream = client.get_many_chunks(&test_oids(1)).unwrap();

        let error = stream.next().await.unwrap().unwrap_err();
        assert_eq!(error.failed_request_range, 0..1);
        assert_matches!(
            *error.source,
            Error::Snmp {
                status: ErrorStatus::TooBig,
                ..
            }
        );
        assert_eq!(transport.sends.load(Ordering::Relaxed), 1);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn local_outbound_limit_on_singleton_is_terminal_before_send() {
        let oids = test_oids(1);
        let encoded_size =
            CommunityMessage::v2c(Bytes::from_static(b"public"), Pdu::get_request(1, &oids))
                .unwrap()
                .encode()
                .unwrap()
                .len();
        let send_capacity = encoded_size - 1;
        let transport = ScriptTransport::new([]).with_send_capacity(send_capacity);
        let client = client(transport.clone(), 1, ResponseShapePolicy::Compatible);
        let mut stream = client.get_many_chunks(&oids).unwrap();

        let error = stream.next().await.unwrap().unwrap_err();
        assert_eq!(error.failed_request_range, 0..1);
        assert_matches!(
            *error.source,
            Error::OutboundMessageTooLarge { size, limit }
                if size == encoded_size && limit == send_capacity,
            "expected {encoded_size} bytes with a limit of {send_capacity}"
        );
        assert_eq!(transport.sends.load(Ordering::Relaxed), 0);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn compatible_chunks_retain_anomalies_with_global_indices() {
        let oids = test_oids(4);
        let renamed = VarBind::new(Oid::from_slice(&[1, 3, 6, 1, 9]), Value::Integer(9));
        let transport = ScriptTransport::new([
            Action::Response(vec![VarBind::new(oids[0].clone(), Value::Integer(1))]),
            Action::Response(vec![renamed]),
        ]);
        let client = client(transport, 2, ResponseShapePolicy::Compatible);
        let mut stream = client.get_many_chunks(&oids).unwrap();

        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.request_range, 0..2);
        assert_eq!(first.response_range, 0..1);
        assert_matches!(
            first.response.anomalies.as_slice(),
            [ResponseShapeAnomaly::Truncated {
                request_range,
                response_range,
                expected: 2,
                actual: 1,
            }] if request_range == &(0..2) && response_range == &(0..1)
        );

        let second = stream.next().await.unwrap().unwrap();
        assert_eq!(second.request_range, 2..4);
        assert_eq!(second.response_range, 1..2);
        assert_matches!(
            second.response.anomalies.as_slice(),
            [ResponseShapeAnomaly::Truncated {
                request_range,
                response_range,
                expected: 2,
                actual: 1,
            }] if request_range == &(2..4) && response_range == &(1..2)
        );
    }

    #[tokio::test]
    async fn strict_anomaly_is_a_terminal_leaf_error_with_global_indices() {
        let oids = test_oids(4);
        let second_response = vec![
            VarBind::new(Oid::from_slice(&[1, 3, 6, 1, 9]), Value::Integer(9)),
            VarBind::new(oids[3].clone(), Value::Integer(3)),
        ];
        let transport = ScriptTransport::new([Action::Echo, Action::Response(second_response)]);
        let client = client(transport, 2, ResponseShapePolicy::Strict);
        let mut stream = client.get_many_chunks(&oids).unwrap();

        stream.next().await.unwrap().unwrap();
        let error = stream.next().await.unwrap().unwrap_err();
        assert_eq!(error.completed_request_count, 2);
        assert_eq!(error.completed_response_count, 2);
        assert_eq!(error.failed_request_range, 2..4);
        let Error::ResponseShape { response, .. } = *error.source else {
            panic!("strict anomaly must retain its response");
        };
        assert_eq!(response.varbinds.len(), 2);
        assert_matches!(
            response.anomalies.as_slice(),
            [ResponseShapeAnomaly::OidMismatch {
                request_index: 2,
                response_index: 2,
                ..
            }]
        );
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn empty_input_finishes_without_io() {
        let transport = ScriptTransport::new([]);
        let client = client(transport.clone(), 2, ResponseShapePolicy::Compatible);

        let mut get = client.get_many_chunks(&[]).unwrap();
        assert!(get.next().await.is_none());
        let mut get_next = client.get_next_many_chunks(&[]).unwrap();
        assert!(get_next.next().await.is_none());
        assert_eq!(transport.sends.load(Ordering::Relaxed), 0);

        let aggregate = client.get_many(&[]).await.unwrap();
        assert_eq!(aggregate.operation, FixedCardinalityOperation::Get);
        assert!(aggregate.varbinds.is_empty());
        assert!(aggregate.anomalies.is_empty());
    }

    #[tokio::test]
    async fn aggregate_retains_diagnostics_from_an_empty_first_chunk() {
        let oids = test_oids(2);
        let transport = ScriptTransport::new([Action::Response(vec![]), Action::Echo]);
        let client = client(transport, 1, ResponseShapePolicy::Compatible);

        let response = client.get_many(&oids).await.unwrap();
        assert_eq!(response.varbinds.len(), 1);
        assert_eq!(response.varbinds[0].oid, oids[1]);
        assert_eq!(response.metadata.received_messages.len(), 2);
        assert_matches!(
            response.anomalies.as_slice(),
            [ResponseShapeAnomaly::Truncated {
                request_range,
                response_range,
                expected: 1,
                actual: 0,
            }] if request_range == &(0..1) && response_range == &(0..0)
        );
    }

    #[tokio::test]
    async fn aggregate_methods_collect_the_same_engine_results() {
        fn assert_equivalent(a: FixedCardinalityResponse, b: FixedCardinalityResponse) {
            assert_eq!(a.operation, b.operation);
            assert_eq!(a.varbinds, b.varbinds);
            assert_eq!(a.anomalies, b.anomalies);
            assert_eq!(
                a.metadata.decode_anomalies().cloned().collect::<Vec<_>>(),
                b.metadata.decode_anomalies().cloned().collect::<Vec<_>>()
            );
            assert_eq!(a.metadata.received_messages.len(), 2);
            assert_eq!(b.metadata.received_messages.len(), 2);
            for (a, b) in a
                .metadata
                .received_messages
                .iter()
                .zip(b.metadata.received_messages.iter())
            {
                assert_eq!(a.pdu_type, b.pdu_type);
                assert_eq!(a.decode_anomalies, b.decode_anomalies);
                assert_eq!(a.info.received_len(), b.info.received_len());
                assert_ne!(
                    a.info, b.info,
                    "separate exchanges retain separate receipts"
                );
            }
        }

        let oids = test_oids(4);
        let streamed_get_transport = ScriptTransport::new([Action::Echo, Action::Echo]);
        let streamed_get_client =
            client(streamed_get_transport, 2, ResponseShapePolicy::Compatible);
        let mut get_stream = streamed_get_client.get_many_chunks(&oids).unwrap();
        let mut streamed_get_response =
            FixedCardinalityResponse::empty(FixedCardinalityOperation::Get);
        while let Some(chunk) = get_stream.next().await {
            streamed_get_response.response_extend(chunk.unwrap().response);
        }
        let aggregate_get_transport = ScriptTransport::new([Action::Echo, Action::Echo]);
        let aggregate_get_client =
            client(aggregate_get_transport, 2, ResponseShapePolicy::Compatible);
        assert_equivalent(
            aggregate_get_client.get_many(&oids).await.unwrap(),
            streamed_get_response,
        );

        let streamed_transport = ScriptTransport::new([Action::Echo, Action::Echo]);
        let streamed_client = client(streamed_transport, 2, ResponseShapePolicy::Compatible);
        let mut stream = streamed_client.get_next_many_chunks(&oids).unwrap();
        let mut streamed_response =
            FixedCardinalityResponse::empty(FixedCardinalityOperation::GetNext);
        while let Some(chunk) = stream.next().await {
            streamed_response.response_extend(chunk.unwrap().response);
        }

        let aggregate_transport = ScriptTransport::new([Action::Echo, Action::Echo]);
        let aggregate_client = client(aggregate_transport, 2, ResponseShapePolicy::Compatible);
        assert_equivalent(
            aggregate_client.get_next_many(&oids).await.unwrap(),
            streamed_response,
        );

        let failing_transport = ScriptTransport::new([Action::Echo, Action::Fail]);
        let failing_client = client(failing_transport, 2, ResponseShapePolicy::Compatible);
        let error = failing_client.get_many(&oids).await.unwrap_err();
        assert_matches!(error.exchange_source(), Error::Closed { .. });
    }

    #[tokio::test]
    async fn aggregate_strict_error_retains_completed_and_failed_responses() {
        let oids = test_oids(4);
        let second_response = vec![
            VarBind::new(Oid::from_slice(&[1, 3, 6, 1, 9]), Value::Integer(9)),
            VarBind::new(oids[3].clone(), Value::Integer(3)),
        ];
        let transport = ScriptTransport::new([Action::Echo, Action::Response(second_response)]);
        let client = client(transport, 2, ResponseShapePolicy::Strict);

        let error = client.get_many(&oids).await.unwrap_err();
        let Error::ResponseShape { response, .. } = *error else {
            panic!("strict aggregate must return the shape source error");
        };
        assert_eq!(response.varbinds.len(), 4);
        assert_matches!(
            response.anomalies.as_slice(),
            [ResponseShapeAnomaly::OidMismatch {
                request_index: 2,
                response_index: 2,
                ..
            }]
        );
    }

    #[tokio::test]
    async fn dropping_in_flight_tcp_chunk_preserves_connection_and_discards_late_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let transport = crate::TcpTransport::connect(target).await.unwrap();
        let client = Client::new(
            transport,
            ClientConfig {
                auth: crate::Auth::v2c("public"),
                retry: Retry::none(),
                request_timeout: Duration::from_secs(2),
                ..Default::default()
            },
        )
        .unwrap();
        let (request_seen, seen) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            async fn response_for_next(socket: &mut tokio::net::TcpStream) -> Bytes {
                let mut header = [0; 2];
                socket.read_exact(&mut header).await.unwrap();
                assert!(header[1] < 128);
                let mut frame = header.to_vec();
                frame.resize(2 + usize::from(header[1]), 0);
                socket.read_exact(&mut frame[2..]).await.unwrap();
                let request =
                    CommunityMessage::decode(Bytes::from(frame), crate::DecodeConfig::DEFAULT)
                        .unwrap()
                        .value;
                let request = request.pdu().standard().unwrap();
                let values = request
                    .varbinds
                    .iter()
                    .map(|vb| VarBind::new(vb.oid.clone(), Value::Integer(42)))
                    .collect();
                CommunityMessage::v2c("public", Pdu::response(request.request_id, 0, 0, values))
                    .unwrap()
                    .encode()
                    .unwrap()
            }
            let late = response_for_next(&mut socket).await;
            request_seen.send(()).unwrap();
            let response = response_for_next(&mut socket).await;
            socket.write_all(&late).await.unwrap();
            socket.write_all(&response).await.unwrap();
        });

        let oid = test_oids(1).remove(0);
        let mut stream = client.get_many_chunks(std::slice::from_ref(&oid)).unwrap();
        let mut next = Box::pin(stream.next());
        tokio::select! {
            result = &mut next => panic!("request unexpectedly completed: {result:?}"),
            result = timeout(Duration::from_secs(2), seen) => result.unwrap().unwrap(),
        }
        drop(next);
        drop(stream);

        let response = timeout(Duration::from_secs(2), client.get(&oid))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.varbinds[0].value, Value::Integer(42));
        server.await.unwrap();
    }
}
