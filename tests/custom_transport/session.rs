use super::ChannelIo;
use async_snmp::{
    Auth, ClientBuilder, Error, ErrorKind, MessageIo, MessageManager, ProcessingLimits,
    ReceiveLimits, Value, oid,
};
use bytes::Bytes;
use std::{net::SocketAddr, time::Duration};
use tokio::sync::{Mutex, mpsc, oneshot};

fn response_for(bytes: Bytes) -> Bytes {
    use async_snmp::message::CommunityMessage;
    use async_snmp::{DecodeConfig, ResponsePdu, VarBind, Version};

    let request = CommunityMessage::decode(bytes, DecodeConfig::STRICT)
        .unwrap()
        .value;
    let pdu = request.pdu().standard().unwrap();
    let binding = VarBind::new(pdu.varbinds()[0].oid.clone(), Value::Integer(7));
    let response = ResponsePdu::success(Version::V2c, pdu.request_id(), vec![binding]).unwrap();
    CommunityMessage::v2c(request.community().clone(), response)
        .unwrap()
        .encode()
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn session_matches_ipv6_peers_across_flow_changes() {
    use std::net::SocketAddrV6;

    let ip = "fe80::1".parse().unwrap();
    let address = |port, flow, zone| SocketAddr::from(SocketAddrV6::new(ip, port, flow, zone));
    let connected = address(161, 7, 3);
    let target = address(161, 17, 3);
    let received = address(161, 1, 3);
    let (outbound, mut writes) = mpsc::channel(1);
    let (replies, inbound) = mpsc::channel(1);
    let (manager, driver) = MessageManager::session(
        ChannelIo {
            outbound,
            inbound: Mutex::new(inbound),
            blocked_peer: None,
        },
        "[fe80::2%3]:55161".parse().unwrap(),
        connected,
        ProcessingLimits::new(ReceiveLimits::tcp(4096).unwrap(), 4096).unwrap(),
        1,
    )
    .unwrap();
    assert!(manager.peer(address(161, 0, 4)).is_err());
    assert!(manager.peer(address(162, 0, 3)).is_err());

    let client = ClientBuilder::new(Auth::v2c("public"))
        .with_peer(manager.peer(target).unwrap())
        .unwrap();
    let reader = tokio::spawn(driver.run());
    let query = tokio::spawn(async move { client.get(&oid!(1, 3, 6)).await });
    let (sent_to, request) = writes.recv().await.unwrap();
    assert_eq!(sent_to, target);
    let response = response_for(request);
    replies.send((response.clone(), received)).await.unwrap();
    let result = query.await.unwrap().unwrap();
    let info = result.metadata.received_messages[0].info;
    assert_eq!(info.peer_addr(), received);
    assert!(info.session_id().is_some());

    replies.send((response, address(161, 0, 4))).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(1), reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::Config);
}

type PendingWrite = (Bytes, oneshot::Sender<()>);

struct DelayedWriteIo {
    peer: SocketAddr,
    writes: mpsc::Sender<PendingWrite>,
    frames: Mutex<mpsc::UnboundedReceiver<Bytes>>,
}

impl DelayedWriteIo {
    fn new(
        peer: SocketAddr,
    ) -> (
        Self,
        mpsc::Receiver<PendingWrite>,
        mpsc::UnboundedSender<Bytes>,
    ) {
        let (writes, pending) = mpsc::channel(1);
        let (inbound, frames) = mpsc::unbounded_channel();
        let io = Self {
            peer,
            writes,
            frames: Mutex::new(frames),
        };
        (io, pending, inbound)
    }
}

impl MessageIo for DelayedWriteIo {
    async fn send(&self, _peer: SocketAddr, bytes: Bytes) -> async_snmp::Result<()> {
        let (complete, written) = oneshot::channel();
        self.writes.send((bytes, complete)).await.unwrap();
        written.await.unwrap();
        Ok(())
    }

    async fn receive(&self) -> async_snmp::Result<(Bytes, SocketAddr)> {
        self.frames
            .lock()
            .await
            .recv()
            .await
            .map(|bytes| (bytes, self.peer))
            .ok_or_else(|| Error::Closed { target: self.peer }.boxed())
    }
}

#[tokio::test(start_paused = true)]
async fn late_datagram_response_does_not_release_a_blocked_retry_after_read_failure() {
    let peer = "127.0.0.1:161".parse().unwrap();
    let mut endpoint = super::TestEndpoint::new("127.0.0.1:1161".parse().unwrap());
    let attempts = async_snmp::AttemptTracker::default();
    let client = ClientBuilder::new(Auth::v2c("public"))
        .track_attempts(attempts.clone())
        .request_timeout(Duration::from_secs(1))
        .retry(async_snmp::Retry::fixed(1, Duration::ZERO).unwrap())
        .with_peer(endpoint.manager.peer(peer).unwrap())
        .unwrap();
    let oid = oid!(1, 3, 6);
    let set = client.set(&oid, Value::Integer(7));
    tokio::pin!(set);
    assert!(futures::poll!(set.as_mut()).is_pending());
    let (_, request) = endpoint.requests.try_recv().unwrap();

    // Fill the adapter's send queue while the original SET is in flight.
    client.send_trap(&oid, 0, vec![]).await.unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    // A zero-delay retry yields once before entering the adapter.
    assert!(futures::poll!(set.as_mut()).is_pending());
    assert!(futures::poll!(set.as_mut()).is_pending());
    assert_eq!(attempts.snapshot().timeout_retries.started, 1);
    endpoint
        .replies
        .try_send((response_for(request), peer))
        .unwrap();
    drop(endpoint.replies);
    endpoint.driver.run().await.unwrap_err();
    endpoint.requests.try_recv().expect("queued Trap");
    if let Err(error) = set.await {
        assert_eq!(error.kind(), ErrorKind::Closed);
    }
    assert!(
        endpoint.requests.try_recv().is_err(),
        "SET sent after read failure"
    );
}

#[tokio::test(start_paused = true)]
async fn queued_response_survives_read_failure_after_observed_write_completion() {
    let peer = "127.0.0.1:161".parse().unwrap();
    let local = "127.0.0.1:1161".parse().unwrap();
    for (session, completion_observed) in
        [(true, true), (true, false), (false, true), (false, false)]
    {
        let (io, mut pending, inbound) = DelayedWriteIo::new(peer);
        let (manager, driver) = if session {
            let limits = ProcessingLimits::new(ReceiveLimits::tcp(4096).unwrap(), 4096).unwrap();
            MessageManager::session(io, local, peer, limits, 1)
        } else {
            MessageManager::datagrams(io, local, ProcessingLimits::UDP, 1)
        }
        .unwrap();
        let client = ClientBuilder::new(Auth::v2c("public"))
            .with_peer(manager.peer(peer).unwrap())
            .unwrap();
        let oid = oid!(1, 3, 6);
        let get = client.get(&oid);
        tokio::pin!(get);
        assert!(futures::poll!(get.as_mut()).is_pending());
        let (request, complete) = pending.try_recv().unwrap();

        // The adapter always signals completion. Polling the GET here
        // lets the manager observe it before the reader exits.
        complete.send(()).unwrap();
        if completion_observed {
            assert!(futures::poll!(get.as_mut()).is_pending());
        }
        inbound.send(response_for(request)).unwrap();
        drop(inbound);
        assert_eq!(driver.run().await.unwrap_err().kind(), ErrorKind::Closed);
        let result = get.await;
        if completion_observed {
            assert_eq!(result.unwrap().single().unwrap().value, Value::Integer(7));
        } else {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::Closed);
        }
    }
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test(start_paused = true)]
async fn active_reader_accepts_a_late_v3_response_after_two_retries() {
    use super::{CapturedV3Request, TestV3Engine, V3ReplyBuilder};
    let local = "127.0.0.1:1161".parse().unwrap();
    let peer = "127.0.0.1:161".parse().unwrap();
    let (io, mut pending, inbound) = DelayedWriteIo::new(peer);
    let (manager, driver) = MessageManager::datagrams(io, local, ProcessingLimits::UDP, 1).unwrap();
    let engine = TestV3Engine::new(Bytes::from_static(b"engine"));
    let cache = async_snmp::EngineCache::new();
    cache
        .insert_discovered(
            (async_snmp::TransportKind::Udp, peer),
            async_snmp::DiscoveredEngine::new(
                engine.engine_id.clone(),
                async_snmp::MessageSize::new(1472).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    let client = ClientBuilder::new(async_snmp::UsmConfig::new("user"))
        .engine_cache(std::sync::Arc::new(cache))
        .request_timeout(Duration::from_secs(1))
        .retry(async_snmp::Retry::fixed(2, Duration::ZERO).unwrap())
        .with_peer(manager.peer(peer).unwrap())
        .unwrap();
    let oid = oid!(1, 3, 6);
    let get = client.get(&oid);
    tokio::pin!(get);
    assert!(futures::poll!(get.as_mut()).is_pending());
    let (first, complete) = pending.try_recv().unwrap();
    complete.send(()).unwrap();
    assert!(futures::poll!(get.as_mut()).is_pending());
    let original = CapturedV3Request::decode(first, local, &engine).unwrap();
    let mut ids = vec![original.global_data.msg_id()];
    for _ in 0..2 {
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures::poll!(get.as_mut()).is_pending());
        assert!(futures::poll!(get.as_mut()).is_pending());
        let (retry, complete) = pending.try_recv().unwrap();
        complete.send(()).unwrap();
        assert!(futures::poll!(get.as_mut()).is_pending());
        let retry = CapturedV3Request::decode(retry, local, &engine).unwrap();
        assert!(!ids.contains(&retry.global_data.msg_id()));
        ids.push(retry.global_data.msg_id());
    }

    // The first transmission's response deadline has passed. Its msgID is
    // still valid under the final attempt's deadline.
    tokio::time::advance(Duration::from_millis(500)).await;
    let response = V3ReplyBuilder::response_to(&original, &engine)
        .varbinds(vec![async_snmp::VarBind::new(
            oid.clone(),
            Value::Integer(1),
        )])
        .build()
        .unwrap();
    inbound.send(response).unwrap();
    let reader = driver.run();
    tokio::pin!(reader);
    assert!(futures::poll!(reader.as_mut()).is_pending());
    assert_eq!(
        get.await.unwrap().single().unwrap().value,
        Value::Integer(1)
    );
}
