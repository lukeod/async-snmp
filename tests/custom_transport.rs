//! Complete-message I/O with real client registration, discovery and response validation.
#[path = "custom_transport/session.rs"]
mod session;

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[path = "common/v3.rs"]
#[allow(dead_code)]
mod v3;

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
use async_snmp::{AttemptTracker, Value, VarBind};
use async_snmp::{Auth, ClientBuilder, MessageIo, MessageManager, ProcessingLimits, Retry, oid};
use bytes::Bytes;
use std::{net::SocketAddr, time::Duration};
use tokio::sync::{Mutex, mpsc};
#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
use v3::{CapturedV3Request, TestV3Engine, V3ReplyBuilder};

struct ChannelIo {
    outbound: mpsc::Sender<(SocketAddr, Bytes)>,
    inbound: Mutex<mpsc::Receiver<(Bytes, SocketAddr)>>,
    blocked_peer: Option<SocketAddr>,
}
impl MessageIo for ChannelIo {
    async fn send(&self, peer: SocketAddr, bytes: Bytes) -> async_snmp::Result<()> {
        self.outbound
            .send((peer, bytes))
            .await
            .expect("test wire stays open");
        if self.blocked_peer == Some(peer) {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
    async fn receive(&self) -> async_snmp::Result<(Bytes, SocketAddr)> {
        self.inbound
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| async_snmp::Error::Config("test input closed".into()).boxed())
    }
}

#[tokio::test]
async fn v1_trap_does_not_infer_an_originator_from_the_adapter_bind() {
    let mut endpoint = TestEndpoint::new("127.0.0.1:162".parse().unwrap());
    let peer = endpoint
        .manager
        .peer("127.0.0.1:1162".parse().unwrap())
        .unwrap();
    let client = ClientBuilder::new(Auth::v1("public"))
        .with_peer(peer)
        .unwrap();
    let error = client
        .send_trap(&async_snmp::notification::oids::cold_start(), 0, vec![])
        .await
        .unwrap_err();
    assert_eq!(error.kind(), async_snmp::ErrorKind::Config);
    assert!(matches!(
        endpoint.requests.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn v1_trap_encodes_the_originator_selected_by_the_adapter() {
    use std::net::Ipv4Addr;
    struct TrapIo {
        peer: SocketAddr,
        source: Ipv4Addr,
        wire: mpsc::Sender<Bytes>,
    }
    impl MessageIo for TrapIo {
        fn notification_source_ipv4(&self, peer: SocketAddr) -> async_snmp::Result<Ipv4Addr> {
            assert_eq!(peer, self.peer);
            Ok(self.source)
        }
        async fn send(&self, peer: SocketAddr, bytes: Bytes) -> async_snmp::Result<()> {
            assert_eq!(peer, self.peer);
            self.wire.send(bytes).await.unwrap();
            Ok(())
        }
        async fn receive(&self) -> async_snmp::Result<(Bytes, SocketAddr)> {
            std::future::pending().await
        }
    }
    let target = "127.0.0.1:1162".parse().unwrap();
    let local = "0.0.0.0:162".parse().unwrap();
    let unicast = Ipv4Addr::new(192, 0, 2, 1);
    for source in [unicast, Ipv4Addr::new(239, 1, 2, 3), Ipv4Addr::BROADCAST] {
        let (wire, mut frames) = mpsc::channel(1);
        let (manager, _driver) = MessageManager::datagrams(
            TrapIo {
                peer: target,
                source,
                wire,
            },
            local,
            ProcessingLimits::UDP,
            1,
        )
        .unwrap();
        let client = ClientBuilder::new(Auth::v1("public"))
            .with_peer(manager.peer(target).unwrap())
            .unwrap();
        let result = client
            .send_trap(&async_snmp::notification::oids::cold_start(), 0, vec![])
            .await;
        if source != unicast {
            assert_eq!(result.unwrap_err().kind(), async_snmp::ErrorKind::Config);
            assert!(frames.try_recv().is_err());
            continue;
        }
        result.unwrap();
        let message = async_snmp::message::CommunityMessage::decode(
            frames.try_recv().unwrap(),
            async_snmp::DecodeConfig::STRICT,
        )
        .unwrap()
        .value;
        assert_eq!(
            message.pdu().trap_v1().unwrap().agent_addr(),
            source.octets()
        );
    }
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn concurrent_v3_exchanges_retain_registration_across_rejection_and_cancellation() {
    let local = "127.0.0.1:1161".parse().unwrap();
    let blocked = "127.0.0.2:161".parse().unwrap();
    let active = "127.0.0.3:161".parse().unwrap();
    let (output, mut outbound) = mpsc::channel(4);
    let (inbound, input) = mpsc::channel(4);
    let (manager, reader) = MessageManager::datagrams(
        ChannelIo {
            outbound: output,
            inbound: Mutex::new(input),
            blocked_peer: Some(blocked),
        },
        local,
        ProcessingLimits::UDP,
        2,
    )
    .unwrap();
    let tracker = AttemptTracker::default();
    let keys = async_snmp::MasterKeys::new(async_snmp::AuthProtocol::Sha256, b"testauthentication")
        .unwrap()
        .with_privacy(async_snmp::PrivProtocol::Aes128, b"testprivacy")
        .unwrap();
    let credentials = async_snmp::UsmConfig::new("user")
        .with_master_keys(keys)
        .unwrap();
    let builder = ClientBuilder::new(credentials.clone())
        .track_attempts(tracker.clone())
        .request_timeout(Duration::from_secs(5))
        .retry(Retry::none());
    let first = builder
        .clone()
        .with_peer(manager.peer(blocked).unwrap())
        .unwrap();
    let other = builder
        .with_peer(manager.peer(active).unwrap().strict_source(true))
        .unwrap();
    let reader = tokio::spawn(reader.run());
    let cancelled = tokio::spawn(async move { first.get(&oid!(1, 3, 6, 1, 2, 1, 1, 3, 0)).await });
    assert_eq!(outbound.recv().await.unwrap().0, blocked);
    let query = tokio::spawn(async move { other.get(&oid!(1, 3, 6, 1, 2, 1, 1, 3, 0)).await });
    let (peer, bytes) = outbound.recv().await.unwrap();
    assert_eq!(peer, active);
    let engine =
        TestV3Engine::new(Bytes::from_static(b"\x80\x00\x7e\xd9\x05test")).user(credentials);
    let probe = CapturedV3Request::decode(bytes, local, &engine).unwrap();
    let report = V3ReplyBuilder::report_to(
        &probe,
        &engine,
        async_snmp::v3::report_oids::unknown_engine_ids(),
        1,
    )
    .build()
    .unwrap();
    inbound.send((report.clone(), blocked)).await.unwrap();
    inbound.send((report, active)).await.unwrap();
    let (peer, bytes) = outbound.recv().await.unwrap();
    assert_eq!(peer, active);
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    let request = CapturedV3Request::decode(bytes, local, &engine).unwrap();
    assert_eq!(request.authentication_valid, Some(true));
    assert_eq!(
        request.global_data.msg_flags().security_level,
        async_snmp::SecurityLevel::AuthPriv
    );
    let bad = V3ReplyBuilder::response_to(&request, &engine)
        .security_level(async_snmp::SecurityLevel::AuthNoPriv)
        .build()
        .unwrap();
    let good = V3ReplyBuilder::response_to(&request, &engine)
        .varbinds(vec![VarBind::new(
            oid!(1, 3, 6, 1, 2, 1, 1, 3, 0),
            Value::TimeTicks(5),
        )])
        .build()
        .unwrap();
    inbound.send((bad, active)).await.unwrap();
    inbound.send((good, active)).await.unwrap();
    let response = query.await.unwrap().unwrap();
    assert_eq!(response.single().unwrap().value, Value::TimeTicks(5));
    let counts = tracker.snapshot();
    assert_eq!(counts.requests.cancelled, 1);
    assert_eq!(counts.requests.completed, 2);
    manager.close();
    reader.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn rejected_datagrams_retain_the_original_deadline() {
    let local = "127.0.0.1:1161".parse().unwrap();
    let peer = "127.0.0.3:161".parse().unwrap();
    let (output, mut outbound) = mpsc::channel(2);
    let (inbound, input) = mpsc::channel(2);
    let (manager, driver) = MessageManager::datagrams(
        ChannelIo {
            outbound: output,
            inbound: Mutex::new(input),
            blocked_peer: None,
        },
        local,
        ProcessingLimits::UDP,
        1,
    )
    .unwrap();
    let client = ClientBuilder::new(Auth::v2c("public"))
        .retry(Retry::none())
        .request_timeout(Duration::from_secs(5))
        .with_peer(manager.peer(peer).unwrap().strict_source(true))
        .unwrap();
    let reader = tokio::spawn(driver.run());
    let started = tokio::time::Instant::now();
    let task = tokio::spawn(async move { client.get(&oid!(1, 3, 6)).await });
    let (_, sent) = outbound.recv().await.unwrap();
    tokio::time::advance(Duration::from_secs(4)).await;
    inbound.send((sent, local)).await.unwrap();
    assert!(task.await.unwrap().unwrap_err().kind() == async_snmp::ErrorKind::Timeout);
    assert_eq!(started.elapsed(), Duration::from_secs(5));
    manager.close();
    reader.await.unwrap().unwrap();
}

#[tokio::test]
async fn last_peer_drop_releases_the_supervised_reader() {
    let local = "127.0.0.1:11161".parse().unwrap();
    let (outbound, _requests) = mpsc::channel(1);
    let (_wire, inbound) = mpsc::channel(1);
    let (manager, driver) = MessageManager::datagrams(
        ChannelIo {
            outbound,
            inbound: Mutex::new(inbound),
            blocked_peer: None,
        },
        local,
        ProcessingLimits::UDP,
        1,
    )
    .unwrap();
    let peer = manager.peer(local).unwrap();
    drop(manager);
    let reader = tokio::spawn(driver.run());
    tokio::task::yield_now().await;
    assert!(!reader.is_finished());
    drop(peer);
    tokio::time::timeout(Duration::from_secs(1), reader)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

struct TestEndpoint {
    manager: MessageManager<ChannelIo>,
    driver: async_snmp::MessageDriver<ChannelIo>,
    requests: mpsc::Receiver<(SocketAddr, Bytes)>,
    replies: mpsc::Sender<(Bytes, SocketAddr)>,
}

impl TestEndpoint {
    fn new(local: SocketAddr) -> Self {
        Self::with_session(local, None)
    }

    fn with_session(local: SocketAddr, session: Option<SocketAddr>) -> Self {
        let (outbound, requests) = mpsc::channel(1);
        let (replies, inbound) = mpsc::channel(1);
        let io = ChannelIo {
            outbound,
            inbound: Mutex::new(inbound),
            blocked_peer: None,
        };
        let (manager, driver) = match session {
            Some(peer) => MessageManager::session(io, local, peer, ProcessingLimits::UDP, 1),
            None => MessageManager::datagrams(io, local, ProcessingLimits::UDP, 1),
        }
        .unwrap();
        Self {
            manager,
            driver,
            requests,
            replies,
        }
    }
}

#[tokio::test]
async fn closing_reader_releases_adapter_with_idle_client() {
    let local = "127.0.0.1:11161".parse().unwrap();
    let endpoint = TestEndpoint::new(local);
    let client = ClientBuilder::new(Auth::v2c("public"))
        .with_peer(endpoint.manager.peer(local).unwrap())
        .unwrap();

    endpoint.manager.close();
    endpoint.driver.run().await.unwrap();
    assert!(
        endpoint.replies.is_closed(),
        "the adapter owns the receiver"
    );
    assert_eq!(
        client.get(&oid!(1, 3, 6)).await.unwrap_err().kind(),
        async_snmp::ErrorKind::Closed
    );
}

#[tokio::test(start_paused = true)]
async fn manager_shutdown_cancels_a_request_waiting_to_write() {
    enum Shutdown {
        Explicit,
        DriverDropped,
        ReadFailed,
    }
    let local = "127.0.0.1:11161".parse().unwrap();
    let peer = "127.0.0.1:161".parse().unwrap();
    for session in [None, Some(peer)] {
        for shutdown in [
            Shutdown::Explicit,
            Shutdown::DriverDropped,
            Shutdown::ReadFailed,
        ] {
            let mut endpoint = TestEndpoint::with_session(local, session);
            let client = ClientBuilder::new(Auth::v2c("public"))
                .with_peer(endpoint.manager.peer(peer).unwrap())
                .unwrap();
            let oid = oid!(1, 3, 6);
            client.send_trap(&oid, 0, vec![]).await.unwrap();
            let request = client.get(&oid);
            tokio::pin!(request);
            assert!(futures::poll!(request.as_mut()).is_pending());

            match shutdown {
                Shutdown::Explicit => {
                    endpoint.manager.close();
                    endpoint.driver.run().await.unwrap();
                }
                Shutdown::DriverDropped => drop(endpoint.driver),
                Shutdown::ReadFailed => {
                    drop(endpoint.replies);
                    assert_eq!(
                        endpoint.driver.run().await.unwrap_err().kind(),
                        async_snmp::ErrorKind::Config
                    );
                }
            }
            endpoint.requests.try_recv().expect("queued Trap");
            assert_eq!(
                request.await.unwrap_err().kind(),
                async_snmp::ErrorKind::Closed
            );
            assert!(
                endpoint.requests.try_recv().is_err(),
                "GET sent after close"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn trap_waiting_to_write_obeys_its_send_deadline() {
    let local = "127.0.0.1:11161".parse().unwrap();
    let mut endpoint = TestEndpoint::new(local);
    let client = ClientBuilder::new(Auth::v2c("public"))
        .send_timeout(Duration::from_nanos(1))
        .with_peer(endpoint.manager.peer(local).unwrap())
        .unwrap();
    let oid = oid!(1, 3, 6);
    client.send_trap(&oid, 0, vec![]).await.unwrap();
    let trap = client.send_trap(&oid, 1, vec![]);
    tokio::pin!(trap);
    assert!(futures::poll!(trap.as_mut()).is_pending());

    tokio::time::advance(Duration::from_nanos(2)).await;
    endpoint.requests.try_recv().expect("first Trap");
    assert_eq!(
        trap.await.unwrap_err().kind(),
        async_snmp::ErrorKind::Timeout
    );
    assert!(endpoint.requests.try_recv().is_err(), "expired Trap sent");
}

#[tokio::test(start_paused = true)]
async fn set_waiting_to_write_obeys_its_request_deadline() {
    let local = "127.0.0.1:1161".parse().unwrap();
    let peer = "127.0.0.1:161".parse().unwrap();
    for session in [None, Some(peer)] {
        let mut endpoint = TestEndpoint::with_session(local, session);
        let client = ClientBuilder::new(Auth::v2c("public"))
            .request_timeout(Duration::from_nanos(1))
            .retry(Retry::none())
            .with_peer(endpoint.manager.peer(peer).unwrap())
            .unwrap();
        let oid = oid!(1, 3, 6);
        client.send_trap(&oid, 0, vec![]).await.unwrap();
        let set = client.set(&oid, async_snmp::Value::Integer(1));
        tokio::pin!(set);
        assert!(futures::poll!(set.as_mut()).is_pending());

        // Free the adapter after expiry, before the next timer tick.
        tokio::time::advance(Duration::from_nanos(2)).await;
        endpoint.requests.try_recv().expect("queued Trap");
        assert_eq!(
            set.await.unwrap_err().kind(),
            async_snmp::ErrorKind::Timeout
        );
        assert!(endpoint.requests.try_recv().is_err(), "expired SET sent");
    }
}

#[tokio::test(start_paused = true)]
async fn expired_community_send_cannot_write_during_retry_backoff() {
    let local = "127.0.0.1:11161".parse().unwrap();
    let mut endpoint = TestEndpoint::new(local);
    let tracker = async_snmp::AttemptTracker::default();
    let client = ClientBuilder::new(Auth::v2c("public"))
        .track_attempts(tracker.clone())
        .request_timeout(Duration::from_secs(1))
        .retry(Retry::fixed(1, Duration::from_secs(4)).unwrap())
        .with_peer(endpoint.manager.peer(local).unwrap())
        .unwrap();
    let oid = oid!(1, 3, 6);
    client.send_trap(&oid, 0, vec![]).await.unwrap();
    let set = client.set(&oid, async_snmp::Value::Integer(1));
    tokio::pin!(set);
    assert!(futures::poll!(set.as_mut()).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures::poll!(set.as_mut()).is_pending());
    endpoint.requests.try_recv().expect("queued Trap");
    assert!(futures::poll!(set.as_mut()).is_pending());
    assert!(endpoint.requests.try_recv().is_err(), "expired SET sent");
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(futures::poll!(set.as_mut()).is_pending());
    endpoint.requests.try_recv().expect("SET retry sent");
    assert_eq!(
        set.await.unwrap_err().kind(),
        async_snmp::ErrorKind::Timeout
    );
    assert_two_timed_out_attempts(&tracker);
}

#[tokio::test(start_paused = true)]
async fn queued_inform_reply_wins_over_a_ready_retry_after_backoff() {
    use async_snmp::message::{CommunityMessage, Message};
    use async_snmp::{DecodeConfig, ResponsePdu, Version};

    let local = "127.0.0.1:11161".parse().unwrap();
    let target = "127.0.0.1:162".parse().unwrap();
    let mut endpoint = TestEndpoint::new(local);
    let reader = endpoint.driver.run();
    tokio::pin!(reader);
    let client = ClientBuilder::new(Auth::v2c("public"))
        .request_timeout(Duration::from_secs(1))
        .retry(Retry::fixed(1, Duration::from_secs(4)).unwrap())
        .with_peer(endpoint.manager.peer(target).unwrap())
        .unwrap();
    let oid = oid!(1, 3, 6, 1, 4, 1, 32473, 1);
    let inform = client.send_inform(&oid, 1, vec![]);
    tokio::pin!(inform);
    assert!(futures::poll!(inform.as_mut()).is_pending());
    let (_, sent) = endpoint.requests.try_recv().unwrap();
    let request = Message::decode(sent, DecodeConfig::STRICT)
        .unwrap()
        .value
        .into_pdu()
        .unwrap();
    let reply = |community: &'static str| {
        let pdu = ResponsePdu::success(
            Version::V2c,
            request.request_id(),
            request.varbinds().to_vec(),
        )
        .unwrap();
        CommunityMessage::v2c(community, pdu)
            .unwrap()
            .encode()
            .unwrap()
    };
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures::poll!(inform.as_mut()).is_pending());
    for (community, source) in [("wrong", target), ("public", local)] {
        endpoint
            .replies
            .try_send((reply(community), source))
            .unwrap();
        assert!(futures::poll!(reader.as_mut()).is_pending());
        assert!(futures::poll!(inform.as_mut()).is_pending());
    }

    // Queue a valid reply during backoff and wake the caller only once
    // the retry timer is ready as well.
    endpoint
        .replies
        .try_send((reply("public"), target))
        .unwrap();
    assert!(futures::poll!(reader.as_mut()).is_pending());
    tokio::time::advance(Duration::from_secs(4)).await;
    let ack = inform.await.unwrap();
    assert_eq!(ack.received_messages[0].info.peer_addr(), target);
    assert!(endpoint.requests.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn late_timeout_poll_keeps_the_community_retry_on_schedule() {
    use async_snmp::message::{CommunityMessage, Message};
    use async_snmp::{DecodeConfig, ResponsePdu, Version};

    let local = "127.0.0.1:11161".parse().unwrap();
    let target = "127.0.0.1:161".parse().unwrap();
    for queue_reply in [false, true] {
        let mut endpoint = TestEndpoint::new(local);
        let reader = endpoint.driver.run();
        tokio::pin!(reader);
        let client = ClientBuilder::new(Auth::v2c("public"))
            .request_timeout(Duration::from_millis(10))
            .retry(Retry::fixed(1, Duration::from_millis(100)).unwrap())
            .with_peer(endpoint.manager.peer(target).unwrap())
            .unwrap();
        let oid = oid!(1, 3, 6, 1, 4, 1, 32473, 1, 0);
        let set = client.set(&oid, async_snmp::Value::Integer(23));
        tokio::pin!(set);
        assert!(futures::poll!(set.as_mut()).is_pending());
        let first = endpoint.requests.try_recv().unwrap();

        // Observe the 10 ms timeout at 30 ms. The retry is still due at 110 ms.
        tokio::time::advance(Duration::from_millis(30)).await;
        assert!(futures::poll!(set.as_mut()).is_pending());
        tokio::time::advance(Duration::from_millis(79)).await;
        assert!(futures::poll!(set.as_mut()).is_pending());
        assert!(endpoint.requests.try_recv().is_err());
        if queue_reply {
            let request = Message::decode(first.1.clone(), DecodeConfig::STRICT)
                .unwrap()
                .value
                .into_pdu()
                .unwrap();
            let pdu = ResponsePdu::success(
                Version::V2c,
                request.request_id(),
                request.varbinds().to_vec(),
            )
            .unwrap();
            let reply = CommunityMessage::v2c("public", pdu)
                .unwrap()
                .encode()
                .unwrap();
            endpoint.replies.try_send((reply, target)).unwrap();
            assert!(futures::poll!(reader.as_mut()).is_pending());
        }
        tokio::time::advance(Duration::from_millis(1)).await;
        if queue_reply {
            set.await.unwrap();
            assert!(endpoint.requests.try_recv().is_err(), "repeated SET");
        } else {
            assert!(futures::poll!(set.as_mut()).is_pending());
            assert_eq!(endpoint.requests.try_recv().unwrap(), first);
        }
    }
}

fn cached_v3_builder(target: SocketAddr) -> ClientBuilder {
    let cache = async_snmp::EngineCache::new();
    cache
        .insert_discovered(
            (async_snmp::TransportKind::Udp, target),
            async_snmp::DiscoveredEngine::new(
                Bytes::from_static(b"engine"),
                async_snmp::MessageSize::new(1472).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    ClientBuilder::new(async_snmp::UsmConfig::new("monitor"))
        .engine_cache(std::sync::Arc::new(cache))
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test(start_paused = true)]
async fn late_timeout_poll_keeps_v3_retries_on_schedule() {
    let local = "127.0.0.1:11161".parse().unwrap();
    let target = "127.0.0.1:161".parse().unwrap();
    let engine = TestV3Engine::new(Bytes::from_static(b"engine"));
    let oid = oid!(1, 3, 6, 1, 4, 1, 32473, 1, 0);
    for (discovery, budget) in [
        (true, None),
        (false, None),
        (false, Some(120)),
        (false, Some(200)),
    ] {
        for queue_reply in [false, true] {
            let mut endpoint = TestEndpoint::new(local);
            let reader = endpoint.driver.run();
            tokio::pin!(reader);
            let builder = if discovery {
                ClientBuilder::new(async_snmp::UsmConfig::new("monitor"))
            } else {
                cached_v3_builder(target)
            };
            let client = builder
                .request_timeout(Duration::from_millis(10))
                .exchange_timeout(budget.map(Duration::from_millis))
                .retry(Retry::fixed(1, Duration::from_millis(100)).unwrap())
                .with_peer(endpoint.manager.peer(target).unwrap())
                .unwrap();
            let request = async {
                if discovery {
                    client.rediscover_engine().await.unwrap();
                } else {
                    client.get(&oid).await.unwrap();
                }
            };
            tokio::pin!(request);
            assert!(futures::poll!(request.as_mut()).is_pending());
            let (_, sent) = endpoint.requests.try_recv().unwrap();
            let first = CapturedV3Request::decode(sent, local, &engine).unwrap();
            assert_eq!(first.usm.engine_id().is_empty(), discovery);

            // The attempt expired at 10 ms, but the caller only wakes at 30 ms.
            tokio::time::advance(Duration::from_millis(30)).await;
            assert!(futures::poll!(request.as_mut()).is_pending());
            tokio::time::advance(Duration::from_millis(79)).await;
            assert!(futures::poll!(request.as_mut()).is_pending());
            assert!(endpoint.requests.try_recv().is_err());
            if queue_reply {
                let reply = if discovery {
                    V3ReplyBuilder::report_to(
                        &first,
                        &engine,
                        async_snmp::v3::report_oids::unknown_engine_ids(),
                        1,
                    )
                } else {
                    V3ReplyBuilder::response_to(&first, &engine)
                        .varbinds(vec![VarBind::new(oid.clone(), Value::Integer(23))])
                };
                endpoint
                    .replies
                    .try_send((reply.build().unwrap(), target))
                    .unwrap();
                assert!(futures::poll!(reader.as_mut()).is_pending());
            }

            tokio::time::advance(Duration::from_millis(1)).await;
            assert_eq!(futures::poll!(request.as_mut()).is_ready(), queue_reply);
            if !queue_reply {
                let (_, sent) = endpoint.requests.try_recv().expect("retry due at 110 ms");
                let retry = CapturedV3Request::decode(sent, local, &engine).unwrap();
                assert_ne!(first.global_data.msg_id(), retry.global_data.msg_id());
                assert_eq!(
                    first.scoped_pdu.unwrap().pdu.request_id(),
                    retry.scoped_pdu.unwrap().pdu.request_id()
                );
            }
            assert!(endpoint.requests.try_recv().is_err());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn expired_v3_receive_does_not_restart_backoff() {
    let target = "127.0.0.1:161".parse().unwrap();
    for budget in [None, Some(120)] {
        let mut endpoint = TestEndpoint::new("127.0.0.1:11161".parse().unwrap());
        let client = cached_v3_builder(target)
            .request_timeout(Duration::from_millis(10))
            .exchange_timeout(budget.map(Duration::from_millis))
            .retry(Retry::fixed(1, Duration::from_millis(100)).unwrap())
            .with_peer(endpoint.manager.peer(target).unwrap())
            .unwrap();
        let oid = oid!(1, 3, 6);
        let get = client.get(&oid);
        tokio::pin!(get);
        assert!(futures::poll!(get.as_mut()).is_pending());
        endpoint.requests.try_recv().expect("initial GET");
        tokio::time::advance(Duration::from_millis(30)).await;
        assert!(futures::poll!(get.as_mut()).is_pending());
        assert!(endpoint.requests.try_recv().is_err());

        // Both the 110 ms retry and the 120 ms receive deadline are ready.
        tokio::time::advance(Duration::from_millis(90)).await;
        if budget.is_some() {
            let std::task::Poll::Ready(Err(error)) = futures::poll!(get.as_mut()) else {
                panic!("GET must time out at the exchange deadline");
            };
            assert!(matches!(*error, async_snmp::Error::Timeout(t) if t.retries() == 0));
        } else {
            assert!(futures::poll!(get.as_mut()).is_pending());
            endpoint.requests.try_recv().expect("overdue GET retry");
        }
        assert!(endpoint.requests.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_community_request_during_backoff_releases_admission() {
    let local = "127.0.0.1:11161".parse().unwrap();
    let mut endpoint = TestEndpoint::new(local);
    let client = ClientBuilder::new(Auth::v2c("public"))
        .request_timeout(Duration::from_secs(1))
        .with_peer(endpoint.manager.peer(local).unwrap())
        .unwrap();
    let oid = oid!(1, 3, 6);
    let mut first = Box::pin(client.get(&oid));
    assert!(futures::poll!(first.as_mut()).is_pending());
    endpoint.requests.try_recv().unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures::poll!(first.as_mut()).is_pending());
    let second = client.get(&oid);
    tokio::pin!(second);
    assert!(futures::poll!(second.as_mut()).is_pending());
    assert!(endpoint.requests.try_recv().is_err());
    drop(first);
    assert!(futures::poll!(second.as_mut()).is_pending());
    endpoint.requests.try_recv().expect("second GET admitted");
}

#[tokio::test(start_paused = true)]
async fn community_backoff_respects_the_exchange_deadline_and_retry_count() {
    let local = "127.0.0.1:11161".parse().unwrap();
    for (budget, elapsed, retries) in [(Some(3), 3, 0), (None, 6, 1)] {
        let mut endpoint = TestEndpoint::new(local);
        let tracker = async_snmp::AttemptTracker::default();
        let client = ClientBuilder::new(Auth::v2c("public"))
            .track_attempts(tracker.clone())
            .request_timeout(Duration::from_secs(1))
            .exchange_timeout(budget.map(Duration::from_secs))
            .retry(Retry::fixed(1, Duration::from_secs(4)).unwrap())
            .with_peer(endpoint.manager.peer(local).unwrap())
            .unwrap();
        let start = tokio::time::Instant::now();
        let oid = oid!(1, 3, 6);
        let request = client.get(&oid);
        tokio::pin!(request);
        assert!(futures::poll!(request.as_mut()).is_pending());
        let first = endpoint.requests.try_recv().unwrap();
        let error = request.await.unwrap_err();
        assert!(matches!(*error, async_snmp::Error::Timeout(t) if t.retries() == retries));
        assert_eq!(start.elapsed(), Duration::from_secs(elapsed));
        assert_eq!(
            tracker.snapshot().timeout_retries.started,
            u64::from(retries)
        );
        if retries == 1 {
            assert_eq!(endpoint.requests.try_recv().unwrap(), first);
            assert_two_timed_out_attempts(&tracker);
        }
        assert!(endpoint.requests.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn manager_close_wakes_request_between_transmissions() {
    let local = "127.0.0.1:11161".parse().unwrap();
    for block_write in [false, true] {
        let mut endpoint = TestEndpoint::new(local);
        let reader = tokio::spawn(endpoint.driver.run());
        let client = ClientBuilder::new(Auth::v2c("public"))
            .request_timeout(Duration::from_secs(1))
            .retry(Retry::fixed(1, Duration::from_secs(60)).unwrap())
            .with_peer(endpoint.manager.peer(local).unwrap())
            .unwrap();
        let oid = oid!(1, 3, 6);
        if block_write {
            // Fill the outgoing channel so the send times out before receiving.
            client.send_trap(&oid, 0, vec![]).await.unwrap();
        }
        let request = client.get(&oid);
        tokio::pin!(request);
        assert!(futures::poll!(request.as_mut()).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures::poll!(request.as_mut()).is_pending());

        endpoint
            .requests
            .try_recv()
            .expect("initial GET or blocking Trap");
        endpoint.manager.close();
        reader.await.unwrap().unwrap();
        let closed_at = tokio::time::Instant::now();
        assert_eq!(
            request.await.unwrap_err().kind(),
            async_snmp::ErrorKind::Closed
        );
        assert_eq!(closed_at.elapsed(), Duration::ZERO);
        assert!(endpoint.requests.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn closing_discovery_waiter_leaves_other_managers_exchange_pending() {
    let target = "127.0.0.1:161".parse().unwrap();
    let mut leader = TestEndpoint::new("127.0.0.1:10001".parse().unwrap());
    let mut waiter = TestEndpoint::new("127.0.0.1:10002".parse().unwrap());
    let builder = ClientBuilder::new(async_snmp::UsmConfig::new("monitor"))
        .engine_cache(std::sync::Arc::new(async_snmp::EngineCache::new()));
    let first = builder
        .clone()
        .with_peer(leader.manager.peer(target).unwrap())
        .unwrap();
    let second = builder
        .with_peer(waiter.manager.peer(target).unwrap())
        .unwrap();

    let oid = oid!(1, 3, 6);
    let probe = first.get(&oid);
    let waiting = second.get(&oid);
    tokio::pin!(probe, waiting);
    assert!(futures::poll!(probe.as_mut()).is_pending());
    leader.requests.try_recv().unwrap();
    assert!(futures::poll!(waiting.as_mut()).is_pending());
    assert!(waiter.requests.try_recv().is_err());
    waiter.manager.close();
    let closed_at = tokio::time::Instant::now();
    assert_eq!(
        waiting.await.unwrap_err().kind(),
        async_snmp::ErrorKind::Closed
    );
    assert_eq!(closed_at.elapsed(), Duration::ZERO);
    assert!(futures::poll!(probe.as_mut()).is_pending());
}

#[tokio::test(start_paused = true)]
async fn v3_discovery_admission_expires_before_backoff() {
    let target = "127.0.0.1:161".parse().unwrap();
    let mut endpoint = TestEndpoint::new("127.0.0.1:1161".parse().unwrap());
    let peer = endpoint.manager.peer(target).unwrap();
    let occupying_client = ClientBuilder::new(Auth::v2c("public"))
        .with_peer(peer.clone())
        .unwrap();
    let oid = oid!(1, 3, 6);
    let mut occupying = Box::pin(occupying_client.get(&oid));
    assert!(futures::poll!(occupying.as_mut()).is_pending());
    endpoint.requests.try_recv().unwrap();

    let tracker = async_snmp::AttemptTracker::default();
    let client = ClientBuilder::new(async_snmp::UsmConfig::new("monitor"))
        .request_timeout(Duration::from_secs(1))
        .retry(Retry::fixed(1, Duration::from_secs(4)).unwrap())
        .track_attempts(tracker.clone())
        .with_peer(peer)
        .unwrap();
    let discovery = client.rediscover_engine();
    tokio::pin!(discovery);
    assert!(futures::poll!(discovery.as_mut()).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures::poll!(discovery.as_mut()).is_pending());
    drop(occupying);
    assert!(futures::poll!(discovery.as_mut()).is_pending());
    assert!(
        endpoint.requests.try_recv().is_err(),
        "expired discovery sent during backoff"
    );
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(futures::poll!(discovery.as_mut()).is_pending());
    endpoint.requests.try_recv().expect("discovery retry sent");
    assert_eq!(
        discovery.await.unwrap_err().kind(),
        async_snmp::ErrorKind::Timeout
    );
    assert_two_timed_out_attempts(&tracker);
}

#[tokio::test(start_paused = true)]
async fn v3_command_write_expires_before_backoff() {
    let target = "127.0.0.1:161".parse().unwrap();
    let mut endpoint = TestEndpoint::new("127.0.0.1:1161".parse().unwrap());
    let peer = endpoint.manager.peer(target).unwrap();
    let oid = oid!(1, 3, 6);
    let other = ClientBuilder::new(Auth::v2c("public"))
        .with_peer(peer.clone())
        .unwrap();
    // Leave the outgoing channel full so the first V3 send must wait.
    other.send_trap(&oid, 0, vec![]).await.unwrap();

    let tracker = async_snmp::AttemptTracker::default();
    let client = cached_v3_builder(target)
        .request_timeout(Duration::from_secs(1))
        .retry(Retry::fixed(1, Duration::from_secs(4)).unwrap())
        .track_attempts(tracker.clone())
        .with_peer(peer)
        .unwrap();
    let get = client.get(&oid);
    tokio::pin!(get);
    assert!(futures::poll!(get.as_mut()).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures::poll!(get.as_mut()).is_pending());
    endpoint.requests.try_recv().expect("queued Trap");
    assert!(futures::poll!(get.as_mut()).is_pending());
    assert!(
        endpoint.requests.try_recv().is_err(),
        "expired GET sent during backoff"
    );
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(futures::poll!(get.as_mut()).is_pending());
    endpoint.requests.try_recv().expect("GET retry sent");
    assert_eq!(
        get.await.unwrap_err().kind(),
        async_snmp::ErrorKind::Timeout
    );
    assert_two_timed_out_attempts(&tracker);
}

fn assert_two_timed_out_attempts(tracker: &async_snmp::AttemptTracker) {
    let counts = tracker.snapshot();
    for group in [counts.requests, counts.timeout_retries] {
        assert_eq!(group.started, 1);
        assert_eq!(group.completed, 1);
        assert_eq!(group.cancelled, 0);
    }
}
