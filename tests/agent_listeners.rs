#![cfg(feature = "agent")]

use async_snmp::handler::{
    BoxFuture, GetNextResult, GetResult, HandlerResult, MibHandler, RequestContext,
};
use async_snmp::{
    Agent, AgentStatus, Auth, AuthoritativeEngine, Client, Error, ListenerSource, Retry,
    TcpListenerSource, TcpOptions, TcpTransport, TransportKind, UdpStatus, Value, oid,
};
use std::{convert::Infallible, sync::Arc, time::Duration};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

struct BytesHandler(Value);
impl MibHandler for BytesHandler {
    fn get<'a>(
        &'a self,
        _: &'a RequestContext,
        _: &'a async_snmp::Oid,
    ) -> BoxFuture<'a, HandlerResult<GetResult>> {
        Box::pin(async move { Ok(GetResult::Value(self.0.clone())) })
    }
    fn get_next<'a>(
        &'a self,
        _: &'a RequestContext,
        _prefix: &'a async_snmp::Oid,
        _: &'a async_snmp::Oid,
        _before: Option<&'a async_snmp::Oid>,
    ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
        Box::pin(async { Ok(GetNextResult::EndOfMibView) })
    }
}

fn engine() -> AuthoritativeEngine {
    AuthoritativeEngine::install(
        b"listener-test-engine".to_vec(),
        |_| Ok::<_, Infallible>(()),
    )
    .unwrap()
}

#[tokio::test]
async fn configured_session_uses_the_connected_local_address() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let session = TcpTransport::builder().target(peer.local_addr().unwrap());
    let agent = Agent::builder()
        .listener(ListenerSource::Session(session))
        .spawn()
        .await
        .unwrap();
    let (stream, _) = tokio::time::timeout(Duration::from_secs(1), peer.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stream.peer_addr().unwrap(),
        agent.bound_addresses()[0].local_addr
    );
    agent.shutdown().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn agent_startup_timeout_releases_prepared_listeners() {
    let timeout = Duration::from_secs(1);
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first_addr = first.local_addr().unwrap();
    let cancel = tokio_util::sync::CancellationToken::new();
    let preparation = Agent::builder()
        .listener(ListenerSource::udp_socket(first, 1472, 1472))
        .listener(ListenerSource::Session(
            TcpTransport::builder().target(peer.local_addr().unwrap()),
        ))
        .construction_timeout(timeout)
        .cancellation_token(cancel.clone())
        .prepare();
    tokio::pin!(preparation);
    assert!(futures::poll!(preparation.as_mut()).is_pending());
    tokio::time::advance(timeout * 2).await;
    let error = preparation.await.err().expect("agent construction expired");
    assert_eq!(error.kind(), async_snmp::ErrorKind::ConstructionTimeout);
    assert!(
        matches!(*error, Error::AgentConstructionTimeout { elapsed } if elapsed == timeout * 2)
    );
    UdpSocket::bind(first_addr).await.unwrap();
    assert!(!cancel.is_cancelled());
}

#[tokio::test]
async fn zero_startup_deadline_follows_configuration_validation_and_precedes_bind() {
    let occupied = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let builder = || {
        Agent::builder()
            .listener(ListenerSource::udp(
                occupied.local_addr().unwrap().to_string(),
            ))
            .construction_timeout(Duration::ZERO)
    };
    let invalid = builder()
        .max_concurrent_requests(0)
        .prepare()
        .await
        .err()
        .unwrap();
    assert!(matches!(*invalid, Error::Config(_)));
    let expired = builder().prepare().await.err().unwrap();
    assert!(matches!(*expired, Error::AgentConstructionTimeout { .. }));
}

#[tokio::test]
async fn attaching_notifications_does_not_enable_udp_manager_exchanges() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut agent = Agent::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .notifications(async_snmp::NotificationRoleConfig::new())
        .spawn()
        .await
        .unwrap();
    let receiver = agent.take_notifications().unwrap();
    let endpoint = receiver
        .udp_endpoint(receiver.bound_addresses()[0].endpoint_id)
        .unwrap();
    let client = async_snmp::ClientBuilder::new(Auth::v2c("public"))
        .retry(Retry::none())
        .with_peer(endpoint.handle(peer.local_addr().unwrap()).unwrap())
        .unwrap();
    let error = client
        .get(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), async_snmp::ErrorKind::Config);
    assert_eq!(
        peer.try_recv(&mut [0]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn shared_community_listener_counts_discovery_without_advertising_its_generated_id() {
    let mut agent = Agent::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .community("public")
        .allow_all_access()
        .notifications(async_snmp::NotificationRoleConfig::new())
        .spawn()
        .await
        .unwrap();
    let receiver = agent.take_notifications().unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = agent.bound_addresses()[0].local_addr;
    for count in 1..=2 {
        if count == 2 {
            agent.close_commands();
        }
        let discovery = async_snmp::message::V3Message::discovery_request(
            count,
            async_snmp::MessageSize::new(8192).unwrap(),
        )
        .unwrap()
        .encode()
        .unwrap();
        peer.send_to(&discovery, destination).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while agent.usm_unknown_engine_ids() < count as u32 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(receiver.usm_unknown_engine_ids(), count as u32);
    }
    agent.shutdown().await.unwrap();
    assert_eq!(
        peer.into_std()
            .unwrap()
            .recv_from(&mut [0; 4096])
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn shared_udp_listener_enforces_its_outbound_exchange_limit() {
    use async_snmp::{TransportObserver, UdpListenerSource};

    let (observer, _events) = TransportObserver::channel(4).unwrap();
    let agent = Agent::builder()
        .listener(ListenerSource::Udp(
            UdpListenerSource::bind("127.0.0.1:0")
                .max_inflight_requests(1)
                .observer(observer.clone()),
        ))
        .udp_manager()
        .spawn()
        .await
        .unwrap();
    let endpoint = agent
        .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
        .unwrap();
    let first_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = |peer: &UdpSocket, timeout| {
        async_snmp::ClientBuilder::new(Auth::v2c("public"))
            .request_timeout(timeout)
            .retry(Retry::none())
            .with_peer(endpoint.handle(peer.local_addr().unwrap()).unwrap())
            .unwrap()
    };
    let first = client(&first_peer, Duration::from_secs(5));
    let second = client(&second_peer, Duration::from_millis(50));
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 3, 0);
    let mut buffer = [0; 128];
    let first_request = first.get(&oid);
    tokio::pin!(first_request);
    tokio::select! {
        result = &mut first_request => panic!("silent peer completed: {result:?}"),
        received = first_peer.recv_from(&mut buffer) => { received.unwrap(); }
    }
    let error = second.get(&oid).await.unwrap_err();
    assert!(matches!(error.exchange_source(), Error::Timeout(_)));
    assert_eq!(observer.stats().sent_messages, 1);
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn tcp_budget_reserves_space_for_a_maximum_sized_reply() {
    for budget in [1024, 2048] {
        let mut options = TcpOptions::default();
        options.receive_capacity = 1024;
        options.send_capacity = 1024;
        options.max_buffered_bytes = budget;
        let prepared = Agent::builder()
            .community(b"public")
            .allow_all_access()
            .buffered_bytes(2048)
            .max_response_size(1024)
            .read_handler(
                oid!(1, 3, 6, 1, 4, 1, 99999),
                Arc::new(BytesHandler(Value::OctetString(vec![42; 960].into()))),
            )
            .listener(ListenerSource::Tcp(
                TcpListenerSource::bind("127.0.0.1:0").session_options(options),
            ))
            .prepare()
            .await;
        if budget == 1024 {
            assert!(matches!(
                *prepared
                    .err()
                    .expect("input-only budget must fail preparation"),
                async_snmp::Error::Config(_)
            ));
            continue;
        }
        let agent = prepared.unwrap().spawn();
        let client = Client::builder(
            agent.bound_addresses()[0].local_addr.to_string(),
            Auth::v2c("public"),
        )
        .retry(Retry::none())
        .request_timeout(Duration::from_secs(2))
        .connect_tcp()
        .await
        .unwrap();
        let result = client
            .get(&oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0))
            .await
            .unwrap();
        assert_eq!(result.varbinds[0].value.as_bytes().unwrap().len(), 960);
        assert!(result.metadata.received_messages[0].info.received_len() <= 1024);
        agent.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn agent_buffer_partition_includes_udp_command_capacity() {
    let mut options = TcpOptions::default();
    options.receive_capacity = 1024;
    options.send_capacity = 1024;
    options.max_buffered_bytes = 2048;
    let result = Agent::builder()
        .buffered_bytes(async_snmp::UDP_RECEIVE_BUFFER_SIZE)
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .listener(ListenerSource::Tcp(
            TcpListenerSource::bind("127.0.0.1:0").session_options(options),
        ))
        .prepare()
        .await;
    let error = result
        .err()
        .expect("full UDP input and TCP output must fit");
    assert!(matches!(*error, async_snmp::Error::Config(_)));
}

#[tokio::test]
async fn receiver_tcp_buffer_partition_uses_only_tcp_listener_capacities() {
    for reverse in [false, true] {
        for total in [6144, 8192] {
            let mut capacities = [(1024, 4096), (4096, 1024)];
            if reverse {
                capacities.reverse();
            }
            let mut builder = async_snmp::NotificationReceiver::builder()
                .max_tcp_buffered_bytes(total)
                .listener(ListenerSource::udp("127.0.0.1:0"));
            for (receive, send) in capacities {
                let mut options = TcpOptions::default();
                options.receive_capacity = receive;
                options.send_capacity = send;
                options.max_buffered_bytes = receive + send;
                builder = builder.listener(ListenerSource::Tcp(
                    TcpListenerSource::bind("127.0.0.1:0").session_options(options),
                ));
            }
            let prepared = builder.prepare().await;
            if total == 6144 {
                assert!(matches!(
                    *prepared
                        .err()
                        .expect("largest input and output must both fit"),
                    async_snmp::Error::Config(_)
                ));
            } else {
                let (receiver, runner) = prepared.unwrap().into_parts();
                assert_eq!(receiver.bound_addresses().len(), 3);
                drop(runner);
            }
        }
    }
}

#[tokio::test]
async fn mixed_owned_listeners_share_engine_and_isolate_bad_sessions() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent = Agent::builder()
        .community(b"public")
        .authoritative_engine(engine())
        .allow_all_access()
        .listener(ListenerSource::udp_socket(udp, 1472, 1472))
        .listener(ListenerSource::tcp_listener(tcp))
        .spawn()
        .await
        .unwrap();
    let bound = agent.bound_addresses();
    assert_ne!(bound[0].endpoint_id, bound[1].endpoint_id);
    assert_eq!(bound[0].transport, TransportKind::Udp);
    assert_eq!(bound[1].transport, TransportKind::Tcp);
    let udp_addr = bound[0].local_addr;
    let tcp_addr = bound[1].local_addr;
    let mut invalid = TcpStream::connect(tcp_addr).await.unwrap();
    invalid.write_all(&[0x31, 0]).await.unwrap();
    let mut stalled = TcpStream::connect(tcp_addr).await.unwrap();
    stalled.write_all(&[0x30, 0x82]).await.unwrap();
    for auth in [Auth::v1("public"), Auth::v2c("public")] {
        let udp = Client::builder(udp_addr.to_string(), auth.clone())
            .retry(Retry::none())
            .request_timeout(Duration::from_secs(2))
            .connect()
            .await
            .unwrap();
        let tcp = Client::builder(tcp_addr.to_string(), auth)
            .retry(Retry::none())
            .request_timeout(Duration::from_secs(2))
            .connect_tcp()
            .await
            .unwrap();
        for oid in [
            oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0),
            oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 2, 0),
            oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 4, 0),
        ] {
            let a = udp.get(&oid).await.unwrap();
            let b = tcp.get(&oid).await.unwrap();
            assert_eq!(a.varbinds, b.varbinds);
        }
        let next = tcp
            .get_next(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1))
            .await
            .unwrap();
        assert!(!next.varbinds.is_empty());
    }
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn tcp_can_reply_above_udp_limit_and_reports_its_capacity() {
    let mut options = TcpOptions::default();
    options.receive_capacity = 200_000;
    options.send_capacity = 200_000;
    options.max_buffered_bytes = 400_000;
    let agent = Agent::builder()
        .community(b"public")
        .allow_all_access()
        .max_response_size(200_000)
        .listener(ListenerSource::Tcp(
            TcpListenerSource::bind("127.0.0.1:0").session_options(options),
        ))
        .read_handler(
            oid!(1, 3, 6, 1, 4, 1, 99999),
            Arc::new(BytesHandler(Value::Opaque(vec![42; 90_000].into()))),
        )
        .spawn()
        .await
        .unwrap();
    let client = Client::builder(
        agent.bound_addresses()[0].local_addr.to_string(),
        Auth::v2c("public"),
    )
    .connect_tcp()
    .await
    .unwrap();
    let result = client
        .get(&oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0))
        .await
        .unwrap();
    assert_eq!(
        result.varbinds[0].value,
        Value::Opaque(vec![42; 90_000].into())
    );
    let capacity = client
        .get(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 4, 0))
        .await
        .unwrap();
    assert_eq!(capacity.varbinds[0].value, Value::Integer(200_000));
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_preparation_releases_previously_prepared_listeners() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = first.local_addr().unwrap();
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let result = Agent::builder()
        .listener(ListenerSource::udp_socket(first, 1472, 1472))
        .listener(ListenerSource::tcp(
            occupied.local_addr().unwrap().to_string(),
        ))
        .prepare()
        .await;
    assert!(result.is_err());
    let _rebound = UdpSocket::bind(address).await.unwrap();
}

#[tokio::test]
async fn unpolled_runner_drop_is_terminal_and_final_public_handle_stops_runner() {
    let (agent, runner, _) = Agent::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .prepare()
        .await
        .unwrap()
        .into_parts();
    let control = agent.control();
    drop(runner);
    control.wait_closed().await;
    assert_eq!(control.status(), async_snmp::AgentStatus::Interrupted);
    control
        .drain_mutations(Duration::from_millis(50))
        .await
        .unwrap();
    let (agent, runner, _) = Agent::builder()
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .prepare()
        .await
        .unwrap()
        .into_parts();
    let task = tokio::spawn(runner.run());
    drop(agent);
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
async fn bind_tcp_and_udp() -> std::io::Result<(TcpListener, UdpSocket)> {
    // An ephemeral TCP port may already be in use by a UDP socket.
    let mut retries = 8;
    loop {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        match UdpSocket::bind(listener.local_addr()?).await {
            Ok(socket) => return Ok((listener, socket)),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse && retries > 0 => {
                retries -= 1;
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn v3_discovery_authentication_and_privacy_across_udp_tcp() {
    use async_snmp::{AuthProtocol, PrivProtocol, UsmConfig};
    // Both transports reach the same engine but advertise different capacities.
    let (listener, socket) = bind_tcp_and_udp().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let agent = Agent::builder()
        .authoritative_engine(engine())
        .allow_all_access()
        .usm_user(async_snmp::UsmUserEntry::new(async_snmp::UsmUser::new(
            "noauth",
        )))
        .usm_user(async_snmp::UsmUserEntry::localized(
            "auth",
            async_snmp::UsmConfig::new("auth")
                .auth(AuthProtocol::Sha256, b"authpassword123")
                .unwrap()
                .provision_localized_keys(engine().engine_id().to_vec())
                .unwrap(),
        ))
        .usm_user(async_snmp::UsmUserEntry::localized(
            "priv",
            async_snmp::UsmConfig::new("priv")
                .auth_priv(
                    AuthProtocol::Sha256,
                    b"authpassword123",
                    PrivProtocol::Aes128,
                    b"privpassword123",
                )
                .unwrap()
                .provision_localized_keys(engine().engine_id().to_vec())
                .unwrap(),
        ))
        .listener(ListenerSource::udp_socket(socket, 1472, 65_507))
        .listener(ListenerSource::tcp_listener(listener))
        .spawn()
        .await
        .unwrap();
    let auths: [Auth; 3] = [
        Auth::usm("noauth"),
        UsmConfig::new("auth")
            .auth(AuthProtocol::Sha256, "authpassword123")
            .unwrap()
            .into(),
        UsmConfig::new("priv")
            .auth_priv(
                AuthProtocol::Sha256,
                "authpassword123",
                PrivProtocol::Aes128,
                "privpassword123",
            )
            .unwrap()
            .into(),
    ];
    for (index, auth) in auths.into_iter().enumerate() {
        let cache = Arc::new(async_snmp::v3::EngineCache::new());
        let udp = Client::builder(addr, auth.clone())
            .strict_source(true)
            .engine_cache(cache.clone())
            .connect()
            .await
            .unwrap();
        let tcp = Client::builder(addr, auth)
            .engine_cache(cache.clone())
            .connect_tcp()
            .await
            .unwrap();
        let oid = oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0);
        let (a, b) = if index == 0 {
            tokio::join!(udp.get(&oid), tcp.get(&oid))
        } else {
            (udp.get(&oid).await, tcp.get(&oid).await)
        };
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(cache.len(), 2);
        assert_eq!(a.varbinds, b.varbinds);
        assert_eq!(
            a.varbinds[0].value,
            Value::OctetString(agent.engine_id().to_vec().into())
        );
        assert_eq!(
            cache
                .get((TransportKind::Udp, addr))
                .unwrap()
                .msg_max_size()
                .as_usize(),
            1472
        );
        assert_eq!(
            cache
                .get((TransportKind::Tcp, addr))
                .unwrap()
                .msg_max_size()
                .as_usize(),
            TcpOptions::default().receive_capacity
        );
        let capacity = tcp
            .get(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 4, 0))
            .await
            .unwrap();
        assert_eq!(capacity.varbinds[0].value, Value::Integer(1472));
    }
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn agent_udp_endpoint_shutdown_preserves_tcp_commands() {
    let mut options = TcpOptions::default();
    options.receive_capacity = 4096;
    let agent = Agent::builder()
        .community("public")
        .allow_all_access()
        .listener(ListenerSource::Udp(
            async_snmp::UdpListenerSource::bind("127.0.0.1:0").receive_capacity(484),
        ))
        .listener(ListenerSource::Tcp(
            TcpListenerSource::bind("127.0.0.1:0").session_options(options),
        ))
        .spawn()
        .await
        .unwrap();
    let udp = agent
        .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
        .unwrap()
        .control();
    let tcp = Client::builder(agent.bound_addresses()[1].local_addr, Auth::v2c("public"))
        .request_timeout(Duration::from_secs(2))
        .connect_tcp()
        .await
        .unwrap();
    let capacity_oid = oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 4, 0);
    let before = tcp.get(&capacity_oid).await.unwrap();
    assert_eq!(before.varbinds[0].value, Value::Integer(484));

    udp.shutdown().await;
    assert_eq!(udp.status(), UdpStatus::Stopped);
    let after = tcp.get(&capacity_oid).await.unwrap();
    assert_eq!(after.varbinds[0].value, Value::Integer(4096));
    assert_eq!(agent.control().status(), AgentStatus::Running);
    agent.shutdown().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn closing_the_only_udp_endpoint_leaves_agent_under_service_control() {
    let agent = Agent::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let udp = agent
        .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
        .unwrap()
        .control();
    udp.shutdown().await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), agent.control().wait_closed())
            .await
            .is_err()
    );
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn command_only_agent_ignores_informs() {
    let agent = Agent::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .spawn()
        .await
        .unwrap();
    let client = Client::builder(agent.bound_addresses()[0].local_addr, Auth::v2c("public"))
        .request_timeout(Duration::from_millis(100))
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let error = client
        .send_inform(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), 0, vec![])
        .await
        .unwrap_err();
    assert!(matches!(error.exchange_source(), Error::Timeout(_)));
    client
        .get(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0))
        .await
        .unwrap();
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn attached_receiver_acknowledges_informs_and_returns_too_big() {
    use async_snmp::message::CommunityMessage;
    use async_snmp::{
        DecodeConfig, ErrorStatus, InformAckOutcome, NotificationAcknowledgement, NotificationPdu,
        NotificationRoleConfig, PduType, VarBind, Version,
    };

    let mut agent = Agent::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .notifications(
            NotificationRoleConfig::new()
                .community(b"public")
                .max_response_size(150)
                .queue_capacity(1),
        )
        .spawn()
        .await
        .unwrap();
    let mut receiver = agent.take_notifications().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .connect(agent.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);

    for (request_id, value, status) in [
        (1, Value::Integer(42), ErrorStatus::NoError),
        (
            2,
            Value::OctetString(vec![0xab; 256].into()),
            ErrorStatus::TooBig,
        ),
        (3, Value::Integer(43), ErrorStatus::NoError),
    ] {
        let payload = VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0), value);
        let inform = NotificationPdu::inform(
            Version::V2c,
            request_id,
            0,
            &trap_oid,
            vec![payload.clone()],
        )
        .unwrap()
        .into_raw();
        let wire = CommunityMessage::v2c("public", inform.clone())
            .unwrap()
            .encode()
            .unwrap();
        socket.send(&wire).await.unwrap();
        let mut reply = [0; 2048];
        let len = tokio::time::timeout(Duration::from_secs(1), socket.recv(&mut reply))
            .await
            .expect("Inform did not receive a response")
            .unwrap();
        let reply = CommunityMessage::decode(
            bytes::Bytes::copy_from_slice(&reply[..len]),
            DecodeConfig::DEFAULT,
        )
        .unwrap()
        .value;
        let response = reply.pdu().standard().unwrap();
        assert_eq!(response.pdu_type(), PduType::Response);
        assert_eq!(response.request_id(), request_id);
        assert_eq!(response.error_fields(), Some((status.as_i32(), 0)));
        if status == ErrorStatus::TooBig {
            assert!(response.varbinds().is_empty());
        } else {
            assert_eq!(response.varbinds(), inform.varbinds());
            let delivered = tokio::time::timeout(Duration::from_secs(1), receiver.recv())
                .await
                .expect("acknowledged Inform was not delivered")
                .unwrap();
            assert_eq!(delivered.wire_identity.request_id, Some(request_id));
            assert_eq!(delivered.notification.varbinds(), &[payload]);
            assert!(matches!(
                delivered.inform_ack,
                NotificationAcknowledgement::Completed(InformAckOutcome::Sent)
            ));
        }
    }
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn ipv6_udp_and_tcp_listener_addresses_are_explicit() {
    let agent = Agent::builder()
        .community(b"public")
        .allow_all_access()
        .listener(ListenerSource::udp("[::1]:0"))
        .listener(ListenerSource::tcp("[::1]:0"))
        .spawn()
        .await
        .unwrap();
    assert!(
        agent
            .bound_addresses()
            .iter()
            .all(|bound| bound.local_addr.is_ipv6())
    );
    let udp = Client::builder(
        agent.bound_addresses()[0].local_addr.to_string(),
        Auth::v2c("public"),
    )
    .connect()
    .await
    .unwrap();
    let tcp = Client::builder(
        agent.bound_addresses()[1].local_addr.to_string(),
        Auth::v2c("public"),
    )
    .connect_tcp()
    .await
    .unwrap();
    let oid = oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0);
    assert_eq!(
        udp.get(&oid).await.unwrap().varbinds,
        tcp.get(&oid).await.unwrap().varbinds
    );
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn connection_limit_is_shared_and_released_when_a_session_ends() {
    use tokio::io::AsyncReadExt;
    let agent = Agent::builder()
        .community(b"public")
        .allow_all_access()
        .max_connections(1)
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let first = TcpStream::connect(agent.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while agent.tcp_sessions().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut rejected = TcpStream::connect(agent.bound_addresses()[1].local_addr)
        .await
        .unwrap();
    let mut byte = [0];
    let closed = tokio::time::timeout(Duration::from_secs(1), rejected.read(&mut byte))
        .await
        .unwrap();
    assert!(closed.is_err() || closed.unwrap() == 0);
    assert_eq!(agent.tcp_sessions().len(), 1);
    drop(first);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !agent.tcp_sessions().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let client = Client::builder(
        agent.bound_addresses()[1].local_addr.to_string(),
        Auth::v2c("public"),
    )
    .connect_tcp()
    .await
    .unwrap();
    client
        .get(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0))
        .await
        .unwrap();
    agent.shutdown().await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn command_listeners_count_enrolled_remote_traps_without_reporting() {
    use async_snmp::message::{MsgFlags, MsgGlobalData, ScopedPdu, V3Message};
    use async_snmp::v3::{UsmSecurityParams, auth::authenticate_message};
    use async_snmp::{
        AuthProtocol, MessageSize, NotificationPdu, SecurityLevel, UsmConfig, UsmSecurityContext,
        UsmUserEntry, Version,
    };
    use tokio::io::AsyncReadExt;

    let sender_id = "remote-trap-sender";
    let config = UsmConfig::new("trapuser")
        .auth(AuthProtocol::Sha256, "authentication-password")
        .unwrap();
    let keys = config.provision_localized_keys(sender_id).unwrap();
    let context = UsmSecurityContext::new([UsmUserEntry::localized("trapuser", keys)]).unwrap();
    let agent = Agent::builder()
        .authoritative_engine(engine())
        .security_context(context)
        .allow_all_access()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let trap = NotificationPdu::trap_v2(
        Version::V3,
        40,
        0,
        &async_snmp::notification::oids::cold_start(),
        vec![],
    )
    .unwrap()
    .into_raw();
    let keys = config.derive_keys(sender_id.as_bytes()).unwrap();
    let auth_key = keys.auth_key.as_ref().unwrap();
    let usm = UsmSecurityParams::new(sender_id, 1, 0, "trapuser")
        .unwrap()
        .with_auth_placeholder(auth_key.mac_len())
        .unwrap();
    let mut wire = V3Message::new(
        MsgGlobalData::new(
            41,
            MessageSize::new(2048).unwrap(),
            MsgFlags::new(SecurityLevel::AuthNoPriv, false),
        )
        .unwrap(),
        usm.encode().unwrap(),
        ScopedPdu::new(sender_id, "", trap),
    )
    .unwrap()
    .encode()
    .unwrap()
    .to_vec();
    // Simulate a peer setting reportableFlag on a Trap. Sign the actual
    // wire bytes so both listeners can verify the authenticated sender.
    let flags = wire
        .windows(6)
        .position(|w| w == [4, 1, 1, 2, 1, 3])
        .unwrap();
    wire[flags + 2] |= 0x04;
    let (offset, len) = UsmSecurityParams::find_auth_params_offset(&wire).unwrap();
    authenticate_message(auth_key, &mut wire, offset, len).unwrap();

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(&wire, agent.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let mut tcp = TcpStream::connect(agent.bound_addresses()[1].local_addr)
        .await
        .unwrap();
    tcp.write_all(&wire).await.unwrap();

    tokio::time::timeout(Duration::from_secs(1), async {
        while agent.snmp_unknown_pdu_handlers() < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(agent.snmp_unknown_pdu_handlers(), 2);
    assert_eq!(agent.usm_unknown_engine_ids(), 0);
    let mut udp_reply = [0; 2048];
    let mut tcp_reply = [0; 2048];
    let deadline = Duration::from_millis(30);
    let (udp_result, tcp_result) = tokio::join!(
        tokio::time::timeout(deadline, udp.recv_from(&mut udp_reply)),
        tokio::time::timeout(deadline, tcp.read(&mut tcp_reply))
    );
    assert!(udp_result.is_err(), "unexpected UDP Report: {udp_result:?}");
    assert!(tcp_result.is_err(), "unexpected TCP Report: {tcp_result:?}");
    agent.shutdown().await.unwrap();
}
