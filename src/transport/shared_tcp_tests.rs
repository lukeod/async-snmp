//! Real-socket application/session composition and admission boundaries.
use super::*;
use crate::NotificationRequest;
use crate::{Agent, Auth, Client, ClientBuilder, NotificationReceiver, Retry, Value, oid};
use bytes::Bytes;
use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

fn engine(id: &'static [u8]) -> crate::AuthoritativeEngine {
    crate::AuthoritativeEngine::install(id.to_vec(), |_| Ok::<_, Infallible>(())).unwrap()
}
fn agent(id: &'static [u8]) -> crate::agent::AgentBuilder {
    Agent::builder()
        .community(b"public")
        .allow_all_access()
        .authoritative_engine(engine(id))
        .udp_manager()
        .notifications(crate::NotificationRoleConfig::new().admit_all_notifications())
}
fn client(session: TcpTransport, auth: Auth) -> Client<TcpTransport> {
    ClientBuilder::new(auth)
        .retry(Retry::none())
        .request_timeout(Duration::from_secs(2))
        .with_peer(session)
        .unwrap()
}
async fn udp_client(target: std::net::SocketAddr) -> Client {
    Client::builder(target.to_string(), Auth::v2c("public"))
        .retry(Retry::none())
        .request_timeout(Duration::from_secs(1))
        .connect()
        .await
        .unwrap()
}
fn oid() -> crate::Oid {
    oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0)
}
fn trap() -> crate::Oid {
    crate::notification::oids::cold_start()
}
fn community(pdu: crate::Pdu) -> Bytes {
    crate::message::CommunityMessage::v2c("public", pdu)
        .unwrap()
        .encode()
        .unwrap()
}
fn registration(id: i32) -> RequestRegistration {
    RequestRegistration::community(
        id,
        tokio::time::Instant::now() + Duration::from_secs(2),
        crate::CommunityVersion::V2c,
        "public",
        CommunityResponsePolicy::Exact,
    )
}
async fn until(mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
async fn read(stream: &mut TcpStream) -> Bytes {
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut bytes = vec![0; 2];
        stream.read_exact(&mut bytes).await.unwrap();
        let len = if bytes[1] < 128 {
            bytes[1] as usize
        } else {
            let n = (bytes[1] & 127) as usize;
            bytes.resize(2 + n, 0);
            stream.read_exact(&mut bytes[2..]).await.unwrap();
            bytes[2..]
                .iter()
                .fold(0usize, |value, byte| value * 256 + *byte as usize)
        };
        let header = bytes.len();
        bytes.resize(header + len, 0);
        stream.read_exact(&mut bytes[header..]).await.unwrap();
        Bytes::from(bytes)
    })
    .await
    .unwrap()
}
async fn accepted(service: &Agent) -> TcpControl {
    until(|| !service.tcp_sessions().is_empty()).await;
    service.tcp_sessions()[0].clone()
}

#[tokio::test]
async fn coalesced_informs_cannot_consume_session_output_budget() {
    coalesced_informs_with_budgets(2048, 8192).await;
}

#[tokio::test]
async fn coalesced_informs_cannot_consume_service_output_budget() {
    coalesced_informs_with_budgets(8192, 8192).await;
}

async fn coalesced_informs_with_budgets(session_budget: usize, service_budget: usize) {
    let options = TcpOptions {
        receive_capacity: 1024,
        send_capacity: 1024,
        max_buffered_bytes: session_budget,
        ..TcpOptions::default()
    };
    let mut receiver = NotificationReceiver::builder()
        .max_tcp_buffered_bytes(service_budget)
        .role(crate::NotificationRoleConfig::new().queue_capacity(32))
        .listener(ListenerSource::Tcp(
            TcpListenerSource::bind("127.0.0.1:0").session_options(options),
        ))
        .spawn()
        .await
        .unwrap();
    let mut peers = Vec::new();
    let mut input = Vec::new();
    for id in 1..=8 {
        let frame = community(crate::Pdu::inform_request(
            id,
            1,
            &trap(),
            vec![crate::VarBind::new(
                oid(),
                Value::OctetString(vec![42; 800].into()),
            )],
        ));
        assert!((800..=1024).contains(&frame.len()));
        input.extend_from_slice(&frame);
    }
    for _ in 0..2 {
        let mut peer = TcpStream::connect(receiver.bound_addresses()[0].local_addr)
            .await
            .unwrap();
        peer.write_all(&input).await.unwrap();
        peers.push(peer);
    }
    for peer in &mut peers {
        let mut ids = Vec::new();
        for _ in 1..=8 {
            let response = crate::message::CommunityMessage::decode(
                read(peer).await,
                crate::DecodeConfig::DEFAULT,
            )
            .unwrap()
            .value;
            ids.push(response.pdu().standard().unwrap().request_id());
        }
        ids.sort_unstable();
        assert_eq!(ids, (1..=8).collect::<Vec<_>>());
    }
    for _ in 0..16 {
        receiver.recv().await.unwrap();
    }
    receiver.shutdown().await.unwrap();
}

#[tokio::test]
async fn configured_session_serves_commands_and_notifications_from_the_accepting_peer() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut service = agent(b"tcp-connector")
        .listener(ListenerSource::Session(
            TcpTransport::builder().target(listener.local_addr().unwrap()),
        ))
        .spawn()
        .await
        .unwrap();
    let mut events = service.take_notifications().unwrap();
    let session = service.tcp_sessions().pop().unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let manager = TcpTransport::builder()
        .from_stream(stream)
        .spawn()
        .await
        .unwrap();
    assert_eq!(session.peer_addr(), manager.local_addr());
    assert_eq!(session.local_addr(), manager.peer_addr());
    for auth in [Auth::v1("public"), Auth::v2c("public")] {
        let peer = client(manager.transport(), auth);
        let response = peer.get(&oid()).await.unwrap();
        assert_eq!(
            response.varbinds[0].value,
            Value::OctetString(service.engine_id().to_vec().into())
        );
        peer.send_trap(&trap(), 1, vec![]).await.unwrap();
        let event = events.recv().await.unwrap();
        assert_eq!(event.receive_info.session_id(), Some(session.session_id()));
        assert_eq!(event.receive_info.endpoint_id(), session.endpoint_id());
        assert_eq!(event.receive_info.local_addr(), session.local_addr());
    }
    let peer = client(manager.transport(), Auth::v2c("public"));
    peer.send_inform(&trap(), 1, vec![]).await.unwrap();
    assert_eq!(
        events.recv().await.unwrap().receive_info.session_id(),
        Some(session.session_id())
    );
    events.close();
    peer.get(&oid()).await.unwrap();
    session.shutdown().await;
    manager.join().await.unwrap();
    assert!(peer.get(&oid()).await.is_err());
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn standalone_notification_mixed_sources_and_configured_session() {
    let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut collector = NotificationReceiver::builder()
        .udp_manager()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .listener(ListenerSource::Session(
            TcpTransport::builder().target(peer.local_addr().unwrap()),
        ))
        .spawn()
        .await
        .unwrap();
    let configured = collector.tcp_sessions().pop().unwrap();
    for bound in collector.bound_addresses().to_vec().into_iter().take(2) {
        for auth in [Auth::v1("public"), Auth::v2c("public")] {
            let builder = Client::builder(bound.local_addr.to_string(), auth).retry(Retry::none());
            if bound.transport == TransportKind::Tcp {
                let sender = builder.connect_tcp().await.unwrap();
                sender.send_trap(&trap(), 1, vec![]).await.unwrap();
            } else {
                let sender = builder.connect().await.unwrap();
                sender.send_trap(&trap(), 1, vec![]).await.unwrap();
            }
            let event = collector.recv().await.unwrap();
            assert_eq!(event.receive_info.endpoint_id(), bound.endpoint_id);
            assert_eq!(event.receive_info.transport(), bound.transport);
        }
    }
    let (stream, _) = peer.accept().await.unwrap();
    let manager = TcpTransport::builder()
        .from_stream(stream)
        .spawn()
        .await
        .unwrap();
    let incoming = client(manager.transport(), Auth::v2c("public"));
    incoming.send_inform(&trap(), 1, vec![]).await.unwrap();
    assert_eq!(
        collector.recv().await.unwrap().receive_info.session_id(),
        Some(configured.session_id())
    );
    collector.shutdown().await.unwrap();
    manager.join().await.unwrap();
}

async fn manager_pair() -> (TcpTransport, TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let session = TcpTransport::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    (session, listener.accept().await.unwrap().0)
}

#[tokio::test]
async fn complete_manager_response_precedes_framing_failure() {
    let (session, mut stream) = manager_pair().await;
    let request = |id| {
        let session = session.clone();
        tokio::spawn(async move {
            session
                .request_with(
                    community(crate::Pdu::get_request(id, &[oid()])),
                    registration(id),
                    |packet| Ok(Candidate::Accept(packet.into_parts().0)),
                )
                .await
        })
    };
    let completed = request(41);
    let unanswered = request(42);
    read(&mut stream).await;
    read(&mut stream).await;

    let response = community(crate::Pdu::response(41, 0, 0, vec![]));
    // The reader may see the invalid header before the waiting request runs.
    let mut wire = response.to_vec();
    wire.extend_from_slice(&[0x30, 0x80]);
    stream.write_all(&wire).await.unwrap();

    assert_eq!(completed.await.unwrap().unwrap(), response);
    let error = unanswered.await.unwrap().unwrap_err();
    assert!(
        matches!(error.exchange_source(), crate::Error::Decode(error)
        if error.offset == 1 && error.kind == crate::DecodeErrorKind::IndefiniteLength)
    );
}

#[tokio::test]
async fn framing_failure_precedes_overload_while_draining_informs() {
    let mut service = NotificationReceiver::builder()
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .role(crate::NotificationRoleConfig::new().queue_capacity(1))
        .overload_timeout(Duration::from_millis(100))
        .spawn()
        .await
        .unwrap();
    let mut stream = TcpStream::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let inform = |id| community(crate::Pdu::inform_request(id, 1, &trap(), vec![]));
    stream.write_all(&inform(1)).await.unwrap();
    read(&mut stream).await;
    let session = service.tcp_sessions().pop().unwrap();

    // Leave the first event queued. The reader sees the invalid length
    // while the second Inform waits for delivery capacity.
    let mut wire = inform(2).to_vec();
    wire.extend_from_slice(&[0x30, 0x80]);
    stream.write_all(&wire).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), session.join())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(service.control().overload_drops(), 1);
    assert!(
        matches!(error.exchange_source(), crate::Error::Decode(error)
            if error.kind == crate::DecodeErrorKind::IndefiniteLength),
        "{error:?}"
    );
    assert_eq!(
        service.recv().await.unwrap().wire_identity.request_id,
        Some(1)
    );
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn udp_manager_sharing_allows_tcp_informs_to_wait_for_capacity() {
    let options = TcpOptions {
        header_timeout: Duration::from_millis(20),
        body_timeout: Duration::from_millis(20),
        ..Default::default()
    };
    let mut service = NotificationReceiver::builder()
        .udp_manager()
        .listener(ListenerSource::Tcp(
            TcpListenerSource::bind("127.0.0.1:0").session_options(options),
        ))
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .role(crate::NotificationRoleConfig::new().queue_capacity(1))
        .overload_timeout(Duration::from_secs(2))
        .spawn()
        .await
        .unwrap();
    let mut stream = TcpStream::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let inform = |id| community(crate::Pdu::inform_request(id, 1, &trap(), vec![]));
    stream.write_all(&inform(1)).await.unwrap();
    read(&mut stream).await;
    let session = service.tcp_sessions().pop().unwrap();
    stream.write_all(&inform(2)).await.unwrap();
    // Wait longer than either framing deadline. Neither EOF nor a premature ACK is valid.
    assert!(
        tokio::time::timeout(Duration::from_millis(70), stream.peek(&mut [0]))
            .await
            .is_err()
    );

    let remote = Agent::builder()
        .community("public")
        .allow_all_access()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let handle = service
        .udp_endpoint(service.bound_addresses()[1].endpoint_id)
        .unwrap()
        .handle(remote.bound_addresses()[0].local_addr)
        .unwrap();
    let manager = ClientBuilder::new(Auth::v2c("public"))
        .retry(Retry::none())
        .with_peer(handle)
        .unwrap();
    manager.get(&oid()).await.unwrap();

    assert_eq!(
        service.recv().await.unwrap().wire_identity.request_id,
        Some(1)
    );
    let ack = crate::message::CommunityMessage::decode(
        read(&mut stream).await,
        crate::DecodeConfig::DEFAULT,
    )
    .unwrap()
    .value;
    assert_eq!(ack.pdu().standard().unwrap().request_id(), 2);
    let event = service.recv().await.unwrap();
    assert_eq!(event.wire_identity.request_id, Some(2));
    assert_eq!(event.receive_info.session_id(), Some(session.session_id()));
    assert_eq!(service.control().overload_drops(), 0);
    remote.shutdown().await.unwrap();
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn shared_sender_originates_an_inform_from_the_selected_listener() {
    let mut receiver = NotificationReceiver::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let destination = receiver.bound_addresses()[0].local_addr;
    let service = agent(b"udp-sink-exchanges")
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let selected = service.bound_addresses()[2];
    let handle = service
        .udp_endpoint(selected.endpoint_id)
        .unwrap()
        .handle(destination)
        .unwrap();
    let sender = service
        .notification_sender()
        .inform_retry(Retry::none())
        .inform_timeout(Duration::from_secs(2))
        .build(handle, crate::NotificationCredentials::v2c("public"))
        .unwrap();
    let outcome = sender
        .send_inform(NotificationRequest::new(trap(), 1, vec![]))
        .await;
    assert!(
        matches!(outcome.status, async_snmp::SinkStatus::Succeeded),
        "{outcome:?}"
    );
    let event = receiver.recv().await.unwrap();
    assert_eq!(event.receive_info.peer_addr(), selected.local_addr);
    service.shutdown().await.unwrap();
    receiver.shutdown().await.unwrap();
}

#[tokio::test]
async fn selected_session_controls_retain_root_lifetime_without_driver_cycle() {
    let service = agent(b"tcp-lease")
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .prepare()
        .await
        .unwrap();
    let (agent, runner, _) = service.into_parts();
    let root = agent.control();
    let task = tokio::spawn(runner.run());
    let mut stream = TcpStream::connect(agent.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let control = accepted(&agent).await;
    drop(agent);
    drop(root);
    stream
        .write_all(&community(crate::Pdu::get_request(1, &[oid()])))
        .await
        .unwrap();
    read(&mut stream).await;
    assert!(!task.is_finished());
    drop(control);
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn partial_notification_setup_failure_releases_owned_sources() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp = socket.local_addr().unwrap();
    assert!(
        NotificationReceiver::builder()
            .listener(ListenerSource::tcp_listener(listener))
            .listener(ListenerSource::udp_socket(socket, 1472, 1472))
            .listener(ListenerSource::tcp("invalid"))
            .prepare()
            .await
            .is_err()
    );
    tokio::net::TcpListener::bind(address).await.unwrap();
    UdpSocket::bind(udp).await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
fn secured_agent(id: &'static [u8]) -> crate::agent::AgentBuilder {
    secured_agent_with_remotes(id, &[])
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
fn secured_agent_with_remotes(
    id: &'static [u8],
    remotes: &[&'static [u8]],
) -> crate::agent::AgentBuilder {
    let authenticated = std::iter::once(id)
        .chain(remotes.iter().copied())
        .flat_map(|engine| {
            ["auth", "priv"].map(|name| {
                crate::UsmUserEntry::localized(
                    name,
                    security(name).provision_localized_keys(engine).unwrap(),
                )
            })
        });
    let entries = std::iter::once(crate::UsmUserEntry::new(crate::UsmUser::new("noauth")))
        .chain(authenticated);
    agent(id).security_context(crate::UsmSecurityContext::new(entries).unwrap())
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
fn security(name: &str) -> crate::UsmConfig {
    let config = crate::UsmConfig::new(name.to_owned());
    match name {
        "noauth" => config,
        "auth" => config
            .auth(crate::AuthProtocol::Sha256, b"shared-auth-password")
            .unwrap(),
        _ => config
            .auth_priv(
                crate::AuthProtocol::Sha256,
                b"shared-auth-password",
                crate::PrivProtocol::Aes128,
                b"shared-priv-password",
            )
            .unwrap(),
    }
}
#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
fn secured(
    pdu: crate::Pdu,
    id: i32,
    engine: &[u8],
    config: &crate::UsmConfig,
    reportable: bool,
) -> bytes::Bytes {
    let keys = config.derive_keys(engine).unwrap();
    crate::v3::encode::encode_v3_message(
        &pdu,
        id,
        engine,
        1,
        0,
        config,
        Some(&keys),
        Some(&crate::v3::SaltCounter::new().unwrap()),
        None,
        None,
        reportable,
        crate::MessageSize::from_i32(65507).unwrap(),
    )
    .unwrap()
    .into()
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn v3_commands_traps_and_informs_share_an_inbound_session() {
    let mut service = secured_agent_with_remotes(b"tcp-v3-acceptor", &[b"tcp-remote-trap-sender"])
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let mut events = service.take_notifications().unwrap();
    let manager = TcpTransport::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let session = accepted(&service).await;
    let trap_engine = crate::LocalEngine::new(engine(b"tcp-remote-trap-sender")).unwrap();
    let scope = crate::ScopedContext::new(trap_engine.engine_id().to_vec(), "remote").unwrap();
    for name in ["noauth", "auth", "priv"] {
        let peer = client(manager.clone(), security(name).into());
        peer.get(&oid()).await.unwrap();
        peer.send_inform_with_scope(&scope, &trap(), 1, vec![])
            .await
            .unwrap();
        let inform = events.recv().await.unwrap();
        assert_eq!(inform.receive_info.session_id(), Some(session.session_id()));
        let sender = ClientBuilder::new(security(name))
            .local_engine(trap_engine.clone())
            .with_peer(manager.clone())
            .unwrap();
        sender.send_trap(&trap(), 1, vec![]).await.unwrap();
        let event = events.recv().await.unwrap();
        assert_eq!(event.receive_info.session_id(), Some(session.session_id()));
    }
    service.shutdown().await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn shared_discovery_selects_exact_usm_bindings_across_local_and_remote_engines() {
    const REMOTE_ENGINE: &[u8] = b"shared-discovery-remote";
    let remote = secured_agent(REMOTE_ENGINE)
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let user = |password: &[u8]| {
        crate::UsmUser::new("auth")
            .auth(crate::AuthProtocol::Sha256, password)
            .unwrap()
    };
    let context = crate::UsmSecurityContext::new([
        crate::UsmUserEntry::for_engine(
            "shared-discovery-local",
            user(b"different-auth-password")
                .localize("shared-discovery-local")
                .unwrap(),
        )
        .unwrap(),
        crate::UsmUserEntry::for_engine(
            REMOTE_ENGINE,
            user(b"shared-auth-password")
                .localize(REMOTE_ENGINE.to_vec())
                .unwrap(),
        )
        .unwrap(),
    ])
    .unwrap();
    let local = agent(b"shared-discovery-local")
        .security_context(context)
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let udp = local
        .udp_endpoint(local.bound_addresses()[0].endpoint_id)
        .unwrap()
        .handle(remote.bound_addresses()[0].local_addr)
        .unwrap();
    let udp = ClientBuilder::new(security("auth"))
        .retry(Retry::none())
        .request_timeout(Duration::from_secs(2))
        .with_peer(udp)
        .unwrap();
    let tcp = client(
        TcpTransport::connect(remote.bound_addresses()[1].local_addr)
            .await
            .unwrap(),
        security("auth").into(),
    );
    let oid = oid();
    let (udp, tcp) = tokio::join!(udp.get(&oid), tcp.get(&oid));
    for response in [udp.unwrap(), tcp.unwrap()] {
        assert_eq!(
            response.varbinds[0].value,
            Value::OctetString(Bytes::from_static(REMOTE_ENGINE))
        );
        let history = &response.metadata.received_messages;
        assert_eq!(history.first().unwrap().pdu_type, crate::PduType::Report);
        assert_eq!(history.last().unwrap().pdu_type, crate::PduType::Response);
    }
    local.shutdown().await.unwrap();
    remote.shutdown().await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn standalone_v3_tcp_and_udp_listeners_share_engine_and_full_queue_allows_reports() {
    use crate::{UsmSecurityContext, UsmUser, UsmUserEntry};
    let mut entries = vec![UsmUserEntry::new(UsmUser::new("noauth"))];
    for engine_id in [
        "tcp-collector-engine",
        "tcp-standalone-trapper",
        "previous-collector-engine",
    ] {
        for name in ["auth", "priv"] {
            entries.push(UsmUserEntry::localized(
                name,
                security(name).provision_localized_keys(engine_id).unwrap(),
            ));
        }
    }
    let mut collector = NotificationReceiver::builder()
        .security_context(UsmSecurityContext::new(entries).unwrap())
        .udp_manager()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .authoritative_engine(engine(b"tcp-collector-engine"))
        .role(
            crate::NotificationRoleConfig::new()
                .queue_capacity(1)
                .admit_all_notifications(),
        )
        .spawn()
        .await
        .unwrap();
    let trap_engine = crate::LocalEngine::new(engine(b"tcp-standalone-trapper")).unwrap();
    for bound in collector.bound_addresses().to_vec() {
        for name in ["noauth", "auth", "priv"] {
            let builder = Client::builder(bound.local_addr.to_string(), security(name))
                .local_engine(trap_engine.clone())
                .retry(Retry::none());
            if bound.transport == TransportKind::Tcp {
                let sender = builder.connect_tcp().await.unwrap();
                sender.send_trap(&trap(), 1, vec![]).await.unwrap();
                collector.recv().await.unwrap();
                sender.send_inform(&trap(), 1, vec![]).await.unwrap();
            } else {
                let sender = builder.connect().await.unwrap();
                sender.send_trap(&trap(), 1, vec![]).await.unwrap();
                collector.recv().await.unwrap();
                sender.send_inform(&trap(), 1, vec![]).await.unwrap();
            }
            let event = collector.recv().await.unwrap();
            assert_eq!(event.receive_info.endpoint_id(), bound.endpoint_id);
            assert!(matches!(event.notification, crate::Notification::InformV3 {
                context_engine_id, context_name, ..
            } if context_engine_id.as_ref() == trap_engine.engine_id() && context_name.is_empty()));
        }
    }
    let session = TcpTransport::connect(collector.bound_addresses()[1].local_addr)
        .await
        .unwrap();
    client(session.clone(), Auth::v2c("public"))
        .send_inform(&trap(), 1, vec![])
        .await
        .unwrap();
    // The acknowledged Inform occupies the only delivery slot. Discovery
    // must still complete on this session.
    let poller = client(session.clone(), security("priv").into());
    let discovery = poller
        .rediscover_engine()
        .await
        .expect("discovery must succeed with the notification queue full");
    assert_eq!(discovery.received_messages.len(), 1);
    assert_eq!(
        discovery.received_messages[0].pdu_type,
        crate::PduType::Report
    );
    assert!(!session.control().is_shutdown());

    // An encrypted stale Inform also needs no delivery slot. Read the Report
    // from the same stream while the notification queue is still full.
    let mut stream = TcpStream::connect(collector.bound_addresses()[1].local_addr)
        .await
        .unwrap();
    let inform = crate::NotificationPdu::inform(crate::Version::V3, 4242, 1, &trap(), vec![])
        .unwrap()
        .into_raw();
    let wire = secured(
        inform,
        71,
        b"previous-collector-engine",
        &security("priv"),
        false,
    );
    stream.write_all(&wire).await.unwrap();
    let report =
        crate::message::V3Message::decode(read(&mut stream).await, crate::DecodeConfig::DEFAULT)
            .unwrap()
            .value;
    let scoped = report.scoped_pdu().unwrap();
    assert_eq!(report.global_data().msg_id(), 71);
    assert_eq!(scoped.pdu.request_id, 4242);
    assert_eq!(scoped.context_engine_id.as_ref(), b"tcp-collector-engine");
    assert!(matches!(
        crate::v3::classify_report(&scoped.pdu).unwrap(),
        crate::v3::ReportStatus::UnknownEngineId { .. }
    ));

    let queued = collector.recv().await.unwrap();
    assert!(matches!(
        queued.notification,
        crate::Notification::InformV2c { .. }
    ));
    collector.shutdown().await.unwrap();
}

#[tokio::test]
async fn manager_response_above_one_megabyte_retains_exact_metadata() {
    let (session, mut stream) = manager_pair().await;
    let id = session.session_id();
    let pending = tokio::spawn(async move {
        session
            .request_with(
                community(crate::Pdu::get_request(42, &[oid()])),
                registration(42),
                |packet| Ok(Candidate::Accept(packet.into_parts())),
            )
            .await
    });
    read(&mut stream).await;
    let bytes = community(crate::Pdu::response(
        42,
        0,
        0,
        vec![crate::VarBind::new(
            oid(),
            Value::Opaque(vec![42; 1_100_000].into()),
        )],
    ));
    stream.write_all(&bytes).await.unwrap();
    let (received, info) = pending.await.unwrap().unwrap();
    assert_eq!(received, bytes);
    assert_eq!(info.received_len(), bytes.len());
    assert_eq!(info.session_id(), Some(id));
}

#[tokio::test]
async fn configured_sessions_share_connection_budget_and_owned_stream_source() {
    let remote = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let outgoing = TcpStream::connect(remote.local_addr().unwrap())
        .await
        .unwrap();
    let (mut remote_stream, _) = remote.accept().await.unwrap();
    let service = agent(b"configured-budget")
        .max_connections(1)
        .listener(ListenerSource::Session(
            TcpTransport::builder().from_stream(outgoing),
        ))
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let configured = service.tcp_sessions()[0].clone();
    let mut rejected = TcpStream::connect(service.bound_addresses()[1].local_addr)
        .await
        .unwrap();
    let mut byte = [0; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), rejected.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    remote_stream
        .write_all(&community(crate::Pdu::get_request(3, &[oid()])))
        .await
        .unwrap();
    let response = crate::message::CommunityMessage::decode(
        read(&mut remote_stream).await,
        crate::DecodeConfig::DEFAULT,
    )
    .unwrap()
    .value;
    assert_eq!(response.pdu().standard().unwrap().request_id(), 3);
    configured.shutdown().await;
    until(|| service.tcp_sessions().is_empty()).await;
    let newcomer = TcpTransport::connect(service.bound_addresses()[1].local_addr)
        .await
        .unwrap();
    client(newcomer, Auth::v2c("public"))
        .get(&oid())
        .await
        .unwrap();
    assert!(configured.is_shutdown());
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn overloaded_session_leaves_commands_and_other_session_progressing() {
    let mut service = Agent::builder()
        .community(b"public")
        .allow_all_access()
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .overload_timeout(Duration::from_millis(100))
        .notifications(crate::NotificationRoleConfig::new().queue_capacity(1))
        .spawn()
        .await
        .unwrap();
    let mut events = service.take_notifications().unwrap();
    let mut overloaded = TcpStream::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let bytes = community(crate::Pdu::inform_request(1, 1, &trap(), vec![]));
    overloaded.write_all(&bytes).await.unwrap();
    read(&mut overloaded).await;
    let first = service.tcp_sessions()[0].clone();
    overloaded.write_all(&bytes).await.unwrap();
    let independent = TcpTransport::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    client(independent, Auth::v2c("public"))
        .get(&oid())
        .await
        .unwrap();
    until(|| first.is_shutdown()).await;
    let error = first.join().await.unwrap_err();
    let crate::Error::SharedOperation { source } = &*error else {
        panic!("{error:?}")
    };
    assert!(
        matches!(&**source, crate::Error::Session { session_id, .. } if *session_id == first.session_id())
    );
    // The full queue remains undrained until after the independent command finishes.
    events.recv().await.unwrap();
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn tcp_only_notification_accepts_and_acknowledges_frames_above_udp_capacity() {
    let mut service = NotificationReceiver::builder()
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .role(crate::NotificationRoleConfig::new().max_response_size(2_000_000))
        .spawn()
        .await
        .unwrap();
    let mut stream = TcpStream::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let bytes = community(crate::Pdu::inform_request(
        1,
        1,
        &trap(),
        vec![crate::VarBind::new(
            oid(),
            Value::Opaque(vec![42; 1_100_000].into()),
        )],
    ));
    stream.write_all(&bytes).await.unwrap();
    let response = read(&mut stream).await;
    assert!(response.len() > 1_000_000);
    let event = service.recv().await.unwrap();
    assert_eq!(event.receive_info.received_len(), bytes.len());
    assert!(matches!(
        event.inform_ack,
        crate::NotificationAcknowledgement::Completed(crate::notification::InformAckOutcome::Sent)
    ));
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn closing_notification_role_resumes_paused_session_commands() {
    let (observer, observations) = TransportObserver::channel(16).unwrap();
    let mut service = agent(b"pause-close-notifications")
        .listener(ListenerSource::Tcp(
            TcpListenerSource::bind("127.0.0.1:0").observer(observer),
        ))
        .notifications(crate::NotificationRoleConfig::new().queue_capacity(1))
        .spawn()
        .await
        .unwrap();
    let mut events = service.take_notifications().unwrap();
    let mut stream = TcpStream::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let inform = community(crate::Pdu::inform_request(1, 1, &trap(), vec![]));
    stream.write_all(&inform).await.unwrap();
    read(&mut stream).await;
    stream.write_all(&inform).await.unwrap();
    until(|| observations.stats().received_messages == 2).await;
    events.close();
    stream
        .write_all(&community(crate::Pdu::get_request(3, &[oid()])))
        .await
        .unwrap();
    let response = crate::message::CommunityMessage::decode(
        read(&mut stream).await,
        crate::DecodeConfig::DEFAULT,
    )
    .unwrap()
    .value
    .into_pdu()
    .unwrap();
    assert_eq!(response.request_id(), 3);
    events.recv().await.unwrap();
    assert!(events.recv().await.is_none());
    service.shutdown().await.unwrap();
}

struct GateHandler(Arc<tokio::sync::Semaphore>, Arc<AtomicUsize>);
impl crate::handler::MibHandler for GateHandler {
    fn get<'a>(
        &'a self,
        _: &'a crate::handler::RequestContext,
        _: &'a crate::Oid,
    ) -> crate::handler::BoxFuture<'a, crate::handler::HandlerResult<crate::handler::GetResult>>
    {
        Box::pin(async move {
            self.1.fetch_add(1, Ordering::SeqCst);
            let _permit = self.0.acquire().await.unwrap();
            Ok(crate::handler::GetResult::Value(Value::Integer(1)))
        })
    }
    fn get_next<'a>(
        &'a self,
        _: &'a crate::handler::RequestContext,
        _: &'a crate::Oid,
        _: &'a crate::Oid,
        _before: Option<&'a crate::Oid>,
    ) -> crate::handler::BoxFuture<'a, crate::handler::HandlerResult<crate::handler::GetNextResult>>
    {
        Box::pin(async { Ok(crate::handler::GetNextResult::EndOfMibView) })
    }
}

#[tokio::test]
async fn command_only_tcp_discards_unmatched_response_while_get_is_in_progress() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(AtomicUsize::new(0));
    let prefix = oid!(1, 3, 6, 1, 4, 1, 99999);
    let (observer, mut events) = TransportObserver::channel(16).unwrap();
    const ENGINE: &[u8] = b"standalone-commands";
    let builder = Agent::builder().authoritative_engine(engine(ENGINE));
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    let builder = builder.usm_user(crate::UsmUserEntry::localized(
        "priv",
        security("priv").provision_localized_keys(ENGINE).unwrap(),
    ));
    let service = builder
        .community("public")
        .allow_all_access()
        .max_concurrent_requests(1)
        .listener(ListenerSource::Tcp(
            TcpListenerSource::bind("127.0.0.1:0").observer(observer),
        ))
        .read_handler(
            prefix.clone(),
            Arc::new(GateHandler(gate.clone(), entered.clone())),
        )
        .spawn()
        .await
        .unwrap();
    let mut stream = TcpStream::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    stream
        .write_all(&community(crate::Pdu::get_request(1, &[prefix.child(1)])))
        .await
        .unwrap();
    until(|| entered.load(Ordering::SeqCst) == 1).await;
    let replies = [
        community(crate::Pdu::response(42, 0, 0, vec![])),
        crate::v3::encode::encode_v3_report(
            43,
            Some(42),
            crate::MessageSize::from_i32(65507).unwrap(),
            crate::v3::UsmSecurityParams::new(ENGINE, 1, 0, "").unwrap(),
            crate::v3::report_oids::unknown_engine_ids(),
            1,
            None,
            stream.peer_addr().unwrap(),
        )
        .unwrap(),
        #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
        secured(
            crate::Pdu::response(42, 0, 0, vec![]),
            44,
            ENGINE,
            &security("priv"),
            false,
        ),
    ];
    for reply in &replies {
        stream.write_all(reply).await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut unmatched = 0;
        while unmatched < replies.len() {
            if let ObservationEvent::Disposition {
                disposition: MessageDisposition::Unmatched,
                ..
            } = events.recv().await.unwrap()
            {
                unmatched += 1;
            }
        }
    })
    .await
    .unwrap();
    gate.add_permits(1);
    let response = crate::message::CommunityMessage::decode(
        read(&mut stream).await,
        crate::DecodeConfig::DEFAULT,
    )
    .unwrap()
    .value;
    assert_eq!(response.pdu().standard().unwrap().request_id(), 1);
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn tcp_session_wait_leaves_udp_commands_and_notifications_available() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(AtomicUsize::new(0));
    let prefix = oid!(1, 3, 6, 1, 4, 1, 99999);
    let (observer, observations) = TransportObserver::channel(16).unwrap();
    let tcp = TcpListenerSource::bind("127.0.0.1:0")
        .observer(observer)
        .session_options(TcpOptions {
            max_application_in_flight: 1,
            ..Default::default()
        });
    let mut service = agent(b"tcp-session-wait")
        .listener(ListenerSource::Tcp(tcp))
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .notifications(crate::NotificationRoleConfig::new().max_processing(1))
        .read_handler(
            prefix.clone(),
            Arc::new(GateHandler(gate.clone(), entered.clone())),
        )
        .spawn()
        .await
        .unwrap();
    let mut events = service.take_notifications().unwrap();
    let mut stream = TcpStream::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    stream
        .write_all(&community(crate::Pdu::get_request(1, &[prefix.child(1)])))
        .await
        .unwrap();
    until(|| entered.load(Ordering::SeqCst) == 1).await;
    stream
        .write_all(&community(crate::Pdu::inform_request(
            2,
            1,
            &trap(),
            vec![],
        )))
        .await
        .unwrap();
    until(|| observations.stats().received_messages == 2).await;

    let udp = udp_client(service.bound_addresses()[1].local_addr).await;
    udp.get(&oid()).await.unwrap();
    udp.send_inform(&trap(), 1, vec![]).await.unwrap();
    assert_eq!(
        events.recv().await.unwrap().receive_info.transport(),
        TransportKind::Udp
    );

    gate.add_permits(1);
    read(&mut stream).await;
    read(&mut stream).await;
    assert_eq!(
        events.recv().await.unwrap().wire_identity.request_id,
        Some(2)
    );
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn tcp_delivery_wait_preserves_udp_commands_and_limits_notification_processing() {
    let admissions = Arc::new(AtomicUsize::new(0));
    let calls = admissions.clone();
    let role = crate::NotificationRoleConfig::new()
        .max_processing(1)
        .queue_capacity(1)
        .admission_policy(move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            crate::NotificationAdmissionDecision::Admit
        });
    let mut service = agent(b"tcp-delivery-wait")
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .notifications(role)
        .spawn()
        .await
        .unwrap();
    let mut events = service.take_notifications().unwrap();
    let mut stream = TcpStream::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let inform = |id| community(crate::Pdu::inform_request(id, 1, &trap(), vec![]));
    stream.write_all(&inform(1)).await.unwrap();
    read(&mut stream).await;
    stream.write_all(&inform(2)).await.unwrap();
    until(|| admissions.load(Ordering::SeqCst) == 2).await;

    let udp = udp_client(service.bound_addresses()[1].local_addr).await;
    udp.get(&oid()).await.unwrap();
    // The waiting Inform still counts against the service-wide notification limit.
    udp.send_trap(&trap(), 1, vec![]).await.unwrap();
    let control = events.control();
    until(|| control.overload_drops() == 1).await;
    assert_eq!(admissions.load(Ordering::SeqCst), 2);

    assert_eq!(
        events.recv().await.unwrap().wire_identity.request_id,
        Some(1)
    );
    read(&mut stream).await;
    assert_eq!(
        events.recv().await.unwrap().wire_identity.request_id,
        Some(2)
    );
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn commands_and_notifications_share_tcp_session_admission() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(AtomicUsize::new(0));
    let prefix = oid!(1, 3, 6, 1, 4, 1, 99999);
    let source = TcpListenerSource::bind("127.0.0.1:0").session_options(TcpOptions {
        max_application_in_flight: 1,
        ..TcpOptions::default()
    });
    let mut service = Agent::builder()
        .community("public")
        .allow_all_access()
        .listener(ListenerSource::Tcp(source))
        .overload_timeout(Duration::from_millis(100))
        .notifications(crate::NotificationRoleConfig::new().community("public"))
        .read_handler(
            prefix.clone(),
            Arc::new(GateHandler(gate.clone(), entered.clone())),
        )
        .spawn()
        .await
        .unwrap();
    let notifications = service.take_notifications().unwrap();
    let mut stream = TcpStream::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let session = accepted(&service).await;
    stream
        .write_all(&community(crate::Pdu::get_request(1, &[prefix.child(1)])))
        .await
        .unwrap();
    until(|| entered.load(Ordering::SeqCst) == 1).await;

    stream
        .write_all(&community(crate::Pdu::inform_request(
            2,
            1,
            &trap(),
            vec![],
        )))
        .await
        .unwrap();
    until(|| session.is_shutdown()).await;
    assert_eq!(notifications.control().overload_drops(), 1);

    gate.add_permits(1);
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn closing_command_role_resumes_paused_session_notifications() {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(AtomicUsize::new(0));
    let request_oid = oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0);
    let (observer, observations) = TransportObserver::channel(16).unwrap();
    let mut service = agent(b"pause-close-commands")
        .max_concurrent_requests(1)
        .listener(ListenerSource::Tcp(
            TcpListenerSource::bind("127.0.0.1:0").observer(observer),
        ))
        .read_handler(
            oid!(1, 3, 6, 1, 4, 1, 99999),
            Arc::new(GateHandler(gate.clone(), entered.clone())),
        )
        .spawn()
        .await
        .unwrap();
    let mut events = service.take_notifications().unwrap();
    let mut stream = TcpStream::connect(service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    stream
        .write_all(&community(crate::Pdu::get_request(
            1,
            std::slice::from_ref(&request_oid),
        )))
        .await
        .unwrap();
    until(|| entered.load(Ordering::SeqCst) == 1).await;
    stream
        .write_all(&community(crate::Pdu::get_request(2, &[request_oid])))
        .await
        .unwrap();
    until(|| observations.stats().received_messages == 2).await;
    service.close_commands();
    stream
        .write_all(&community(crate::Pdu::inform_request(
            3,
            1,
            &trap(),
            vec![],
        )))
        .await
        .unwrap();
    let response = crate::message::CommunityMessage::decode(
        read(&mut stream).await,
        crate::DecodeConfig::DEFAULT,
    )
    .unwrap()
    .value
    .into_pdu()
    .unwrap();
    assert_eq!(response.request_id(), 3);
    events.recv().await.unwrap();
    gate.add_permits(1);
    read(&mut stream).await;
    assert_eq!(entered.load(Ordering::SeqCst), 1);
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn command_admission_recovers_or_closes_with_one_overload_disposition() {
    for recover in [true, false] {
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let entered = Arc::new(AtomicUsize::new(0));
        let prefix = oid!(1, 3, 6, 1, 4, 1, 99999);
        let (observer, mut events) = TransportObserver::channel(16).unwrap();
        let service = agent(b"tcp-command-overload")
            .max_concurrent_requests(1)
            .overload_timeout(Duration::from_millis(150))
            .listener(ListenerSource::Tcp(
                TcpListenerSource::bind("127.0.0.1:0").observer(observer.clone()),
            ))
            .read_handler(
                prefix.clone(),
                Arc::new(GateHandler(gate.clone(), entered.clone())),
            )
            .spawn()
            .await
            .unwrap();
        let mut stream = TcpStream::connect(service.bound_addresses()[0].local_addr)
            .await
            .unwrap();
        let session = accepted(&service).await;
        for id in [1, 2] {
            stream
                .write_all(&community(crate::Pdu::get_request(id, &[prefix.child(1)])))
                .await
                .unwrap();
        }
        until(|| entered.load(Ordering::SeqCst) == 1 && observer.stats().received_messages == 2)
            .await;
        if recover {
            gate.add_permits(1);
            let mut ids = Vec::new();
            for _ in 0..2 {
                let response = crate::message::CommunityMessage::decode(
                    read(&mut stream).await,
                    crate::DecodeConfig::DEFAULT,
                )
                .unwrap()
                .value;
                ids.push(response.pdu().standard().unwrap().request_id());
            }
            ids.sort_unstable();
            assert_eq!(ids, [1, 2]);
            assert!(!session.is_shutdown());
        } else {
            let error = tokio::time::timeout(Duration::from_secs(2), session.join())
                .await
                .unwrap()
                .unwrap_err();
            assert!(
                error.to_string().contains("admission overload deadline"),
                "{error}"
            );
            assert_eq!(entered.load(Ordering::SeqCst), 1);
            gate.add_permits(1);
        }
        let dispositions: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
            .filter_map(|event| match event {
                ObservationEvent::Disposition { disposition, .. } => Some(disposition),
                _ => None,
            })
            .collect();
        assert_eq!(
            dispositions,
            [
                MessageDisposition::ApplicationQueued,
                if recover {
                    MessageDisposition::ApplicationQueued
                } else {
                    MessageDisposition::Overloaded
                }
            ]
        );
        service.shutdown().await.unwrap();
    }
}
