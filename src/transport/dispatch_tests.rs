//! Real-socket composition checks. Each endpoint has one owned reader.
use super::*;
use crate::message::CommunityMessage;
use crate::{Agent, Auth, Client, ClientBuilder, NotificationReceiver, Retry, Value, oid};
use std::{
    convert::Infallible,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::net::UdpSocket;

fn engine(id: &'static [u8]) -> crate::AuthoritativeEngine {
    crate::AuthoritativeEngine::install(id.to_vec(), |_| Ok::<_, Infallible>(())).unwrap()
}
fn agent(id: &'static [u8]) -> crate::agent::AgentBuilder {
    agent_with_listener(id, crate::ListenerSource::udp("127.0.0.1:0"))
}
fn agent_with_listener(
    id: &'static [u8],
    listener: crate::ListenerSource,
) -> crate::agent::AgentBuilder {
    Agent::builder()
        .listener(listener)
        .community(b"public")
        .allow_all_access()
        .authoritative_engine(engine(id))
        .udp_manager()
        .notifications(crate::NotificationRoleConfig::new().admit_all_notifications())
}
fn endpoint(agent: &Agent) -> UdpEndpoint {
    agent
        .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
        .unwrap()
}
fn client(endpoint: &UdpEndpoint, target: std::net::SocketAddr, auth: Auth) -> Client<UdpHandle> {
    ClientBuilder::new(auth)
        .retry(Retry::none())
        .request_timeout(Duration::from_secs(2))
        .with_peer(endpoint.handle(target).unwrap())
        .unwrap()
}
fn get_oid() -> crate::Oid {
    oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0)
}
fn community(pdu: crate::Pdu) -> bytes::Bytes {
    CommunityMessage::v2c("public", pdu)
        .unwrap()
        .encode()
        .unwrap()
}
async fn receive(socket: &UdpSocket) -> (bytes::Bytes, std::net::SocketAddr) {
    let mut buffer = [0; 65535];
    let (n, source) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    (bytes::Bytes::copy_from_slice(&buffer[..n]), source)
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

#[tokio::test]
async fn command_only_community_dispatch_keeps_admission_and_unmatched_responses() {
    use super::dispatch::ListenerDispatch;
    use super::framing::BufferBudget;
    use super::ingress::ApplicationIngress;
    use tokio::sync::{Semaphore, mpsc};
    use tokio::task::JoinSet;
    use tokio_util::sync::CancellationToken;

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local_addr = socket.local_addr().unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (observer, mut events) = TransportObserver::channel(16).unwrap();
    let observation = super::observation::Observation(Some(observer));
    let responder =
        Arc::new(crate::udp_responder::UdpResponder::new(socket).with_observation(observation));
    let endpoint = EndpointId::new();
    for version in [crate::CommunityVersion::V1, crate::CommunityVersion::V2c] {
        let (sender, mut receiver) = mpsc::channel(1);
        let disabled = CancellationToken::new();
        let drops = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let ingress = ApplicationIngress {
            sender,
            disabled: disabled.clone(),
            capacity: Arc::new(Semaphore::new(1)),
            budget: Arc::new(BufferBudget::new(1024)),
            drops: drops.clone(),
        };
        let roles = ListenerDispatch::commands(ingress, Default::default());
        let core = Arc::new(super::udp_core::UdpCore::new());
        let mut tasks = JoinSet::new();
        let message = |pdu| {
            let bytes = match version {
                crate::CommunityVersion::V1 => CommunityMessage::v1("public", pdu),
                crate::CommunityVersion::V2c => CommunityMessage::v2c("public", pdu),
            }
            .unwrap()
            .encode()
            .unwrap();
            let info = ReceivedMessageInfo::udp(
                endpoint,
                local_addr,
                peer.local_addr().unwrap(),
                None,
                tokio::time::Instant::now(),
                bytes.len(),
            );
            ReceivedMessage::udp(bytes, info, responder.clone(), ProcessingLimits::UDP)
        };

        let first = message(crate::Pdu::get_request(1, &[get_oid()]));
        let info = first.info;
        roles.dispatch(first, core.clone(), &mut tasks);
        let work = receiver.try_recv().unwrap();
        assert_eq!(work.message.info, info);
        assert!(
            tasks.is_empty(),
            "command admission must not wait on a classifier task"
        );
        roles.dispatch(
            message(crate::Pdu::get_request(2, &[get_oid()])),
            core.clone(),
            &mut tasks,
        );
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        roles.dispatch(
            message(crate::Pdu::response(3, 0, 0, vec![])),
            core.clone(),
            &mut tasks,
        );
        assert_eq!(core.stats().discarded_datagrams, 1);
        assert!(receiver.try_recv().is_err());
        disabled.cancel();
        drop(work);
        roles.dispatch(
            message(crate::Pdu::get_request(4, &[get_oid()])),
            core,
            &mut tasks,
        );
        assert!(receiver.try_recv().is_err());
        assert!(tasks.is_empty());
        for disposition in [
            MessageDisposition::ApplicationQueued,
            MessageDisposition::Overloaded,
            MessageDisposition::Unmatched,
            MessageDisposition::Disabled,
        ] {
            assert!(
                matches!(events.try_recv().unwrap(), ObservationEvent::Disposition { disposition: actual, .. } if actual == disposition)
            );
        }
    }
}

#[tokio::test]
async fn shared_correlation_rejection_still_reaches_the_command_application() {
    use super::{dispatch::DispatchRoles, framing::BufferBudget, ingress::ApplicationIngress};
    use tokio::sync::{Semaphore, mpsc};
    use tokio::task::JoinSet;
    use tokio_util::sync::CancellationToken;

    let (log, _guard) = crate::util::capture_traces();
    let (observer, mut events) = TransportObserver::channel(8).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local_addr = socket.local_addr().unwrap();
    let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = remote.local_addr().unwrap();
    let observation = super::observation::Observation(Some(observer));
    let responder =
        Arc::new(crate::udp_responder::UdpResponder::new(socket).with_observation(observation));
    let endpoint = EndpointId::new();
    let (sender, mut work) = mpsc::channel(1);
    let disabled = CancellationToken::new();
    let roles = Arc::new(DispatchRoles::new(
        Some(ApplicationIngress {
            sender,
            disabled: disabled.clone(),
            capacity: Arc::new(Semaphore::new(1)),
            budget: Arc::new(BufferBudget::new(1024)),
            drops: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }),
        None,
        crate::UsmSecurityContext::default(),
        true,
        1,
    ));
    let core = Arc::new(super::udp_core::UdpCore::new());
    let request_id = 57;
    let _exchange = core
        .register(
            registration(request_id).with_decode_config(crate::DecodeConfig::STRICT),
            source,
            true,
        )
        .unwrap();
    let mut request = community(crate::Pdu::get_request(request_id, &[get_oid()])).to_vec();
    request.push(0);
    let request = bytes::Bytes::from(request);
    let message = || {
        ReceivedMessage::udp(
            request.clone(),
            ReceivedMessageInfo::udp(
                endpoint,
                local_addr,
                source,
                None,
                tokio::time::Instant::now(),
                request.len(),
            ),
            responder.clone(),
            ProcessingLimits::UDP,
        )
    };
    // Leave the first command in the only ingress slot, then close the role.
    for (route, disposition) in [
        ("commands", MessageDisposition::ApplicationQueued),
        ("commands", MessageDisposition::Overloaded),
        ("unselected", MessageDisposition::Disabled),
    ] {
        if disposition == MessageDisposition::Disabled {
            disabled.cancel();
        }
        let mut tasks = JoinSet::new();
        let command = message();
        let info = command.info;
        roles.dispatch(command, core.clone(), &mut tasks);
        assert_eq!(
            events.try_recv().unwrap(),
            ObservationEvent::Disposition {
                info,
                disposition: MessageDisposition::CorrelationRejected(
                    CorrelationRejection::TrailingBytes
                ),
            }
        );
        tasks.join_all().await;
        assert_eq!(
            events.try_recv().unwrap(),
            ObservationEvent::Disposition { info, disposition }
        );
        assert!(events.try_recv().is_err());

        let output = std::fs::read_to_string(log.path()).unwrap();
        let id = format!("reception_id={}", info.reception_id());
        let mut lines = output.lines().filter(|line| line.contains(&id));
        let correlation = lines.next().unwrap();
        let dispatch = lines.next().unwrap();
        assert!(lines.next().is_none());
        for line in [correlation, dispatch] {
            assert!(line.contains("DEBUG") && line.contains("transport=Udp"));
            assert!(line.contains(&source.to_string()));
        }
        assert!(correlation.contains("stage=\"correlation\""));
        assert!(correlation.contains("reason=TrailingBytes"));
        assert!(correlation.contains("request_id=57"));
        assert!(!correlation.contains("disposition="));
        assert!(dispatch.contains("stage=\"dispatch\""));
        assert!(dispatch.contains(&format!("routing=\"{route}\"")));
        assert!(dispatch.contains(&format!("disposition={disposition:?}")));
        assert!(!dispatch.contains("TrailingBytes"));
    }
    assert_eq!(core.stats().correlated_datagrams, 0);
    assert_eq!(core.stats().discarded_datagrams, 0);

    let request = work.try_recv().unwrap();
    let (input, _) = request.message.into_processing().unwrap();
    let processor = crate::CommandProcessor::builder()
        .community("public")
        .allow_all_access()
        .build()
        .unwrap();
    let (packet, limits) = input.into_parts();
    let endpoint = processor.endpoint(packet.info().endpoint_id(), limits);
    let response = endpoint.process(packet).await.unwrap().unwrap();
    let pdu = CommunityMessage::decode(response.bytes, crate::DecodeConfig::STRICT)
        .unwrap()
        .value
        .into_pdu()
        .unwrap();
    assert_eq!(pdu.pdu_type(), crate::PduType::Response);
    assert_eq!(pdu.request_id(), request_id);
}

#[tokio::test]
async fn bidirectional_commands_and_notifications_share_source_ports() {
    let mut a = agent(b"shared-endpoint-a").spawn().await.unwrap();
    let mut b = agent(b"shared-endpoint-b").spawn().await.unwrap();
    let mut notifications_a = a.take_notifications().unwrap();
    let mut notifications_b = b.take_notifications().unwrap();
    assert!(a.take_notifications().is_none());
    assert_eq!(notifications_a.engine_id(), a.engine_id());
    let ea = endpoint(&a);
    let eb = endpoint(&b);
    for auth in [Auth::v1("public"), Auth::v2c("public")] {
        let ab = client(&ea, eb.local_addr(), auth.clone());
        let ba = client(&eb, ea.local_addr(), auth);
        let oid = get_oid();
        let (left, right) = tokio::join!(ab.get(&oid), ba.get(&oid));
        assert_eq!(
            left.unwrap().varbinds[0].value,
            Value::OctetString(b.engine_id().to_vec().into())
        );
        assert_eq!(
            right.unwrap().varbinds[0].value,
            Value::OctetString(a.engine_id().to_vec().into())
        );
        ab.send_trap(&crate::notification::oids::cold_start(), 1, vec![])
            .await
            .unwrap();
        assert_eq!(
            notifications_b
                .recv()
                .await
                .unwrap()
                .receive_info
                .peer_addr(),
            ea.local_addr()
        );
    }
    let ab = client(&ea, eb.local_addr(), Auth::v2c("public"));
    let ba = client(&eb, ea.local_addr(), Auth::v2c("public"));
    let trap = crate::notification::oids::cold_start();
    let oid = get_oid();
    let (inform, command) = tokio::join!(ab.send_inform(&trap, 1, vec![]), ba.get(&oid));
    inform.unwrap();
    command.unwrap();
    assert_eq!(
        notifications_b
            .recv()
            .await
            .unwrap()
            .receive_info
            .peer_addr(),
        ea.local_addr()
    );
    ba.send_inform(&trap, 2, vec![]).await.unwrap();
    assert_eq!(
        notifications_a
            .recv()
            .await
            .unwrap()
            .receive_info
            .peer_addr(),
        eb.local_addr()
    );
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
}

#[tokio::test]
async fn colliding_community_ids_deliver_each_role_for_same_and_distinct_peers() {
    let mut service = agent(b"collision-endpoint").spawn().await.unwrap();
    let mut notifications = service.take_notifications().unwrap();
    let endpoint = endpoint(&service);
    for same_peer in [true, false] {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let handle = endpoint
            .handle(peer.local_addr().unwrap())
            .unwrap()
            .strict_source(true);
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let request = tokio::spawn(async move {
            handle
                .request_with(
                    community(crate::Pdu::get_request(41, &[get_oid()])),
                    registration(41),
                    move |packet| {
                        let (bytes, _) = packet.into_parts();
                        count.fetch_add(1, Ordering::Relaxed);
                        let decoded =
                            CommunityMessage::decode(bytes, crate::DecodeConfig::DEFAULT)?
                                .value
                                .into_pdu()
                                .unwrap();
                        assert_eq!(decoded.pdu_type(), crate::PduType::Response);
                        Ok(Candidate::Accept(decoded))
                    },
                )
                .await
        });
        let (_, source) = receive(&peer).await;
        assert_eq!(source, endpoint.local_addr());
        let sender = if same_peer { &peer } else { &other };
        sender
            .send_to(
                &community(crate::Pdu::get_request(41, &[get_oid()])),
                source,
            )
            .await
            .unwrap();
        receive(sender).await;
        sender
            .send_to(
                &community(crate::Pdu::inform_request(
                    41,
                    1,
                    &crate::notification::oids::cold_start(),
                    vec![],
                )),
                source,
            )
            .await
            .unwrap();
        receive(sender).await;
        assert_eq!(
            notifications.recv().await.unwrap().wire_identity.request_id,
            Some(41)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert_eq!(endpoint.stats().discarded_datagrams, 0);
        peer.send_to(&community(crate::Pdu::response(41, 0, 0, vec![])), source)
            .await
            .unwrap();
        request.await.unwrap().unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
    assert_eq!(service.snmp_unknown_pdu_handlers(), 0);
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn shared_udp_listener_controls_source_mismatch_warnings() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for warn in [true, false] {
        let (log, _guard) = crate::util::capture_traces();
        let service = Agent::builder()
            .udp_manager()
            .listener(ListenerSource::Udp(
                UdpListenerSource::bind("127.0.0.1:0").warn_on_source_mismatch(warn),
            ))
            .spawn()
            .await
            .unwrap();
        let handle = endpoint(&service)
            .handle(peer.local_addr().unwrap())
            .unwrap();
        let exchange = handle.request_with(
            community(crate::Pdu::get_request(41, &[get_oid()])),
            registration(41),
            |packet| Ok(Candidate::Accept(packet.info().peer_addr())),
        );
        let remote = async {
            let (_, source) = receive(&peer).await;
            other
                .send_to(&community(crate::Pdu::response(41, 0, 0, vec![])), source)
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(exchange, remote);
        assert_eq!(result.unwrap(), other.local_addr().unwrap());
        let output = std::fs::read_to_string(log.path()).unwrap();
        assert_eq!(output.contains("response source address mismatch"), warn);
        service.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn shared_udp_counts_discarded_responses_without_consuming_request() {
    let (observer, mut observations) = TransportObserver::channel(16).unwrap();
    let service = Agent::builder()
        .udp_manager()
        .listener(crate::ListenerSource::Udp(
            crate::UdpListenerSource::bind("127.0.0.1:0").observer(observer),
        ))
        .spawn()
        .await
        .unwrap();
    let endpoint = endpoint(&service);
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let handle = endpoint
        .handle(peer.local_addr().unwrap())
        .unwrap()
        .strict_source(true);
    let pending = tokio::spawn(async move {
        handle
            .request_with(
                community(crate::Pdu::get_request(41, &[get_oid()])),
                registration(41),
                |packet| Ok(Candidate::Accept(packet.into_parts().0)),
            )
            .await
    });
    let (_, source) = receive(&peer).await;
    assert!(matches!(
        observations.try_recv().unwrap(),
        ObservationEvent::Sent(_)
    ));
    let response = community(crate::Pdu::response(41, 0, 0, vec![]));
    let wrong_community = CommunityMessage::v2c("other", crate::Pdu::response(41, 0, 0, vec![]))
        .unwrap()
        .encode()
        .unwrap();

    for (index, (sender, bytes, reason)) in [
        (&other, &response, CorrelationRejection::SourceMismatch),
        (
            &peer,
            &wrong_community,
            CorrelationRejection::CommunityMismatch,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        sender.send_to(bytes, source).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            let Some(ObservationEvent::Received(info)) = observations.recv().await else {
                panic!("expected the incoming response");
            };
            assert_eq!(info.peer_addr(), sender.local_addr().unwrap());
            for disposition in [
                MessageDisposition::CorrelationRejected(reason),
                MessageDisposition::Unmatched,
            ] {
                assert_eq!(
                    observations.recv().await,
                    Some(ObservationEvent::Disposition { info, disposition })
                );
            }
        })
        .await
        .unwrap();
        assert_eq!(endpoint.stats().discarded_datagrams, index as u64 + 1);
        assert_eq!(endpoint.stats().correlated_datagrams, 0);
        assert_eq!(service.local_engine().snmp_in_pkts(), 0);
        assert_eq!(service.local_engine().snmp_in_bad_community_names(), 0);
        assert!(!pending.is_finished());
    }

    peer.send_to(&response, source).await.unwrap();
    assert_eq!(pending.await.unwrap().unwrap(), response);
    assert_eq!(endpoint.stats().discarded_datagrams, 2);
    assert_eq!(endpoint.stats().correlated_datagrams, 1);
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn role_closure_and_root_abort_propagate_to_their_own_scope() {
    let mut service = agent(b"closing-shared-endpoint").spawn().await.unwrap();
    let mut notifications = service.take_notifications().unwrap();
    let endpoint = endpoint(&service);
    let remote = agent(b"closing-remote-endpoint").spawn().await.unwrap();
    let outgoing = client(
        &endpoint,
        remote.bound_addresses()[0].local_addr,
        Auth::v2c("public"),
    );
    let incoming = Client::builder(endpoint.local_addr().to_string(), Auth::v2c("public"))
        .connect()
        .await
        .unwrap();
    notifications.control().shutdown().await;
    assert!(notifications.recv().await.is_none());
    incoming.get(&get_oid()).await.unwrap();
    outgoing.get(&get_oid()).await.unwrap();
    service.close_commands();
    outgoing.get(&get_oid()).await.unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let handle = endpoint.handle(peer.local_addr().unwrap()).unwrap();
    let pending = tokio::spawn(async move {
        handle
            .request_with(
                community(crate::Pdu::get_request(4, &[get_oid()])),
                registration(4),
                |_| Ok(Candidate::Accept(())),
            )
            .await
    });
    receive(&peer).await;
    service.task().abort();
    assert!(matches!(
        *pending.await.unwrap().unwrap_err(),
        crate::Error::Closed { .. }
    ));
    assert!(service.join().await.is_err());
    assert!(endpoint.control().is_shutdown());
    remote.shutdown().await.unwrap();
}

#[tokio::test]
async fn peer_and_endpoint_control_retain_service_after_root_handle_drop() {
    for retain_control in [false, true] {
        let (agent, runner, _) = agent(b"retained-shared-endpoint")
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let endpoint = endpoint(&agent);
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let handle = endpoint.handle(peer.local_addr().unwrap()).unwrap();
        let control = endpoint.control();
        let task = tokio::spawn(runner.run());
        drop(agent);
        drop(endpoint);
        if retain_control {
            drop(handle);
            assert!(!control.is_shutdown());
            drop(control);
        } else {
            drop(control);
            handle
                .send(community(crate::Pdu::get_request(3, &[get_oid()])))
                .await
                .unwrap();
            receive(&peer).await;
            drop(handle);
        }
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn client_decode_policy_is_independent_of_strict_command_policy() {
    let mut service = agent(b"asymmetric-decode")
        .decode_config(crate::DecodeConfig::STRICT)
        .spawn()
        .await
        .unwrap();
    let _notifications = service.take_notifications();
    let endpoint = endpoint(&service);
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = client(&endpoint, peer.local_addr().unwrap(), Auth::v2c("public"));
    let pending = tokio::spawn(async move { client.get(&get_oid()).await });
    let (request, source) = receive(&peer).await;
    let pdu = CommunityMessage::decode(request, crate::DecodeConfig::DEFAULT)
        .unwrap()
        .value
        .into_pdu()
        .unwrap();
    let mut bytes = community(crate::Pdu::response(
        pdu.request_id(),
        0,
        0,
        pdu.varbinds().to_vec(),
    ))
    .to_vec();
    bytes.extend_from_slice(b"suffix");
    peer.send_to(&bytes, source).await.unwrap();
    pending.await.unwrap().unwrap();
    service.shutdown().await.unwrap();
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
fn secured(pdu: crate::Pdu, id: i32, engine: &[u8], config: &crate::UsmConfig) -> bytes::Bytes {
    let keys = config.derive_keys(engine).unwrap();
    let reportable = matches!(
        pdu.pdu_type(),
        crate::PduType::GetRequest | crate::PduType::InformRequest
    );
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
async fn shared_v3_discovery_get_and_inform_at_every_security_level() {
    let mut a = secured_agent(b"secured-endpoint-a").spawn().await.unwrap();
    let mut b = secured_agent(b"secured-endpoint-b").spawn().await.unwrap();
    let mut na = a.take_notifications().unwrap();
    let mut nb = b.take_notifications().unwrap();
    let scope_a = crate::ScopedContext::new(a.engine_id().to_vec(), "a").unwrap();
    let scope_b = crate::ScopedContext::new(b.engine_id().to_vec(), "b").unwrap();
    for name in ["noauth", "auth", "priv"] {
        let ab = client(
            &endpoint(&a),
            b.bound_addresses()[0].local_addr,
            security(name).into(),
        );
        let ba = client(
            &endpoint(&b),
            a.bound_addresses()[0].local_addr,
            security(name).into(),
        );
        let oid = get_oid();
        let trap = crate::notification::oids::cold_start();
        let (get, inform) = tokio::join!(
            ab.get(&oid),
            ba.send_inform_with_scope(&scope_b, &trap, 1, vec![])
        );
        assert_eq!(
            get.unwrap().varbinds[0].value,
            Value::OctetString(b.engine_id().to_vec().into())
        );
        inform.unwrap();
        assert_eq!(
            na.recv().await.unwrap().receive_info.peer_addr(),
            b.bound_addresses()[0].local_addr
        );
        ab.send_inform_with_scope(&scope_a, &trap, 1, vec![])
            .await
            .unwrap();
        assert_eq!(
            nb.recv().await.unwrap().receive_info.peer_addr(),
            a.bound_addresses()[0].local_addr
        );
    }
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn localized_inform_discovery_allows_colliding_commands() {
    use crate::message::V3Message;

    let source = secured_agent(b"command-engine").spawn().await.unwrap();
    let sink = secured_agent(b"inform-engine").spawn().await.unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let keys = security("auth")
        .provision_localized_keys("inform-engine")
        .unwrap();
    let originator = source
        .notification_sender()
        .build(
            endpoint(&source)
                .handle(peer.local_addr().unwrap())
                .unwrap(),
            crate::NotificationCredentials::v3(
                None,
                Some(crate::NotificationUsm::localized("auth", keys)),
            ),
        )
        .unwrap();
    let pending = tokio::spawn(async move {
        originator
            .send_inform(crate::NotificationRequest::new(
                crate::notification::oids::cold_start(),
                1,
                vec![],
            ))
            .await
    });
    let (discovery, source_address) = receive(&peer).await;
    let msg_id = V3Message::decode(discovery.clone(), crate::DecodeConfig::DEFAULT)
        .unwrap()
        .value
        .msg_id();
    let get = secured(
        crate::Pdu::get_request(42, &[get_oid()]),
        msg_id,
        source.engine_id(),
        &security("auth"),
    );
    peer.send_to(&get, source_address).await.unwrap();
    let (response, _) = receive(&peer).await;
    let response = V3Message::decode(response, crate::DecodeConfig::DEFAULT)
        .unwrap()
        .value
        .into_pdu()
        .unwrap();
    assert_eq!(response.pdu_type(), crate::PduType::Response);
    assert_eq!(response.request_id(), 42);
    assert_eq!(
        response.varbinds()[0].value,
        Value::OctetString(source.engine_id().to_vec().into())
    );

    // Relay discovery and time synchronization until the sink acknowledges the Inform.
    let sink_address = sink.bound_addresses()[0].local_addr;
    let mut request = discovery;
    loop {
        peer.send_to(&request, sink_address).await.unwrap();
        let (reply, _) = receive(&peer).await;
        let response = V3Message::decode(reply.clone(), crate::DecodeConfig::DEFAULT)
            .unwrap()
            .value;
        peer.send_to(&reply, source_address).await.unwrap();
        if response.pdu().unwrap().pdu_type() == crate::PduType::Response {
            break;
        }
        assert_eq!(response.pdu().unwrap().pdu_type(), crate::PduType::Report);
        (request, _) = receive(&peer).await;
    }
    let outcome = pending.await.unwrap();
    assert!(
        matches!(outcome.status, async_snmp::SinkStatus::Succeeded),
        "{outcome:?}"
    );
    source.shutdown().await.unwrap();
    sink.shutdown().await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn encrypted_collisions_select_commands_informs_and_remote_traps_without_consuming_exchange()
{
    const COLLISION_ID: i32 = 77;
    const REMOTE_ENGINE: &[u8] = b"remote-response-engine";

    let mut service = secured_agent_with_remotes(b"collision-local-engine", &[REMOTE_ENGINE])
        .spawn()
        .await
        .unwrap();
    let mut notifications = service.take_notifications().unwrap();
    let endpoint = endpoint(&service);
    let mut config = security("priv");
    config.validate_and_precompute().unwrap();
    let encode = |pdu, engine| secured(pdu, COLLISION_ID, engine, &config);
    let trap_oid = crate::notification::oids::cold_start();
    for same_peer in [true, false] {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let handle = endpoint
            .handle(peer.local_addr().unwrap())
            .unwrap()
            .strict_source(true);
        let outgoing = encode(
            crate::Pdu::get_request(COLLISION_ID, &[get_oid()]),
            REMOTE_ENGINE,
        );
        let command = encode(
            crate::Pdu::get_request(COLLISION_ID, &[get_oid()]),
            service.engine_id(),
        );
        let inform = encode(
            crate::Pdu::inform_request(COLLISION_ID, 1, &trap_oid, vec![]),
            service.engine_id(),
        );
        let trap = encode(
            crate::Pdu::trap_v2(COLLISION_ID, 1, &trap_oid, vec![]),
            REMOTE_ENGINE,
        );
        let response = encode(
            crate::Pdu::response(COLLISION_ID, 0, 0, vec![]),
            REMOTE_ENGINE,
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let registration = RequestRegistration::v3(
            COLLISION_ID,
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .with_classification_usm(
            config.clone(),
            Some(bytes::Bytes::from_static(REMOTE_ENGINE)),
        );
        let request = tokio::spawn(async move {
            handle
                .request_with(outgoing, registration, move |packet| {
                    let (_, _) = packet.into_parts();
                    count.fetch_add(1, Ordering::Relaxed);
                    Ok(Candidate::Accept(()))
                })
                .await
        });
        let (_, source) = receive(&peer).await;
        let sender = if same_peer { &peer } else { &other };
        sender.send_to(&command, source).await.unwrap();
        receive(sender).await;
        sender.send_to(&inform, source).await.unwrap();
        receive(sender).await;
        assert_eq!(
            notifications.recv().await.unwrap().wire_identity.request_id,
            Some(COLLISION_ID)
        );
        sender.send_to(&trap, source).await.unwrap();
        assert_eq!(
            notifications.recv().await.unwrap().wire_identity.request_id,
            Some(COLLISION_ID)
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        peer.send_to(&response, source).await.unwrap();
        request.await.unwrap().unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
    service.shutdown().await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn failed_client_security_never_reenters_application_or_publishes_reports() {
    const MSG_ID: i32 = 78;
    const REMOTE_ENGINE: &[u8] = b"failure-remote-engine";

    let mut service = secured_agent(b"failure-local-engine")
        .spawn()
        .await
        .unwrap();
    let notifications = service.take_notifications().unwrap();
    let endpoint = endpoint(&service);
    for username in ["priv", "client-only"] {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let handle = endpoint.handle(peer.local_addr().unwrap()).unwrap();
        // Prepare the fixtures before starting the exchange timeout.
        let mut config = security(username);
        config.validate_and_precompute().unwrap();
        let data = secured(
            crate::Pdu::get_request(MSG_ID, &[get_oid()]),
            MSG_ID,
            REMOTE_ENGINE,
            &config,
        );
        let response = secured(
            crate::Pdu::response(MSG_ID, 0, 0, vec![]),
            MSG_ID,
            REMOTE_ENGINE,
            &config,
        );
        let mut corrupted = response.to_vec();
        *corrupted.last_mut().unwrap() ^= 1;
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let registration =
            RequestRegistration::v3(MSG_ID, tokio::time::Instant::now() + Duration::from_secs(2))
                .with_classification_usm(config, Some(bytes::Bytes::from_static(REMOTE_ENGINE)));
        let pending = tokio::spawn(async move {
            handle
                .request_with(data, registration, move |packet| {
                    let (_, _) = packet.into_parts();
                    if count.fetch_add(1, Ordering::Relaxed) == 0 {
                        Ok(Candidate::Reject)
                    } else {
                        Ok(Candidate::Accept(()))
                    }
                })
                .await
        });
        let (_, source) = receive(&peer).await;
        peer.send_to(&corrupted, source).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while calls.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(notifications.usm_unknown_engine_ids(), 0);
        assert_eq!(notifications.usm_unknown_usernames(), 0);
        assert_eq!(notifications.usm_wrong_digests(), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), peer.recv(&mut [0; 2048]))
                .await
                .is_err()
        );
        peer.send_to(&response, source).await.unwrap();
        pending.await.unwrap().unwrap();
    }
    service.shutdown().await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
fn enrolled_trap_sender(id: &'static str) -> crate::UsmSecurityContext {
    let keys = security("priv").provision_localized_keys(id).unwrap();
    crate::UsmSecurityContext::new([crate::UsmUserEntry::localized("priv", keys)]).unwrap()
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn ambiguous_usm_credentials_are_rejected_after_discovery_before_authenticated_send() {
    use crate::message::V3Message;
    use crate::v3::{UsmSecurityParams, encode::encode_v3_report};

    let service = agent(b"ambiguous-credentials")
        .security_context(enrolled_trap_sender("ambiguous-remote-engine"))
        .spawn()
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bad = crate::UsmConfig::new("priv")
        .auth_priv(
            crate::AuthProtocol::Sha256,
            b"different-auth-password",
            crate::PrivProtocol::Aes128,
            b"shared-priv-password",
        )
        .unwrap();
    let client = client(&endpoint(&service), peer.local_addr().unwrap(), bad.into());
    let exchange = tokio::spawn(async move { client.get(&get_oid()).await.unwrap_err() });
    let (bytes, source) = receive(&peer).await;
    let discovery = V3Message::decode(bytes.clone(), crate::DecodeConfig::DEFAULT)
        .unwrap()
        .value;
    let capacity = discovery.global_data().msg_max_size();
    assert_eq!(
        bytes,
        V3Message::discovery_request(discovery.msg_id(), capacity)
            .unwrap()
            .encode()
            .unwrap()
    );
    let report = encode_v3_report(
        discovery.msg_id(),
        None,
        capacity,
        UsmSecurityParams::new("ambiguous-remote-engine", 1, 0, "").unwrap(),
        crate::v3::report_oids::unknown_engine_ids(),
        1,
        None,
        source,
    )
    .unwrap();
    peer.send_to(&report, source).await.unwrap();
    let error = exchange.await.unwrap();
    assert_eq!(error.kind(), crate::ErrorKind::Config);
    let [record] = error
        .response_metadata()
        .unwrap()
        .received_messages
        .as_slice()
    else {
        panic!("expected only the discovery Report");
    };
    assert_eq!(record.pdu_type, crate::PduType::Report);
    assert!(
        tokio::time::timeout(Duration::from_millis(30), peer.recv(&mut [0; 2048]))
            .await
            .is_err()
    );
    service.shutdown().await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn closing_commands_keeps_fresh_inform_discovery_and_notification_security() {
    let mut service = secured_agent(b"closed-commands-informs")
        .spawn()
        .await
        .unwrap();
    let mut notifications = service.take_notifications().unwrap();
    service.close_commands();
    let client = Client::builder(
        service.bound_addresses()[0].local_addr.to_string(),
        security("priv"),
    )
    .retry(Retry::none())
    .request_timeout(Duration::from_secs(2))
    .connect()
    .await
    .unwrap();
    let scope = crate::ScopedContext::new("closed-commands-sender", "").unwrap();
    client
        .send_inform_with_scope(&scope, &crate::notification::oids::cold_start(), 1, vec![])
        .await
        .unwrap();
    assert!(matches!(
        notifications.recv().await.unwrap().inform_ack,
        crate::NotificationAcknowledgement::Completed(_)
    ));
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn command_only_proxy_uses_listener_endpoint_for_upstream_request() {
    use crate::handler::{
        BoxFuture, GetNextResult, GetResult, HandlerResult, MibHandler, RequestContext,
    };
    struct Proxy(std::sync::OnceLock<Client<UdpHandle>>);
    impl MibHandler for Proxy {
        fn get<'a>(
            &'a self,
            _: &'a RequestContext,
            _: &'a crate::Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                let result = self.0.get().unwrap().get(&get_oid()).await.unwrap();
                Ok(GetResult::Value(result.varbinds[0].value.clone()))
            })
        }
        fn get_next<'a>(
            &'a self,
            _: &'a RequestContext,
            _prefix: &'a crate::Oid,
            _: &'a crate::Oid,
            _before: Option<&'a crate::Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async { Ok(GetNextResult::EndOfMibView) })
        }
    }
    let upstream = Agent::builder()
        .listener(crate::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .spawn()
        .await
        .unwrap();
    let proxy = Arc::new(Proxy(std::sync::OnceLock::new()));
    let prepared = Agent::builder()
        .listener(crate::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .udp_manager()
        .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), proxy.clone())
        .prepare()
        .await
        .unwrap();
    let (agent, runner, _) = prepared.into_parts();
    let upstream_client = client(
        &endpoint(&agent),
        upstream.bound_addresses()[0].local_addr,
        Auth::v2c("public"),
    );
    assert!(proxy.0.set(upstream_client).is_ok());
    let task = tokio::spawn(runner.run());
    let downstream = Client::builder(
        agent.bound_addresses()[0].local_addr.to_string(),
        Auth::v2c("public"),
    )
    .connect()
    .await
    .unwrap();
    let result = downstream
        .get(&oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0))
        .await
        .unwrap();
    assert_eq!(
        result.varbinds[0].value,
        Value::OctetString(upstream.engine_id().to_vec().into())
    );
    agent.control().shutdown().await;
    task.await.unwrap().unwrap();
    upstream.shutdown().await.unwrap();
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn shared_wildcard_commands_and_inform_acks_use_the_listener_port() {
    let mut service =
        agent_with_listener(b"shared-wildcard", crate::ListenerSource::udp("0.0.0.0:0"))
            .spawn()
            .await
            .unwrap();
    let mut notifications = service.take_notifications().unwrap();
    let address = std::net::SocketAddr::from((
        [127, 0, 0, 2],
        service.bound_addresses()[0].local_addr.port(),
    ));
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for pdu in [
        crate::Pdu::get_request(9, &[get_oid()]),
        crate::Pdu::inform_request(10, 1, &crate::notification::oids::cold_start(), vec![]),
    ] {
        peer.send_to(&community(pdu), address).await.unwrap();
        let (_, source) = receive(&peer).await;
        assert_eq!(source.port(), address.port());
    }
    assert_eq!(
        notifications
            .recv()
            .await
            .unwrap()
            .receive_info
            .datagram_destination(),
        None
    );
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn one_peers_parked_candidates_leave_response_bytes_for_other_peers() {
    let mut service = agent_with_listener(
        b"peer-response-fairness",
        crate::ListenerSource::Udp(
            crate::UdpListenerSource::bind("127.0.0.1:0").receive_capacity(crate::MAX_UDP_PAYLOAD),
        ),
    )
    .spawn()
    .await
    .unwrap();
    let _notifications = service.take_notifications();
    let endpoint = endpoint(&service);
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket2::SockRef::from(&peer)
        .set_send_buffer_size(crate::UDP_RECEIVE_BUFFER_SIZE)
        .unwrap();
    let handle = endpoint.handle(peer.local_addr().unwrap()).unwrap();
    let control = service.control();
    let mut pending = Vec::new();
    // Seventeen 60 KB responses fit in this peer's 1 MiB budget.
    for id in 1..=18 {
        let request = community(crate::Pdu::get_request(id, &[get_oid()]));
        let mut exchange =
            Box::pin(handle.request_with(request, registration(id), |_| Ok(Candidate::Accept(()))));
        tokio::select! {
            result = &mut exchange => panic!("request completed before peer received it: {result:?}"),
            _ = receive(&peer) => {}
        }
        pending.push(exchange); // Keep each admitted candidate's byte permits.
        let response = community(crate::Pdu::response(
            id,
            0,
            0,
            vec![crate::VarBind::new(
                get_oid(),
                Value::OctetString(vec![42; 60_000].into()),
            )],
        ));
        peer.send_to(&response, endpoint.local_addr())
            .await
            .unwrap();
        // Wait for dispatch before sending another large response. The kernel
        // queue only needs room for one datagram for this fairness check.
        tokio::time::timeout(Duration::from_secs(2), async {
            while endpoint.stats().correlated_datagrams + control.overload_drops() < id as u64 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("response did not reach dispatch");
    }
    assert_eq!(endpoint.stats().correlated_datagrams, 17);
    assert_eq!(control.overload_drops(), 1);
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let handle = endpoint.handle(other.local_addr().unwrap()).unwrap();
    let progress = tokio::spawn(async move {
        handle
            .request_with(
                community(crate::Pdu::get_request(90, &[get_oid()])),
                registration(90),
                |_| Ok(Candidate::Accept(())),
            )
            .await
    });
    receive(&other).await;
    other
        .send_to(
            &community(crate::Pdu::response(90, 0, 0, vec![])),
            endpoint.local_addr(),
        )
        .await
        .unwrap();
    progress.await.unwrap().unwrap();
    drop(pending);
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn standalone_collector_polls_with_full_queue_and_after_consumer_drop() {
    let (mut collector, runner) = NotificationReceiver::builder()
        .listener(crate::ListenerSource::udp("127.0.0.1:0"))
        .udp_manager()
        .role(crate::NotificationRoleConfig::new().queue_capacity(1))
        .prepare()
        .await
        .unwrap()
        .into_parts();
    let endpoint = collector
        .udp_endpoint(collector.bound_addresses()[0].endpoint_id)
        .unwrap();
    let task = tokio::spawn(runner.run());
    let remote = agent(b"collector-polled-device").spawn().await.unwrap();
    let originator = client(
        &self::endpoint(&remote),
        collector.local_addr(),
        Auth::v2c("public"),
    );
    originator
        .send_inform(&crate::notification::oids::cold_start(), 1, vec![])
        .await
        .unwrap();
    let poller = client(
        &endpoint,
        remote.bound_addresses()[0].local_addr,
        Auth::v2c("public"),
    );
    poller.get(&get_oid()).await.unwrap();
    collector.close();
    assert_eq!(
        collector.recv().await.unwrap().receive_info.peer_addr(),
        remote.bound_addresses()[0].local_addr
    );
    assert!(collector.recv().await.is_none());
    drop(collector);
    poller.get(&get_oid()).await.unwrap();
    drop(poller);
    drop(endpoint);
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    remote.shutdown().await.unwrap();
}

#[tokio::test]
async fn root_abort_ends_attached_consumer_and_pending_exchange() {
    let mut service = agent(b"attached-root-abort").spawn().await.unwrap();
    let mut notifications = service.take_notifications().unwrap();
    let endpoint = endpoint(&service);
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let handle = endpoint.handle(peer.local_addr().unwrap()).unwrap();
    let pending = tokio::spawn(async move {
        handle
            .request_with(
                community(crate::Pdu::get_request(1, &[get_oid()])),
                registration(1),
                |_| Ok(Candidate::Accept(())),
            )
            .await
    });
    receive(&peer).await;
    service.task().abort();
    assert!(matches!(
        *pending.await.unwrap().unwrap_err(),
        crate::Error::Closed { .. }
    ));
    assert!(
        tokio::time::timeout(Duration::from_secs(1), notifications.recv())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        notifications.control().status(),
        crate::notification::NotificationStatus::Interrupted
    );
    assert!(endpoint.control().is_shutdown());
    assert!(service.join().await.is_err());
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn failed_remote_trap_keeps_remote_authority_security_processing() {
    let mut service = agent(b"remote-trap-failure")
        .security_context(enrolled_trap_sender("remote-trap-engine"))
        .spawn()
        .await
        .unwrap();
    let notifications = service.take_notifications().unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut trap = secured(
        crate::Pdu::trap_v2(1, 1, &crate::notification::oids::cold_start(), vec![]),
        1,
        b"remote-trap-engine",
        &security("priv"),
    )
    .to_vec();
    *trap.last_mut().unwrap() ^= 1;
    peer.send_to(&trap, service.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while notifications.usm_wrong_digests() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(notifications.usm_wrong_digests(), 1);
    assert_eq!(notifications.usm_unknown_engine_ids(), 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(30), peer.recv(&mut [0; 2048]))
            .await
            .is_err()
    );
    service.shutdown().await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn combined_application_failures_publish_shared_counters_once() {
    let mut service = secured_agent(b"shared-message-counters")
        .spawn()
        .await
        .unwrap();
    let _notifications = service.take_notifications();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let valid = secured(
        crate::Pdu::get_request(1, &[get_oid()]),
        1,
        service.engine_id(),
        &security("noauth"),
    );
    let header = valid
        .windows(6)
        .position(|bytes| bytes == [4, 1, 4, 2, 1, 3])
        .unwrap();
    let mut invalid_flags = valid.to_vec();
    invalid_flags[header + 2] = 2;
    let mut unknown_model = valid.to_vec();
    unknown_model[header + 5] = 4;
    let local = service.local_engine();
    let wrong_community =
        CommunityMessage::v2c("private", crate::Pdu::get_request(1, &[get_oid()]))
            .unwrap()
            .encode()
            .unwrap();
    for bytes in [
        &wrong_community[..],
        &[0x30, 3, 2, 1, 2],
        &invalid_flags[..],
        &unknown_model[..],
        &[0x30, 0x03, 0x02][..],
    ] {
        peer.send_to(bytes, service.bound_addresses()[0].local_addr)
            .await
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while local.snmp_in_bad_community_names() == 0
            || local.snmp_in_bad_versions() == 0
            || service.snmp_invalid_msgs() == 0
            || service.snmp_unknown_security_models() == 0
            || service.snmp_in_asn_parse_errs() == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(local.snmp_in_pkts(), 5);
    assert_eq!(local.snmp_in_bad_versions(), 1);
    assert_eq!(local.snmp_in_bad_community_names(), 1);
    assert_eq!(service.snmp_invalid_msgs(), 1);
    assert_eq!(service.snmp_unknown_security_models(), 1);
    assert_eq!(service.snmp_in_asn_parse_errs(), 1);
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn attached_notification_silent_drop_is_visible_on_shared_engine() {
    let mut service = agent(b"shared-silent-drop")
        .udp_manager()
        .notifications(crate::NotificationRoleConfig::new().max_response_size(1))
        .spawn()
        .await
        .unwrap();
    let mut notifications = service.take_notifications().unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    peer.send_to(
        &community(crate::Pdu::inform_request(
            1,
            1,
            &crate::notification::oids::cold_start(),
            vec![],
        )),
        service.bound_addresses()[0].local_addr,
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while service.snmp_silent_drops() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(service.snmp_silent_drops(), 1);
    assert_eq!(notifications.snmp_silent_drops(), 1);
    service.shutdown().await.unwrap();
    assert!(notifications.recv().await.is_none());
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn replaced_credentials_preserve_udp_application_collisions_and_reject_old_response() {
    for encrypted in [false, true] {
        let name = if encrypted { "priv" } else { "auth" };
        let entry = |password: &[u8]| {
            crate::UsmUserEntry::for_engine(
                "replacement-collision-engine",
                crate::UsmUser::new(name.to_owned())
                    .auth_priv(
                        crate::AuthProtocol::Sha256,
                        password,
                        crate::PrivProtocol::Aes128,
                        b"shared-priv-password",
                    )
                    .unwrap()
                    .localize("replacement-collision-engine")
                    .unwrap(),
            )
            .unwrap()
        };
        let config = |password: &[u8]| {
            let config = crate::UsmConfig::new(name.to_owned());
            let mut config = if encrypted {
                config
                    .auth_priv(
                        crate::AuthProtocol::Sha256,
                        password,
                        crate::PrivProtocol::Aes128,
                        b"shared-priv-password",
                    )
                    .unwrap()
            } else {
                config.auth(crate::AuthProtocol::Sha256, password).unwrap()
            };
            config.validate_and_precompute().unwrap();
            config
        };
        let original_user = entry(b"shared-auth-password");
        let replacement_user = entry(b"new-authentication-password");
        let restored_user = entry(b"shared-auth-password");
        let original_credentials = config(b"shared-auth-password");
        let replacement_credentials = config(b"new-authentication-password");
        let security_context = crate::UsmSecurityContext::new([original_user]).unwrap();
        let (observer, mut observations) = TransportObserver::channel(64).unwrap();
        let mut service = Agent::builder()
            .authoritative_engine(engine(b"replacement-collision-engine"))
            .security_context(security_context.clone())
            .allow_all_access()
            .udp_manager()
            .notifications(crate::NotificationRoleConfig::new().admit_all_notifications())
            .listener(crate::ListenerSource::Udp(
                crate::UdpListenerSource::bind("127.0.0.1:0").observer(observer),
            ))
            .spawn()
            .await
            .unwrap();
        let mut notifications = service.take_notifications().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let handle = endpoint(&service)
            .handle(peer.local_addr().unwrap())
            .unwrap()
            .strict_source(true);
        let request_bytes = secured(
            crate::Pdu::get_request(77, &[get_oid()]),
            77,
            service.engine_id(),
            &original_credentials,
        );
        let application_requests = [
            crate::Pdu::get_request(77, &[get_oid()]),
            crate::Pdu::inform_request(77, 1, &crate::notification::oids::cold_start(), vec![]),
        ]
        .map(|pdu| secured(pdu, 77, service.engine_id(), &replacement_credentials));
        let response = secured(
            crate::Pdu::response(77, 0, 0, vec![]),
            77,
            service.engine_id(),
            &original_credentials,
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        // Charge the live request deadline only for the exchange, after deriving
        // credentials and signing all fixture packets.
        let registration =
            RequestRegistration::v3(77, tokio::time::Instant::now() + Duration::from_secs(5))
                .with_classification_usm(
                    original_credentials,
                    Some(bytes::Bytes::copy_from_slice(service.engine_id())),
                );
        let pending = tokio::spawn(async move {
            handle
                .request_with(request_bytes, registration, move |_| {
                    count.fetch_add(1, Ordering::Relaxed);
                    Ok(Candidate::Accept(()))
                })
                .await
        });
        let (_, source) = receive(&peer).await;
        security_context.replace_users([replacement_user]).unwrap();
        for request in application_requests {
            peer.send_to(&request, source).await.unwrap();
            receive(&peer).await;
        }
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), notifications.recv())
                .await
                .unwrap()
                .unwrap()
                .inform_ack,
            crate::NotificationAcknowledgement::Completed(crate::InformAckOutcome::Sent)
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        peer.send_to(&response, source).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if matches!(
                    observations.recv().await,
                    Some(ObservationEvent::Disposition {
                        disposition: MessageDisposition::Rejected,
                        ..
                    })
                ) {
                    break;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        security_context.replace_users([restored_user]).unwrap();
        peer.send_to(&response, source).await.unwrap();
        pending.await.unwrap().unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        service.shutdown().await.unwrap();
    }
}
