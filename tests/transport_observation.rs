//! Observation counts complete messages independently of application provenance.
#![cfg(feature = "agent")]

use async_snmp::{
    Agent, Auth, AuthoritativeEngine, Client, ClientBuilder, ListenerSource, MessageDisposition,
    NotificationReceiver, NotificationRequest, ObservationEvent, Retry, TcpListenerSource,
    TcpTransport, TransportObserver, UdpEndpoint, oid,
};
use std::{convert::Infallible, time::Duration};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};

const WAIT: Duration = Duration::from_secs(3);
fn query() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0)
}
fn cold() -> async_snmp::Oid {
    oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1)
}

#[tokio::test]
async fn full_or_dropped_observer_does_not_backpressure_shared_udp() {
    assert!(TransportObserver::channel(0).is_err());
    assert!(TransportObserver::channel(65_537).is_err());
    let (observer, mut events) = TransportObserver::channel(1).unwrap();
    let agent = Agent::builder()
        .community("public")
        .allow_all_access()
        .listener(ListenerSource::Udp(
            async_snmp::UdpListenerSource::bind("127.0.0.1:0").observer(observer.clone()),
        ))
        .spawn()
        .await
        .unwrap();
    let client = Client::builder(agent.bound_addresses()[0].local_addr, Auth::v2c("public"))
        .retry(Retry::none())
        .request_timeout(WAIT)
        .connect()
        .await
        .unwrap();
    for _ in 0..4 {
        client.get(&query()).await.unwrap();
    }
    let stats = observer.stats();
    assert_eq!(stats.received_messages, 4);
    assert_eq!(stats.sent_messages, 4);
    assert!(stats.dropped_events > 0);
    assert!(matches!(
        events.try_recv().unwrap(),
        ObservationEvent::Received(_)
    ));
    assert!(events.try_recv().is_err());
    drop(events);
    client.get(&query()).await.unwrap();
    assert_eq!(observer.stats().sent_messages, 5);
    assert!(observer.stats().dropped_events > stats.dropped_events);
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn shared_udp_observes_commands_sink_sends_and_inform_acknowledgements_once() {
    let (observer, mut events) = TransportObserver::channel(64).unwrap();
    let mut remote = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let mut agent = Agent::builder()
        .community("public")
        .allow_all_access()
        .listener(ListenerSource::Udp(
            async_snmp::UdpListenerSource::bind("0.0.0.0:0")
                .receive_capacity(4096)
                .send_capacity(4096)
                .observer(observer.clone()),
        ))
        .udp_manager()
        .notifications(async_snmp::NotificationRoleConfig::new())
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .inform_retry(Retry::none())
        .inform_timeout(WAIT)
        .build(
            agent
                .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
                .unwrap()
                .handle(remote.bound_addresses()[0].local_addr)
                .unwrap(),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .unwrap();
    let bound = agent.bound_addresses()[0];
    let mut notifications = agent.take_notifications().unwrap();
    let destination = std::net::SocketAddr::from(([127, 0, 0, 1], bound.local_addr.port()));
    let client = Client::builder(destination, Auth::v2c("public"))
        .retry(Retry::none())
        .request_timeout(WAIT)
        .strict_source(true)
        .connect()
        .await
        .unwrap();
    let q = query();
    let trap = cold();
    let (get, incoming, inform, sent) = tokio::join!(
        client.get(&q),
        client.send_inform(&trap, 1, vec![]),
        sender.send_inform(NotificationRequest::new(trap.clone(), 2, vec![])),
        sender.send_trap(NotificationRequest::new(trap.clone(), 3, vec![]))
    );
    get.unwrap();
    incoming.unwrap();
    assert!(matches!(inform.status, async_snmp::SinkStatus::Succeeded));
    assert!(matches!(sent.status, async_snmp::SinkStatus::Succeeded));
    let notification = tokio::time::timeout(WAIT, notifications.recv())
        .await
        .unwrap()
        .unwrap();
    for _ in 0..2 {
        tokio::time::timeout(WAIT, remote.recv())
            .await
            .unwrap()
            .unwrap();
    }
    let stats = observer.stats();
    assert_eq!((stats.received_messages, stats.sent_messages), (3, 4));
    let mut received = Vec::new();
    let mut sent = Vec::new();
    let mut delivered = 0;
    while let Ok(event) = events.try_recv() {
        match event {
            ObservationEvent::Received(info) => {
                assert_eq!(info.endpoint_id(), bound.endpoint_id);
                received.push(info);
            }
            ObservationEvent::Sent(info) => {
                assert_eq!(info.endpoint_id, bound.endpoint_id);
                sent.push(info);
            }
            ObservationEvent::Disposition {
                info,
                disposition: MessageDisposition::NotificationDelivered,
            } => {
                assert_eq!(info, notification.receive_info);
                delivered += 1;
            }
            _ => {}
        }
    }
    assert_eq!(received.len(), 3);
    assert_eq!(sent.len(), 4);
    assert_eq!(
        stats.received_message_bytes,
        received
            .iter()
            .map(|info| info.received_len() as u64)
            .sum::<u64>()
    );
    assert_eq!(
        stats.sent_message_bytes,
        sent.iter().map(|info| info.sent_len as u64).sum::<u64>()
    );
    assert_eq!(delivered, 1);
    assert_eq!(
        received
            .iter()
            .filter(|&&info| info == notification.receive_info)
            .count(),
        1
    );
    assert!(
        received
            .iter()
            .all(|info| info.datagram_destination().is_none() && info.ingress_interface().is_none())
    );
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn accepted_and_outbound_tcp_sessions_keep_distinct_observation_identity() {
    let (observer, mut events) = TransportObserver::channel(32).unwrap();
    let agent = Agent::builder()
        .community("public")
        .allow_all_access()
        .listener(ListenerSource::Tcp(
            TcpListenerSource::bind("127.0.0.1:0").observer(observer.clone()),
        ))
        .spawn()
        .await
        .unwrap();
    let bound = agent.bound_addresses()[0];
    let running = TcpTransport::builder()
        .target(bound.local_addr)
        .observer(observer.clone())
        .spawn()
        .await
        .unwrap();
    let client = ClientBuilder::new(Auth::v2c("public"))
        .retry(Retry::none())
        .request_timeout(WAIT)
        .with_peer(running.transport())
        .unwrap();
    let response = client.get(&query()).await.unwrap();
    let stats = observer.stats();
    assert_eq!((stats.received_messages, stats.sent_messages), (2, 2));
    let mut inputs = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let ObservationEvent::Received(info) = event {
            inputs.push(info);
        }
    }
    assert_eq!(inputs.len(), 2);
    // Both ends of the same TCP connection share this observer.
    assert_eq!(stats.received_message_bytes, stats.sent_message_bytes);
    assert_eq!(
        stats.received_message_bytes,
        inputs
            .iter()
            .map(|info| info.received_len() as u64)
            .sum::<u64>()
    );
    assert_eq!(
        inputs
            .iter()
            .filter(|&&info| info == response.metadata.received_messages[0].info)
            .count(),
        1
    );
    assert!(
        inputs
            .iter()
            .any(|info| info.endpoint_id() == bound.endpoint_id)
    );
    assert_ne!(inputs[0].session_id(), inputs[1].session_id());
    running.shutdown().await.unwrap();
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn incomplete_and_oversized_tcp_frames_contribute_no_messages_or_bytes() {
    for bytes in [vec![0x30, 3, 1], vec![0x30, 0x82, 2, 0]] {
        let (observer, mut events) = TransportObserver::channel(8).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (prepared, accepted) = tokio::join!(
            TcpTransport::builder()
                .target(listener.local_addr().unwrap())
                .receive_capacity(484)
                .observer(observer.clone())
                .prepare(),
            listener.accept()
        );
        let running = prepared.unwrap().spawn();
        let mut peer = accepted.unwrap().0;
        peer.write_all(&bytes).await.unwrap();
        peer.shutdown().await.unwrap();
        tokio::time::timeout(WAIT, running.control().wait_closed())
            .await
            .unwrap();
        assert!(running.join().await.is_err());
        assert_eq!(observer.stats().received_message_bytes, 0);
        assert_eq!(observer.stats().received_messages, 0);
        assert!(events.try_recv().is_err());
        drop(observer);
        assert!(
            tokio::time::timeout(WAIT, events.recv())
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn shared_discovery_provenance_does_not_duplicate_physical_receipts() {
    let (observer, mut events) = TransportObserver::channel(32).unwrap();
    let engine =
        AuthoritativeEngine::install(b"observed-engine".to_vec(), |_| Ok::<_, Infallible>(()))
            .unwrap();
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .authoritative_engine(engine)
        .allow_all_access()
        .usm_user(async_snmp::UsmUserEntry::new(async_snmp::UsmUser::new(
            "user",
        )))
        .spawn()
        .await
        .unwrap();
    let endpoint = UdpEndpoint::builder()
        .bind("127.0.0.1:0")
        .observer(observer.clone())
        .spawn()
        .await
        .unwrap();
    let client = Client::builder(agent.bound_addresses()[0].local_addr, Auth::usm("user"))
        .retry(Retry::none())
        .request_timeout(WAIT)
        .build_with(&endpoint)
        .await
        .unwrap();
    let q = query();
    let (first, second) = tokio::join!(client.get(&q), client.get(&q));
    let first = first.unwrap();
    let second = second.unwrap();
    let a = &first.metadata.received_messages;
    let b = &second.metadata.received_messages;
    assert_eq!((a.len(), b.len()), (2, 2));
    assert_eq!(a[0].info.reception_id(), b[0].info.reception_id());
    assert_eq!(
        a[0].info.reception_id().to_string(),
        b[0].info.reception_id().to_string()
    );
    assert_ne!(
        a[1].info.reception_id().to_string(),
        b[1].info.reception_id().to_string()
    );
    assert_eq!(observer.stats().received_messages, 3);
    let mut receptions = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let ObservationEvent::Received(info) = event {
            receptions.push(info.reception_id());
        }
    }
    assert_eq!(
        receptions
            .iter()
            .filter(|&&id| id == a[0].info.reception_id())
            .count(),
        1
    );
    endpoint.shutdown().await.unwrap();
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn rejected_and_disabled_notification_inputs_remain_observable() {
    let (observer, mut events) = TransportObserver::channel(32).unwrap();
    let mut receiver = NotificationReceiver::builder()
        .listener(ListenerSource::Udp(
            async_snmp::UdpListenerSource::bind("127.0.0.1:0").observer(observer.clone()),
        ))
        .role(
            async_snmp::NotificationRoleConfig::new()
                .admission_policy(|_| async_snmp::NotificationAdmissionDecision::Reject),
        )
        .spawn()
        .await
        .unwrap();
    let address = receiver.bound_addresses()[0].local_addr;
    let client = Client::builder(address, Auth::v2c("public"))
        .connect()
        .await
        .unwrap();
    client.send_trap(&cold(), 1, vec![]).await.unwrap();
    let mut rejected = None;
    while rejected.is_none() {
        if let ObservationEvent::Disposition {
            info,
            disposition: MessageDisposition::Rejected,
        } = tokio::time::timeout(WAIT, events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            rejected = Some(info);
        }
    }
    receiver.close();
    client.send_trap(&cold(), 2, vec![]).await.unwrap();
    let mut disabled = None;
    while disabled.is_none() {
        if let ObservationEvent::Disposition {
            info,
            disposition: MessageDisposition::Disabled,
        } = tokio::time::timeout(WAIT, events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            disabled = Some(info);
        }
    }
    assert_ne!(
        rejected.unwrap().reception_id(),
        disabled.unwrap().reception_id()
    );
    assert_eq!(observer.stats().received_messages, 2);
    assert_eq!(observer.stats().sent_messages, 0);
    receiver.shutdown().await.unwrap();
}

#[tokio::test]
async fn standalone_udp_notification_receiver_discards_unmatched_community_responses() {
    use async_snmp::{CommunityVersion, ResponsePdu, UdpListenerSource, message::CommunityMessage};

    let (observer, mut events) = TransportObserver::channel(8).unwrap();
    let mut receiver = NotificationReceiver::builder()
        .listener(ListenerSource::Udp(
            UdpListenerSource::bind("127.0.0.1:0").observer(observer),
        ))
        .spawn()
        .await
        .unwrap();
    let bound = receiver.bound_addresses()[0];
    let endpoint = receiver.udp_endpoint(bound.endpoint_id).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for version in [CommunityVersion::V1, CommunityVersion::V2c] {
        let response = ResponsePdu::success(version.into(), 7, vec![]).unwrap();
        let bytes = CommunityMessage::new(version, "public", response)
            .unwrap()
            .encode()
            .unwrap();
        socket.send_to(&bytes, bound.local_addr).await.unwrap();
        tokio::time::timeout(WAIT, async {
            let Some(ObservationEvent::Received(received)) = events.recv().await else {
                panic!("expected receipt of the response");
            };
            assert_eq!(
                events.recv().await,
                Some(ObservationEvent::Disposition {
                    info: received,
                    disposition: MessageDisposition::Unmatched,
                })
            );
        })
        .await
        .unwrap();
    }
    assert_eq!(endpoint.stats().discarded_datagrams, 2);
    receiver.shutdown().await.unwrap();
}

#[tokio::test]
async fn malformed_udp_input_is_counted_before_correlation() {
    let (observer, mut events) = TransportObserver::channel(8).unwrap();
    let endpoint = UdpEndpoint::builder()
        .bind("127.0.0.1:0")
        .observer(observer.clone())
        .spawn()
        .await
        .unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(b"malformed", endpoint.local_addr())
        .await
        .unwrap();
    let ObservationEvent::Received(info) = tokio::time::timeout(WAIT, events.recv())
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("receipt first")
    };
    assert_eq!(info.received_len(), 9);
    assert!(
        matches!(tokio::time::timeout(WAIT, events.recv()).await.unwrap().unwrap(), ObservationEvent::Disposition { info: same, disposition: MessageDisposition::Malformed } if same == info)
    );
    assert_eq!(observer.stats().received_message_bytes, 9);
    endpoint.shutdown().await.unwrap();
}

#[tokio::test]
async fn delivery_overload_is_a_disposition_without_extra_message_accounting() {
    let (observer, mut events) = TransportObserver::channel(32).unwrap();
    let mut receiver = NotificationReceiver::builder()
        .listener(ListenerSource::Udp(
            async_snmp::UdpListenerSource::bind("127.0.0.1:0").observer(observer.clone()),
        ))
        .role(async_snmp::NotificationRoleConfig::new().queue_capacity(1))
        .spawn()
        .await
        .unwrap();
    let client = Client::builder(
        receiver.bound_addresses()[0].local_addr,
        Auth::v2c("public"),
    )
    .connect()
    .await
    .unwrap();
    client.send_trap(&cold(), 1, vec![]).await.unwrap();
    loop {
        if matches!(
            tokio::time::timeout(WAIT, events.recv())
                .await
                .unwrap()
                .unwrap(),
            ObservationEvent::Disposition {
                disposition: MessageDisposition::NotificationDelivered,
                ..
            }
        ) {
            break;
        }
    }
    client.send_trap(&cold(), 2, vec![]).await.unwrap();
    let overloaded = loop {
        if let ObservationEvent::Disposition {
            info,
            disposition: MessageDisposition::Overloaded,
        } = tokio::time::timeout(WAIT, events.recv())
            .await
            .unwrap()
            .unwrap()
        {
            break info;
        }
    };
    assert_eq!(observer.stats().received_messages, 2);
    assert_eq!(observer.stats().sent_messages, 0);
    let delivered = receiver.recv().await.unwrap();
    assert_eq!(
        observer.stats().received_message_bytes,
        (delivered.receive_info.received_len() + overloaded.received_len()) as u64
    );
    assert_ne!(
        delivered.receive_info.reception_id(),
        overloaded.reception_id()
    );
    receiver.shutdown().await.unwrap();
}
