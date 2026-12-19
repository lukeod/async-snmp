use std::time::Duration;

use async_snmp::message::CommunityMessage;
#[cfg(feature = "agent")]
use async_snmp::{Auth, Client, Retry};
use async_snmp::{
    InformAckOutcome, ListenerSource, MessageDisposition, NotificationAcknowledgement,
    NotificationPdu, NotificationReceiver, NotificationRoleConfig, ObservationEvent,
    TcpListenerSource, TransportObserver, Value, VarBind, Version, oid,
};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const WAIT: Duration = Duration::from_secs(3);

fn wire(id: i32) -> Bytes {
    wire_with_varbinds(id, vec![])
}

fn wire_with_varbinds(id: i32, varbinds: Vec<VarBind>) -> Bytes {
    CommunityMessage::v2c(
        "public",
        NotificationPdu::inform(
            Version::V2c,
            id,
            0,
            &oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1),
            varbinds,
        )
        .unwrap()
        .into_raw(),
    )
    .unwrap()
    .encode()
    .unwrap()
}

async fn event(
    receiver: &mut async_snmp::RunningNotificationReceiver,
) -> async_snmp::ReceivedNotification {
    tokio::time::timeout(WAIT, receiver.recv())
        .await
        .unwrap()
        .unwrap()
}

async fn expect_ack(receiver: &mut async_snmp::RunningNotificationReceiver, id: i32) {
    let received = event(receiver).await;
    assert_eq!(received.wire_identity.request_id, Some(id));
    assert!(matches!(
        received.inform_ack,
        NotificationAcknowledgement::Completed(InformAckOutcome::Sent)
    ));
}

async fn tcp_reply(stream: &mut TcpStream) -> CommunityMessage {
    tokio::time::timeout(WAIT, async {
        let mut bytes = Vec::new();
        loop {
            assert!(stream.read_buf(&mut bytes).await.unwrap() > 0);
            if let Ok(message) = CommunityMessage::decode(
                Bytes::copy_from_slice(&bytes),
                async_snmp::DecodeConfig::DEFAULT,
            ) {
                break message.value;
            }
        }
    })
    .await
    .unwrap()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn inform_replies_use_their_respective_sockets_on_a_shared_port() {
    use std::net::SocketAddr;
    use tokio::net::UdpSocket;

    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first_addr = first.local_addr().unwrap();
    let second_addr = SocketAddr::from(([127, 0, 0, 2], first_addr.port()));
    let second = UdpSocket::bind(second_addr).await.unwrap();
    let mut receiver = NotificationReceiver::builder()
        .listener(ListenerSource::udp_socket(first, 1472, 1472))
        .listener(ListenerSource::udp_socket(second, 1472, 1472))
        .spawn()
        .await
        .unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (addr, id) in [(first_addr, 31), (second_addr, 32)] {
        peer.send_to(&wire(id), addr).await.unwrap();
        expect_ack(&mut receiver, id).await;
        let mut buf = [0; 1472];
        let (len, source) = tokio::time::timeout(WAIT, peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, addr);
        let response = CommunityMessage::decode(
            Bytes::copy_from_slice(&buf[..len]),
            async_snmp::DecodeConfig::DEFAULT,
        )
        .unwrap()
        .value;
        assert_eq!(response.pdu().standard().unwrap().request_id(), id);
    }
    receiver.shutdown().await.unwrap();
}

#[tokio::test]
async fn receiver_udp_endpoint_shutdown_preserves_tcp_informs() {
    let mut receiver = NotificationReceiver::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let udp = receiver
        .udp_endpoint(receiver.bound_addresses()[0].endpoint_id)
        .unwrap()
        .control();
    let mut peer = TcpStream::connect(receiver.bound_addresses()[1].local_addr)
        .await
        .unwrap();
    peer.write_all(&wire(1)).await.unwrap();
    expect_ack(&mut receiver, 1).await;

    udp.shutdown().await;
    assert_eq!(udp.status(), async_snmp::UdpStatus::Stopped);
    let reply = tcp_reply(&mut peer).await;
    assert_eq!(reply.pdu().standard().unwrap().request_id(), 1);

    peer.write_all(&wire(2)).await.unwrap();
    expect_ack(&mut receiver, 2).await;
    let reply = tcp_reply(&mut peer).await;
    assert_eq!(reply.pdu().standard().unwrap().request_id(), 2);
    assert_eq!(
        receiver.control().status(),
        async_snmp::NotificationStatus::Running
    );
    receiver.shutdown().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn closing_the_only_udp_endpoint_leaves_receiver_under_service_control() {
    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let udp = receiver
        .udp_endpoint(receiver.bound_addresses()[0].endpoint_id)
        .unwrap()
        .control();
    udp.shutdown().await;
    assert!(
        tokio::time::timeout(WAIT, receiver.control().wait_closed())
            .await
            .is_err()
    );
    receiver.shutdown().await.unwrap();
}

#[tokio::test]
async fn unencodable_inform_is_rejected_and_the_next_inform_is_acknowledged() {
    use async_snmp::ber::tag::application::{GAUGE32, UINTEGER32};

    let (observer, mut observations) = TransportObserver::channel(8).unwrap();
    let mut receiver = NotificationReceiver::builder()
        .listener(ListenerSource::Tcp(
            TcpListenerSource::bind("127.0.0.1:0").observer(observer),
        ))
        .spawn()
        .await
        .unwrap();
    let mut peer = TcpStream::connect(receiver.bound_addresses()[0].local_addr)
        .await
        .unwrap();

    // UInteger32 has the same contents as Gauge32 but is receive-only.
    let mut inform = wire_with_varbinds(
        1,
        vec![VarBind::new(
            oid!(1, 3, 6, 1, 4, 1, 9, 1),
            Value::Gauge32(7),
        )],
    )
    .to_vec();
    let value = inform.last_chunk_mut::<3>().unwrap();
    assert_eq!(*value, [GAUGE32, 1, 7]);
    value[0] = UINTEGER32;
    peer.write_all(&inform).await.unwrap();
    let disposition = tokio::time::timeout(WAIT, async {
        loop {
            if let ObservationEvent::Disposition { disposition, .. } =
                observations.recv().await.unwrap()
            {
                break disposition;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(disposition, MessageDisposition::Rejected);

    peer.write_all(&wire(2)).await.unwrap();
    expect_ack(&mut receiver, 2).await;
    let reply = tcp_reply(&mut peer).await;
    assert_eq!(reply.pdu().standard().unwrap().request_id(), 2);
    assert_eq!(receiver.control().overload_drops(), 0);
    receiver.shutdown().await.unwrap();
}

#[tokio::test]
async fn oversized_tcp_inform_gets_toobig_while_the_event_queue_is_full() {
    let oversized = wire_with_varbinds(
        2,
        vec![VarBind::new(
            oid!(1, 3, 6, 1, 4, 1, 9, 1),
            Value::OctetString(Bytes::from_static(&[0; 128])),
        )],
    );
    let mut receiver = NotificationReceiver::builder()
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .role(
            NotificationRoleConfig::new()
                .queue_capacity(1)
                .max_response_size(wire(1).len()),
        )
        .spawn()
        .await
        .unwrap();
    let mut peer = TcpStream::connect(receiver.bound_addresses()[0].local_addr)
        .await
        .unwrap();

    // Reading the first ACK leaves the only delivery slot reserved or full.
    peer.write_all(&wire(1)).await.unwrap();
    let first = tcp_reply(&mut peer).await;
    assert_eq!(first.pdu().standard().unwrap().request_id(), 1);

    peer.write_all(&oversized).await.unwrap();
    let reply = tcp_reply(&mut peer).await;
    let pdu = reply.pdu().standard().unwrap();
    assert_eq!(pdu.request_id(), 2);
    assert_eq!(
        pdu.error_fields(),
        Some((async_snmp::ErrorStatus::TooBig.as_i32(), 0))
    );
    assert!(pdu.varbinds().is_empty());
    assert_eq!(receiver.control().overload_drops(), 0);
    expect_ack(&mut receiver, 1).await;
    receiver.shutdown().await.unwrap();
    assert!(receiver.recv().await.is_none());
}

#[cfg(feature = "agent")]
#[tokio::test]
async fn attached_role_shutdown_preserves_commands_and_udp_manager_exchanges() {
    let mut service = async_snmp::Agent::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .community("public")
        .allow_all_access()
        .udp_manager()
        .notifications(NotificationRoleConfig::new().community("public"))
        .spawn()
        .await
        .unwrap();
    let mut notifications = service.take_notifications().unwrap();
    tokio::time::timeout(WAIT, notifications.control().shutdown())
        .await
        .unwrap();
    assert!(notifications.recv().await.is_none());
    let query = Client::builder(
        service.bound_addresses()[0].local_addr.to_string(),
        Auth::v2c("public"),
    )
    .request_timeout(WAIT)
    .retry(Retry::none())
    .connect()
    .await
    .unwrap();
    query
        .get(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0))
        .await
        .unwrap();
    let device = async_snmp::Agent::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .community("public")
        .allow_all_access()
        .spawn()
        .await
        .unwrap();
    let endpoint = service
        .udp_endpoint(service.bound_addresses()[0].endpoint_id)
        .unwrap();
    let poller = async_snmp::ClientBuilder::new(Auth::v2c("public"))
        .request_timeout(WAIT)
        .retry(Retry::none())
        .with_peer(
            endpoint
                .handle(device.bound_addresses()[0].local_addr)
                .unwrap(),
        )
        .unwrap();
    poller
        .get(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0))
        .await
        .unwrap();
    device.shutdown().await.unwrap();
    service.shutdown().await.unwrap();
}
