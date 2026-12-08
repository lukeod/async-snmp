#![cfg(all(
    feature = "agent",
    any(feature = "crypto-rustcrypto", feature = "crypto-fips"),
    any(target_os = "openbsd", target_os = "linux"),
))]

use async_snmp::{
    Agent, Auth, AuthoritativeEngine, Client, InformAckOutcome, InformAcknowledgementMode,
    ListenerSource, NotificationAcknowledgement, NotificationRoleConfig, PduType, Retry,
    UdpEndpoint, UsmUser, UsmUserEntry, oid,
};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

const WAIT: Duration = Duration::from_secs(3);

#[test]
fn managed_udp_replies_use_the_receiving_address_and_port() {
    #[cfg(target_os = "openbsd")]
    if std::env::var_os("ASYNC_SNMP_PLEDGED_TEST_CHILD").is_none() {
        // pledge applies to the process, including any other tests in this binary.
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "managed_udp_replies_use_the_receiving_address_and_port",
                "--nocapture",
            ])
            .env("ASYNC_SNMP_PLEDGED_TEST_CHILD", "1")
            .status()
            .unwrap();
        assert!(status.success(), "pledged UDP test exited with {status}");
        return;
    }

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            // Linux routes all of 127/8 to loopback. On OpenBSD, use the assigned
            // outbound IPv4 address if present. UDP connect only queries the route.
            #[cfg(target_os = "linux")]
            let local_v4 = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2));
            #[cfg(target_os = "openbsd")]
            let local_v4 = {
                let probe = UdpSocket::bind("0.0.0.0:0").await.unwrap();
                probe
                    .connect("192.0.2.1:161")
                    .await
                    .expect("a second local IPv4 address is required for the strict-source probe");
                let address = probe.local_addr().unwrap().ip();
                assert!(
                    !address.is_loopback() && !address.is_unspecified(),
                    "strict-source probe needs an assigned non-loopback IPv4 address"
                );
                address
            };
            #[cfg(target_os = "openbsd")]
            {
                // SAFETY: the promises string is NUL terminated. No exec promises are needed.
                assert_eq!(
                    unsafe { libc::pledge(c"stdio inet".as_ptr(), std::ptr::null()) },
                    0
                );
                check_named_ipv6_zone().await;
            }
            for local in [local_v4, IpAddr::V6(Ipv6Addr::LOCALHOST)] {
                for ack_mode in [
                    InformAcknowledgementMode::Automatic,
                    InformAcknowledgementMode::ApplicationControlled,
                ] {
                    check_replies(local, ack_mode).await;
                }
            }
        });
}

#[cfg(target_os = "openbsd")]
async fn check_named_ipv6_zone() {
    let endpoint = UdpEndpoint::spawn("[::]:0").await.unwrap();
    let client = Client::builder("[fe80::1%lo0]:161", Auth::v2c("public"))
        .build_with(&endpoint)
        .await
        .unwrap();
    // SAFETY: the interface name is a NUL-terminated string.
    let scope = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    assert_ne!(scope, 0);
    assert_eq!(
        client.peer_addr(),
        std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 161, 0, scope).into()
    );
    let error = Client::builder(
        "[fe80::1%async-snmp-no-such-interface]:161",
        Auth::v2c("public"),
    )
    .build_with(&endpoint)
    .await
    .err()
    .expect("unknown IPv6 zone");
    assert!(matches!(*error, async_snmp::Error::Config(_)));
    endpoint.shutdown().await.unwrap();
}

async fn check_replies(local: IpAddr, ack_mode: InformAcknowledgementMode) {
    let (wildcard, loopback) = if local.is_ipv4() {
        ("0.0.0.0:0", "127.0.0.1:0")
    } else {
        ("[::]:0", "[::1]:0")
    };
    let listener = match ack_mode {
        InformAcknowledgementMode::Automatic => ListenerSource::udp(wildcard),
        InformAcknowledgementMode::ApplicationControlled => {
            ListenerSource::udp_socket(UdpSocket::bind(wildcard).await.unwrap(), 1472, 1472)
        }
    };
    let engine =
        AuthoritativeEngine::install(b"reply-route-engine".to_vec(), |_| Ok::<_, Infallible>(()))
            .unwrap();
    let mut agent = Agent::builder()
        .listener(listener)
        .community("public")
        .allow_all_access()
        .authoritative_engine(engine)
        .usm_user(UsmUserEntry::new(UsmUser::new("reader")))
        .shared_port(async_snmp::SharedPort::ManagerAndNotifications(
            NotificationRoleConfig::new()
                .community("public")
                .admit_all_notifications()
                .acknowledgement_mode(ack_mode),
        ))
        .spawn()
        .await
        .unwrap();
    let mut receiver = agent.take_notifications().unwrap();
    let bound = agent.bound_addresses()[0].local_addr;
    let destination = SocketAddr::new(local, bound.port());
    let peer = UdpEndpoint::spawn(loopback).await.unwrap();
    let manager = Client::builder(destination, Auth::usm("reader"))
        .strict_source(true)
        .retry(Retry::none())
        .request_timeout(WAIT);
    // Keep a loopback source for the alternate-address check. Also exercise
    // automatic client creation after pledge on each address family.
    let manager = match ack_mode {
        InformAcknowledgementMode::Automatic => manager.build_with(&peer).await.unwrap(),
        InformAcknowledgementMode::ApplicationControlled => manager.connect().await.unwrap(),
    };
    let response = manager
        .get(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0))
        .await
        .unwrap();
    let [report, reply] = response.metadata.received_messages.as_slice() else {
        panic!("expected the discovery Report and GET response");
    };
    assert_eq!(report.pdu_type, PduType::Report);
    assert_eq!(reply.pdu_type, PduType::Response);
    assert_eq!(report.info.peer_addr(), destination);
    assert_eq!(reply.info.peer_addr(), destination);

    let sender = Client::builder(destination, Auth::v2c("public"))
        .strict_source(true)
        .retry(Retry::none())
        .request_timeout(WAIT)
        .build_with(&peer)
        .await
        .unwrap();
    let trap = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    let (reply, ()) = tokio::join!(sender.send_inform(&trap, 0, vec![]), async {
        let event = tokio::time::timeout(WAIT, receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(event.receive_info.datagram_destination(), Some(local));
        assert_eq!(event.receive_info.local_addr(), bound);
        assert_eq!(event.receive_info.peer_addr(), peer.local_addr());
        match (ack_mode, event.inform_ack) {
            (
                InformAcknowledgementMode::Automatic,
                NotificationAcknowledgement::Completed(InformAckOutcome::Sent),
            ) => {}
            (
                InformAcknowledgementMode::ApplicationControlled,
                NotificationAcknowledgement::Pending(ack),
            ) => {
                assert!(matches!(ack.acknowledge().await, InformAckOutcome::Sent));
            }
            (_, other) => panic!("unexpected acknowledgment {other:?}"),
        }
    });
    let reply = reply.unwrap();
    let [ack] = reply.received_messages.as_slice() else {
        panic!("expected one Inform acknowledgment")
    };
    assert_eq!(ack.info.peer_addr(), destination);
    assert_eq!(ack.pdu_type, PduType::Response);
    agent.shutdown().await.unwrap();
    peer.shutdown().await.unwrap();
}

#[tokio::test]
async fn advertised_udp_messages_arrive_intact_on_each_family() {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        for capacity in [1472, async_snmp::MAX_UDP_PAYLOAD] {
            check_capacity(bind, capacity).await;
        }
    }
}

async fn check_capacity(bind: &str, capacity: usize) {
    use async_snmp::message::CommunityMessage;
    use async_snmp::{NotificationPdu, UdpListenerSource, Value, VarBind, Version};
    let listener = if capacity == 1472 {
        ListenerSource::udp(bind)
    } else {
        ListenerSource::Udp(UdpListenerSource::bind(bind).receive_capacity(capacity))
    };
    let mut agent = Agent::builder()
        .listener(listener)
        .authoritative_engine(
            AuthoritativeEngine::install(b"capacity-engine".to_vec(), |_| Ok::<_, Infallible>(()))
                .unwrap(),
        )
        .usm_user(UsmUserEntry::new(UsmUser::new("reader")))
        .community("public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::ManagerAndNotifications(
            NotificationRoleConfig::new()
                .community("public")
                .admit_all_notifications(),
        ))
        .spawn()
        .await
        .unwrap();
    let mut events = agent.take_notifications().unwrap();
    let address = agent.bound_addresses()[0].local_addr;
    let cache = std::sync::Arc::new(async_snmp::v3::EngineCache::new());
    let manager = Client::builder(address, Auth::usm("reader"))
        .engine_cache(cache.clone())
        .connect()
        .await
        .unwrap();
    let size = manager
        .get(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 4, 0))
        .await
        .unwrap();
    assert_eq!(size.varbinds[0].value, Value::Integer(capacity as i32));
    assert_eq!(
        cache.get(&address).unwrap().msg_max_size().as_usize(),
        capacity
    );
    let encode = |length| {
        let data = VarBind::new(
            oid!(1, 3, 6, 1, 4, 1, 99999, 1),
            Value::OctetString(vec![0x5a; length].into()),
        );
        let trap = NotificationPdu::trap_v2(
            Version::V2c,
            7,
            0,
            &oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1),
            vec![data],
        )
        .unwrap();
        CommunityMessage::v2c("public", trap.into_raw())
            .unwrap()
            .encode()
            .unwrap()
    };
    // All variable-length headers already require two length octets at this size.
    let sample = capacity - 256;
    let wire = encode(capacity - (encode(sample).len() - sample));
    assert_eq!(wire.len(), capacity);
    let peer = UdpSocket::bind(bind).await.unwrap();
    socket2::SockRef::from(&peer)
        .set_send_buffer_size(capacity + 256)
        .unwrap();
    peer.send_to(&wire, address).await.unwrap();
    let event = tokio::time::timeout(WAIT, events.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.receive_info.received_len(), wire.len());
    assert_eq!(event.wire_identity.request_id, Some(7));
    agent.shutdown().await.unwrap();
}

fn trap_datagram() -> bytes::Bytes {
    use async_snmp::{NotificationPdu, Version, message::CommunityMessage};

    let trap = NotificationPdu::trap_v2(
        Version::V2c,
        9,
        0,
        &oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1),
        vec![],
    )
    .unwrap();
    CommunityMessage::v2c("public", trap.into_raw())
        .unwrap()
        .encode()
        .unwrap()
}

#[tokio::test]
async fn adopted_collector_delivers_a_trap_queued_without_packet_info() {
    use async_snmp::NotificationReceiver;

    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    #[cfg(target_os = "linux")]
    let options = socket2::SockRef::from(&socket).try_clone().unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], socket.local_addr().unwrap().port()));
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wire = trap_datagram();
    sender.send_to(&wire, address).await.unwrap();
    // OpenBSD queues the datagram with the options enabled at arrival.
    tokio::time::timeout(WAIT, socket.peek_from(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap();

    let prepared = NotificationReceiver::builder()
        .listener(ListenerSource::udp_socket(socket, 1472, 1472))
        .role(NotificationRoleConfig::new().community("public"))
        .prepare()
        .await
        .unwrap();
    // Linux constructs IP_PKTINFO at recvmsg time, even for queued packets.
    #[cfg(target_os = "linux")]
    nix::sys::socket::setsockopt(&options, nix::sys::socket::sockopt::Ipv4PacketInfo, &false)
        .unwrap();
    let mut receiver = prepared.spawn();
    let event = tokio::time::timeout(WAIT, receiver.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.receive_info.datagram_destination(), None);
    assert_eq!(event.receive_info.ingress_interface(), None);
    assert_eq!(event.receive_info.received_len(), wire.len());
    assert_eq!(event.receive_info.peer_addr(), sender.local_addr().unwrap());
    assert_eq!(event.wire_identity.request_id, Some(9));
    assert!(matches!(
        event.inform_ack,
        NotificationAcknowledgement::NotRequired
    ));
    receiver.shutdown().await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn adopted_collector_retains_the_reply_route_with_truncated_control_data() {
    use async_snmp::NotificationReceiver;
    use nix::sys::socket::{TimestampingFlag, setsockopt, sockopt};

    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    // Linux can emit both a single timestamp and a three-timestamp record
    // before IP_PKTINFO. IP_TTL and IP_TOS follow the routing record.
    setsockopt(&socket, sockopt::ReceiveTimestampns, &true).unwrap();
    setsockopt(
        &socket,
        sockopt::Timestamping,
        &(TimestampingFlag::SOF_TIMESTAMPING_RX_SOFTWARE
            | TimestampingFlag::SOF_TIMESTAMPING_SOFTWARE),
    )
    .unwrap();
    setsockopt(&socket, sockopt::Ipv4RecvTtl, &true).unwrap();
    socket2::SockRef::from(&socket)
        .set_recv_tos_v4(true)
        .unwrap();
    let address = SocketAddr::from(([127, 0, 0, 2], socket.local_addr().unwrap().port()));
    let mut receiver = NotificationReceiver::builder()
        .listener(ListenerSource::udp_socket(socket, 1472, 1472))
        .role(NotificationRoleConfig::new().community("public"))
        .spawn()
        .await
        .unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wire = trap_datagram();
    sender.send_to(&wire, address).await.unwrap();
    let event = tokio::time::timeout(WAIT, receiver.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.receive_info.received_len(), wire.len());
    assert_eq!(event.receive_info.peer_addr(), sender.local_addr().unwrap());
    assert_eq!(
        event.receive_info.datagram_destination(),
        Some(address.ip())
    );
    assert!(event.receive_info.ingress_interface().is_some());
    let peer = UdpEndpoint::spawn("127.0.0.1:0").await.unwrap();
    let client = Client::builder(address, Auth::v2c("public"))
        .strict_source(true)
        .retry(Retry::none())
        .request_timeout(WAIT)
        .build_with(&peer)
        .await
        .unwrap();
    client
        .send_inform(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), 0, vec![])
        .await
        .unwrap();
    peer.shutdown().await.unwrap();
    receiver.shutdown().await.unwrap();
}

#[tokio::test]
async fn multicast_bound_endpoint_refuses_to_originate_a_trap_from_the_group() {
    use std::net::Ipv4Addr;

    let group = Ipv4Addr::new(239, 1, 2, 3);
    let socket = UdpSocket::bind((group, 0)).await.unwrap();
    let endpoint = async_snmp::UdpEndpointBuilder::from_socket(socket, 1472, 1472)
        .spawn()
        .await
        .unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = peer.local_addr().unwrap();
    let client = Client::builder(target, Auth::v2c("public"))
        .build_with(&endpoint)
        .await
        .unwrap();
    let error = client
        .send_trap(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), 0, vec![])
        .await
        .unwrap_err();
    assert!(
        matches!(&*error, async_snmp::Error::Network { target: actual, source }
        if *actual == target && source.kind() == std::io::ErrorKind::AddrNotAvailable),
        "{error}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), peer.recv(&mut [0; 128]))
            .await
            .is_err()
    );
    endpoint.shutdown().await.unwrap();
}
