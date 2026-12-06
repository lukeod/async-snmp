//! Loopback coverage for UDP endpoint packet metadata.

use async_snmp::message::CommunityMessage;
use async_snmp::pdu::ResponsePdu;
use async_snmp::transport::UdpEndpoint;
use async_snmp::{Auth, Client, Retry, Value, VarBind, Version, oid};
use bytes::Bytes;
use std::net::IpAddr;
use std::time::Duration;
use tokio::net::UdpSocket;

async fn run_request(packet_info: Option<bool>) -> (Option<IpAddr>, u64) {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let wrong_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let builder = UdpEndpoint::builder().bind("127.0.0.1:0");
    let endpoint = match packet_info {
        Some(enabled) => builder.packet_info(enabled),
        None => builder,
    }
    .spawn()
    .await
    .unwrap();
    let client = Client::builder(peer_addr, Auth::v2c("fixture"))
        .strict_source(true)
        .request_timeout(Duration::from_secs(3))
        .retry(Retry::none())
        .build_with(&endpoint)
        .await
        .unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 3, 0);
    let respond = async {
        let mut buffer = [0; 1024];
        let (len, from) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buffer))
            .await
            .expect("fixture did not receive request")
            .unwrap();
        let request =
            CommunityMessage::decode(Bytes::copy_from_slice(&buffer[..len]), Default::default())
                .unwrap()
                .value;
        let id = request.pdu().standard().unwrap().request_id();
        let reply = |request_id, value| {
            let pdu = ResponsePdu::success(
                Version::V2c,
                request_id,
                vec![VarBind::new(oid.clone(), Value::Integer(value))],
            )
            .unwrap();
            CommunityMessage::v2c("fixture", pdu)
                .unwrap()
                .encode()
                .unwrap()
        };

        if packet_info == Some(false) {
            wrong_peer.send_to(&reply(id, 1), from).await.unwrap();
            peer.send_to(&reply(id ^ 1, 2), from).await.unwrap();
            // Wait for both rejected datagrams so valid delivery cannot
            // race ahead of the strict-source and correlation checks.
            tokio::time::timeout(Duration::from_secs(1), async {
                while endpoint.stats().discarded_datagrams < 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        peer.send_to(&reply(id, 3), from).await.unwrap();
    };
    let (result, ()) = tokio::join!(client.get(&oid), respond);
    let result = result.unwrap();
    assert_eq!(result.varbinds[0].value, Value::Integer(3));
    let [record] = result.metadata.received_messages.as_slice() else {
        panic!("expected exactly one accepted response")
    };
    let info = record.info;
    assert_eq!(info.peer_addr(), peer_addr);
    (
        info.datagram_destination(),
        endpoint.stats().discarded_datagrams,
    )
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn default_udp_endpoint_retains_destination_metadata() {
    assert_eq!(
        run_request(None).await,
        (Some(IpAddr::from([127, 0, 0, 1])), 0)
    );
}

#[tokio::test]
async fn opted_out_request_endpoint_keeps_strict_peer_and_correlation_checks() {
    assert_eq!(run_request(Some(false)).await, (None, 2));
}
