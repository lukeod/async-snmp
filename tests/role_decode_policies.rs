use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Mutex;

use async_snmp::{
    Auth, BoundedStringKind, ClientBuilder, DecodeAnomaly, DecodeConfig, FixedCardinalityResponse,
    MessageIo, MessageManager, Notification, NotificationReceiver, Oid, ProcessingLimits, Retry,
    Value,
};
use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

struct CommunityPolicyIo {
    replies: Mutex<VecDeque<(Bytes, SocketAddr)>>,
    ready: Notify,
    values: Vec<Vec<u8>>,
}

impl MessageIo for CommunityPolicyIo {
    async fn send(&self, peer: SocketAddr, data: Bytes) -> async_snmp::Result<()> {
        let request =
            async_snmp::message::CommunityMessage::decode(data, DecodeConfig::DEFAULT)?.value;
        let request_id = request.pdu().standard().unwrap().request_id();
        let mut replies = self.replies.lock().unwrap();
        for value in &self.values {
            let response = raw_community_response(
                request.version(),
                request.community().as_bytes(),
                request_id,
                value,
            );
            replies.push_back((response, peer));
        }
        self.ready.notify_one();
        Ok(())
    }

    async fn receive(&self) -> async_snmp::Result<(Bytes, SocketAddr)> {
        loop {
            if let Some(reply) = self.replies.lock().unwrap().pop_front() {
                return Ok(reply);
            }
            self.ready.notified().await;
        }
    }
}

async fn get_with_replies(
    oid: &Oid,
    auth: Auth,
    config: DecodeConfig,
    values: Vec<Vec<u8>>,
) -> async_snmp::Result<FixedCardinalityResponse> {
    let io = CommunityPolicyIo {
        replies: Mutex::default(),
        ready: Notify::new(),
        values,
    };
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 9000));
    let remote = SocketAddr::from((Ipv4Addr::LOCALHOST, 161));
    let (manager, driver) = MessageManager::datagrams(io, local, ProcessingLimits::UDP, 1)?;
    let client = ClientBuilder::new(auth)
        .decode_config(config)
        .retry(Retry::none())
        .request_timeout(std::time::Duration::from_secs(1))
        .with_peer(manager.peer(remote)?)?;
    let reader = tokio::spawn(driver.run());
    let response = client.get(oid).await;
    manager.close();
    reader.await.unwrap()?;
    response
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    assert!(content.len() < 128);
    let mut bytes = vec![tag, content.len() as u8];
    bytes.extend_from_slice(content);
    bytes
}

fn sequence(elements: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    let content: Vec<u8> = elements.into_iter().flatten().collect();
    tlv(0x30, &content)
}

fn integer(value: i32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 3
        && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0))
    {
        start += 1;
    }
    tlv(0x02, &bytes[start..])
}

fn raw_community_response(
    version: async_snmp::Version,
    community: &[u8],
    request_id: i32,
    value: &[u8],
) -> Bytes {
    let oid = tlv(0x06, &[0x2b, 6, 1, 2, 1, 1, 1, 0]);
    let varbind = sequence([oid, value.to_vec()]);
    let varbinds = sequence([varbind]);
    let pdu_content: Vec<u8> = [integer(request_id), integer(0), integer(0), varbinds]
        .into_iter()
        .flatten()
        .collect();
    let version = match version {
        async_snmp::Version::V1 => 0,
        async_snmp::Version::V2c => 1,
        async_snmp::Version::V3 => unreachable!(),
        _ => unreachable!(),
    };
    Bytes::from(sequence([
        integer(version),
        tlv(0x04, community),
        tlv(0xa2, &pdu_content),
    ]))
}

fn raw_v2c_trap(request_id: i32, extra_value: Vec<u8>) -> Bytes {
    let sys_uptime = sequence([tlv(0x06, &[0x2b, 6, 1, 2, 1, 1, 3, 0]), tlv(0x43, &[1])]);
    let trap_oid = sequence([
        tlv(0x06, &[0x2b, 6, 1, 6, 3, 1, 1, 4, 1, 0]),
        tlv(0x06, &[0x2b, 6, 1, 6, 3, 1, 1, 5, 3]),
    ]);
    let extra = sequence([tlv(0x06, &[0x2b, 6, 1, 2, 1, 1, 1, 0]), extra_value]);
    let varbinds = sequence([sys_uptime, trap_oid, extra]);
    let pdu_content: Vec<u8> = [integer(request_id), integer(0), integer(0), varbinds]
        .into_iter()
        .flatten()
        .collect();
    Bytes::from(sequence([
        integer(1),
        tlv(0x04, b"public"),
        tlv(0xa7, &pdu_content),
    ]))
}

#[tokio::test]
async fn community_clients_reject_numeric_overflow_under_all_policies() {
    let oid = Oid::from_slice(&[1, 3, 6, 1, 2, 1, 1, 1, 0]);
    let mut targeted = DecodeConfig::STRICT;
    targeted.redundant_integer_sign_octets = true;
    for auth in [Auth::v1("public"), Auth::v2c("public")] {
        for config in [DecodeConfig::DEFAULT, DecodeConfig::STRICT, targeted] {
            let response = get_with_replies(
                &oid,
                auth.clone(),
                config,
                vec![
                    tlv(0x02, &[1, 0, 0, 0, 9]),
                    tlv(0x41, &[1, 0, 0, 0, 0]),
                    tlv(0x02, &[0, 11]),
                    tlv(0x02, &[23]),
                ],
            )
            .await
            .unwrap();
            if config.redundant_integer_sign_octets {
                assert_eq!(response.varbinds[0].value, Value::Integer(11));
                assert_eq!(
                    response
                        .metadata
                        .decode_anomalies()
                        .cloned()
                        .collect::<Vec<_>>(),
                    [DecodeAnomaly::RedundantIntegerSignOctets {
                        original_length: 2,
                        canonical_length: 1,
                    }]
                );
            } else {
                assert_eq!(response.varbinds[0].value, Value::Integer(23));
                assert!(response.metadata.decode_anomalies().next().is_none());
            }
        }
    }
}

#[tokio::test]
async fn community_client_applies_only_targeted_bounded_string_clamping() {
    let oid = Oid::from_slice(&[1, 3, 6, 1, 2, 1, 1, 1, 0]);
    let mut targeted = DecodeConfig::STRICT;
    targeted.clamp_bounded_strings = true;

    let rejected = get_with_replies(
        &oid,
        Auth::v2c("public"),
        targeted,
        vec![tlv(0x02, &[0, 9])],
    )
    .await;
    assert!(rejected.is_err());

    let response = get_with_replies(
        &oid,
        Auth::v2c("public"),
        targeted,
        vec![vec![0x04, 3, b'a', b'b']],
    )
    .await
    .unwrap();
    assert_eq!(
        response.varbinds[0].value,
        Value::OctetString(Bytes::from_static(b"ab"))
    );
    assert_eq!(
        response
            .metadata
            .decode_anomalies()
            .cloned()
            .collect::<Vec<_>>(),
        [DecodeAnomaly::BoundedStringClamp {
            kind: BoundedStringKind::OctetString,
            declared_length: 3,
            canonical_length: 2,
        }]
    );
}

#[tokio::test]
async fn notification_receiver_applies_only_targeted_empty_oid_normalization() {
    let mut targeted = DecodeConfig::STRICT;
    targeted.empty_object_identifier = true;
    let mut receiver = NotificationReceiver::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .role(async_snmp::NotificationRoleConfig::new().decode_config(targeted))
        .spawn()
        .await
        .unwrap();
    let receiver_addr = receiver.bound_addresses()[0].local_addr;
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    sender
        .send_to(&raw_v2c_trap(1, tlv(0x02, &[1, 0, 0, 0, 9])), receiver_addr)
        .await
        .unwrap();
    sender
        .send_to(&raw_v2c_trap(2, tlv(0x06, &[])), receiver_addr)
        .await
        .unwrap();
    let notification = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.recv())
        .await
        .expect("timeout waiting for targeted empty-OID trap")
        .unwrap()
        .notification;
    assert_eq!(
        notification.decode_anomalies(),
        [DecodeAnomaly::EmptyObjectIdentifier {
            original_length: 0,
            canonical_arc_count: 0,
        }]
    );
    let Notification::TrapV2c {
        request_id,
        bindings,
        ..
    } = notification
    else {
        panic!("expected v2c trap")
    };
    assert_eq!(request_id, 2);
    assert_eq!(
        bindings.varbinds[0].value,
        Value::ObjectIdentifier(Oid::empty())
    );
}
