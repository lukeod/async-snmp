//! Integration tests for notification sending (trap/inform).

#![cfg(feature = "agent")]

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
mod common;

use async_snmp::agent::{Agent, SinkSkipReason, SinkStatus};
use async_snmp::message::CommunityMessage;
use async_snmp::notification::{
    Notification, NotificationAdmissionDecision, NotificationReceiver,
    NotificationVarbindValidation, ReceivedNotification,
};
#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
use async_snmp::v3::{AuthProtocol, PrivProtocol};
use async_snmp::varbind::VarBind;
use async_snmp::{
    Auth, AuthoritativeEngine, Client, NotificationPdu, NotificationRequest, NotificationSinkId,
    PduType, Retry, SecurityLevel, TrapV1Notification, Value, Version, oid,
};
use bytes::Bytes;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
use common::v3::{ScriptStep, ScriptedV3Peer, TestV3Engine, V3ReplyBuilder};

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
fn test_authoritative_engine(engine_id: Vec<u8>) -> AuthoritativeEngine {
    AuthoritativeEngine::install(engine_id, |_| Ok::<(), std::convert::Infallible>(())).unwrap()
}

fn no_op_authoritative_engine(engine_id: &[u8]) -> AuthoritativeEngine {
    AuthoritativeEngine::install(engine_id.to_vec(), |_| {
        Ok::<(), std::convert::Infallible>(())
    })
    .unwrap()
}

// ============================================================================
// PDU constructor unit tests
// ============================================================================

#[test]
fn pdu_trap_v2_has_correct_varbind_prefix() {
    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1); // coldStart
    let extra = vec![VarBind::new(
        oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
        Value::from("test"),
    )];

    let pdu = NotificationPdu::trap_v2(Version::V2c, 1, 12345, &trap_oid, extra).unwrap();
    let pdu = pdu.as_raw();

    assert_eq!(pdu.pdu_type(), async_snmp::PduType::TrapV2);
    assert_eq!(pdu.request_id(), 1);
    assert_eq!(pdu.error_fields(), Some((0, 0)));
    assert_eq!(pdu.varbinds().len(), 3);

    // First varbind: sysUpTime.0
    assert_eq!(pdu.varbinds()[0].oid, oid!(1, 3, 6, 1, 2, 1, 1, 3, 0));
    assert_eq!(pdu.varbinds()[0].value, Value::TimeTicks(12345));

    // Second varbind: snmpTrapOID.0
    assert_eq!(pdu.varbinds()[1].oid, oid!(1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0));
    assert_eq!(
        pdu.varbinds()[1].value,
        Value::ObjectIdentifier(trap_oid.clone())
    );

    // Third varbind: caller-provided
    assert_eq!(pdu.varbinds()[2].oid, oid!(1, 3, 6, 1, 2, 1, 1, 1, 0));
}

#[test]
fn pdu_inform_request_has_correct_varbind_prefix() {
    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 3); // linkDown
    let pdu = NotificationPdu::inform(Version::V2c, 42, 99999, &trap_oid, vec![]).unwrap();
    let pdu = pdu.as_raw();

    assert_eq!(pdu.pdu_type(), async_snmp::PduType::InformRequest);
    assert_eq!(pdu.request_id(), 42);
    assert_eq!(pdu.varbinds().len(), 2);

    // sysUpTime.0
    assert_eq!(pdu.varbinds()[0].value, Value::TimeTicks(99999));
    // snmpTrapOID.0
    assert_eq!(
        pdu.varbinds()[1].value,
        Value::ObjectIdentifier(trap_oid.clone())
    );
}

#[test]
fn pdu_trap_v2_empty_varbinds() {
    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2); // warmStart
    let pdu = NotificationPdu::trap_v2(Version::V2c, 1, 0, &trap_oid, vec![]).unwrap();
    assert_eq!(pdu.as_raw().varbinds().len(), 2);
}

fn encode_raw_v2c_notification(
    pdu_type: PduType,
    request_id: i32,
    varbinds: Vec<VarBind>,
) -> Bytes {
    use async_snmp::ber::EncodeBuf;

    let mut buf = EncodeBuf::new();
    buf.push_sequence(|buf| {
        buf.push_constructed(pdu_type.tag(), |buf| {
            buf.push_sequence(|buf| {
                for varbind in varbinds.iter().rev() {
                    varbind.encode(buf)?;
                }
                Ok(())
            })?;
            buf.push_integer(0);
            buf.push_integer(0);
            buf.push_integer(request_id);
            Ok(())
        })?;
        buf.push_octet_string(b"public")?;
        buf.push_integer(Version::V2c.as_i32());
        Ok(())
    })
    .unwrap();
    buf.finish()
}

fn reversed_prefix(uptime: u32) -> Vec<VarBind> {
    use async_snmp::notification::oids;
    vec![
        VarBind::new(
            oids::snmp_trap_oid(),
            Value::ObjectIdentifier(oids::link_down()),
        ),
        VarBind::new(oids::sys_uptime(), Value::TimeTicks(uptime)),
    ]
}

fn valid_sentinel_trap(request_id: i32) -> Bytes {
    CommunityMessage::v2c(
        "public",
        NotificationPdu::trap_v2(
            Version::V2c,
            request_id,
            777,
            &oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1),
            vec![],
        )
        .unwrap(),
    )
    .unwrap()
    .encode()
    .unwrap()
}

async fn assert_sentinel_received(handle: tokio::task::JoinHandle<ReceivedNotification>) {
    let notification = handle.await.unwrap().notification;
    assert_eq!(notification.uptime(), Some(777));
    assert!(matches!(
        notification,
        Notification::TrapV2c {
            request_id: 999,
            ..
        }
    ));
}

#[tokio::test]
async fn named_identity_receiver_delivers_identity_only_trap() {
    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let trap_oid = async_snmp::notification::oids::link_down();
    let wire = encode_raw_v2c_notification(
        PduType::TrapV2,
        41,
        vec![VarBind::new(
            async_snmp::notification::oids::snmp_trap_oid(),
            Value::ObjectIdentifier(trap_oid.clone()),
        )],
    );
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender
        .send_to(&wire, receiver.bound_addresses()[0].local_addr)
        .await
        .unwrap();
    let event = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.notification.trap_oid().unwrap(), trap_oid);
    assert_eq!(event.notification.uptime(), None);
    assert!(event.notification.varbinds().is_empty());
}

#[tokio::test]
async fn notification_varbind_validation_controls_trap_delivery() {
    let mut default_receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let malformed = encode_raw_v2c_notification(PduType::TrapV2, 41, reversed_prefix(1234));
    sender
        .send_to(&malformed, default_receiver.bound_addresses()[0].local_addr)
        .await
        .unwrap();

    let notification = tokio::time::timeout(Duration::from_secs(5), default_receiver.recv())
        .await
        .expect("timeout waiting for recovered trap")
        .unwrap()
        .notification;
    assert_eq!(notification.uptime(), Some(1234));
    assert!(matches!(
        notification,
        Notification::TrapV2c { request_id: 41, .. }
    ));

    let policy_calls = Arc::new(AtomicU32::new(0));
    let policy_calls_for_receiver = Arc::clone(&policy_calls);
    let mut strict = NotificationReceiver::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .role(
            async_snmp::NotificationRoleConfig::new()
                .varbind_validation(NotificationVarbindValidation::Strict)
                .admission_policy(move |_: &async_snmp::NotificationAdmissionInfo<'_>| {
                    policy_calls_for_receiver.fetch_add(1, Ordering::Relaxed);
                    NotificationAdmissionDecision::Admit
                }),
        )
        .spawn()
        .await
        .unwrap();
    let strict_addr = strict.bound_addresses()[0].local_addr;
    let mut recv_handle = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), strict.recv())
            .await
            .expect("timeout waiting for sentinel trap")
            .unwrap()
    });
    sender.send_to(&malformed, strict_addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut recv_handle)
            .await
            .is_err(),
        "strict receiver returned a Trap with a reversed prefix"
    );
    assert_eq!(policy_calls.load(Ordering::Relaxed), 0);
    sender
        .send_to(&valid_sentinel_trap(999), strict_addr)
        .await
        .unwrap();
    assert_sentinel_received(recv_handle).await;
    assert_eq!(policy_calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn notification_varbind_validation_controls_inform_acknowledgement() {
    let mut default_receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let default_addr = default_receiver.bound_addresses()[0].local_addr;
    let recv_handle = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), default_receiver.recv())
            .await
            .expect("timeout waiting for recovered inform")
            .unwrap()
    });
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let malformed = encode_raw_v2c_notification(PduType::InformRequest, 42, reversed_prefix(2345));
    sender.send_to(&malformed, default_addr).await.unwrap();

    let mut response = [0u8; 2048];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), sender.recv_from(&mut response))
        .await
        .expect("timeout waiting for recovered Inform acknowledgement")
        .unwrap();
    let response_msg = CommunityMessage::decode(
        Bytes::copy_from_slice(&response[..len]),
        async_snmp::DecodeConfig::default(),
    )
    .unwrap()
    .value;
    let response_pdu = response_msg.into_pdu().unwrap();
    assert_eq!(response_pdu.pdu_type(), PduType::Response);
    assert_eq!(response_pdu.request_id(), 42);
    let notification = recv_handle.await.unwrap().notification;
    assert_eq!(notification.uptime(), Some(2345));
    assert!(matches!(
        notification,
        Notification::InformV2c { request_id: 42, .. }
    ));

    let mut strict = NotificationReceiver::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .role(
            async_snmp::NotificationRoleConfig::new()
                .varbind_validation(NotificationVarbindValidation::Strict),
        )
        .spawn()
        .await
        .unwrap();
    let strict_addr = strict.bound_addresses()[0].local_addr;
    let recv_handle = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), strict.recv())
            .await
            .expect("timeout waiting for sentinel trap")
            .unwrap()
    });
    sender.send_to(&malformed, strict_addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), sender.recv_from(&mut response))
            .await
            .is_err(),
        "strict receiver acknowledged an Inform with a reversed prefix"
    );
    sender
        .send_to(&valid_sentinel_trap(999), strict_addr)
        .await
        .unwrap();
    assert_sentinel_received(recv_handle).await;
}

#[tokio::test]
async fn notification_varbind_validation_rejects_unusable_prefixes_without_acknowledgement() {
    for policy in [
        NotificationVarbindValidation::NamedIdentity,
        NotificationVarbindValidation::Strict,
    ] {
        let mut receiver = NotificationReceiver::builder()
            .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
            .role(async_snmp::NotificationRoleConfig::new().varbind_validation(policy))
            .spawn()
            .await
            .unwrap();
        let receiver_addr = receiver.bound_addresses()[0].local_addr;
        let recv_handle = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(5), receiver.recv())
                .await
                .expect("timeout waiting for sentinel trap")
                .unwrap()
        });
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let unusable_prefixes = [
            vec![],
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 2, 1, 1, 3, 0),
                Value::TimeTicks(1234),
            )],
            vec![
                VarBind::new(oid!(1, 2, 3, 4), Value::TimeTicks(1234)),
                VarBind::new(oid!(1, 2, 3, 5), Value::ObjectIdentifier(oid!(1, 2, 3))),
            ],
            vec![
                VarBind::new(oid!(1, 3, 6, 1, 2, 1, 1, 3, 0), Value::TimeTicks(1234)),
                VarBind::new(oid!(1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0), Value::Integer(3)),
            ],
        ];
        let mut response = [0u8; 2048];
        for (offset, varbinds) in unusable_prefixes.into_iter().enumerate() {
            let malformed = encode_raw_v2c_notification(
                PduType::InformRequest,
                43 + i32::try_from(offset).unwrap(),
                varbinds,
            );
            sender.send_to(&malformed, receiver_addr).await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(300), sender.recv_from(&mut response))
                    .await
                    .is_err(),
                "{policy:?} receiver acknowledged unusable-prefix Inform"
            );
        }
        sender
            .send_to(&valid_sentinel_trap(999), receiver_addr)
            .await
            .unwrap();
        assert_sentinel_received(recv_handle).await;
    }
}

// ============================================================================
// V2c trap send/receive integration test
// ============================================================================

#[tokio::test]
async fn v2c_trap_send_receive() {
    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let client = Client::builder(recv_addr.to_string(), Auth::v2c("public"))
        .connect()
        .await
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1); // coldStart
    let extra = vec![VarBind::new(
        oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
        Value::from("test agent"),
    )];

    client.send_trap(&trap_oid, 12345, extra).await.unwrap();

    let notification = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("timeout waiting for trap")
        .unwrap()
        .notification;

    match notification {
        Notification::TrapV2c {
            community,
            bindings,
            ..
        } => {
            assert!(community.matches(b"public"));
            assert_eq!(bindings.uptime, Some(12345));
            assert_eq!(bindings.trap_oid, trap_oid);
            assert_eq!(bindings.varbinds.len(), 1);
            assert_eq!(bindings.varbinds[0].value.as_str(), Some("test agent"));
        }
        other => panic!("expected TrapV2c, got {other:?}"),
    }
}

// ============================================================================
// V2c inform send/receive integration test
// ============================================================================

#[tokio::test]
async fn v2c_inform_send_receive() {
    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    // Spawn receiver in background (it auto-responds to informs)
    let recv_handle = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("timeout waiting for inform")
            .unwrap()
    });

    let client = Client::builder(recv_addr.to_string(), Auth::v2c("public"))
        .connect()
        .await
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 3); // linkDown

    // send_inform waits for acknowledgement
    client.send_inform(&trap_oid, 5000, vec![]).await.unwrap();

    let notification = recv_handle.await.unwrap().notification;

    match notification {
        Notification::InformV2c {
            community,
            bindings,
            ..
        } => {
            assert!(community.matches(b"public"));
            assert_eq!(bindings.uptime, Some(5000));
            assert_eq!(bindings.trap_oid, trap_oid);
            assert_eq!(bindings.varbinds.len(), 0);
        }
        other => panic!("expected InformV2c, got {other:?}"),
    }
}

// ============================================================================
// V3 trap send/receive integration test
// ============================================================================

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn v3_trap_send_receive() {
    // For V3 traps, the sender is the authoritative engine (RFC 3412 Section 6.4).
    // The receiver must be configured with the sender's engine ID so it can
    // verify the authentication.
    let shared_engine_id = b"test-trap-sender-engine".to_vec();
    let shared_engine = test_authoritative_engine(shared_engine_id);

    let mut receiver = NotificationReceiver::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .authoritative_engine(test_authoritative_engine(
            b"test-trap-receiver-engine".to_vec(),
        ))
        .usm_user(async_snmp::UsmUserEntry::localized(
            "trapuser",
            async_snmp::UsmConfig::new("trapuser")
                .auth(AuthProtocol::Sha256, b"authpass12345678")
                .unwrap()
                .provision_localized_keys(shared_engine.engine_id().to_vec())
                .unwrap(),
        ))
        .role(async_snmp::NotificationRoleConfig::new().admit_all_notifications())
        .spawn()
        .await
        .unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let client = Client::builder(
        recv_addr.to_string(),
        async_snmp::UsmConfig::new("trapuser")
            .auth(AuthProtocol::Sha256, "authpass12345678")
            .unwrap(),
    )
    .notification_context_name("trap-context")
    .command_context(async_snmp::CommandContext::Explicit(
        async_snmp::ScopedContext::new("downstream", "polling").unwrap(),
    ))
    .local_engine(async_snmp::LocalEngine::new(shared_engine).unwrap())
    .connect()
    .await
    .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2); // warmStart

    client.send_trap(&trap_oid, 99, vec![]).await.unwrap();

    let notification = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("timeout waiting for v3 trap")
        .unwrap()
        .notification;

    match notification {
        Notification::TrapV3 {
            username,
            bindings,
            context_engine_id,
            context_name,
            ..
        } => {
            assert_eq!(context_engine_id.as_ref(), b"test-trap-sender-engine");
            assert_eq!(context_name.as_ref(), b"trap-context");
            assert_eq!(username.as_ref(), b"trapuser");
            assert_eq!(bindings.uptime, Some(99));
            assert_eq!(bindings.trap_oid, trap_oid);
        }
        other => panic!("expected TrapV3, got {other:?}"),
    }
}

// ============================================================================
// V3 inform send/receive integration test
// ============================================================================

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn v3_inform_send_receive() {
    let engine = test_authoritative_engine(b"inform-receiver-engine".to_vec());
    let mut receiver = NotificationReceiver::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .authoritative_engine(engine.clone())
        .usm_user(async_snmp::UsmUserEntry::localized(
            "informuser",
            async_snmp::UsmConfig::new("informuser")
                .auth_priv(
                    AuthProtocol::Sha256,
                    b"authpass12345678",
                    PrivProtocol::Aes128,
                    b"privpass12345678",
                )
                .unwrap()
                .provision_localized_keys(engine.engine_id().to_vec())
                .unwrap(),
        ))
        .role(async_snmp::NotificationRoleConfig::new().admit_all_notifications())
        .spawn()
        .await
        .unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let config = async_snmp::UsmConfig::new("informuser")
        .auth_priv(
            AuthProtocol::Sha256,
            "authpass12345678",
            PrivProtocol::Aes128,
            "privpass12345678",
        )
        .unwrap();
    let explicit_client = Client::builder(recv_addr, config.clone())
        .notification_context_name("fallback-context")
        .command_context(async_snmp::CommandContext::Explicit(
            async_snmp::ScopedContext::new("downstream", "polling").unwrap(),
        ))
        .connect()
        .await
        .unwrap();
    let sender =
        async_snmp::LocalEngine::new(test_authoritative_engine(b"local-inform-sender".to_vec()))
            .unwrap();
    let local_client = Client::builder(recv_addr, config)
        .notification_context_name("fallback-context")
        .command_context(async_snmp::CommandContext::Explicit(
            async_snmp::ScopedContext::new("downstream", "polling").unwrap(),
        ))
        .local_engine(sender.clone())
        .connect()
        .await
        .unwrap();
    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 4);
    let explicit_scope =
        async_snmp::ScopedContext::new("explicit-inform-originator", "sensor-data").unwrap();

    for (client, scope, expected_id, expected_name) in [
        (
            &explicit_client,
            Some(&explicit_scope),
            explicit_scope.engine_id().as_ref(),
            explicit_scope.context_name().as_ref(),
        ),
        (
            &local_client,
            None,
            sender.engine_id(),
            b"fallback-context".as_slice(),
        ),
    ] {
        let result = if let Some(scope) = scope {
            client
                .send_inform_with_scope(scope, &trap_oid, 7777, vec![])
                .await
        } else {
            client.send_inform(&trap_oid, 7777, vec![]).await
        };
        result.unwrap();
        let event = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            event
                .wire_identity
                .v3
                .unwrap()
                .authoritative_engine_id
                .as_ref(),
            engine.engine_id(),
        );
        let Notification::InformV3 {
            username,
            context_engine_id,
            context_name,
            bindings,
            ..
        } = event.notification
        else {
            panic!("expected InformV3, got {:?}", event.notification);
        };
        assert_eq!(username.as_ref(), b"informuser");
        assert_eq!(context_engine_id.as_ref(), expected_id);
        assert_eq!(context_name.as_ref(), expected_name);
        assert_eq!(bindings.uptime, Some(7777));
        assert_eq!(bindings.trap_oid, trap_oid);
    }
}

// ============================================================================
// Error cases
// ============================================================================

// ============================================================================
// V1 trap send/receive integration test
// ============================================================================

#[tokio::test]
async fn v1_trap_send_receive() {
    use async_snmp::pdu::GenericTrap;
    use std::net::{IpAddr, Ipv4Addr};

    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let client = Client::builder(recv_addr.to_string(), Auth::v1("public"))
        .connect()
        .await
        .unwrap();

    // send_trap auto-converts the v2 trap_oid to v1 fields
    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 3); // linkDown
    let trap_address = VarBind::new(
        async_snmp::notification::oids::snmp_trap_address(),
        Value::IpAddress([192, 0, 2, 1]),
    );
    client
        .send_trap(&trap_oid, 5000, vec![trap_address.clone()])
        .await
        .unwrap();

    let received = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("timeout waiting for v1 trap")
        .unwrap();
    assert_eq!(
        received.receive_info.peer_addr().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );

    match received.notification {
        Notification::TrapV1 {
            community, trap, ..
        } => {
            assert!(community.matches(b"public"));
            assert_eq!(trap.agent_addr(), Ipv4Addr::LOCALHOST.octets());
            assert_eq!(trap.generic_trap(), GenericTrap::LinkDown);
            assert_eq!(trap.time_stamp(), 5000);
            assert_eq!(trap.varbinds(), [trap_address]);
        }
        other => panic!("expected TrapV1, got {other:?}"),
    }
}

#[tokio::test]
async fn v1_trap_send_v1_trap_explicit() {
    use async_snmp::pdu::GenericTrap;

    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let client = Client::builder(recv_addr.to_string(), Auth::v1("public"))
        .connect()
        .await
        .unwrap();

    let trap_address = VarBind::new(
        async_snmp::notification::oids::snmp_trap_address(),
        Value::IpAddress([192, 0, 2, 1]),
    );
    let trap = TrapV1Notification::new(
        oid!(1, 3, 6, 1, 4, 1, 9999),
        [10, 0, 0, 1],
        GenericTrap::EnterpriseSpecific,
        42,
        99999,
        vec![trap_address.clone()],
    )
    .unwrap();
    client.send_v1_trap(trap).await.unwrap();

    let notification = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("timeout waiting for v1 trap")
        .unwrap()
        .notification;

    match notification {
        Notification::TrapV1 {
            community, trap, ..
        } => {
            assert!(community.matches(b"public"));
            assert_eq!(trap.enterprise(), &oid!(1, 3, 6, 1, 4, 1, 9999));
            assert_eq!(trap.agent_addr(), [10, 0, 0, 1]);
            assert_eq!(trap.generic_trap(), GenericTrap::EnterpriseSpecific);
            assert_eq!(trap.specific_trap(), 42);
            assert_eq!(trap.time_stamp(), 99999);
            assert_eq!(trap.varbinds(), [trap_address]);
        }
        other => panic!("expected TrapV1, got {other:?}"),
    }
}

#[tokio::test]
async fn v1_trap_counter64_rejected() {
    // V1 cannot carry Counter64 - send_trap should fail
    let receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let client = Client::builder(recv_addr.to_string(), Auth::v1("public"))
        .connect()
        .await
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    let result = client
        .send_trap(
            &trap_oid,
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
                Value::Counter64(12345),
            )],
        )
        .await;
    assert!(matches!(
        *result.expect_err("Counter64 cannot be converted to SNMPv1"),
        async_snmp::Error::InvalidMessage(_)
    ));
}

#[tokio::test]
async fn v1_inform_returns_error() {
    let receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let client = Client::builder(recv_addr.to_string(), Auth::v1("public"))
        .connect()
        .await
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    let result = client.send_inform(&trap_oid, 0, vec![]).await;
    assert!(result.is_err());
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn v3_trap_without_local_engine_returns_error() {
    let engine = test_authoritative_engine(b"trap-receiver-engine".to_vec());
    let receiver = NotificationReceiver::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .authoritative_engine(engine.clone())
        .usm_user(async_snmp::UsmUserEntry::localized(
            "user",
            async_snmp::UsmConfig::new("user")
                .auth(AuthProtocol::Sha256, b"authpass12345678")
                .unwrap()
                .provision_localized_keys(engine.engine_id().to_vec())
                .unwrap(),
        ))
        .role(async_snmp::NotificationRoleConfig::new().admit_all_notifications())
        .spawn()
        .await
        .unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let client = Client::builder(
        recv_addr.to_string(),
        async_snmp::UsmConfig::new("user")
            .auth(AuthProtocol::Sha256, "authpass12345678")
            .unwrap(),
    )
    .connect()
    .await
    .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    let result = client.send_trap(&trap_oid, 0, vec![]).await;
    assert!(result.is_err());
}

// ============================================================================
// Agent trap/inform sending tests
// ============================================================================

fn command_peer(agent: &Agent, target: std::net::SocketAddr) -> async_snmp::UdpHandle {
    agent
        .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
        .unwrap()
        .handle(target)
        .unwrap()
}

#[tokio::test]
async fn agent_v2c_trap_to_sink() {
    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("v2c").unwrap(),
            command_peer(&agent, recv_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1); // coldStart
    let outcome = sender
        .send_trap(NotificationRequest::new(trap_oid.clone(), 500, vec![]))
        .await;
    assert!(outcome.all_succeeded());
    assert!(matches!(&outcome.sinks()[0].status, SinkStatus::Succeeded));

    let notification = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("timeout waiting for agent trap")
        .unwrap()
        .notification;

    match notification {
        Notification::TrapV2c {
            community,
            bindings,
            ..
        } => {
            assert!(community.matches(b"public"));
            assert_eq!(bindings.uptime, Some(500));
            assert_eq!(bindings.trap_oid, trap_oid);
        }
        other => panic!("expected TrapV2c, got {other:?}"),
    }
}

#[tokio::test]
async fn agent_trap_send_timeout_is_bounded_and_reported() {
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.local_addr().unwrap();
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("timed").unwrap(),
            command_peer(&agent, recv_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .trap_send_timeout(Duration::ZERO)
        .build()
        .unwrap();

    let outcome = sender
        .send_trap(NotificationRequest::new(
            oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1),
            0,
            vec![],
        ))
        .await;
    assert_eq!(outcome.len(), 1);
    assert!(matches!(
        &outcome.sinks()[0].status,
        SinkStatus::Failed(error)
            if matches!(
                &**error,
                async_snmp::Error::Timeout(timeout) if timeout.target() == recv_addr && timeout.elapsed().is_zero() && timeout.retries() == 0
            )
    ));

    let mut buffer = [0_u8; 1];
    assert_eq!(
        receiver.try_recv_from(&mut buffer).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn agent_rejects_unrepresentable_trap_send_timeout() {
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .spawn()
        .await
        .unwrap();
    let error = agent
        .notification_sender()
        .trap_send_timeout(Duration::MAX)
        .build()
        .err()
        .unwrap();
    assert!(matches!(*error, async_snmp::Error::Config(_)));
}

#[tokio::test]
async fn agent_trap_stream_is_lazy_and_preserves_sink_identity() {
    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("lazy").unwrap(),
            command_peer(&agent, recv_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    let mut stream =
        sender.send_trap_stream(NotificationRequest::new(trap_oid.clone(), 321, vec![]));

    assert!(
        tokio::time::timeout(Duration::from_millis(50), receiver.recv())
            .await
            .is_err(),
        "creating the stream sent a trap before it was polled"
    );

    let sink = stream.next().await.expect("configured sink outcome");
    assert_eq!(sink.sink.id().as_bytes(), b"lazy");
    assert_eq!(sink.sink.index(), 0);
    assert_eq!(sink.sink.dest(), recv_addr);
    assert!(matches!(sink.status, SinkStatus::Succeeded));
    assert!(stream.next().await.is_none());

    let notification = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("timeout waiting for lazily sent trap")
        .unwrap()
        .notification;
    assert_eq!(notification.uptime(), Some(321));
}

#[tokio::test]
async fn agent_v2c_inform_to_sink() {
    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("v2c").unwrap(),
            command_peer(&agent, recv_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .build()
        .unwrap();

    let recv_handle = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("timeout")
            .unwrap()
    });

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2); // warmStart
    let outcome = sender
        .send_inform(NotificationRequest::new(trap_oid.clone(), 1000, vec![]))
        .await;
    assert!(outcome.all_succeeded());
    assert!(matches!(&outcome.sinks()[0].status, SinkStatus::Succeeded));

    let notification = recv_handle.await.unwrap().notification;

    match notification {
        Notification::InformV2c { bindings, .. } => {
            assert_eq!(bindings.uptime, Some(1000));
            assert_eq!(bindings.trap_oid, trap_oid);
        }
        other => panic!("expected InformV2c, got {other:?}"),
    }
}

#[tokio::test]
async fn agent_inform_sinks_share_source_endpoint() {
    let mut first_receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let mut second_receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let first_addr = first_receiver.bound_addresses()[0].local_addr;
    let second_addr = second_receiver.bound_addresses()[0].local_addr;
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("first").unwrap(),
            command_peer(&agent, first_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .sink(
            NotificationSinkId::new("second").unwrap(),
            command_peer(&agent, second_addr),
            async_snmp::NotificationCredentials::v2c("private"),
        )
        .build()
        .unwrap();
    let first = tokio::spawn(async move { first_receiver.recv().await.unwrap() });
    let second = tokio::spawn(async move { second_receiver.recv().await.unwrap() });

    let outcome = sender
        .send_inform(NotificationRequest::new(
            oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2),
            1000,
            vec![],
        ))
        .await;
    assert!(outcome.all_succeeded());
    let first_source = first.await.unwrap().receive_info.peer_addr();
    let second_source = second.await.unwrap().receive_info.peer_addr();
    assert_eq!(first_source, second_source);
    assert_eq!(
        first_source.port(),
        agent.bound_addresses()[0].local_addr.port()
    );
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn agent_v3_trap_to_sink() {
    // Agent sends V3 trap using its own engine_id
    let engine_id = b"agent-trap-test-engine".to_vec();
    let engine = test_authoritative_engine(engine_id);

    let mut receiver = NotificationReceiver::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .authoritative_engine(test_authoritative_engine(
            b"agent-trap-receiving-engine".to_vec(),
        ))
        .usm_user(async_snmp::UsmUserEntry::localized(
            "trapuser",
            async_snmp::UsmConfig::new("trapuser")
                .auth(AuthProtocol::Sha256, b"authpass12345678")
                .unwrap()
                .provision_localized_keys(engine.engine_id().to_vec())
                .unwrap(),
        ))
        .role(async_snmp::NotificationRoleConfig::new().admit_all_notifications())
        .spawn()
        .await
        .unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .authoritative_engine(engine)
        .usm_user(async_snmp::UsmUserEntry::localized(
            "trapuser",
            async_snmp::UsmConfig::new("trapuser")
                .auth(AuthProtocol::Sha256, b"authpass12345678")
                .unwrap()
                .provision_localized_keys(b"agent-trap-test-engine".as_slice())
                .unwrap(),
        ))
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("v3").unwrap(),
            command_peer(&agent, recv_addr),
            async_snmp::NotificationCredentials::v3(
                Some(localized_notification_user(
                    "trapuser",
                    b"agent-trap-test-engine",
                )),
                None,
            ),
        )
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 3); // linkDown
    let outcome = sender
        .send_trap(NotificationRequest::new(trap_oid.clone(), 9999, vec![]))
        .await;
    assert!(outcome.all_succeeded());
    assert!(matches!(&outcome.sinks()[0].status, SinkStatus::Succeeded));

    let notification = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("timeout waiting for v3 agent trap")
        .unwrap()
        .notification;

    match notification {
        Notification::TrapV3 {
            username, bindings, ..
        } => {
            assert_eq!(username.as_ref(), b"trapuser");
            assert_eq!(bindings.uptime, Some(9999));
            assert_eq!(bindings.trap_oid, trap_oid);
        }
        other => panic!("expected TrapV3, got {other:?}"),
    }
}

#[tokio::test]
async fn agent_multiple_sinks() {
    let mut recv1 = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let mut recv2 = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let addr1 = recv1.bound_addresses()[0].local_addr;
    let addr2 = recv2.bound_addresses()[0].local_addr;

    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("first").unwrap(),
            command_peer(&agent, addr1),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .sink(
            NotificationSinkId::new("second").unwrap(),
            command_peer(&agent, addr2),
            async_snmp::NotificationCredentials::v2c("trap-community"),
        )
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    let outcome = sender
        .send_trap(NotificationRequest::new(trap_oid.clone(), 42, vec![]))
        .await;
    assert!(outcome.all_succeeded());
    assert_eq!(outcome.len(), 2);

    // Both receivers should get the trap
    let n1 = tokio::time::timeout(Duration::from_secs(5), recv1.recv())
        .await
        .expect("timeout on receiver 1")
        .unwrap()
        .notification;
    let n2 = tokio::time::timeout(Duration::from_secs(5), recv2.recv())
        .await
        .expect("timeout on receiver 2")
        .unwrap()
        .notification;

    assert_eq!(n1.uptime(), Some(42));
    assert_eq!(n2.uptime(), Some(42));

    // Verify different communities
    match n1 {
        Notification::TrapV2c { community, .. } => {
            assert!(community.matches(b"public"));
        }
        other => panic!("expected TrapV2c, got {other:?}"),
    }
    match n2 {
        Notification::TrapV2c { community, .. } => {
            assert!(community.matches(b"trap-community"));
        }
        other => panic!("expected TrapV2c, got {other:?}"),
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn v1_sender_reports_a_directed_broadcast_bind_as_a_sink_failure() {
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.255.255.255:0"))
        .community("public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();
    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("v1").unwrap(),
            command_peer(&agent, receiver.local_addr().unwrap()),
            async_snmp::NotificationCredentials::v1("public"),
        )
        .build()
        .unwrap();
    let outcome = sender
        .send_trap(NotificationRequest::new(
            async_snmp::notification::oids::cold_start(),
            0,
            vec![],
        ))
        .await;
    assert!(matches!(
        &outcome.sinks()[0].status,
        SinkStatus::Failed(error)
            if matches!(&**error, async_snmp::Error::Network { source, .. }
                if source.kind() == std::io::ErrorKind::AddrNotAvailable)
    ));
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn agent_v1_trap_to_sink_from_wildcard_bind() {
    use async_snmp::pdu::GenericTrap;

    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let recv_addr = receiver.bound_addresses()[0].local_addr;

    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("0.0.0.0:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("v1").unwrap(),
            command_peer(&agent, recv_addr),
            async_snmp::NotificationCredentials::v1("public"),
        )
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2); // warmStart
    let outcome = sender
        .send_trap(NotificationRequest::new(trap_oid.clone(), 1000, vec![]))
        .await;
    assert!(outcome.all_succeeded());
    assert!(matches!(&outcome.sinks()[0].status, SinkStatus::Succeeded));

    let notification = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
        .await
        .expect("timeout waiting for v1 agent trap")
        .unwrap();
    assert_eq!(
        notification.receive_info.peer_addr().ip(),
        std::net::Ipv4Addr::LOCALHOST
    );

    match notification.notification {
        Notification::TrapV1 {
            community, trap, ..
        } => {
            assert!(community.matches(b"public"));
            assert_eq!(trap.agent_addr(), std::net::Ipv4Addr::LOCALHOST.octets());
            assert_eq!(trap.generic_trap(), GenericTrap::WarmStart);
            assert_eq!(trap.time_stamp(), 1000);
        }
        other => panic!("expected TrapV1, got {other:?}"),
    }
}

#[tokio::test]
async fn agent_mixed_v1_v2c_sinks() {
    use async_snmp::pdu::GenericTrap;

    let mut recv_v1 = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let mut recv_v2 = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let addr_v1 = recv_v1.bound_addresses()[0].local_addr;
    let addr_v2 = recv_v2.bound_addresses()[0].local_addr;

    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("v1").unwrap(),
            command_peer(&agent, addr_v1),
            async_snmp::NotificationCredentials::v1("v1comm"),
        )
        .sink(
            NotificationSinkId::new("v2c").unwrap(),
            command_peer(&agent, addr_v2),
            async_snmp::NotificationCredentials::v2c("v2comm"),
        )
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 4); // linkUp
    let outcome = sender
        .send_trap(NotificationRequest::new(trap_oid.clone(), 777, vec![]))
        .await;
    assert!(outcome.all_succeeded());
    assert_eq!(outcome.len(), 2);

    let n1 = tokio::time::timeout(Duration::from_secs(5), recv_v1.recv())
        .await
        .expect("timeout on v1 receiver")
        .unwrap()
        .notification;
    let n2 = tokio::time::timeout(Duration::from_secs(5), recv_v2.recv())
        .await
        .expect("timeout on v2 receiver")
        .unwrap()
        .notification;

    // V1 sink gets a TrapV1
    match n1 {
        Notification::TrapV1 {
            community, trap, ..
        } => {
            assert!(community.matches(b"v1comm"));
            assert_eq!(trap.generic_trap(), GenericTrap::LinkUp);
            assert_eq!(trap.time_stamp(), 777);
        }
        other => panic!("expected TrapV1, got {other:?}"),
    }

    // V2c sink gets a TrapV2c
    match n2 {
        Notification::TrapV2c {
            community,
            bindings,
            ..
        } => {
            assert!(community.matches(b"v2comm"));
            assert_eq!(bindings.uptime, Some(777));
            assert_eq!(bindings.trap_oid, trap_oid);
        }
        other => panic!("expected TrapV2c, got {other:?}"),
    }
}

#[tokio::test]
async fn agent_no_sinks_is_noop() {
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        // No trap sinks configured
        .allow_all_access()
        .spawn()
        .await
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    let sender = agent.notification_sender().build().unwrap();
    let mut trap_stream =
        sender.send_trap_stream(NotificationRequest::new(trap_oid.clone(), 0, vec![]));
    fn assert_send_unpin<T: Send + Unpin>(_: &T) {}
    assert_send_unpin(&trap_stream);
    assert!(trap_stream.next().await.is_none());
    assert!(trap_stream.next().await.is_none());

    let inform_stream =
        sender.send_inform_stream(NotificationRequest::new(trap_oid.clone(), 0, vec![]));
    let collected: Vec<_> = futures::StreamExt::collect(inform_stream).await;
    assert!(collected.is_empty());

    // Primary methods report an empty (all-succeeded) outcome for no sinks.
    let trap_outcome = sender
        .send_trap(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
        .await;
    assert!(trap_outcome.is_empty());
    assert!(trap_outcome.all_succeeded());

    let inform_outcome = sender
        .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
        .await;
    assert!(inform_outcome.is_empty());
    assert!(inform_outcome.all_succeeded());
}

#[tokio::test]
async fn sender_rejects_duplicate_sink_ids() {
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let result = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("duplicate").unwrap(),
            command_peer(&agent, "127.0.0.1:9".parse().unwrap()),
            async_snmp::NotificationCredentials::v1("first"),
        )
        .sink(
            NotificationSinkId::new("duplicate").unwrap(),
            command_peer(&agent, "127.0.0.1:10".parse().unwrap()),
            async_snmp::NotificationCredentials::v2c("second"),
        )
        .build();

    let error = match result {
        Ok(_) => panic!("duplicate sink IDs unexpectedly accepted"),
        Err(error) => error,
    };
    assert!(matches!(&*error, async_snmp::Error::Config(_)));
    assert_eq!(
        error.to_string(),
        "configuration error: duplicate notification sink ID: duplicate"
    );
}

#[tokio::test]
async fn agent_preserves_non_utf8_sink_id_octets() {
    let id = NotificationSinkId::try_from(&b"binary\x00\xff"[..]).unwrap();
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            id.clone(),
            command_peer(&agent, "127.0.0.1:9".parse().unwrap()),
            async_snmp::NotificationCredentials::v1("public"),
        )
        .build()
        .unwrap();

    assert_eq!(sender.notification_sinks().next().unwrap().id(), &id);
}

#[tokio::test]
async fn agent_sink_summaries_and_outcomes_preserve_distinct_ids_and_order() {
    const COMMUNITY_SECRET: &str = "community-summary-secret";
    const USER_SECRET: &str = "username-summary-secret";
    const CONTEXT_SECRET: &str = "context-summary-secret";

    let dest: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .authoritative_engine(no_op_authoritative_engine(b"sink-summary-engine"))
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("community").unwrap(),
            command_peer(&agent, dest),
            async_snmp::NotificationCredentials::v2c(COMMUNITY_SECRET),
        )
        .sink(
            NotificationSinkId::new("usm").unwrap(),
            command_peer(&agent, dest),
            async_snmp::NotificationCredentials::v3(
                Some(async_snmp::NotificationUsm::no_auth(USER_SECRET)),
                None,
            ),
        )
        .build()
        .unwrap();

    let summaries: Vec<_> = sender.notification_sinks().cloned().collect();
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].index(), 0);
    assert_eq!(summaries[0].id().as_bytes(), b"community");
    assert_eq!(summaries[0].dest(), dest);
    assert_eq!(summaries[0].version(), Version::V2c);
    assert_eq!(summaries[0].trap_security_level(), None);
    assert_eq!(summaries[1].index(), 1);
    assert_eq!(summaries[1].id().as_bytes(), b"usm");
    assert_eq!(summaries[1].dest(), dest);
    assert_eq!(summaries[1].version(), Version::V3);
    assert_eq!(
        summaries[1].trap_security_level(),
        Some(SecurityLevel::NoAuthNoPriv)
    );

    let rendered = format!("{summaries:?}");
    for secret in [COMMUNITY_SECRET, USER_SECRET, CONTEXT_SECRET] {
        assert!(!rendered.contains(secret), "summary exposed {secret}");
    }

    let outcome = sender
        .send_trap(
            NotificationRequest::new(oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), 0, vec![])
                .with_context_name(CONTEXT_SECRET),
        )
        .await;
    assert_eq!(outcome.len(), 2);
    assert_eq!(outcome.sinks()[0].sink, summaries[0]);
    assert_eq!(outcome.sinks()[1].sink, summaries[1]);
}

#[tokio::test]
async fn agent_inform_reports_failing_sink() {
    // Bind a socket to reserve a port, then drop it so nothing listens there.
    // The inform to this dead destination times out and must be reported as a
    // failure in the per-sink outcome rather than silently discarded.
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = probe.local_addr().unwrap();
    drop(probe);

    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("dead").unwrap(),
            command_peer(&agent, dead_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .inform_timeout(Duration::from_millis(50))
        .inform_retry(Retry::none())
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2);
    let outcome = sender
        .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
        .await;

    assert_eq!(outcome.len(), 1);
    assert!(!outcome.all_succeeded());
    let failures: Vec<_> = outcome.failures().collect();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].sink.dest(), dead_addr);
    assert!(matches!(&failures[0].status, SinkStatus::Failed(_)));
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
fn localized_notification_user(
    username: &'static str,
    engine_id: &[u8],
) -> async_snmp::NotificationUsm {
    let keys = async_snmp::UsmConfig::new(username)
        .auth(AuthProtocol::Sha256, "authpass12345678")
        .unwrap()
        .provision_localized_keys(engine_id.to_vec())
        .unwrap();
    async_snmp::NotificationUsm::localized(username, keys)
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn pinned_inform_rejects_a_different_discovered_engine() {
    let actual = test_authoritative_engine(b"actual-inform-engine".to_vec());
    let mut receiver = NotificationReceiver::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .authoritative_engine(actual.clone())
        .usm_user(async_snmp::UsmUserEntry::localized(
            "user",
            async_snmp::UsmConfig::new("user")
                .auth(AuthProtocol::Sha256, "authpass12345678")
                .unwrap()
                .provision_localized_keys(actual.engine_id().to_vec())
                .unwrap(),
        ))
        .role(async_snmp::NotificationRoleConfig::new().admit_all_notifications())
        .spawn()
        .await
        .unwrap();
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .authoritative_engine(test_authoritative_engine(
            b"pinned-inform-originator".to_vec(),
        ))
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("inform-only").unwrap(),
            command_peer(&agent, receiver.bound_addresses()[0].local_addr),
            async_snmp::NotificationCredentials::v3(
                None,
                Some(localized_notification_user(
                    "user",
                    b"expected-inform-engine",
                )),
            ),
        )
        .inform_retry(Retry::none())
        .inform_timeout(Duration::from_millis(100))
        .build()
        .unwrap();
    let trap = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2);
    let traps = sender
        .send_trap(NotificationRequest::new(trap.clone(), 0, vec![]))
        .await;
    assert!(matches!(
        traps.sinks()[0].status,
        SinkStatus::Skipped(async_snmp::SinkSkipReason::OperationNotConfigured)
    ));
    assert_eq!(traps.sinks()[0].sink.trap_security_level(), None);
    assert_eq!(
        traps.sinks()[0].sink.inform_security_level(),
        Some(async_snmp::SecurityLevel::AuthNoPriv)
    );
    let informs = sender
        .send_inform(NotificationRequest::new(trap.clone(), 0, vec![]))
        .await;
    assert!(
        matches!(
            &informs.sinks()[0].status,
            SinkStatus::Failed(error) if error.kind() == async_snmp::ErrorKind::Timeout
        ),
        "{informs:?}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(30), receiver.recv())
            .await
            .is_err()
    );
    agent.shutdown().await.unwrap();
    receiver.shutdown().await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn agent_failed_v3_inform_exposes_accepted_exchange_metadata() {
    let level = SecurityLevel::AuthNoPriv;
    let peer_engine = TestV3Engine::new(Bytes::from_static(b"\x80\x00\x7e\xd9\x05inform-metadata"))
        .boots_time(7, 100)
        .user(
            async_snmp::UsmConfig::new("informuser")
                .with_master_keys(
                    async_snmp::MasterKeys::new(AuthProtocol::Sha256, b"authpass12345678").unwrap(),
                )
                .unwrap(),
        );
    let discovery_engine = peer_engine.clone();
    let correction_engine = peer_engine.clone();
    let peer = ScriptedV3Peer::udp(
        peer_engine,
        vec![
            ScriptStep::reply(move |request| {
                let mut response = V3ReplyBuilder::report_to(
                    request,
                    &discovery_engine,
                    async_snmp::v3::report_oids::unknown_engine_ids(),
                    1,
                )
                .build()?
                .to_vec();
                response.push(0xa1);
                Ok(Bytes::from(response))
            }),
            ScriptStep::reply(move |request| {
                let mut response = V3ReplyBuilder::report_to(
                    request,
                    &correction_engine,
                    async_snmp::v3::report_oids::not_in_time_windows(),
                    2,
                )
                .security_level(level)
                .engine_boots(8)
                .engine_time(10)
                .build()?
                .to_vec();
                response.extend_from_slice(&[0xa2, 0xa2]);
                Ok(Bytes::from(response))
            }),
            ScriptStep::silence(),
        ],
    )
    .await;

    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .authoritative_engine(no_op_authoritative_engine(b"agent-inform-metadata"))
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("metadata").unwrap(),
            command_peer(&agent, peer.addr()),
            async_snmp::NotificationCredentials::v3(
                None,
                Some(localized_notification_user(
                    "informuser",
                    b"\x80\x00\x7e\xd9\x05inform-metadata",
                )),
            ),
        )
        .inform_timeout(Duration::from_secs(1))
        .inform_retry(Retry::none())
        .build()
        .unwrap();

    let outcome = sender
        .send_inform(NotificationRequest::new(
            oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2),
            0,
            vec![],
        ))
        .await;
    let sink = &outcome.sinks()[0];
    let SinkStatus::Failed(error) = &sink.status else {
        panic!("corrected Inform unexpectedly succeeded")
    };
    assert_eq!(error.kind(), async_snmp::ErrorKind::Timeout);
    assert_eq!(sink.metadata, *error.response_metadata().unwrap());
    assert_eq!(
        sink.metadata
            .decode_anomalies()
            .map(|anomaly| match anomaly {
                async_snmp::DecodeAnomaly::TrailingBytes {
                    original_length, ..
                } => *original_length,
                other => panic!("expected trailing-byte anomaly, got {other:?}"),
            })
            .collect::<Vec<_>>(),
        [1, 2]
    );
    peer.finish().await.unwrap();
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[tokio::test]
async fn agent_malformed_v3_inform_acknowledgement_retains_metadata_once() {
    let peer_engine = TestV3Engine::new(Bytes::from_static(
        b"\x80\x00\x7e\xd9\x05inform-malformed-ack",
    ))
    .boots_time(7, 100)
    .user(
        async_snmp::UsmConfig::new("informuser")
            .with_master_keys(
                async_snmp::MasterKeys::new(AuthProtocol::Sha256, b"authpass12345678").unwrap(),
            )
            .unwrap(),
    );
    let discovery_engine = peer_engine.clone();
    let response_engine = peer_engine.clone();
    let peer = ScriptedV3Peer::udp(
        peer_engine,
        vec![
            ScriptStep::reply(move |request| {
                let mut response = V3ReplyBuilder::report_to(
                    request,
                    &discovery_engine,
                    async_snmp::v3::report_oids::unknown_engine_ids(),
                    1,
                )
                .build()?
                .to_vec();
                response.push(0xa1);
                Ok(Bytes::from(response))
            }),
            ScriptStep::reply(move |request| {
                let mut response = V3ReplyBuilder::response_to(request, &response_engine)
                    .varbinds(vec![])
                    .build()?
                    .to_vec();
                response.extend_from_slice(&[0xa2, 0xa2]);
                Ok(Bytes::from(response))
            }),
        ],
    )
    .await;

    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .authoritative_engine(no_op_authoritative_engine(b"agent-malformed-inform"))
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("malformed").unwrap(),
            command_peer(&agent, peer.addr()),
            async_snmp::NotificationCredentials::v3(
                None,
                Some(localized_notification_user(
                    "informuser",
                    b"\x80\x00\x7e\xd9\x05inform-malformed-ack",
                )),
            ),
        )
        .inform_timeout(Duration::from_secs(2))
        .inform_retry(Retry::fixed(1, Duration::ZERO).unwrap())
        .build()
        .unwrap();

    let outcome = sender
        .send_inform(NotificationRequest::new(
            oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2),
            0,
            vec![],
        ))
        .await;
    let sink = &outcome.sinks()[0];
    let SinkStatus::Failed(error) = &sink.status else {
        panic!("malformed Inform acknowledgement unexpectedly succeeded")
    };
    assert!(matches!(
        error.exchange_source(),
        async_snmp::Error::InformEchoMismatch {
            reason: async_snmp::InformEchoMismatch::Count {
                expected: 2,
                actual: 0
            },
            ..
        }
    ));
    assert_eq!(error.kind(), async_snmp::ErrorKind::MalformedResponse);
    assert_eq!(sink.metadata, *error.response_metadata().unwrap());
    assert_eq!(
        sink.metadata
            .decode_anomalies()
            .map(|anomaly| match anomaly {
                async_snmp::DecodeAnomaly::TrailingBytes {
                    original_length, ..
                } => *original_length,
                other => panic!("expected trailing-byte anomaly, got {other:?}"),
            })
            .collect::<Vec<_>>(),
        [1, 2]
    );
    let requests = peer.log().snapshot();
    let [_, inform] = requests.as_slice() else {
        panic!("expected discovery and a single Inform");
    };
    assert_eq!(inform.authentication_valid, Some(true));
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn agent_inform_stream_yields_live_sink_before_unreachable_sink_timeout() {
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = probe.local_addr().unwrap();
    drop(probe);

    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let live_addr = receiver.bound_addresses()[0].local_addr;
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("dead").unwrap(),
            command_peer(&agent, dead_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .sink(
            NotificationSinkId::new("live").unwrap(),
            command_peer(&agent, live_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .inform_timeout(Duration::from_secs(2))
        .inform_retry(Retry::none())
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2);
    let mut stream =
        sender.send_inform_stream(NotificationRequest::new(trap_oid.clone(), 0, vec![]));
    let receive = tokio::spawn(async move { receiver.recv().await });

    let live = tokio::time::timeout(Duration::from_millis(500), stream.next())
        .await
        .expect("live sink completion was delayed by the unreachable sink")
        .expect("live sink outcome");
    assert_eq!(live.sink.id().as_bytes(), b"live");
    assert_eq!(live.sink.index(), 1);
    assert_eq!(live.sink.dest(), live_addr);
    assert!(matches!(live.status, SinkStatus::Succeeded));

    let notification = receive.await.unwrap().unwrap().notification;
    assert!(matches!(notification, Notification::InformV2c { .. }));

    let dead = stream.next().await.expect("dead sink outcome");
    assert_eq!(dead.sink.id().as_bytes(), b"dead");
    assert_eq!(dead.sink.index(), 0);
    assert_eq!(dead.sink.dest(), dead_addr);
    assert!(matches!(dead.status, SinkStatus::Failed(_)));
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn dropping_inform_stream_cancels_retries() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("cancelled").unwrap(),
            command_peer(&agent, target_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .inform_timeout(Duration::from_millis(50))
        .inform_retry(Retry::fixed(2, Duration::ZERO).unwrap())
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2);
    let mut stream =
        sender.send_inform_stream(NotificationRequest::new(trap_oid.clone(), 0, vec![]));
    let mut next = Box::pin(stream.next());
    let mut first = [0; 2048];
    tokio::select! {
        outcome = &mut next => panic!("unacknowledged Inform completed unexpectedly: {outcome:?}"),
        received = target.recv_from(&mut first) => {
            received.expect("receive first Inform");
        }
    }
    drop(next);
    drop(stream);

    let mut retry = [0; 2048];
    assert!(
        tokio::time::timeout(Duration::from_millis(200), target.recv_from(&mut retry))
            .await
            .is_err(),
        "a retry was sent after dropping the Inform stream"
    );
}

#[tokio::test]
async fn agent_inform_aggregate_restores_configuration_order() {
    let silent_sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = silent_sink.local_addr().unwrap();

    let mut receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let live_addr = receiver.bound_addresses()[0].local_addr;
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("dead").unwrap(),
            command_peer(&agent, dead_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .sink(
            NotificationSinkId::new("live").unwrap(),
            command_peer(&agent, live_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .inform_timeout(Duration::from_secs(1))
        .inform_retry(Retry::none())
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2);
    let outcome = sender
        .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
        .await;
    assert_eq!(outcome.sinks()[0].sink.id().as_bytes(), b"dead");
    assert_eq!(outcome.sinks()[0].sink.index(), 0);
    assert!(matches!(outcome.sinks()[0].status, SinkStatus::Failed(_)));
    assert_eq!(outcome.sinks()[1].sink.id().as_bytes(), b"live");
    assert_eq!(outcome.sinks()[1].sink.index(), 1);
    assert!(matches!(outcome.sinks()[1].status, SinkStatus::Succeeded));
    tokio::time::timeout(Duration::from_secs(1), receiver.recv())
        .await
        .expect("live sink did not deliver its acknowledged Inform")
        .unwrap();
}

#[tokio::test]
async fn agent_trap_reports_total_conversion_failure() {
    let receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let sink_addr = receiver.bound_addresses()[0].local_addr;
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("v1").unwrap(),
            command_peer(&agent, sink_addr),
            async_snmp::NotificationCredentials::v1("public"),
        )
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    let outcome = sender
        .send_trap(NotificationRequest::new(
            trap_oid.clone(),
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
                Value::Counter64(12345),
            )],
        ))
        .await;

    assert_eq!(outcome.len(), 1);
    assert!(!outcome.all_succeeded());
    assert_eq!(outcome.sinks()[0].sink.dest(), sink_addr);
    assert!(matches!(
        &outcome.sinks()[0].status,
        SinkStatus::Failed(error)
            if matches!(&**error, async_snmp::Error::InvalidMessage(_))
    ));
}

#[tokio::test]
async fn agent_trap_reports_ordered_partial_success() {
    let v1_receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let mut v2_receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let v1_addr = v1_receiver.bound_addresses()[0].local_addr;
    let v2_addr = v2_receiver.bound_addresses()[0].local_addr;
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("v1").unwrap(),
            command_peer(&agent, v1_addr),
            async_snmp::NotificationCredentials::v1("public"),
        )
        .sink(
            NotificationSinkId::new("v2c").unwrap(),
            command_peer(&agent, v2_addr),
            async_snmp::NotificationCredentials::v2c("public"),
        )
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    let outcome = sender
        .send_trap(NotificationRequest::new(
            trap_oid.clone(),
            7,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
                Value::Counter64(12345),
            )],
        ))
        .await;

    assert_eq!(outcome.len(), 2);
    assert!(!outcome.all_succeeded());
    assert_eq!(outcome.sinks()[0].sink.dest(), v1_addr);
    assert!(matches!(&outcome.sinks()[0].status, SinkStatus::Failed(_)));
    assert_eq!(outcome.sinks()[1].sink.dest(), v2_addr);
    assert!(matches!(&outcome.sinks()[1].status, SinkStatus::Succeeded));

    let notification = tokio::time::timeout(Duration::from_secs(5), v2_receiver.recv())
        .await
        .expect("timeout waiting for successful partial trap")
        .unwrap()
        .notification;
    assert_eq!(notification.uptime(), Some(7));
    assert!(matches!(notification, Notification::TrapV2c { .. }));
}

#[tokio::test]
async fn agent_v1_inform_is_explicitly_skipped() {
    let receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let sink_addr = receiver.bound_addresses()[0].local_addr;
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("v1").unwrap(),
            command_peer(&agent, sink_addr),
            async_snmp::NotificationCredentials::v1("public"),
        )
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2);
    let outcome = sender
        .send_inform(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
        .await;

    assert_eq!(outcome.len(), 1);
    assert!(!outcome.is_empty());
    assert!(!outcome.all_succeeded());
    assert_eq!(outcome.failures().count(), 0);
    assert_eq!(outcome.skipped().count(), 1);
    assert_eq!(outcome.sinks()[0].sink.dest(), sink_addr);
    assert!(matches!(
        &outcome.sinks()[0].status,
        SinkStatus::Skipped(SinkSkipReason::InformUnsupportedForV1)
    ));
}

#[tokio::test]
async fn agent_inform_stream_yields_skipped_sink() {
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("v1-skip").unwrap(),
            command_peer(&agent, "127.0.0.1:9".parse().unwrap()),
            async_snmp::NotificationCredentials::v1("public"),
        )
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 2);
    let mut stream =
        sender.send_inform_stream(NotificationRequest::new(trap_oid.clone(), 0, vec![]));
    let skipped = stream.next().await.expect("skipped sink outcome");
    assert_eq!(skipped.sink.id().as_bytes(), b"v1-skip");
    assert_eq!(skipped.sink.index(), 0);
    assert!(matches!(
        skipped.status,
        SinkStatus::Skipped(SinkSkipReason::InformUnsupportedForV1)
    ));
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn agent_best_effort_helpers_complete_after_failure_and_skip() {
    let receiver = NotificationReceiver::spawn("127.0.0.1:0").await.unwrap();
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("v1").unwrap(),
            command_peer(&agent, receiver.bound_addresses()[0].local_addr),
            async_snmp::NotificationCredentials::v1("public"),
        )
        .build()
        .unwrap();

    let trap_oid = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    sender
        .send_trap_best_effort(NotificationRequest::new(
            trap_oid.clone(),
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
                Value::Counter64(12345),
            )],
        ))
        .await;
    sender
        .send_inform_best_effort(NotificationRequest::new(trap_oid.clone(), 0, vec![]))
        .await;
}
