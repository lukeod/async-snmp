#![cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]

//! Scripted-peer characterization for the SNMPv3 client receive path.

mod common {
    pub mod v3 {
        include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/v3.rs"));
        include!("scripted_peer.rs");
    }
}

use async_snmp::message::{ScopedPdu, SecurityLevel, V3Message, V3MessageData};
use async_snmp::transport::RequestTransport;
use async_snmp::v3::{AuthProtocol, DiscoveredEngine, PrivProtocol, ReportStatus, report_oids};
use async_snmp::{
    Auth, Client, ClientConfig, CommandContext, CommunityVersion, DecodeConfig, DecodeErrorKind,
    DecodeErrorOrigin, EngineCache, Error, ErrorKind, ErrorStatus, MasterKeys, ReceiveLimits,
    RejectionReason, RejectionStage, RemoteEngineIdPolicy, Retry, ScopedContext, SnmpErrorLocation,
    TransportKind, UsmConfig, Value, VarBind, oid,
};
use bytes::Bytes;
use common::v3::{
    CapturedV3Request, ScriptStep, ScriptedTransport, ScriptedV3Peer, TestV3Engine, V3ReplyBuilder,
    raw_ber,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// RFC 5612 documentation PEN 32473 with RFC 3411 format 5 opaque octets.
const ENGINE_ID: &[u8] = b"\x80\x00\x7e\xd9\x05scripted-engine";
const USERNAME: &[u8] = b"test\xffuser";
const AUTH_PASSWORD: &str = "authpassword123";
const PRIV_PASSWORD: &str = "privpassword123";
const LOOPBACK_TIMEOUT: Duration = Duration::from_millis(250);

fn client_config(
    auth: Auth,
    retry: Retry,
    allow_unauthenticated_v3_time_correction: bool,
) -> ClientConfig {
    ClientConfig {
        auth,
        request_timeout: LOOPBACK_TIMEOUT,
        retry,
        allow_unauthenticated_v3_time_correction,
        ..ClientConfig::default()
    }
}

fn user_for(level: SecurityLevel) -> UsmConfig {
    let user = UsmConfig::new(USERNAME);
    match level {
        SecurityLevel::NoAuthNoPriv => user,
        SecurityLevel::AuthNoPriv => user
            .with_master_keys(
                MasterKeys::new(AuthProtocol::Sha256, AUTH_PASSWORD.as_bytes()).unwrap(),
            )
            .unwrap(),
        SecurityLevel::AuthPriv => user
            .with_master_keys(
                MasterKeys::new(AuthProtocol::Sha256, AUTH_PASSWORD.as_bytes())
                    .unwrap()
                    .with_privacy(PrivProtocol::Aes128, PRIV_PASSWORD.as_bytes())
                    .unwrap(),
            )
            .unwrap(),
    }
}

fn auth_for(level: SecurityLevel) -> Auth {
    match level {
        SecurityLevel::NoAuthNoPriv => Auth::usm(USERNAME),
        SecurityLevel::AuthNoPriv => async_snmp::UsmConfig::new(USERNAME)
            .auth(AuthProtocol::Sha256, AUTH_PASSWORD)
            .unwrap()
            .into(),
        SecurityLevel::AuthPriv => async_snmp::UsmConfig::new(USERNAME)
            .auth_priv(
                AuthProtocol::Sha256,
                AUTH_PASSWORD,
                PrivProtocol::Aes128,
                PRIV_PASSWORD,
            )
            .unwrap()
            .into(),
    }
}

fn engine_for(level: SecurityLevel) -> TestV3Engine {
    TestV3Engine::new(Bytes::from_static(ENGINE_ID))
        .boots_time(7, 100)
        .user(user_for(level))
}

fn discovery_step(engine: TestV3Engine) -> ScriptStep {
    ScriptStep::reply(move |request| {
        V3ReplyBuilder::report_to(request, &engine, report_oids::unknown_engine_ids(), 1).build()
    })
}

fn off_target_discovery_step(engine: TestV3Engine) -> ScriptStep {
    ScriptStep::reply_from_other_source(move |request| {
        V3ReplyBuilder::report_to(request, &engine, report_oids::unknown_engine_ids(), 1).build()
    })
}

fn response_step(engine: TestV3Engine, value: &'static str) -> ScriptStep {
    ScriptStep::reply(move |request| {
        let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
            .oid
            .clone();
        V3ReplyBuilder::response_to(request, &engine)
            .varbinds(vec![VarBind::new(
                oid,
                Value::OctetString(Bytes::from_static(value.as_bytes())),
            )])
            .build()
    })
}

fn trailing_lengths(error: &async_snmp::Error) -> Vec<usize> {
    error
        .response_metadata()
        .expect("accepted response metadata")
        .decode_anomalies()
        .map(|anomaly| match anomaly {
            async_snmp::DecodeAnomaly::TrailingBytes {
                original_length, ..
            } => *original_length,
            other => panic!("expected trailing-byte anomaly, got {other:?}"),
        })
        .collect()
}

fn custom_client(
    transport: ScriptedTransport,
    level: SecurityLevel,
    context_name: Option<&'static str>,
) -> Client<ScriptedTransport> {
    custom_client_with_compatibility(transport, level, context_name, false)
}

fn custom_client_with_compatibility(
    transport: ScriptedTransport,
    level: SecurityLevel,
    context_name: Option<&'static str>,
    allow_unauthenticated_v3_time_correction: bool,
) -> Client<ScriptedTransport> {
    let mut config = client_config(
        Auth::Usm(user_for(level)),
        Retry::none(),
        allow_unauthenticated_v3_time_correction,
    );
    config.command_context = CommandContext::authoritative(context_name.unwrap_or_default());
    Client::new(transport, config).expect("valid client config")
}

async fn udp_success_at_level(level: SecurityLevel) {
    let engine = engine_for(level);
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            response_step(engine, "scripted response"),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await;
    let requests = log.snapshot();
    let peer_result = peer.finish().await;
    assert!(
        peer_result.is_ok(),
        "peer failed: {peer_result:?}; requests: {requests:#?}"
    );
    let result =
        result.unwrap_or_else(|error| panic!("client failed: {error}; requests: {requests:#?}"));
    assert_eq!(result.varbinds[0].value.as_str(), Some("scripted response"));

    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].source, requests[1].source);
    assert_eq!(
        matches!(requests[1].wire_data, V3MessageData::Encrypted(_)),
        level.requires_priv()
    );
    assert!(requests[0].usm.engine_id().is_empty());
    assert!(requests[0].usm.username().is_empty());
    assert_eq!(requests[1].usm.engine_id().as_ref(), ENGINE_ID);
    assert_eq!(requests[1].usm.username().as_ref(), USERNAME);
    assert_eq!(
        (
            requests[1].usm.engine_boots(),
            requests[1].usm.engine_time()
        ),
        (0, 0),
        "unauthenticated discovery must not seed trusted time"
    );
    assert_eq!(requests[1].global_data.msg_flags().security_level, level);
    assert!(requests[1].scoped_pdu.is_some());
    assert_eq!(
        requests[1].authentication_valid,
        level.requires_auth().then_some(true)
    );
}

#[tokio::test]
async fn v3_scripted_udp_success_at_all_security_levels() {
    for level in [
        SecurityLevel::NoAuthNoPriv,
        SecurityLevel::AuthNoPriv,
        SecurityLevel::AuthPriv,
    ] {
        udp_success_at_level(level).await;
    }
}

async fn v3_udp_suffix_policy(level: SecurityLevel, config: DecodeConfig) {
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let lengths = Arc::new(Mutex::new(Vec::new()));
    let discovery_lengths = lengths.clone();
    let response_lengths = lengths.clone();
    let discovery_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            ScriptStep::reply(move |request| {
                let response = V3ReplyBuilder::report_to(
                    request,
                    &discovery_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .build()?;
                discovery_lengths.lock().unwrap().push(response.len());
                Ok(response)
            }),
            ScriptStep::replies(move |request| {
                let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                    .oid
                    .clone();
                let response = V3ReplyBuilder::response_to(request, &response_engine)
                    .varbinds(vec![VarBind::new(
                        oid.clone(),
                        Value::OctetString(Bytes::from_static(b"v3 suffix policy")),
                    )])
                    .build()?;
                let mut suffixed = response.to_vec();
                // The appended packet has a plausible different msgID. The
                // correlation parser must never continue into it.
                let plausible = V3ReplyBuilder::response_to(request, &response_engine)
                    .msg_id(request.global_data.msg_id().wrapping_add(1))
                    .varbinds(vec![VarBind::new(
                        oid,
                        Value::OctetString(Bytes::from_static(b"suffix decoy")),
                    )])
                    .build()?;
                suffixed.extend_from_slice(&plausible);
                response_lengths
                    .lock()
                    .unwrap()
                    .push(if config.trailing_bytes {
                        suffixed.len()
                    } else {
                        response.len()
                    });
                let replies = if !config.trailing_bytes {
                    vec![Bytes::from(suffixed), response]
                } else {
                    vec![Bytes::from(suffixed)]
                };
                Ok(replies)
            }),
        ],
    )
    .await;

    let (observer, mut events) = async_snmp::TransportObserver::channel(32).unwrap();
    let endpoint = async_snmp::UdpEndpoint::builder()
        .observer(observer.clone())
        .spawn()
        .await
        .unwrap();
    let client = Client::builder(peer.addr(), auth_for(level))
        .decode_config(config)
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .build_with(&endpoint)
        .await
        .unwrap();
    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await;
    let peer_result = peer.finish().await;
    assert!(peer_result.is_ok(), "peer failed: {peer_result:?}");
    let result = result.unwrap();
    assert_eq!(result.varbinds[0].value.as_str(), Some("v3 suffix policy"));
    let records = &result.metadata.received_messages;
    assert_eq!(
        records
            .iter()
            .map(|record| record.info.received_len())
            .collect::<Vec<_>>(),
        *lengths.lock().unwrap()
    );
    assert_eq!(
        records
            .iter()
            .map(|record| record.pdu_type)
            .collect::<Vec<_>>(),
        [async_snmp::PduType::Report, async_snmp::PduType::Response]
    );
    assert_eq!(records[0].error_index, None);
    assert_eq!(records[1].error_index, Some(0));
    assert_ne!(
        records[0].info.reception_id(),
        records[1].info.reception_id()
    );
    assert_eq!(records[0].info.endpoint_id(), records[1].info.endpoint_id());
    if config.trailing_bytes {
        assert!(
            matches!(
                result
                    .metadata
                    .decode_anomalies()
                    .cloned()
                    .collect::<Vec<_>>()
                    .as_slice(),
                [async_snmp::DecodeAnomaly::TrailingBytes {
                    original_length: 1..,
                    canonical_length: 0,
                }]
            ),
            "level {level:?}: {:?}",
            result
                .metadata
                .decode_anomalies()
                .cloned()
                .collect::<Vec<_>>()
        );
    } else {
        assert!(result.metadata.decode_anomalies().next().is_none());
    }
    let stats = observer.stats();
    assert_eq!(
        stats.received_messages,
        if config.trailing_bytes { 2 } else { 3 }
    );
    let mut inputs = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let async_snmp::ObservationEvent::Received(info) = event {
            inputs.push(info);
        }
    }
    assert_eq!(
        stats.received_message_bytes,
        inputs
            .iter()
            .map(|info| info.received_len() as u64)
            .sum::<u64>()
    );
    for record in records {
        assert_eq!(
            inputs.iter().filter(|&&info| info == record.info).count(),
            1
        );
    }
    endpoint.shutdown().await.unwrap();
}

#[tokio::test]
async fn v3_udp_client_suffix_policy_is_coherent() {
    for level in [
        SecurityLevel::NoAuthNoPriv,
        SecurityLevel::AuthNoPriv,
        SecurityLevel::AuthPriv,
    ] {
        v3_udp_suffix_policy(level, DecodeConfig::default()).await;
        v3_udp_suffix_policy(level, DecodeConfig::STRICT).await;
    }
}

#[cfg(feature = "crypto-rustcrypto")]
#[tokio::test]
async fn v3_des_history_counts_ciphertext_padding_and_udp_suffix() {
    let security = UsmConfig::new(USERNAME)
        .with_master_keys(
            MasterKeys::new(AuthProtocol::Sha256, AUTH_PASSWORD.as_bytes())
                .unwrap()
                .with_privacy(PrivProtocol::Des, PRIV_PASSWORD.as_bytes())
                .unwrap(),
        )
        .unwrap();
    let engine = TestV3Engine::new(Bytes::from_static(ENGINE_ID))
        .boots_time(7, 100)
        .user(security.clone());
    let reply_engine = engine.clone();
    let sent_length = Arc::new(Mutex::new(0));
    let recorded_length = sent_length.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                let mut scoped = request.scoped_pdu.clone().unwrap();
                let oid = scoped.pdu.varbinds()[0].oid.clone();
                let mut bindings = vec![VarBind::new(
                    oid,
                    Value::OctetString(Bytes::from_static(b"padded")),
                )];
                scoped.pdu = async_snmp::ResponsePdu::success(
                    async_snmp::Version::V3,
                    scoped.pdu.request_id(),
                    bindings.clone(),
                )
                .unwrap()
                .into_raw();
                if scoped.encode_to_bytes().unwrap().len() % 8 == 0 {
                    bindings[0].value = Value::OctetString(Bytes::from_static(b"padded!"));
                    scoped.pdu = async_snmp::ResponsePdu::success(
                        async_snmp::Version::V3,
                        scoped.pdu.request_id(),
                        bindings.clone(),
                    )
                    .unwrap()
                    .into_raw();
                }
                let plaintext_len = scoped.encode_to_bytes().unwrap().len();
                let reply = V3ReplyBuilder::response_to(request, &reply_engine)
                    .varbinds(bindings)
                    .build()?;
                let decoded = V3Message::decode(reply.clone(), DecodeConfig::default())
                    .unwrap()
                    .value;
                let V3MessageData::Encrypted(ciphertext) = decoded.data() else {
                    panic!("encrypted response")
                };
                assert_eq!(ciphertext.len() % 8, 0);
                assert!(
                    ciphertext.len() > plaintext_len,
                    "exercise nonempty DES padding"
                );
                let mut reply = reply.to_vec();
                reply.extend_from_slice(&[0xee; 3]);
                *recorded_length.lock().unwrap() = reply.len();
                Ok(Bytes::from(reply))
            }),
        ],
    )
    .await;
    let client = Client::builder(peer.addr(), security)
        .des_salt_state(
            async_snmp::DesSaltState::install(|_| Ok::<(), std::convert::Infallible>(())).unwrap(),
        )
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await;
    peer.finish().await.unwrap();
    let response = response.unwrap();
    let [discovery, received] = response.metadata.received_messages.as_slice() else {
        panic!("discovery and response")
    };
    assert_eq!(discovery.pdu_type, async_snmp::PduType::Report);
    assert_eq!(received.pdu_type, async_snmp::PduType::Response);
    assert_eq!(received.info.received_len(), *sent_length.lock().unwrap());
    assert_eq!(
        received.decode_anomalies,
        [async_snmp::DecodeAnomaly::TrailingBytes {
            original_length: 3,
            canonical_length: 0
        }]
    );
}

#[tokio::test]
async fn v3_plaintext_and_authpriv_inner_anomaly_precedes_top_level_suffix() {
    for level in [SecurityLevel::NoAuthNoPriv, SecurityLevel::AuthPriv] {
        let engine = engine_for(level);
        let response_engine = engine.clone();
        let transport = ScriptedTransport::new(
            engine.clone(),
            vec![
                discovery_step(engine),
                ScriptStep::reply(move |request| {
                    let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                        .oid
                        .clone();
                    let response = V3ReplyBuilder::response_to(request, &response_engine)
                        .varbinds(vec![VarBind::new(oid, Value::Integer(9))])
                        .first_integer_value_content(Bytes::from_static(&[0, 0, 9]))
                        .build()?;
                    let mut response = response.to_vec();
                    response.extend_from_slice(&[0xcc, 0xcc]);
                    Ok(Bytes::from(response))
                }),
            ],
            213,
            false,
        );
        let client = custom_client(transport, level, None);
        let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
        assert!(
            matches!(
                response
                    .metadata
                    .decode_anomalies()
                    .cloned()
                    .collect::<Vec<_>>()
                    .as_slice(),
                [
                    async_snmp::DecodeAnomaly::RedundantIntegerSignOctets {
                        original_length: 3,
                        canonical_length: 1,
                    },
                    async_snmp::DecodeAnomaly::TrailingBytes {
                        original_length: 2,
                        canonical_length: 0,
                    }
                ]
            ),
            "level {level:?}: {:?}",
            response
                .metadata
                .decode_anomalies()
                .cloned()
                .collect::<Vec<_>>()
        );
    }
}

async fn v3_value_policy_is_applied_to_plaintext_and_decrypted_scoped_pdus(
    level: SecurityLevel,
    config: DecodeConfig,
) {
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::replies(move |request| {
                let oid = &request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0].oid;
                let response = |value| {
                    V3ReplyBuilder::response_to(request, &response_engine)
                        .varbinds(vec![VarBind::new(oid.clone(), Value::Integer(value))])
                };
                Ok(vec![
                    response(9)
                        .first_integer_value_content(Bytes::from_static(&[1, 0, 0, 0, 9]))
                        .build()?,
                    response(11)
                        .first_integer_value_content(Bytes::from_static(&[0, 11]))
                        .build()?,
                    response(23).build()?,
                ])
            }),
        ],
    )
    .await;
    let client = Client::builder(peer.addr(), auth_for(level))
        .decode_config(config)
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    peer.finish().await.unwrap();

    if config.redundant_integer_sign_octets {
        assert_eq!(response.varbinds[0].value, Value::Integer(11));
        assert_eq!(
            response
                .metadata
                .decode_anomalies()
                .cloned()
                .collect::<Vec<_>>(),
            [async_snmp::DecodeAnomaly::RedundantIntegerSignOctets {
                original_length: 2,
                canonical_length: 1,
            }]
        );
    } else {
        assert_eq!(response.varbinds[0].value, Value::Integer(23));
        assert!(response.metadata.decode_anomalies().next().is_none());
    }
}

#[tokio::test]
async fn v3_client_rejects_integer_overflow_in_plaintext_and_authpriv() {
    let mut targeted = DecodeConfig::STRICT;
    targeted.redundant_integer_sign_octets = true;
    for level in [SecurityLevel::NoAuthNoPriv, SecurityLevel::AuthPriv] {
        for config in [DecodeConfig::DEFAULT, DecodeConfig::STRICT, targeted] {
            v3_value_policy_is_applied_to_plaintext_and_decrypted_scoped_pdus(level, config).await;
        }
    }
}

async fn v3_udp_discovery_suffix_policy(config: DecodeConfig) {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let discovery_engine = engine.clone();
    let response_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine,
        vec![
            ScriptStep::replies(move |request| {
                let response = V3ReplyBuilder::report_to(
                    request,
                    &discovery_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .build()?;
                let decoy = V3ReplyBuilder::report_to(
                    request,
                    &discovery_engine,
                    report_oids::unknown_engine_ids(),
                    2,
                )
                .msg_id(request.global_data.msg_id().wrapping_add(1))
                .build()?;
                let mut suffixed = response.to_vec();
                suffixed.extend_from_slice(&decoy);
                Ok(if !config.trailing_bytes {
                    vec![Bytes::from(suffixed), response]
                } else {
                    vec![Bytes::from(suffixed)]
                })
            }),
            response_step(response_engine, "discovery suffix policy"),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .decode_config(config)
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    let requests = log.snapshot();
    let peer_result = peer.finish().await;

    assert!(peer_result.is_ok(), "peer failed: {peer_result:?}");
    assert_eq!(
        result.varbinds[0].value.as_str(),
        Some("discovery suffix policy")
    );
    assert_eq!(
        requests.len(),
        2,
        "rejecting a suffixed discovery candidate must not resend discovery"
    );
}

#[tokio::test]
async fn v3_udp_discovery_obeys_suffix_policy() {
    v3_udp_discovery_suffix_policy(DecodeConfig::default()).await;
    v3_udp_discovery_suffix_policy(DecodeConfig::STRICT).await;
}

#[tokio::test]
async fn v3_strict_get_and_bulk_walk_reject_null_results() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let reply = || {
        let engine = engine.clone();
        let binding = VarBind::null(oid.clone());
        ScriptStep::reply(move |request| {
            V3ReplyBuilder::response_to(request, &engine)
                .varbinds(vec![binding.clone()])
                .build()
        })
    };
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![discovery_step(engine.clone()), reply(), reply()],
        100,
        true,
    );
    let mut config = client_config(auth_for(level), Retry::none(), false);
    config.response_shape_policy = crate::ResponseShapePolicy::Strict;
    let client = Client::new(transport, config).unwrap();
    assert!(matches!(
        *client.get(&oid).await.unwrap_err(),
        Error::ResponseShape { .. }
    ));
    let mut walk = client.bulk_walk(oid!(1, 3, 6, 1, 2, 1, 1), 1).unwrap();
    assert!(matches!(
        *walk.next().await.unwrap().unwrap_err(),
        Error::BulkResponseShape { .. }
    ));
}

#[tokio::test]
async fn v3_custom_transport_rejects_unauthenticated_candidate_then_accepts_response() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::replies(move |request| {
                let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                    .oid
                    .clone();
                let rejected = V3ReplyBuilder::response_to(request, &response_engine)
                    .security_level(SecurityLevel::NoAuthNoPriv)
                    .context_name("wrong-context")
                    .varbinds(vec![VarBind::new(
                        oid.clone(),
                        Value::OctetString(Bytes::from_static(b"rejected")),
                    )])
                    .build()?;
                let accepted = V3ReplyBuilder::response_to(request, &response_engine)
                    .varbinds(vec![VarBind::new(
                        oid,
                        Value::OctetString(Bytes::from_static(b"accepted")),
                    )])
                    .build()?;
                Ok(vec![rejected, accepted])
            }),
        ],
        100,
        true,
    );
    let log = transport.log();
    let client = custom_client(transport, level, None);

    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(result.varbinds[0].value.as_str(), Some("accepted"));
    assert_eq!(log.len(), 2, "candidate rejection must not resend");
}

#[tokio::test]
async fn rejected_candidate_then_valid_set_error_is_accepted_without_resend() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::replies(move |request| {
                let rejected = V3ReplyBuilder::response_to(request, &response_engine)
                    .context_name("wrong-context")
                    .key_engine_id("wrong-signing-engine")
                    .build()?;
                let mut echo = request.scoped_pdu.as_ref().unwrap().pdu.varbinds().to_vec();
                echo.reverse();
                let accepted = V3ReplyBuilder::response_to(request, &response_engine)
                    .error_status(ErrorStatus::WrongType.as_i32())
                    .error_index(2)
                    .varbinds(echo)
                    .build()?;
                Ok(vec![rejected, accepted])
            }),
        ],
        100,
        true,
    );
    let log = transport.log();
    let client = custom_client(transport, level, Some("requested-context"));

    let second_oid = oid!(1, 3, 6, 1, 2, 1, 1, 6, 0);
    let error = client
        .set_many(&[
            (oid!(1, 3, 6, 1, 2, 1, 1, 4, 0), Value::Integer(7)),
            (second_oid.clone(), Value::Integer(8)),
        ])
        .await
        .unwrap_err();
    let Error::Snmp {
        status: ErrorStatus::WrongType,
        location: SnmpErrorLocation::Binding { index, oid },
        metadata,
        ..
    } = error.as_ref()
    else {
        panic!("expected indexed wrongType, got {error:?}");
    };
    assert_eq!(index.get(), 2);
    assert_eq!(oid.as_ref(), &second_oid);
    let [discovery, response] = metadata.received_messages.as_slice() else {
        panic!("expected the discovery Report and accepted Response");
    };
    assert_eq!(discovery.pdu_type, async_snmp::PduType::Report);
    assert_eq!(response.pdu_type, async_snmp::PduType::Response);
    assert_eq!(discovery.error_status, None);
    assert_eq!(response.error_status, Some(ErrorStatus::WrongType));
    assert_eq!(log.len(), 2, "candidate rejection must not resend");
}

#[tokio::test(start_paused = true)]
async fn aes_padded_reply_uses_the_client_decode_policy() {
    // The original JetDirect example (61 + 3) fits both alignments.
    for padding in [&[0; 3], &[3; 3], &[0x81, 0x42, 0xff]] {
        padded_reply_uses_the_client_decode_policy(PrivProtocol::Aes128, b"response", padding)
            .await;
    }

    // JetDirect also pads 193 octets to 200 (#48). The 16-octet rule gives 208.
    for padding in [&[0; 7][..], &[0xab; 7], &[0xab; 15]] {
        padded_reply_uses_the_client_decode_policy(PrivProtocol::Aes128, &[b'x'; 135], padding)
            .await;
    }
}

#[cfg(feature = "crypto-rustcrypto")]
#[tokio::test(start_paused = true)]
async fn des_family_padded_reply_uses_the_client_decode_policy() {
    // PySNMP adds a full zero block to this 56-octet scoped Response for
    // both protocols. GoSNMP v1.47.0 does the same for DES.
    for protocol in [PrivProtocol::Des, PrivProtocol::Des3] {
        for padding in [&[0; 8], &[0x81, 0x42, 0xff, 0, 1, 2, 3, 4]] {
            padded_reply_uses_the_client_decode_policy(protocol, b"pad", padding).await;
        }
    }
}

async fn padded_reply_uses_the_client_decode_policy(
    protocol: PrivProtocol,
    value: &'static [u8],
    padding: &'static [u8],
) {
    let user = UsmConfig::new(USERNAME)
        .auth_priv(AuthProtocol::Sha256, AUTH_PASSWORD, protocol, PRIV_PASSWORD)
        .unwrap();
    let engine = TestV3Engine::new(Bytes::from_static(ENGINE_ID))
        .boots_time(7, 100)
        .user(user.clone());
    let target_oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    for decode_config in [DecodeConfig::DEFAULT, DecodeConfig::STRICT] {
        let reply_engine = engine.clone();
        let reply_oid = target_oid.clone();
        let transport = ScriptedTransport::new(
            engine.clone(),
            vec![
                discovery_step(engine.clone()),
                ScriptStep::reply(move |request| {
                    V3ReplyBuilder::response_to(request, &reply_engine)
                        .varbinds(vec![VarBind::new(
                            reply_oid,
                            Value::OctetString(Bytes::from_static(value)),
                        )])
                        .scoped_pdu_padding(padding)
                        .build()
                }),
            ],
            100,
            false,
        );
        let mut config = client_config(user.clone().into(), Retry::none(), false);
        if protocol.is_des_family() {
            config.des_salt_state = Some(
                async_snmp::DesSaltState::install(|_| Ok::<(), std::convert::Infallible>(()))
                    .unwrap(),
            );
        }
        config.decode_config = decode_config;
        let client = Client::new(transport, config).unwrap();
        let result = client.get(&target_oid).await;

        if decode_config == DecodeConfig::DEFAULT {
            let response = result.unwrap();
            assert_eq!(
                response.varbinds[0].value,
                Value::OctetString(Bytes::from_static(value))
            );
            let expected = async_snmp::DecodeAnomaly::ScopedPduNonstandardPadding {
                protocol,
                padding_length: padding.len(),
            };
            assert_eq!(
                response.metadata.decode_anomalies().collect::<Vec<_>>(),
                [&expected]
            );
        } else {
            let error = result.unwrap_err();
            let Error::Timeout(timeout) = error.exchange_source() else {
                panic!("expected timeout, got {error}");
            };
            let summary = timeout.rejections().expect("rejection evidence");
            assert_eq!(summary.count(), 1);
            let rejection = summary.representative();
            assert!(rejection.hmac_verified());
            assert_eq!(rejection.stage(), RejectionStage::ScopedPdu);
            let RejectionReason::Decode(decode) = rejection.reason() else {
                panic!("expected a scoped-PDU decode error");
            };
            assert_eq!(decode.origin, DecodeErrorOrigin::DecryptedScopedPdu);
            assert_eq!(
                decode.kind,
                DecodeErrorKind::TrailingData {
                    remaining: padding.len()
                }
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn timeout_retains_verified_decode_rejection_across_retry_and_deadline() {
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level);
    let strict_reply_engine = engine.clone();
    let second_reply_engine = engine.clone();
    let target_oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let reply_oid = target_oid.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &strict_reply_engine)
                    .varbinds(vec![VarBind::new(reply_oid, Value::Integer(9))])
                    .first_integer_value_content(Bytes::from_static(&[0, 0, 9]))
                    .build()
            }),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &second_reply_engine)
                    .security_level(SecurityLevel::NoAuthNoPriv)
                    .build()
            }),
        ],
        100,
        false,
    )
    .wait_after_rejection();
    let peer = transport.peer_addr();
    let log = transport.log();
    let mut config = client_config(
        auth_for(level),
        Retry::fixed(1, Duration::from_millis(5)).unwrap(),
        false,
    );
    config.decode_config = DecodeConfig::STRICT;
    config.request_timeout = Duration::from_millis(50);
    config.exchange_timeout = Some(Duration::from_millis(70));
    let client = Client::new(transport, config).unwrap();
    let started = tokio::time::Instant::now();

    let error = client.get(&target_oid).await.unwrap_err();

    assert_eq!(
        tokio::time::Instant::now() - started,
        Duration::from_millis(70)
    );
    assert_eq!(error.kind(), ErrorKind::Timeout);
    let Error::Timeout(timeout) = error.exchange_source() else {
        panic!("expected timeout, got {error}");
    };
    assert_eq!(timeout.retries(), 1);
    let summary = timeout.rejections().expect("rejection evidence");
    assert_eq!(summary.count(), 2);
    let representative = summary.representative();
    assert!(representative.hmac_verified());
    assert_eq!(representative.stage(), RejectionStage::ScopedPdu);
    assert_eq!(representative.peer(), peer);
    assert_eq!(representative.transport(), TransportKind::Udp);
    let requests = log.snapshot();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        representative.message_id(),
        Some(requests[1].global_data.msg_id())
    );
    assert_eq!(
        representative.request_id(),
        Some(requests[1].scoped_pdu.as_ref().unwrap().pdu.request_id())
    );
    let RejectionReason::Decode(decode) = representative.reason() else {
        panic!("expected client decode evidence");
    };
    assert_eq!(decode.origin, DecodeErrorOrigin::DecryptedScopedPdu);
    assert_eq!(decode.offset, 53);
    assert_eq!(decode.kind, DecodeErrorKind::RedundantIntegerSignOctets);
    assert_eq!(decode.peer, Some(peer));
}

#[tokio::test]
async fn v3_timeout_reports_supported_version_mismatch() {
    use async_snmp::message::CommunityMessage;
    use async_snmp::pdu::ResponsePdu;

    let level = SecurityLevel::NoAuthNoPriv;
    for during_discovery in [true, false] {
        for version in [CommunityVersion::V1, CommunityVersion::V2c] {
            let engine = engine_for(level);
            let response = ResponsePdu::success(version.into(), 0, Vec::new()).unwrap();
            let response = CommunityMessage::new(version, "public", response)
                .unwrap()
                .encode()
                .unwrap();
            let mut steps = Vec::new();
            if !during_discovery {
                steps.push(discovery_step(engine.clone()));
            }
            steps.push(ScriptStep::bytes(response));
            let client = custom_client(
                ScriptedTransport::new(engine, steps, 100, false),
                level,
                None,
            );

            let error = client
                .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
                .await
                .unwrap_err();
            let Error::Timeout(timeout) = error.exchange_source() else {
                panic!("expected timeout, got {error}");
            };
            let representative = timeout
                .rejections()
                .expect("rejection evidence")
                .representative();
            assert_eq!(representative.stage(), RejectionStage::Envelope);
            assert_eq!(representative.reason(), &RejectionReason::VersionMismatch);
            assert_eq!(representative.message_id(), None);
        }
    }
}

#[tokio::test]
async fn v3_timeout_retains_decoded_header_id_on_envelope_error() {
    let level = SecurityLevel::NoAuthNoPriv;
    let message_id = 12345;
    for during_discovery in [true, false] {
        let engine = engine_for(level);
        let mut steps = Vec::new();
        if !during_discovery {
            steps.push(discovery_step(engine.clone()));
        }
        let reply_engine = engine.clone();
        steps.push(ScriptStep::reply(move |request| {
            let builder = if during_discovery {
                V3ReplyBuilder::report_to(
                    request,
                    &reply_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
            } else {
                V3ReplyBuilder::response_to(request, &reply_engine)
            };
            let mut response = builder.msg_id(message_id).build()?.to_vec();
            response.push(0);
            Ok(Bytes::from(response))
        }));
        let mut config = client_config(auth_for(level), Retry::none(), false);
        config.decode_config = DecodeConfig::STRICT;
        let client =
            Client::new(ScriptedTransport::new(engine, steps, 100, false), config).unwrap();

        let error = client
            .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
            .await
            .unwrap_err();
        let Error::Timeout(timeout) = error.exchange_source() else {
            panic!("expected timeout, got {error}");
        };
        let representative = timeout
            .rejections()
            .expect("rejection evidence")
            .representative();
        assert_eq!(representative.stage(), RejectionStage::Envelope);
        assert_eq!(representative.message_id(), Some(message_id));
        let RejectionReason::Decode(decode) = representative.reason() else {
            panic!("expected decode error, got {:?}", representative.reason());
        };
        assert_eq!(decode.kind, DecodeErrorKind::TrailingData { remaining: 1 });
    }
}

#[tokio::test(start_paused = true)]
async fn v3_exchange_deadline_prevents_retry_after_late_backoff_wakeup() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![discovery_step(engine), ScriptStep::silence()],
        100,
        false,
    );
    let log = transport.log();
    let budget = Duration::from_millis(5);
    let mut config = client_config(
        auth_for(level),
        Retry::fixed(1, Duration::from_millis(2)).unwrap(),
        false,
    );
    config.exchange_timeout = Some(budget);
    let client = Client::new(transport, config).unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let operation = client.get(&oid);
    tokio::pin!(operation);
    assert!(futures::poll!(operation.as_mut()).is_pending());
    assert_eq!(log.len(), 2);

    tokio::time::advance(budget).await;
    let error = operation.await.unwrap_err();
    assert!(matches!(error.exchange_source(), Error::Timeout(timeout) if timeout.retries() == 0));
    assert_eq!(log.len(), 2);
}

#[tokio::test]
async fn set_context_mismatch_publishes_time_and_retires_reports_without_resending() {
    assert_set_msg_id_retired(
        |reply| reply.context_name("wrong-context"),
        RejectionReason::ContextNameMismatch,
    )
    .await;
}

#[tokio::test]
async fn set_request_id_mismatch_publishes_time_and_retires_reports_without_resending() {
    assert_set_msg_id_retired(
        |reply| reply.request_id(999_999),
        RejectionReason::UnexpectedRequestId,
    )
    .await;
}

async fn assert_set_msg_id_retired(
    mismatch: fn(V3ReplyBuilder) -> V3ReplyBuilder,
    reason: RejectionReason,
) {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::replies(move |request| {
                let rejected = mismatch(V3ReplyBuilder::response_to(request, &response_engine))
                    .engine_time(300)
                    .build()?;
                let correction = V3ReplyBuilder::report_to(
                    request,
                    &response_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .security_level(level)
                .engine_time(600)
                .build()?;
                let late = V3ReplyBuilder::response_to(request, &response_engine)
                    .engine_time(300)
                    .build()?;
                Ok(vec![rejected, correction, late])
            }),
            response_step(engine.boots_time(7, 280), "next request"),
        ],
        100,
        true,
    );
    let log = transport.log();
    let client = custom_client(transport, level, Some("requested-context"));
    let target = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let error = client.set(&target, Value::Integer(7)).await.unwrap_err();
    assert_eq!(
        log.len(),
        2,
        "a retired Report must not trigger another SET"
    );
    let Error::Timeout(timeout) = error.exchange_source() else {
        panic!("expected timeout, got {error}");
    };
    assert_eq!(timeout.retries(), 0);
    let summary = timeout.rejections().unwrap();
    assert_eq!(summary.count(), 1);
    assert!(summary.representative().hmac_verified());
    assert_eq!(summary.representative().reason(), &reason);

    let result = client.get(&target).await.unwrap();
    assert_eq!(result.varbinds[0].value.as_str(), Some("next request"));
    let time = log.snapshot()[2].usm.engine_time();
    assert!((300..600).contains(&time));
}

#[tokio::test]
async fn authenticated_inform_ignores_an_ack_from_another_port() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::reply_from_other_source(move |request| {
                V3ReplyBuilder::response_to(request, &engine).build()
            }),
        ],
    )
    .await;
    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let scope = async_snmp::ScopedContext::new("origin-engine", "").unwrap();
    let error = client
        .send_inform_with_scope(&scope, &oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), 0, vec![])
        .await
        .unwrap_err();
    assert!(matches!(
        error.exchange_source(),
        async_snmp::Error::Timeout(_)
    ));
    assert_eq!(
        error.response_metadata().unwrap().received_messages.len(),
        1
    );
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn v3_inform_missing_scope_fails_before_discovery() {
    let level = SecurityLevel::AuthNoPriv;
    let transport = ScriptedTransport::new(engine_for(level), vec![], 100, true);
    let log = transport.log();
    let client = custom_client(transport, level, Some("context-name-alone"));
    let result = client
        .send_inform(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), 0, vec![])
        .await;
    assert!(matches!(result, Err(error) if matches!(*error, async_snmp::Error::Config(_))));
    assert_eq!(log.len(), 0);
}

#[tokio::test]
async fn v3_inform_error_identifies_generated_trap_oid_binding() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &engine)
                    .error_status(ErrorStatus::GenErr.as_i32())
                    .error_index(2)
                    .varbinds(vec![])
                    .build()
            }),
        ],
        100,
        true,
    );
    let client = custom_client(transport, level, None);
    let scope =
        async_snmp::ScopedContext::new("inform-originating-engine", "notify-context").unwrap();
    let error = client
        .send_inform_with_scope(&scope, &oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), 0, vec![])
        .await
        .unwrap_err();
    let Error::Snmp {
        status: ErrorStatus::GenErr,
        location: SnmpErrorLocation::Binding { index, oid },
        ..
    } = error.as_ref()
    else {
        panic!("expected indexed genErr, got {error:?}");
    };
    assert_eq!(index.get(), 2);
    assert_eq!(
        oid.as_ref(),
        &async_snmp::notification::oids::snmp_trap_oid()
    );
}

fn request_id(request: &CapturedV3Request) -> i32 {
    request.scoped_pdu.as_ref().unwrap().pdu.request_id()
}

fn assert_encrypted_retry_and_correction(
    first: &CapturedV3Request,
    retry: &CapturedV3Request,
    correction: &CapturedV3Request,
) {
    assert_eq!(first.scoped_pdu, retry.scoped_pdu);
    assert_ne!(request_id(retry), request_id(correction));
    for (previous, next) in [(first, retry), (retry, correction), (first, correction)] {
        assert_ne!(previous.global_data.msg_id(), next.global_data.msg_id());
        assert_ne!(previous.usm.priv_params(), next.usm.priv_params());
    }
}

#[tokio::test]
async fn v3_inform_keeps_independent_scope_on_timeout_and_clock_correction() {
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level);
    let final_reply_engine = engine.clone();
    let correction_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::silence(),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &correction_engine,
                    async_snmp::v3::report_oids::not_in_time_windows(),
                    1,
                )
                .security_level(SecurityLevel::AuthNoPriv)
                .build()
            }),
            ScriptStep::replies(move |request| {
                let wrong_engine = V3ReplyBuilder::response_to(request, &final_reply_engine)
                    .context_engine_id(Bytes::from_static(ENGINE_ID))
                    .security_level(SecurityLevel::AuthNoPriv)
                    .error_status(ErrorStatus::GenErr.as_i32())
                    .error_index(1)
                    .build()?;
                let wrong_name = V3ReplyBuilder::response_to(request, &final_reply_engine)
                    .context_name("polling-context")
                    .security_level(SecurityLevel::AuthNoPriv)
                    .error_status(ErrorStatus::GenErr.as_i32())
                    .error_index(1)
                    .build()?;
                let acknowledgement =
                    V3ReplyBuilder::response_to(request, &final_reply_engine).build()?;
                Ok(vec![wrong_engine, wrong_name, acknowledgement])
            }),
        ],
    )
    .await;
    let client = Client::builder(peer.addr(), user_for(level))
        .command_context(CommandContext::authoritative("polling-context"))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::fixed(1, Duration::ZERO).unwrap())
        .connect()
        .await
        .unwrap();
    let scope =
        async_snmp::ScopedContext::new("inform-originating-engine", "notify-context").unwrap();
    client
        .send_inform_with_scope(&scope, &oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), 0, vec![])
        .await
        .unwrap();

    let requests = peer.log().snapshot();
    let [discovery, first, retry, correction] = requests.as_slice() else {
        panic!("expected discovery and three Inform transmissions");
    };
    assert!(discovery.usm.engine_id().is_empty());
    for request in [first, retry, correction] {
        assert_eq!(request.usm.engine_id().as_ref(), ENGINE_ID);
        assert_eq!(request.authentication_valid, Some(true));
        let scoped = request.scoped_pdu.as_ref().unwrap();
        assert_eq!(scoped.pdu.pdu_type(), async_snmp::PduType::InformRequest);
        assert_eq!(&scoped.context_engine_id, scope.engine_id());
        assert_eq!(&scoped.context_name, scope.context_name());
    }
    assert_encrypted_retry_and_correction(first, retry, correction);
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn proxy_command_scope_survives_retries_and_shares_gateway_state() {
    let level = SecurityLevel::AuthPriv;
    let gateway = engine_for(level);
    let correction_engine = gateway.clone();
    let reply_engine = gateway.clone();
    let downstream = ScopedContext::new("downstream-b", Bytes::from_static(b"site\xff")).unwrap();
    let other = ScopedContext::new("downstream-c", "").unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let reply_oid = oid.clone();
    let peer = ScriptedV3Peer::udp(
        gateway.clone(),
        vec![
            discovery_step(gateway.clone()),
            ScriptStep::silence(),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &correction_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .context_engine_id(Bytes::from_static(ENGINE_ID))
                .context_name("")
                .security_level(SecurityLevel::AuthNoPriv)
                .build()
            }),
            ScriptStep::replies(move |request| {
                let response = || V3ReplyBuilder::response_to(request, &reply_engine);
                let wrong_authority = response()
                    .engine_id("downstream-b")
                    .key_engine_id(Bytes::from_static(ENGINE_ID))
                    .error_status(ErrorStatus::GenErr.as_i32())
                    .error_index(1)
                    .build()?;
                let wrong_engine = response()
                    .context_engine_id(Bytes::from_static(ENGINE_ID))
                    .security_level(SecurityLevel::AuthNoPriv)
                    .error_status(ErrorStatus::GenErr.as_i32())
                    .error_index(1)
                    .build()?;
                let wrong_name = response()
                    .context_name("other")
                    .security_level(SecurityLevel::AuthNoPriv)
                    .error_status(ErrorStatus::GenErr.as_i32())
                    .error_index(1)
                    .build()?;
                let accepted = response()
                    .varbinds(vec![VarBind::new(reply_oid.clone(), Value::Integer(42))])
                    .build()?;
                Ok(vec![wrong_authority, wrong_engine, wrong_name, accepted])
            }),
            response_step(gateway, "other engine"),
        ],
    )
    .await;

    let cache = Arc::new(EngineCache::new());
    let endpoint = async_snmp::UdpEndpoint::builder().spawn().await.unwrap();
    let builder = Client::builder(peer.addr(), user_for(level))
        .engine_cache(cache.clone())
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::fixed(1, Duration::ZERO).unwrap());
    let first = builder
        .clone()
        .command_context(CommandContext::Explicit(downstream.clone()))
        .build_with(&endpoint)
        .await
        .unwrap();
    let second = builder
        .command_context(CommandContext::Explicit(other.clone()))
        .build_with(&endpoint)
        .await
        .unwrap();

    let response = first.get(&oid).await.unwrap();
    assert_eq!(response.varbinds[0].value, Value::Integer(42));
    assert_eq!(
        cache
            .get((TransportKind::Udp, peer.addr()))
            .unwrap()
            .engine_id()
            .as_ref(),
        ENGINE_ID
    );
    let response = second.get(&oid).await.unwrap();
    assert_eq!(response.varbinds[0].value.as_str(), Some("other engine"));

    let requests = peer.log().snapshot();
    let [probe, initial, retry, corrected, cached] = requests.as_slice() else {
        panic!("expected one USM discovery, three transmissions for B and one for C");
    };
    assert!(probe.usm.engine_id().is_empty());
    let probe_scope = probe.scoped_pdu.as_ref().unwrap();
    assert!(probe_scope.context_engine_id.is_empty());
    assert!(probe_scope.context_name.is_empty());
    for (request, scope) in [
        (initial, &downstream),
        (retry, &downstream),
        (corrected, &downstream),
        (cached, &other),
    ] {
        assert_eq!(request.usm.engine_id().as_ref(), ENGINE_ID);
        assert_eq!(request.authentication_valid, Some(true));
        assert_eq!(
            request.global_data.msg_flags().security_level,
            SecurityLevel::AuthPriv
        );
        let scoped = request.scoped_pdu.as_ref().unwrap();
        assert_eq!(scoped.pdu.pdu_type(), async_snmp::PduType::GetRequest);
        assert_eq!(&scoped.context_engine_id, scope.engine_id());
        assert_eq!(&scoped.context_name, scope.context_name());
    }
    assert_encrypted_retry_and_correction(initial, retry, corrected);
    assert_eq!(corrected.usm.engine_boots(), 7);
    assert_eq!(cached.usm.engine_boots(), 7);
    peer.finish().await.unwrap();
    endpoint.control().shutdown().await;
}

#[tokio::test]
async fn unauthenticated_get_leaves_a_shared_authenticated_clock_intact() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![response_step(engine, "reply")],
        100,
        false,
    );
    let cache = Arc::new(EngineCache::new());
    let target = (TransportKind::Udp, transport.peer_addr());
    let discovered =
        DiscoveredEngine::new(ENGINE_ID, crate::MessageSize::new(1472).unwrap()).unwrap();
    cache
        .seed_authenticated(target, discovered, 7, 123)
        .unwrap();
    let client = Client::with_engine_cache(
        transport.clone(),
        client_config(auth_for(level), Retry::none(), false),
        cache.clone(),
    )
    .unwrap();
    client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();

    let requests = transport.log().snapshot();
    let [get] = requests.as_slice() else {
        panic!("expected one GET without discovery")
    };
    assert_eq!((get.usm.engine_boots(), get.usm.engine_time()), (0, 0));
    let state = cache.get(target).unwrap();
    assert_eq!(state.authenticated_time().unwrap().boots(), 7);
    assert!(state.estimated_boots_time().1 >= 123);
}

#[tokio::test]
async fn v3_live_client_uses_shared_clock_after_transport_mapping_eviction() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            response_step(engine.clone(), "before"),
            response_step(engine.boots_time(8, 200), "after"),
        ],
        100,
        false,
    );
    let cache = Arc::new(EngineCache::new().with_max_capacity(1));
    let client = Client::with_engine_cache(
        transport.clone(),
        client_config(auth_for(level), Retry::none(), false),
        cache.clone(),
    )
    .unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    client.get(&oid).await.unwrap();
    let peer = transport.peer_addr();
    let udp = (TransportKind::Udp, peer);
    let udp_limit = cache.get(udp).unwrap().msg_max_size();

    // TCP learns of a reboot and evicts the UDP mapping for the same engine.
    let tcp = DiscoveredEngine::new(ENGINE_ID, crate::MessageSize::new(484).unwrap()).unwrap();
    assert_ne!(udp_limit, tcp.msg_max_size());
    cache
        .seed_authenticated((TransportKind::Tcp, peer), tcp, 8, 200)
        .unwrap();
    assert!(cache.get(udp).is_none());
    client.get(&oid).await.unwrap();
    assert_eq!(cache.get(udp).unwrap().msg_max_size(), udp_limit);

    let requests = transport.log().snapshot();
    let [_, _, after] = requests.as_slice() else {
        panic!("expected one discovery and two GETs");
    };
    assert_eq!(after.authentication_valid, Some(true));
    assert_eq!(after.usm.engine_boots(), 8);
    assert!(after.usm.engine_time() >= 200);
}

#[tokio::test]
async fn v3_discovery_advertises_active_transport_receive_limit() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let receive_limits = ReceiveLimits::tcp(10 * 1024 * 1024).unwrap();
    let transport = ScriptedTransport::new_with_receive_limits(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            response_step(engine, "custom limit response"),
        ],
        100,
        true,
        receive_limits,
    );
    let log = transport.log();
    let client = custom_client(transport, level, None);

    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(
        result.varbinds[0].value.as_str(),
        Some("custom limit response")
    );

    let requests = log.snapshot();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].global_data.msg_max_size(),
        receive_limits.advertised(),
        "discovery must advertise the active transport capacity"
    );
    assert_eq!(
        requests[1].global_data.msg_max_size(),
        receive_limits.advertised(),
        "established requests must use the same transport capacity"
    );
}

#[tokio::test]
async fn v3_response_capacity_bounds_subsequent_reads_and_atomic_sets() {
    let root = oid!(1, 3, 6, 1, 2, 1, 1, 1);
    let oids: Vec<_> = (1..=40).map(|i| root.child(i)).collect();
    for level in [
        SecurityLevel::NoAuthNoPriv,
        SecurityLevel::AuthNoPriv,
        SecurityLevel::AuthPriv,
    ] {
        let mut engine = engine_for(level);
        engine.msg_max_size = 1472;
        let mut small = engine.clone();
        small.msg_max_size = 484;
        let mut steps = vec![
            discovery_step(engine.clone()),
            response_step(small, "smaller limit"),
        ];
        // Each reply advertises 1472 again. Only rediscovery lifts the limit.
        for _ in 0..4 {
            let engine = engine.clone();
            steps.push(ScriptStep::reply(move |request| {
                let pdu = &request.scoped_pdu.as_ref().unwrap().pdu;
                let bindings = pdu
                    .varbinds()
                    .iter()
                    .map(|vb| {
                        let oid = if pdu.pdu_type() == crate::PduType::GetNextRequest {
                            vb.oid.child(0)
                        } else {
                            vb.oid.clone()
                        };
                        VarBind::new(oid, Value::Integer(1))
                    })
                    .collect();
                V3ReplyBuilder::response_to(request, &engine)
                    .varbinds(bindings)
                    .build()
            }));
        }
        steps.push(discovery_step(engine.clone()));
        let set_engine = engine.clone();
        steps.push(ScriptStep::reply(move |request| {
            V3ReplyBuilder::response_to(request, &set_engine).build()
        }));
        let peer = ScriptedV3Peer::udp(engine, steps).await;
        let client = Client::builder(peer.addr(), Auth::Usm(user_for(level)))
            .retry(Retry::none())
            .request_timeout(Duration::from_secs(1))
            .max_oids_per_request(64)
            .connect()
            .await
            .unwrap();
        client.get(&oids[0]).await.unwrap();
        let reads = client.clone().get_many(&oids).await.unwrap();
        assert!(reads.varbinds.iter().map(|vb| &vb.oid).eq(&oids));
        let next = client.get_next_many(&oids).await.unwrap();
        let successors: Vec<_> = oids.iter().map(|oid| oid.child(0)).collect();
        assert!(next.varbinds.iter().map(|vb| &vb.oid).eq(&successors));

        let log = peer.log();
        for request in &log.snapshot()[2..] {
            assert!(
                request.encoded_len <= 484,
                "{level:?}: {} bytes",
                request.encoded_len
            );
            assert_eq!(
                request.scoped_pdu.as_ref().unwrap().pdu.varbinds().len(),
                20
            );
        }

        let large = Value::OctetString(Bytes::from(vec![1; 600]));
        let error = client.set(&oids[0], large.clone()).await.unwrap_err();
        assert!(matches!(
            *error,
            Error::OutboundMessageTooLarge { limit: 484, .. }
        ));
        assert_eq!(log.len(), 6, "oversized SET reached the peer");
        client.rediscover_engine().await.unwrap();
        client.set(&oids[0], large).await.unwrap();
        peer.finish().await.unwrap();
    }
}

#[tokio::test]
async fn v3_response_capacity_from_too_big_is_shared_only_for_authenticated_targets() {
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    for level in [SecurityLevel::NoAuthNoPriv, SecurityLevel::AuthNoPriv] {
        let mut engine = engine_for(level);
        engine.msg_max_size = 1472;
        let transport = ScriptedTransport::new(
            engine.clone(),
            vec![
                discovery_step(engine.clone()),
                ScriptStep::reply(move |request| {
                    V3ReplyBuilder::response_to(request, &engine)
                        .msg_max_size(484)
                        .error_status(ErrorStatus::TooBig.as_i32())
                        .varbinds(vec![])
                        .build()
                }),
            ],
            100,
            false,
        );
        let cache = Arc::new(EngineCache::new());
        let target = transport.peer_addr();
        let aliases = [
            (TransportKind::Tcp, target),
            (TransportKind::Udp, "127.0.0.1:162".parse().unwrap()),
        ];
        for alias in aliases {
            cache
                .insert_discovered(
                    alias,
                    DiscoveredEngine::new(ENGINE_ID, crate::MessageSize::new(1472).unwrap())
                        .unwrap(),
                )
                .unwrap();
        }
        let client = Client::with_engine_cache(
            transport,
            client_config(Auth::Usm(user_for(level)), Retry::none(), false),
            cache.clone(),
        )
        .unwrap();
        let error = client.get(&oid).await.unwrap_err();
        assert!(matches!(
            *error,
            Error::Snmp {
                status: ErrorStatus::TooBig,
                ..
            }
        ));
        let error = client
            .set(&oid, Value::OctetString(Bytes::from(vec![0; 600])))
            .await
            .unwrap_err();
        assert!(matches!(
            *error,
            Error::OutboundMessageTooLarge { limit: 484, .. }
        ));
        let target_state = cache.get((TransportKind::Udp, target)).unwrap();
        assert_eq!(
            target_state.msg_max_size(),
            if level.requires_auth() { 484 } else { 1472 }
        );
        for alias in aliases {
            assert_eq!(cache.get(alias).unwrap().msg_max_size(), 1472);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn v3_late_ordinary_discovery_preserves_an_authenticated_capacity_decrease() {
    let level = SecurityLevel::AuthNoPriv;
    let mut engine = engine_for(level);
    engine.msg_max_size = 1472;
    let delayed = engine.clone();
    let mut small = engine.clone();
    small.msg_max_size = 484;
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            ScriptStep::delayed_reply(Duration::from_millis(50), move |request| {
                V3ReplyBuilder::report_to(request, &delayed, report_oids::unknown_engine_ids(), 1)
                    .build()
            }),
            discovery_step(engine),
            response_step(small, "smaller"),
        ],
        100,
        false,
    );
    let log = transport.log();
    let target = (TransportKind::Udp, transport.peer_addr());
    let cache = Arc::new(EngineCache::new());
    // Different decode policies start independent discovery exchanges.
    let mut config = client_config(Auth::Usm(user_for(level)), Retry::none(), false);
    let reader =
        Client::with_engine_cache(transport.clone(), config.clone(), cache.clone()).unwrap();
    config.decode_config = DecodeConfig::STRICT;
    let writer = Client::with_engine_cache(transport, config, cache.clone()).unwrap();

    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let set = writer.set(&oid, Value::OctetString(Bytes::from(vec![1; 600])));
    tokio::pin!(set);
    assert!(futures::poll!(set.as_mut()).is_pending());
    assert_eq!(log.len(), 1);
    reader.get(&oid).await.unwrap();
    assert_eq!(cache.get(target).unwrap().msg_max_size(), 484);

    let error = set.await.unwrap_err();
    assert!(matches!(
        error.exchange_source(),
        Error::OutboundMessageTooLarge { limit: 484, .. }
    ));
    assert_eq!(cache.get(target).unwrap().msg_max_size(), 484);
    assert_eq!(log.len(), 3, "oversized SET reached the peer");
}

#[tokio::test(start_paused = true)]
async fn v3_late_response_preserves_explicit_rediscovery_by_an_independent_client() {
    let level = SecurityLevel::AuthNoPriv;
    let mut engine = engine_for(level);
    engine.msg_max_size = 1472;
    let delayed = engine.clone();
    let echo = engine.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::delayed_reply(Duration::from_millis(50), move |request| {
                V3ReplyBuilder::response_to(request, &delayed)
                    .msg_max_size(484)
                    .build()
            }),
            discovery_step(engine.clone()),
            ScriptStep::reply(move |request| V3ReplyBuilder::response_to(request, &echo).build()),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &engine)
                    .msg_max_size(900)
                    .build()
            }),
        ],
        100,
        false,
    );
    let target = (TransportKind::Udp, transport.peer_addr());
    let cache = Arc::new(EngineCache::new());
    let config = client_config(Auth::Usm(user_for(level)), Retry::none(), false);
    let reader =
        Client::with_engine_cache(transport.clone(), config.clone(), cache.clone()).unwrap();
    let writer = Client::with_engine_cache(transport, config, cache.clone()).unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let get = reader.get(&oid);
    tokio::pin!(get);
    assert!(futures::poll!(get.as_mut()).is_pending());
    writer.rediscover_engine().await.unwrap();
    get.await.unwrap();

    assert_eq!(cache.get(target).unwrap().msg_max_size(), 1472);
    writer
        .set(&oid, Value::OctetString(Bytes::from(vec![1; 600])))
        .await
        .unwrap();
    // A new request by the original client can lower the replacement mapping.
    reader.get(&oid).await.unwrap();
    assert_eq!(cache.get(target).unwrap().msg_max_size(), 900);
}

#[tokio::test(start_paused = true)]
async fn v3_set_preserves_timeout_when_a_smaller_limit_prevents_retry() {
    let level = SecurityLevel::AuthNoPriv;
    let mut engine = engine_for(level);
    engine.msg_max_size = 1472;
    let mut small = engine.clone();
    small.msg_max_size = 484;
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::silence(),
            response_step(small, "smaller"),
        ],
        100,
        false,
    );
    let log = transport.log();
    let retry = Retry::fixed(1, Duration::from_secs(1)).unwrap();
    let client = Client::new(
        transport,
        client_config(Auth::Usm(user_for(level)), retry, false),
    )
    .unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let value = Value::OctetString(Bytes::from(vec![1; 600]));
    let set = client.set(&oid, value.clone());
    tokio::pin!(set);
    assert!(futures::poll!(set.as_mut()).is_pending());
    assert_eq!(log.len(), 2);
    assert!(log.snapshot()[1].encoded_len > 484);
    client.get(&oid).await.unwrap();
    let error = set.await.unwrap_err();
    let Error::Timeout(timeout) = error.exchange_source() else {
        panic!("expected timeout after a transmitted SET, got {error}");
    };
    assert_eq!(timeout.retries(), 0);
    assert_eq!(
        error.response_metadata().unwrap().received_messages.len(),
        1
    );

    // The same size failure on an initial attempt is a local error.
    let error = client.set(&oid, value).await.unwrap_err();
    assert!(matches!(
        *error,
        Error::OutboundMessageTooLarge { limit: 484, .. }
    ));
    assert_eq!(
        log.len(),
        3,
        "only discovery, original SET and GET should reach the peer"
    );
}

#[tokio::test]
async fn v3_response_capacity_ignores_off_target_and_uncorrelated_replies() {
    let level = SecurityLevel::AuthNoPriv;
    let mut engine = engine_for(level);
    engine.msg_max_size = 1472;
    let mut small = engine.clone();
    small.msg_max_size = 484;
    let alternate = small.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::reply_from_other_source(move |request| {
                V3ReplyBuilder::response_to(request, &alternate).build()
            }),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &small)
                    .context_name("wrong")
                    .build()
            }),
            ScriptStep::reply(move |request| V3ReplyBuilder::response_to(request, &engine).build()),
        ],
    )
    .await;
    let cache = Arc::new(EngineCache::new());
    let client = Client::builder(peer.addr(), Auth::Usm(user_for(level)))
        .engine_cache(cache.clone())
        .retry(Retry::none())
        .request_timeout(LOOPBACK_TIMEOUT)
        .connect()
        .await
        .unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    client.get(&oid).await.unwrap();
    let error = client.get(&oid).await.unwrap_err();
    let Error::Timeout(timeout) = error.exchange_source() else {
        panic!("expected rejected context, got {error}");
    };
    assert_eq!(
        timeout.rejections().unwrap().representative().reason(),
        &RejectionReason::ContextNameMismatch
    );
    assert_eq!(
        cache
            .get((TransportKind::Udp, peer.addr()))
            .unwrap()
            .msg_max_size(),
        1472
    );
    client
        .set(&oid, Value::OctetString(Bytes::from(vec![0; 600])))
        .await
        .unwrap();
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn short_authority_supports_authenticated_commands_proxy_contexts_and_informs() {
    let level = SecurityLevel::AuthPriv;
    let id = Bytes::from_static(&[0, 0x80, 0, 1]);
    let engine = TestV3Engine::new(id.clone())
        .boots_time(7, 100)
        .user(user_for(level));
    let time_engine = engine.clone();
    let reply_engine = engine.clone();
    let inform_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &time_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .security_level(SecurityLevel::AuthNoPriv)
                .build()
            }),
            ScriptStep::replies(move |request| {
                let response = || V3ReplyBuilder::response_to(request, &reply_engine);
                let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                    .oid
                    .clone();
                let wrong_id = response()
                    .engine_id("wxyz")
                    .key_engine_id(reply_engine.engine_id.clone())
                    .varbinds(vec![VarBind::new(oid.clone(), Value::Integer(10))])
                    .build()?;
                let mut wrong_mac = response()
                    .varbinds(vec![VarBind::new(oid.clone(), Value::Integer(20))])
                    .build()?
                    .to_vec();
                let (offset, _) =
                    async_snmp::v3::UsmSecurityParams::find_auth_params_offset(&wrong_mac).unwrap();
                wrong_mac[offset] ^= 1;
                let valid = response()
                    .varbinds(vec![VarBind::new(oid, Value::Integer(30))])
                    .build()?;
                Ok(vec![wrong_id, Bytes::from(wrong_mac), valid])
            }),
            response_step(engine, "downstream"),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &inform_engine).build()
            }),
        ],
    )
    .await;

    let endpoint = async_snmp::UdpEndpoint::builder().spawn().await.unwrap();
    let cache = Arc::new(EngineCache::new());
    let builder = Client::builder(peer.addr(), user_for(level))
        .remote_engine_id_policy(RemoteEngineIdPolicy::AllowShort)
        .engine_cache(cache.clone())
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none());
    let client = builder.clone().build_with(&endpoint).await.unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let answer = client.get(&oid).await.unwrap();
    assert_eq!(answer.varbinds[0].value, Value::Integer(30));
    assert_eq!(
        cache
            .get((TransportKind::Udp, peer.addr()))
            .unwrap()
            .authenticated_time()
            .unwrap()
            .boots(),
        7
    );
    let downstream = ScopedContext::new("downstream", "virtual").unwrap();
    let proxy = builder
        .command_context(CommandContext::Explicit(downstream.clone()))
        .decode_config(DecodeConfig::STRICT)
        .build_with(&endpoint)
        .await
        .unwrap();
    assert_eq!(
        proxy.get(&oid).await.unwrap().varbinds[0].value.as_str(),
        Some("downstream")
    );
    let origin = ScopedContext::new("origin", "notify").unwrap();
    client
        .send_inform_with_scope(&origin, &oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), 0, vec![])
        .await
        .unwrap();

    let requests = peer.log().snapshot();
    let [probe, initial, corrected, proxied, inform] = requests.as_slice() else {
        panic!("expected discovery and four transmissions")
    };
    assert!(probe.usm.engine_id().is_empty());
    for (request, scope) in [
        (initial, &id),
        (corrected, &id),
        (proxied, downstream.engine_id()),
        (inform, origin.engine_id()),
    ] {
        assert_eq!(request.usm.engine_id(), &id);
        assert_eq!(request.authentication_valid, Some(true));
        assert_eq!(
            &request.scoped_pdu.as_ref().unwrap().context_engine_id,
            scope
        );
    }
    assert_eq!(initial.usm.engine_boots(), 0);
    assert_eq!(corrected.usm.engine_boots(), 7);
    peer.finish().await.unwrap();
    endpoint.control().shutdown().await;
}

#[cfg(feature = "agent")]
#[tokio::test]
async fn managed_inform_binds_final_keys_to_one_short_authority_on_a_shared_listener() {
    use async_snmp::{
        Agent, AuthoritativeEngine, LocalizedUsmKeys, NotificationCredentials, NotificationRequest,
        NotificationUsm, UsmSecurityContext, UsmUserEntry,
    };
    let level = SecurityLevel::AuthPriv;
    let authority = RemoteEngineIdPolicy::AllowShort.admit("abcd").unwrap();
    let user = user_for(level);
    let keys = user.provision_remote_keys(authority.clone()).unwrap();
    let (auth, auth_key) = keys.authentication();
    let (privacy, privacy_key) = keys.privacy().unwrap();
    let imported = LocalizedUsmKeys::from_remote_bytes(
        authority.clone(),
        (auth, auth_key.to_vec()),
        Some((privacy, privacy_key.to_vec())),
        user.crypto_backend().unwrap(),
    )
    .unwrap();
    assert_eq!(imported.authentication(), keys.authentication());
    assert_eq!(imported.privacy(), keys.privacy());
    assert!(
        UsmSecurityContext::new([UsmUserEntry::localized(USERNAME, imported.clone())]).is_err()
    );

    let engine = TestV3Engine::new(authority.as_bytes().clone()).user(user);
    let discovery = engine.clone();
    let receiver = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            ScriptStep::replies(move |request| {
                let report = || {
                    V3ReplyBuilder::report_to(
                        request,
                        &discovery,
                        report_oids::unknown_engine_ids(),
                        1,
                    )
                };
                Ok(vec![report().engine_id("wxyz").build()?, report().build()?])
            }),
            ScriptStep::reply(move |request| V3ReplyBuilder::response_to(request, &engine).build()),
        ],
    )
    .await;
    let local =
        AuthoritativeEngine::install("originator", |_| Ok::<_, std::convert::Infallible>(()))
            .unwrap();
    let inform_user = NotificationUsm::localized(USERNAME, imported);
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .authoritative_engine(local)
        .allow_all_access()
        .udp_manager()
        .spawn()
        .await
        .unwrap();

    let sender = agent
        .notification_sender()
        .inform_timeout(LOOPBACK_TIMEOUT)
        .inform_retry(Retry::none())
        .build(
            agent
                .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
                .unwrap()
                .handle(receiver.addr())
                .unwrap(),
            NotificationCredentials::v3_with_inform_policy(
                None,
                inform_user.clone(),
                RemoteEngineIdPolicy::AllowShort,
            ),
        )
        .unwrap();
    let listener = &agent.bound_addresses()[0];
    let udp_peer = agent
        .udp_endpoint(listener.endpoint_id)
        .unwrap()
        .handle(receiver.addr())
        .unwrap();
    assert!(
        agent
            .notification_sender()
            .build(
                udp_peer,
                NotificationCredentials::v3(None, Some(inform_user))
            )
            .is_err()
    );

    let outcome = sender
        .send_inform(NotificationRequest::new(
            oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1),
            8,
            vec![],
        ))
        .await;
    assert!(
        matches!(outcome.status, async_snmp::SinkStatus::Succeeded),
        "{outcome:?}"
    );
    let requests = receiver.log().snapshot();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].usm.engine_id(), authority.as_bytes());
    assert_eq!(requests[1].authentication_valid, Some(true));
    assert_eq!(
        requests[1]
            .scoped_pdu
            .as_ref()
            .unwrap()
            .context_engine_id
            .as_ref(),
        b"originator"
    );
    receiver.finish().await.unwrap();
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn default_discovery_skips_a_short_id_and_accepts_five_octets_in_the_same_attempt() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = TestV3Engine::new("abcde").user(user_for(level));
    let discovery = engine.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            ScriptStep::replies(move |request| {
                let report = || {
                    V3ReplyBuilder::report_to(
                        request,
                        &discovery,
                        report_oids::unknown_engine_ids(),
                        1,
                    )
                };
                Ok(vec![report().engine_id("abcd").build()?, report().build()?])
            }),
            response_step(engine, "five octets"),
        ],
        100,
        false,
    );
    let client = custom_client(transport.clone(), level, None);
    let answer = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(answer.varbinds[0].value.as_str(), Some("five octets"));
    let requests = transport.log().snapshot();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].usm.engine_id().as_ref(), b"abcde");
    assert_eq!(requests[1].authentication_valid, Some(true));
}

#[tokio::test]
async fn v3_discovery_uses_usm_engine_id_regardless_of_scoped_engine_id() {
    let level = SecurityLevel::AuthPriv;
    for context_engine_id in [
        Bytes::new(),
        Bytes::from_static(b"\x80\x00\x7e\xd9\x05other-context-engine"),
    ] {
        let engine = engine_for(level);
        let report_engine = engine.clone();
        let report_context = context_engine_id.clone();
        let peer = ScriptedV3Peer::udp(
            engine.clone(),
            vec![
                ScriptStep::reply(move |request| {
                    V3ReplyBuilder::report_to(
                        request,
                        &report_engine,
                        report_oids::unknown_engine_ids(),
                        1,
                    )
                    .context_engine_id(report_context)
                    .build()
                }),
                response_step(engine, "authenticated response"),
            ],
        )
        .await;
        let log = peer.log();
        let client = Client::builder(peer.addr(), auth_for(level))
            .request_timeout(LOOPBACK_TIMEOUT)
            .retry(Retry::none())
            .connect()
            .await
            .unwrap();

        let result = client
            .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
            .await
            .unwrap_or_else(|error| panic!("discovery context {context_engine_id:?}: {error}"));
        assert_eq!(
            result.varbinds[0].value.as_str(),
            Some("authenticated response")
        );

        peer.finish().await.unwrap();
        let requests = log.snapshot();
        assert_eq!(requests.len(), 2);
        let request = &requests[1];
        let scoped = request.scoped_pdu.as_ref().unwrap();
        assert_eq!(request.usm.engine_id().as_ref(), ENGINE_ID);
        assert_eq!(scoped.context_engine_id.as_ref(), ENGINE_ID);
        assert_eq!(scoped.pdu.pdu_type(), async_snmp::PduType::GetRequest);
        assert_eq!(request.authentication_valid, Some(true));
    }
}

type DiscoveryMutation = Box<dyn FnOnce(V3ReplyBuilder) -> V3ReplyBuilder + Send>;

#[tokio::test]
async fn v3_discovery_rejects_noncanonical_security_and_report_shapes() {
    let cases: Vec<(&str, DiscoveryMutation)> = vec![
        (
            "authNoPriv level",
            Box::new(|reply| {
                reply
                    .security_level(SecurityLevel::AuthNoPriv)
                    .username(USERNAME)
                    .signing_user(user_for(SecurityLevel::AuthNoPriv))
            }),
        ),
        (
            "authPriv level",
            Box::new(|reply| {
                reply
                    .security_level(SecurityLevel::AuthPriv)
                    .username(USERNAME)
                    .signing_user(user_for(SecurityLevel::AuthPriv))
            }),
        ),
        ("username", Box::new(|reply| reply.username(USERNAME))),
        (
            "authentication parameters",
            Box::new(|reply| reply.auth_params(Bytes::from_static(b"unexpected"))),
        ),
        (
            "privacy parameters",
            Box::new(|reply| reply.priv_params(Bytes::from_static(b"unexpected"))),
        ),
        (
            "context name",
            Box::new(|reply| reply.context_name(Bytes::from_static(b"ctx"))),
        ),
        (
            "ordinary Response PDU",
            Box::new(|reply| reply.pdu_type(async_snmp::pdu::PduType::Response)),
        ),
        ("nonzero status", Box::new(|reply| reply.error_status(1))),
        ("nonzero index", Box::new(|reply| reply.error_index(1))),
        (
            "empty varbind list",
            Box::new(|reply| reply.varbinds(vec![])),
        ),
        (
            "wrong report OID",
            Box::new(|reply| {
                reply.varbinds(vec![VarBind::new(
                    report_oids::not_in_time_windows(),
                    Value::Counter32(1),
                )])
            }),
        ),
        (
            "wrong report value type",
            Box::new(|reply| {
                reply.varbinds(vec![VarBind::new(
                    report_oids::unknown_engine_ids(),
                    Value::Integer(1),
                )])
            }),
        ),
        (
            "multiple varbinds",
            Box::new(|reply| {
                reply.varbinds(vec![
                    VarBind::new(report_oids::unknown_engine_ids(), Value::Counter32(1)),
                    VarBind::new(report_oids::not_in_time_windows(), Value::Counter32(1)),
                ])
            }),
        ),
        (
            "short engine ID",
            Box::new(|reply| reply.engine_id(Bytes::from_static(b"tiny"))),
        ),
        (
            "all-zero engine ID",
            Box::new(|reply| reply.engine_id(Bytes::from_static(b"\0\0\0\0\0"))),
        ),
        (
            "all-ff engine ID",
            Box::new(|reply| reply.engine_id(Bytes::from_static(b"\xff\xff\xff\xff\xff"))),
        ),
        (
            "RFC 5343 localEngineID",
            Box::new(|reply| reply.engine_id(Bytes::from_static(crate::v3::LOCAL_ENGINE_ID))),
        ),
        (
            "overlong engine ID",
            Box::new(|reply| reply.engine_id(Bytes::from(vec![1; 33]))),
        ),
    ];

    for (case, mutate) in cases {
        let engine = engine_for(SecurityLevel::NoAuthNoPriv);
        let reply_engine = engine.clone();
        let step = ScriptStep::reply(move |request| {
            mutate(V3ReplyBuilder::report_to(
                request,
                &reply_engine,
                report_oids::unknown_engine_ids(),
                1,
            ))
            .build()
        });
        let transport = ScriptedTransport::new(engine, vec![step], 100, false);
        let client = custom_client(transport.clone(), SecurityLevel::NoAuthNoPriv, None);

        let error = client
            .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
            .await
            .unwrap_err();
        assert!(
            matches!(error.exchange_source(), async_snmp::Error::Timeout(_)),
            "{case} should be rejected until timeout, got {error}"
        );
        assert_eq!(transport.log().len(), 1, "{case} must not continue");
    }
}

#[tokio::test]
async fn v3_discovery_rejects_trailing_usm_security_parameter_data() {
    let engine = engine_for(SecurityLevel::NoAuthNoPriv);
    let reply_engine = engine.clone();
    let step = ScriptStep::reply(move |request| {
        let mut usm =
            raw_ber::usm_security_params(&reply_engine.engine_id, &[1], &[1], &[], &[], &[])
                .to_vec();
        usm.extend_from_slice(&[0x05, 0x00]);
        let scoped = ScopedPdu::new(
            reply_engine.engine_id.clone(),
            Bytes::new(),
            async_snmp::ResponsePdu::report(
                0,
                vec![VarBind::new(
                    report_oids::unknown_engine_ids(),
                    Value::Counter32(1),
                )],
            )
            .unwrap(),
        )
        .encode_to_bytes()
        .unwrap();
        Ok(raw_ber::v3_message(
            &raw_ber::signed_integer_content(request.global_data.msg_id()),
            &raw_ber::signed_integer_content(reply_engine.msg_max_size),
            &[0],
            &[3],
            &usm,
            &scoped,
        ))
    });
    let transport = ScriptedTransport::new(engine, vec![step], 100, false);
    let client = custom_client(transport, SecurityLevel::NoAuthNoPriv, None);

    let error = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(matches!(
        error.exchange_source(),
        async_snmp::Error::Timeout(_)
    ));
}

#[tokio::test]
async fn v3_discovery_treats_reportable_flag_as_zero_on_report() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .reportable(true)
                .build()
            }),
            response_step(engine, "accepted"),
        ],
        100,
        false,
    );
    let client = custom_client(transport, level, None);

    let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(response.varbinds[0].value.as_str(), Some("accepted"));
}

#[tokio::test]
async fn v3_udp_discovery_source_policy_is_builder_configurable() {
    let level = SecurityLevel::NoAuthNoPriv;

    let permissive_engine = engine_for(level);
    let reply_engine = permissive_engine.clone();
    let peer = ScriptedV3Peer::udp(
        permissive_engine,
        vec![
            ScriptStep::reply_from_other_source(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &reply_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .build()
            }),
            response_step(engine_for(level), "off-source discovery accepted"),
        ],
    )
    .await;
    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(
        response.varbinds[0].value.as_str(),
        Some("off-source discovery accepted")
    );
    peer.finish().await.unwrap();

    let strict_engine = engine_for(level);
    let reply_engine = strict_engine.clone();
    let peer = ScriptedV3Peer::udp(
        strict_engine,
        vec![ScriptStep::reply_from_other_source(move |request| {
            V3ReplyBuilder::report_to(request, &reply_engine, report_oids::unknown_engine_ids(), 1)
                .build()
        })],
    )
    .await;
    let log = peer.log();
    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .strict_source(true)
        .connect()
        .await
        .unwrap();
    let error = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(error.exchange_source(), Error::Timeout(timeout) if timeout.rejections().is_none())
    );
    assert_eq!(log.len(), 1, "off-source discovery must not be adopted");
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn v3_strict_discovery_skips_off_target_reports_in_flight_and_in_cache() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            off_target_discovery_step(engine.clone()),
            off_target_discovery_step(engine.clone()),
            discovery_step(engine),
        ],
    )
    .await;
    let cache = Arc::new(EngineCache::new());
    let client = |strict| {
        Client::builder(peer.addr(), auth_for(level))
            .engine_cache(cache.clone())
            .strict_source(strict)
            .retry(Retry::none())
            .request_timeout(LOOPBACK_TIMEOUT)
            .connect()
    };
    let permissive = client(false).await.unwrap();
    let strict = client(true).await.unwrap();
    let (accepted, rejected) = tokio::join!(
        biased;
        permissive.ensure_engine_discovered(),
        strict.ensure_engine_discovered()
    );
    accepted.unwrap();
    assert!(matches!(
        rejected.unwrap_err().exchange_source(),
        Error::Timeout(_)
    ));
    assert_eq!(peer.log().len(), 2);

    // Only a permissive client can reuse the first cached identity.
    client(false)
        .await
        .unwrap()
        .ensure_engine_discovered()
        .await
        .unwrap();
    assert_eq!(peer.log().len(), 2);
    strict.ensure_engine_discovered().await.unwrap();
    assert_eq!(peer.log().len(), 3);
    client(true)
        .await
        .unwrap()
        .ensure_engine_discovered()
        .await
        .unwrap();
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn v3_strict_discovery_requires_explicit_replacement_of_conflicting_off_target_identity() {
    let level = SecurityLevel::NoAuthNoPriv;
    let replacement = TestV3Engine::new("replacement-engine").user(user_for(level));
    let replacement_id = replacement.engine_id.clone();
    let peer = ScriptedV3Peer::udp(
        replacement.clone(),
        vec![
            off_target_discovery_step(engine_for(level)),
            discovery_step(replacement.clone()),
            discovery_step(replacement.clone()),
            response_step(replacement, "after"),
        ],
    )
    .await;
    let cache = Arc::new(EngineCache::new());
    let target = (TransportKind::Udp, peer.addr());
    let builder = Client::builder(peer.addr(), auth_for(level))
        .engine_cache(cache.clone())
        .retry(Retry::none())
        .request_timeout(LOOPBACK_TIMEOUT);
    let permissive = builder.clone().connect().await.unwrap();
    permissive.ensure_engine_discovered().await.unwrap();
    let strict = builder.strict_source(true).connect().await.unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);

    let error = strict.get(&oid).await.unwrap_err();
    assert!(matches!(
        error.exchange_source(),
        Error::Config(message) if message.contains("rediscover_engine")
    ));
    let history = &error.response_metadata().unwrap().received_messages;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].info.peer_addr(), peer.addr());
    assert_eq!(cache.get(target).unwrap().engine_id().as_ref(), ENGINE_ID);
    assert_eq!(peer.log().len(), 2, "only discovery probes should be sent");

    strict.rediscover_engine().await.unwrap();
    assert_eq!(cache.get(target).unwrap().engine_id(), &replacement_id);
    assert_eq!(
        strict.get(&oid).await.unwrap().varbinds[0].value.as_str(),
        Some("after")
    );
    let requests = peer.log().snapshot();
    assert!(requests[..3].iter().all(|r| r.usm.engine_id().is_empty()));
    assert_eq!(requests[3].usm.engine_id(), &replacement_id);
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn v3_established_identity_ignores_ordinary_discovery_traffic() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine_a = engine_for(level);
    let engine_b = TestV3Engine::new(Bytes::from_static(
        b"\x80\x00\x7e\xd9\x05replacement-engine",
    ))
    .user(user_for(level));
    let report_engine = engine_b.clone();
    let transport = ScriptedTransport::new(
        engine_a.clone(),
        vec![
            discovery_step(engine_a.clone()),
            response_step(engine_a.clone(), "before"),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::unknown_engine_ids(),
                    2,
                )
                .build()
            }),
            response_step(engine_a, "after"),
        ],
        100,
        false,
    );
    let client = custom_client(transport.clone(), level, None);
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);

    assert_eq!(
        client.get(&oid).await.unwrap().varbinds[0].value.as_str(),
        Some("before")
    );
    let error = client.get(&oid).await.unwrap_err();
    assert!(matches!(
        error.exchange_source(),
        async_snmp::Error::Timeout(_)
    ));
    assert_eq!(
        client.get(&oid).await.unwrap().varbinds[0].value.as_str(),
        Some("after")
    );

    let requests = transport.log().snapshot();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[1].usm.engine_id().as_ref(), ENGINE_ID);
    assert_eq!(requests[2].usm.engine_id().as_ref(), ENGINE_ID);
    assert_eq!(requests[3].usm.engine_id().as_ref(), ENGINE_ID);
}

#[tokio::test]
async fn v3_explicit_rediscovery_replaces_identity_and_cache_mapping() {
    let level = SecurityLevel::AuthNoPriv;
    let engine_a = engine_for(level);
    let replacement_id = Bytes::from_static(b"\x80\x00\x7e\xd9\x05replacement-engine");
    let engine_b = TestV3Engine::new(replacement_id.clone()).user(user_for(level));
    let cache = Arc::new(EngineCache::new());
    let stale_cache = cache.clone();
    let stale_identity = DiscoveredEngine::new(
        engine_a.engine_id.clone(),
        async_snmp::MessageSize::new(65_507).unwrap(),
    )
    .unwrap();
    let target = "127.0.0.1:161".parse().unwrap();
    let report_engine = engine_b.clone();
    let transport = ScriptedTransport::new(
        engine_a.clone(),
        vec![
            discovery_step(engine_a.clone()),
            response_step(engine_a, "before"),
            ScriptStep::reply(move |request| {
                // Model an independent stale client refreshing engine A's
                // mapping while rediscovery is in flight.
                stale_cache
                    .insert_discovered((TransportKind::Udp, target), stale_identity)
                    .unwrap();
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .build()
            }),
            response_step(engine_b, "after"),
        ],
        100,
        false,
    );
    let client = Client::with_engine_cache(
        transport.clone(),
        client_config(Auth::Usm(user_for(level)), Retry::none(), false),
        cache.clone(),
    )
    .expect("valid client config");
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);

    assert_eq!(
        client.get(&oid).await.unwrap().varbinds[0].value.as_str(),
        Some("before")
    );
    assert_eq!(
        cache
            .get((TransportKind::Udp, client.peer_addr()))
            .unwrap()
            .engine_id()
            .as_ref(),
        ENGINE_ID
    );

    client.rediscover_engine().await.unwrap();
    assert_eq!(
        cache
            .get((TransportKind::Udp, client.peer_addr()))
            .unwrap()
            .engine_id(),
        replacement_id.as_ref()
    );
    assert_eq!(
        client.get(&oid).await.unwrap().varbinds[0].value.as_str(),
        Some("after")
    );

    let requests = transport.log().snapshot();
    assert_eq!(requests.len(), 4);
    assert!(requests[0].usm.engine_id().is_empty());
    assert_eq!(requests[1].usm.engine_id().as_ref(), ENGINE_ID);
    assert!(requests[2].usm.engine_id().is_empty());
    assert_eq!(requests[3].usm.engine_id(), &replacement_id);
}

#[tokio::test]
async fn short_authority_rediscovery_preserves_or_replaces_authenticated_state() {
    let level = SecurityLevel::AuthNoPriv;
    let a = TestV3Engine::new("abcd")
        .boots_time(7, 100)
        .user(user_for(level));
    let b = TestV3Engine::new("wxyz")
        .boots_time(1, 10)
        .user(user_for(level));
    let invalid_report = b.clone();
    let transport = ScriptedTransport::new(
        a.clone(),
        vec![
            discovery_step(a.clone()),
            response_step(a.clone(), "before"),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &invalid_report,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .engine_id(Bytes::from_static(&[0; 4]))
                .build()
            }),
            response_step(a, "still A"),
            discovery_step(b.clone()),
            response_step(b, "now B"),
        ],
        100,
        false,
    );
    let cache = Arc::new(EngineCache::new());
    let mut config = client_config(Auth::Usm(user_for(level)), Retry::none(), false);
    config.remote_engine_id_policy = RemoteEngineIdPolicy::AllowShort;
    let client = Client::with_engine_cache(transport.clone(), config, cache.clone()).unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    assert_eq!(
        client.get(&oid).await.unwrap().varbinds[0].value.as_str(),
        Some("before")
    );
    assert!(client.rediscover_engine().await.is_err());
    let state = cache.get((TransportKind::Udp, client.peer_addr())).unwrap();
    assert_eq!(state.engine_id().as_ref(), b"abcd");
    assert_eq!(state.authenticated_time().unwrap().boots(), 7);
    assert_eq!(
        client.get(&oid).await.unwrap().varbinds[0].value.as_str(),
        Some("still A")
    );
    client.rediscover_engine().await.unwrap();
    let state = cache.get((TransportKind::Udp, client.peer_addr())).unwrap();
    assert_eq!(state.engine_id().as_ref(), b"wxyz");
    assert!(state.authenticated_time().is_none());
    assert_eq!(
        client.get(&oid).await.unwrap().varbinds[0].value.as_str(),
        Some("now B")
    );
    let requests = transport.log().snapshot();
    assert_eq!(requests.len(), 6);
    for (i, id, boots) in [(1, b"abcd", 0), (3, b"abcd", 7), (5, b"wxyz", 0)] {
        assert_eq!(requests[i].usm.engine_id().as_ref(), id);
        assert_eq!(requests[i].usm.engine_boots(), boots);
        assert_eq!(requests[i].authentication_valid, Some(true));
    }
}

#[tokio::test]
async fn v3_failed_rediscovery_preserves_live_identity_and_cache_mapping() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine_a = engine_for(level);
    let replacement_id = Bytes::from_static(b"replacement-engine");
    let engine_b = TestV3Engine::new(replacement_id).user(user_for(level));
    let cache = Arc::new(EngineCache::new());
    let stale_cache = cache.clone();
    let stale_identity = DiscoveredEngine::new(
        engine_a.engine_id.clone(),
        async_snmp::MessageSize::new(65_507).unwrap(),
    )
    .unwrap();
    let target = "127.0.0.1:161".parse().unwrap();
    let report_engine = engine_b.clone();
    let transport = ScriptedTransport::new(
        engine_a.clone(),
        vec![
            discovery_step(engine_a.clone()),
            response_step(engine_a.clone(), "before"),
            ScriptStep::reply(move |request| {
                stale_cache
                    .insert_discovered((TransportKind::Udp, target), stale_identity)
                    .unwrap();
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .context_name(Bytes::from_static(b"invalid"))
                .build()
            }),
            response_step(engine_a, "after"),
        ],
        100,
        false,
    );
    let client = Client::with_engine_cache(
        transport.clone(),
        client_config(Auth::Usm(user_for(level)), Retry::none(), false),
        cache.clone(),
    )
    .expect("valid client config");
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);

    assert_eq!(
        client.get(&oid).await.unwrap().varbinds[0].value.as_str(),
        Some("before")
    );

    let error = client.rediscover_engine().await.unwrap_err();
    assert!(matches!(
        error.exchange_source(),
        async_snmp::Error::Timeout(_)
    ));
    assert_eq!(
        cache
            .get((TransportKind::Udp, client.peer_addr()))
            .unwrap()
            .engine_id()
            .as_ref(),
        ENGINE_ID
    );

    // Removing the shared mapping proves the live generation survived rather
    // than being silently reloaded from a stale cache entry.
    cache.remove((TransportKind::Udp, client.peer_addr()));
    assert_eq!(
        client.get(&oid).await.unwrap().varbinds[0].value.as_str(),
        Some("after")
    );

    let requests = transport.log().snapshot();
    assert_eq!(requests.len(), 4);
    assert!(requests[2].usm.engine_id().is_empty());
    assert_eq!(requests[3].usm.engine_id().as_ref(), ENGINE_ID);
}

#[tokio::test]
async fn v3_scripted_tcp_auth_priv_success() {
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level);
    let peer = ScriptedV3Peer::tcp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            response_step(engine, "tcp response"),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .connect_tcp()
        .await
        .unwrap();
    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(result.varbinds[0].value.as_str(), Some("tcp response"));

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].authentication_valid, Some(true));
    assert!(requests[1].scoped_pdu.is_some());
}

#[tokio::test]
async fn v3_scripted_auth_priv_time_window_report_correction() {
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let response_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine,
        vec![
            discovery_step(report_engine.clone()),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .security_level(SecurityLevel::AuthNoPriv)
                .engine_boots(8)
                .engine_time(10)
                .build()
            }),
            ScriptStep::reply(move |request| {
                let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                    .oid
                    .clone();
                V3ReplyBuilder::response_to(request, &response_engine)
                    .engine_boots(8)
                    .engine_time(10)
                    .varbinds(vec![VarBind::new(
                        oid,
                        Value::OctetString(Bytes::from_static(b"corrected response")),
                    )])
                    .build()
            }),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(
        result.varbinds[0].value.as_str(),
        Some("corrected response")
    );

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(requests.len(), 3);
    let first = &requests[1];
    let corrected = &requests[2];
    assert_ne!(
        (first.usm.engine_boots(), first.usm.engine_time()),
        (corrected.usm.engine_boots(), corrected.usm.engine_time()),
        "the Report must change the tuple used by the corrected request"
    );
    assert_eq!(
        first.global_data.msg_flags().security_level,
        SecurityLevel::AuthPriv
    );
    assert_eq!(
        corrected.global_data.msg_flags().security_level,
        SecurityLevel::AuthPriv
    );
    assert_eq!(first.authentication_valid, Some(true));
    assert_eq!(corrected.authentication_valid, Some(true));
    assert_ne!(first.global_data.msg_id(), corrected.global_data.msg_id());
    assert_ne!(
        first.scoped_pdu.as_ref().unwrap().pdu.request_id(),
        corrected.scoped_pdu.as_ref().unwrap().pdu.request_id()
    );
    assert_eq!(
        (corrected.usm.engine_boots(), corrected.usm.engine_time()),
        (8, 10)
    );
}

#[tokio::test]
async fn v3_exchange_metadata_aggregates_discovery_correction_and_final_response() {
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level);
    let discovery_engine = engine.clone();
    let correction_engine = engine.clone();
    let response_engine = engine.clone();
    let transport = ScriptedTransport::new(
        engine,
        vec![
            ScriptStep::reply(move |request| {
                let response = V3ReplyBuilder::report_to(
                    request,
                    &discovery_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .build()?;
                let mut response = response.to_vec();
                response.push(0xa1);
                Ok(Bytes::from(response))
            }),
            ScriptStep::reply(move |request| {
                let response = V3ReplyBuilder::report_to(
                    request,
                    &correction_engine,
                    report_oids::not_in_time_windows(),
                    2,
                )
                .security_level(SecurityLevel::AuthNoPriv)
                .engine_boots(8)
                .engine_time(10)
                .build()?;
                let mut response = response.to_vec();
                response.extend_from_slice(&[0xa2, 0xa2]);
                Ok(Bytes::from(response))
            }),
            ScriptStep::reply(move |request| {
                let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                    .oid
                    .clone();
                let response = V3ReplyBuilder::response_to(request, &response_engine)
                    .engine_boots(8)
                    .engine_time(10)
                    .varbinds(vec![VarBind::new(oid, Value::Integer(7))])
                    .build()?;
                let mut response = response.to_vec();
                response.extend_from_slice(&[0xa3, 0xa3, 0xa3]);
                Ok(Bytes::from(response))
            }),
        ],
        211,
        false,
    );
    let client = custom_client(transport, level, None);
    let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(
        response
            .metadata
            .received_messages
            .iter()
            .map(|record| record.pdu_type)
            .collect::<Vec<_>>(),
        [
            async_snmp::PduType::Report,
            async_snmp::PduType::Report,
            async_snmp::PduType::Response
        ]
    );
    assert_eq!(
        response
            .metadata
            .decode_anomalies()
            .cloned()
            .collect::<Vec<_>>(),
        [1, 2, 3]
            .into_iter()
            .map(|original_length| async_snmp::DecodeAnomaly::TrailingBytes {
                original_length,
                canonical_length: 0,
            })
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn v3_exchange_errors_retain_discovery_and_correction_metadata() {
    let level = SecurityLevel::AuthNoPriv;

    let timeout_engine = engine_for(level);
    let timeout_discovery_engine = timeout_engine.clone();
    let timeout_correction_engine = timeout_engine.clone();
    let timeout_transport = ScriptedTransport::new(
        timeout_engine,
        vec![
            ScriptStep::reply(move |request| {
                let mut response = V3ReplyBuilder::report_to(
                    request,
                    &timeout_discovery_engine,
                    report_oids::unknown_engine_ids(),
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
                    &timeout_correction_engine,
                    report_oids::not_in_time_windows(),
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
        401,
        true,
    );
    let timeout_error = custom_client(timeout_transport, level, None)
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert_eq!(timeout_error.kind(), async_snmp::ErrorKind::Timeout);
    assert!(matches!(
        timeout_error.exchange_source(),
        async_snmp::Error::Timeout(_)
    ));
    let history = &timeout_error.response_metadata().unwrap().received_messages;
    assert_eq!(history.len(), 2);
    assert!(
        history
            .iter()
            .all(|record| record.pdu_type == async_snmp::PduType::Report)
    );
    assert_eq!(trailing_lengths(&timeout_error), [1, 2]);

    let transport_engine = engine_for(level);
    let transport_discovery_engine = transport_engine.clone();
    let transport = ScriptedTransport::new(
        transport_engine,
        vec![
            ScriptStep::reply(move |request| {
                let mut response = V3ReplyBuilder::report_to(
                    request,
                    &transport_discovery_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .build()?
                .to_vec();
                response.push(0xb1);
                Ok(Bytes::from(response))
            }),
            ScriptStep::transport_error(async_snmp::Error::Closed {
                target: "127.0.0.1:161".parse().unwrap(),
            }),
        ],
        411,
        true,
    );
    let transport_error = custom_client(transport, level, None)
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert_eq!(transport_error.kind(), async_snmp::ErrorKind::Closed);
    assert!(matches!(
        transport_error.exchange_source(),
        async_snmp::Error::Closed { .. }
    ));
    let history = &transport_error
        .response_metadata()
        .unwrap()
        .received_messages;
    assert_eq!(history.len(), 1);
    assert!(
        history
            .iter()
            .all(|record| record.pdu_type == async_snmp::PduType::Report)
    );
    assert_eq!(trailing_lengths(&transport_error), [1]);

    let local_engine = engine_for(level);
    let local_discovery_engine = local_engine.clone();
    let local_transport = ScriptedTransport::new(
        local_engine,
        vec![ScriptStep::reply(move |request| {
            let mut response = V3ReplyBuilder::report_to(
                request,
                &local_discovery_engine,
                report_oids::unknown_engine_ids(),
                1,
            )
            .msg_max_size(484)
            .build()?
            .to_vec();
            response.push(0xc1);
            Ok(Bytes::from(response))
        })],
        421,
        true,
    );
    let local_error = custom_client(local_transport, level, None)
        .set(
            &oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
            Value::OctetString(Bytes::from(vec![0; 1_024])),
        )
        .await
        .unwrap_err();
    assert_eq!(
        local_error.kind(),
        async_snmp::ErrorKind::OutboundMessageTooLarge
    );
    assert!(matches!(
        local_error.exchange_source(),
        async_snmp::Error::OutboundMessageTooLarge { .. }
    ));
    let history = &local_error.response_metadata().unwrap().received_messages;
    assert_eq!(history.len(), 1);
    assert!(
        history
            .iter()
            .all(|record| record.pdu_type == async_snmp::PduType::Report)
    );
    assert_eq!(trailing_lengths(&local_error), [1]);
}

#[tokio::test]
async fn v3_exchange_error_excludes_rejected_candidate_metadata() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let discovery_engine = engine.clone();
    let transport = ScriptedTransport::new(
        engine,
        vec![
            ScriptStep::replies(move |request| {
                let mut rejected = V3ReplyBuilder::report_to(
                    request,
                    &discovery_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .msg_id(request.global_data.msg_id() + 1)
                .build()?
                .to_vec();
                rejected.extend_from_slice(&[0xd9; 9]);

                let mut accepted = V3ReplyBuilder::report_to(
                    request,
                    &discovery_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .build()?
                .to_vec();
                accepted.push(0xd1);
                Ok(vec![Bytes::from(rejected), Bytes::from(accepted)])
            }),
            ScriptStep::transport_error(async_snmp::Error::Closed {
                target: "127.0.0.1:161".parse().unwrap(),
            }),
        ],
        431,
        true,
    );
    let error = custom_client(transport, level, None)
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();

    assert_eq!(error.kind(), async_snmp::ErrorKind::Closed);
    assert_eq!(
        error.response_metadata().unwrap().received_messages.len(),
        1
    );
    assert_eq!(trailing_lengths(&error), [1]);
}

#[tokio::test]
async fn time_correction_resets_candidate_evidence_but_retains_reports() {
    let level = SecurityLevel::AuthNoPriv;
    for correction_level in [level, SecurityLevel::NoAuthNoPriv] {
        for reject_after_correction in [false, true] {
            let engine = engine_for(level);
            let report_engine = engine.clone();
            let last = if reject_after_correction {
                let reply_engine = engine.clone().boots_time(8, 10);
                ScriptStep::reply(move |request| {
                    V3ReplyBuilder::response_to(request, &reply_engine)
                        .context_name("incorrect corrected context")
                        .build()
                })
            } else {
                ScriptStep::silence()
            };
            let transport = ScriptedTransport::new(
                engine.clone(),
                vec![
                    discovery_step(engine),
                    ScriptStep::replies(move |request| {
                        let rejected = V3ReplyBuilder::response_to(request, &report_engine)
                            .security_level(SecurityLevel::NoAuthNoPriv)
                            .build()?;
                        let report = V3ReplyBuilder::report_to(
                            request,
                            &report_engine,
                            report_oids::not_in_time_windows(),
                            2,
                        )
                        .security_level(correction_level)
                        .engine_boots(8)
                        .engine_time(10)
                        .build()?;
                        Ok(vec![rejected, report])
                    }),
                    last,
                ],
                500,
                false,
            );
            let log = transport.log();
            let client = custom_client_with_compatibility(
                transport,
                level,
                None,
                correction_level == SecurityLevel::NoAuthNoPriv,
            );

            let error = client
                .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
                .await
                .unwrap_err();

            let Error::Timeout(timeout) = error.exchange_source() else {
                panic!("expected timeout, got {error}");
            };
            assert_eq!(timeout.retries(), 0);
            let metadata = error.response_metadata().expect("Report metadata");
            assert_eq!(metadata.received_messages.len(), 2);
            assert!(
                metadata
                    .received_messages
                    .iter()
                    .all(|record| record.pdu_type == async_snmp::PduType::Report)
            );
            let requests = log.snapshot();
            assert_eq!(requests.len(), 3);
            let initial = &requests[1];
            let corrected = &requests[2];
            assert_ne!(initial.global_data.msg_id(), corrected.global_data.msg_id());
            assert_ne!(request_id(initial), request_id(corrected));
            if reject_after_correction {
                let summary = timeout.rejections().expect("corrected request evidence");
                assert_eq!(summary.count(), 1);
                let rejection = summary.representative();
                assert_eq!(rejection.reason(), &RejectionReason::ContextNameMismatch);
                assert_eq!(rejection.message_id(), Some(corrected.global_data.msg_id()));
                assert_eq!(rejection.request_id(), Some(request_id(corrected)));
            } else {
                assert!(timeout.rejections().is_none());
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn time_correction_at_deadline_keeps_evidence_if_corrected_attempt_never_starts() {
    let level = SecurityLevel::AuthNoPriv;
    let budget = Duration::from_millis(20);
    for correction_level in [level, SecurityLevel::NoAuthNoPriv] {
        let (log_output, _guard) = crate::util::capture_traces();
        let engine = engine_for(level);
        let reply_engine = engine.clone();
        let report_engine = engine.clone();
        let transport = ScriptedTransport::new(
            engine.clone(),
            vec![
                discovery_step(engine),
                ScriptStep::reply(move |request| {
                    V3ReplyBuilder::response_to(request, &reply_engine)
                        .context_name("incorrect initial context")
                        .build()
                }),
                ScriptStep::delayed_reply(budget, move |request| {
                    V3ReplyBuilder::report_to(
                        request,
                        &report_engine,
                        report_oids::not_in_time_windows(),
                        2,
                    )
                    .security_level(correction_level)
                    .engine_boots(8)
                    .engine_time(10)
                    .build()
                }),
            ],
            700,
            false,
        );
        let log = transport.log();
        let mut config = client_config(
            auth_for(level),
            Retry::fixed(1, Duration::ZERO).unwrap(),
            correction_level == SecurityLevel::NoAuthNoPriv,
        );
        config.exchange_timeout = Some(budget);
        let client = Client::new(transport, config).unwrap();
        let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
        let operation = client.get(&oid);
        tokio::pin!(operation);
        assert!(futures::poll!(operation.as_mut()).is_pending());
        assert_eq!(log.len(), 2);
        assert!(futures::poll!(operation.as_mut()).is_pending());
        assert_eq!(log.len(), 3);

        // Both the transport response and the deadline are ready at the next
        // poll. The Report completes this request, but no correction can start.
        tokio::time::advance(budget).await;
        let error = operation.await.unwrap_err();
        let Error::Timeout(timeout) = error.exchange_source() else {
            panic!("expected timeout, got {error}");
        };
        assert_eq!(timeout.retries(), 1);
        let metadata = error.response_metadata().expect("accepted Reports");
        assert_eq!(metadata.received_messages.len(), 2);
        assert!(
            metadata
                .received_messages
                .iter()
                .all(|record| record.pdu_type == async_snmp::PduType::Report)
        );
        let summary = timeout.rejections().expect("original request evidence");
        assert_eq!(summary.count(), 1);
        assert_eq!(
            summary.representative().reason(),
            &RejectionReason::ContextNameMismatch
        );
        let requests = log.snapshot();
        assert_eq!(requests.len(), 3);
        assert_eq!(
            summary.representative().message_id(),
            Some(requests[1].global_data.msg_id())
        );
        let output = std::fs::read_to_string(log_output.path()).unwrap();
        let timeout = output
            .lines()
            .find(|line| line.contains("request timed out"))
            .expect("final timeout event");
        let last = &requests[2];
        assert!(timeout.contains(&format!(
            "request_id={}",
            last.scoped_pdu.as_ref().unwrap().pdu.request_id()
        )));
        assert!(timeout.contains(&format!("message_id={}", last.global_data.msg_id())));
    }
}

#[tokio::test]
async fn v3_unauthenticated_time_report_compatibility_is_explicit() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .build()
            }),
        ],
        175,
        false,
    );
    let log = transport.log();
    let client = custom_client(transport, level, None);

    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "the compatibility path must remain disabled by default: {err}"
    );
    assert_eq!(log.len(), 2, "a disabled path must not send a correction");
}

#[tokio::test(start_paused = true)]
async fn v3_unauthenticated_credential_reports_are_unverified_timeout_evidence() {
    let level = SecurityLevel::AuthNoPriv;
    for allow_time_correction in [false, true] {
        for (oid, reason) in [
            (
                report_oids::unknown_user_names(),
                RejectionReason::UnverifiedUnknownUserName { counter: 17 },
            ),
            (
                report_oids::wrong_digests(),
                RejectionReason::UnverifiedWrongDigest { counter: 17 },
            ),
        ] {
            let engine = engine_for(level);
            let report_engine = engine.clone();
            let transport = ScriptedTransport::new(
                engine.clone(),
                vec![
                    discovery_step(engine.clone()),
                    ScriptStep::reply(move |request| {
                        V3ReplyBuilder::report_to(request, &report_engine, oid, 17)
                            .engine_boots(99)
                            .engine_time(543)
                            .build()
                    }),
                    response_step(engine, "authenticated response"),
                ],
                407,
                false,
            )
            .wait_after_rejection();
            let log = transport.log();
            let client = custom_client_with_compatibility(
                transport,
                level,
                Some("requested-context"),
                allow_time_correction,
            );
            let object = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
            let start = tokio::time::Instant::now();
            let error = client.get(&object).await.unwrap_err();
            let Error::Timeout(timeout) = error.exchange_source() else {
                panic!("expected a timeout with Report evidence, got {error}");
            };
            assert!(start.elapsed() >= LOOPBACK_TIMEOUT);
            let summary = timeout.rejections().unwrap();
            assert_eq!(summary.count(), 1);
            assert_eq!(timeout.retries(), 0);
            assert_eq!(
                error.response_metadata().unwrap().received_messages.len(),
                1
            );
            let rejection = summary.representative();
            assert_eq!(rejection.stage(), RejectionStage::Correlation);
            assert!(!rejection.hmac_verified());
            assert_eq!(rejection.reason(), &reason);
            assert!(timeout.to_string().contains("unverified Report"));
            assert_eq!(log.len(), 2);

            let response = client.get(&object).await.unwrap();
            assert_eq!(
                response.varbinds[0].value.as_str(),
                Some("authenticated response")
            );
            let requests = log.snapshot();
            let usm = &requests[2].usm;
            assert_eq!((usm.engine_boots(), usm.engine_time()), (0, 0));
            assert_eq!(requests[2].authentication_valid, Some(true));
        }
    }
}

#[tokio::test]
async fn v3_unauthenticated_reports_leave_the_exchange_open_for_a_verified_response() {
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level);
    let reply_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::replies(move |request| {
                Ok(vec![
                    V3ReplyBuilder::report_to(
                        request,
                        &reply_engine,
                        report_oids::wrong_digests(),
                        2,
                    )
                    .build()?,
                    V3ReplyBuilder::report_to(
                        request,
                        &reply_engine,
                        report_oids::unsupported_sec_levels(),
                        3,
                    )
                    .build()?,
                    V3ReplyBuilder::response_to(request, &reply_engine).build()?,
                ])
            }),
        ],
    )
    .await;
    let log = peer.log();
    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .allow_unauthenticated_v3_time_correction(true)
        .connect()
        .await
        .unwrap();
    let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    let received = &response.metadata.received_messages;
    assert_eq!(received.len(), 2);
    assert_eq!(received[1].pdu_type, async_snmp::PduType::Response);
    assert_eq!(log.len(), 2);
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn v3_unauthenticated_credential_report_evidence_requires_shape_and_correlation() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    for reason in [
        RejectionReason::InvalidReport,
        RejectionReason::UnexpectedMessageId,
        RejectionReason::AuthoritativeEngineMismatch,
        RejectionReason::SecurityNameMismatch,
    ] {
        let report_engine = engine.clone();
        let expected = reason.clone();
        let step = ScriptStep::reply(move |request| {
            let report = V3ReplyBuilder::report_to(
                request,
                &report_engine,
                report_oids::unknown_user_names(),
                2,
            );
            match reason {
                RejectionReason::InvalidReport => report.error_status(1),
                RejectionReason::UnexpectedMessageId => {
                    report.msg_id(request.global_data.msg_id().wrapping_add(1))
                }
                RejectionReason::AuthoritativeEngineMismatch => {
                    report.engine_id(Bytes::from_static(b"\x80\x00\x7e\xd9\x05different-engine"))
                }
                RejectionReason::SecurityNameMismatch => {
                    report.username(Bytes::from_static(b"different-user"))
                }
                _ => unreachable!(),
            }
            .build()
        });
        let transport = ScriptedTransport::new(
            engine.clone(),
            vec![discovery_step(engine.clone()), step],
            408,
            false,
        );
        let client = custom_client_with_compatibility(transport, level, None, true);
        let error = client
            .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
            .await
            .unwrap_err();
        let Error::Timeout(timeout) = error.exchange_source() else {
            panic!("expected timeout after rejecting the candidate, got {error}");
        };
        assert_eq!(
            timeout.rejections().unwrap().representative().reason(),
            &expected
        );
    }
}

#[tokio::test]
async fn v3_udp_unauthenticated_time_report_gets_packet_local_correction() {
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let corrected_response_engine = engine.clone();
    let final_response_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine,
        vec![
            discovery_step(report_engine.clone()),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .engine_boots(7)
                .engine_time(100)
                .build()
            }),
            response_step(corrected_response_engine, "compatibility response"),
            response_step(final_response_engine, "converged response"),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .allow_unauthenticated_v3_time_correction(true)
        .connect()
        .await
        .unwrap();
    let first = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(
        first.varbinds[0].value.as_str(),
        Some("compatibility response")
    );
    let second = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(
        second.varbinds[0].value.as_str(),
        Some("converged response")
    );

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(requests.len(), 4);
    assert_eq!(
        (
            requests[1].usm.engine_boots(),
            requests[1].usm.engine_time()
        ),
        (0, 0)
    );
    assert_eq!(
        (
            requests[2].usm.engine_boots(),
            requests[2].usm.engine_time()
        ),
        (7, 100),
        "the unauthenticated tuple applies to the corrected packet"
    );
    assert_eq!(requests[2].authentication_valid, Some(true));
    assert_eq!(
        requests[2].global_data.msg_flags().security_level,
        SecurityLevel::AuthPriv
    );
    assert_ne!(
        requests[1].global_data.msg_id(),
        requests[2].global_data.msg_id()
    );
    assert_ne!(
        requests[1].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        requests[2].scoped_pdu.as_ref().unwrap().pdu.request_id()
    );
    assert_eq!(requests[3].usm.engine_boots(), 7);
    assert!(requests[3].usm.engine_time() >= 100);
}

#[tokio::test]
async fn v3_udp_compatibility_respects_strict_source_policy() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine,
        vec![
            discovery_step(report_engine.clone()),
            ScriptStep::reply_from_other_source(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .build()
            }),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .strict_source(true)
        .allow_unauthenticated_v3_time_correction(true)
        .connect()
        .await
        .unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(matches!(
        err.exchange_source(),
        async_snmp::Error::Timeout(_)
    ));
    assert_eq!(log.len(), 2, "an off-source Report must not add a send");
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn v3_failed_packet_local_correction_preserves_authenticated_time() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            response_step(engine.clone(), "established"),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    3,
                )
                .engine_boots(1)
                .engine_time(2)
                .build()
            }),
            ScriptStep::silence(),
            response_step(engine, "state retained"),
        ],
        185,
        false,
    );
    let log = transport.log();
    let client = Client::new(
        transport,
        client_config(
            Auth::Usm(user_for(level)),
            Retry::fixed(3, Duration::ZERO).unwrap(),
            true,
        ),
    )
    .expect("valid client config");

    client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(matches!(
        err.exchange_source(),
        async_snmp::Error::Timeout(timeout) if timeout.retries() == 0
    ));
    let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(response.varbinds[0].value.as_str(), Some("state retained"));

    let requests = log.snapshot();
    assert_eq!(requests.len(), 5);
    assert_eq!(
        (
            requests[3].usm.engine_boots(),
            requests[3].usm.engine_time()
        ),
        (1, 2),
        "the spoofable tuple may affect one packet"
    );
    assert_eq!(requests[3].authentication_valid, Some(true));
    assert_eq!(requests[4].usm.engine_boots(), 7);
    assert!(
        requests[4].usm.engine_time() >= 100,
        "the lower unauthenticated tuple must not enter trusted state"
    );
}

#[tokio::test]
async fn v3_unauthenticated_time_report_after_correction_keeps_waiting() {
    let level = SecurityLevel::AuthNoPriv;
    for first_report_level in [SecurityLevel::NoAuthNoPriv, SecurityLevel::AuthNoPriv] {
        let engine = engine_for(level);
        let first_report_engine = engine.clone();
        let corrected_reply_engine = engine.clone();
        let transport = ScriptedTransport::new(
            engine.clone(),
            vec![
                discovery_step(engine),
                ScriptStep::reply(move |request| {
                    V3ReplyBuilder::report_to(
                        request,
                        &first_report_engine,
                        report_oids::not_in_time_windows(),
                        4,
                    )
                    .security_level(first_report_level)
                    .build()
                }),
                ScriptStep::replies(move |request| {
                    Ok(vec![
                        V3ReplyBuilder::report_to(
                            request,
                            &corrected_reply_engine,
                            report_oids::not_in_time_windows(),
                            5,
                        )
                        .build()?,
                        V3ReplyBuilder::response_to(request, &corrected_reply_engine).build()?,
                    ])
                }),
            ],
            187,
            false,
        );
        let log = transport.log();
        let client = custom_client_with_compatibility(transport, level, None, true);

        let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
        let received = &response.metadata.received_messages;
        assert_eq!(received.len(), 3);
        assert_eq!(received[0].error_status, None);
        assert_eq!(received[1].error_status, None);
        assert_eq!(received[2].error_status, Some(ErrorStatus::NoError));
        assert_eq!(received[2].pdu_type, async_snmp::PduType::Response);
        assert_eq!(log.len(), 3, "only one corrected request is allowed");
    }
}

#[tokio::test]
async fn v3_unauthenticated_time_report_compatibility_enforces_protocol_gates() {
    type Mutate = Box<dyn FnOnce(V3ReplyBuilder) -> V3ReplyBuilder + Send>;
    let wrong_engine_id = Bytes::from_static(b"\x80\x00\x7e\xd9\x05wrong-engine");
    let cases: Vec<(&str, Mutate)> = vec![
        ("wrong msgID", Box::new(|reply| reply.msg_id(999_999))),
        (
            "wrong engine ID",
            Box::new(move |reply| reply.engine_id(wrong_engine_id)),
        ),
        ("wrong username", Box::new(|reply| reply.username("other"))),
        (
            "non-empty authentication parameters",
            Box::new(|reply| reply.auth_params(Bytes::from_static(b"not-empty"))),
        ),
        (
            "non-empty privacy parameters",
            Box::new(|reply| reply.priv_params(Bytes::from_static(b"not-empty"))),
        ),
        (
            "ordinary lower-security Response",
            Box::new(|reply| reply.pdu_type(async_snmp::pdu::PduType::Response)),
        ),
        ("malformed Report", Box::new(|reply| reply.error_status(1))),
    ];

    for (case, mutate) in cases {
        let level = SecurityLevel::AuthNoPriv;
        let engine = engine_for(level);
        let report_engine = engine.clone();
        let transport = ScriptedTransport::new(
            engine.clone(),
            vec![
                discovery_step(engine),
                ScriptStep::reply(move |request| {
                    mutate(
                        V3ReplyBuilder::report_to(
                            request,
                            &report_engine,
                            report_oids::not_in_time_windows(),
                            1,
                        )
                        .engine_boots(7)
                        .engine_time(100),
                    )
                    .build()
                }),
            ],
            190,
            false,
        );
        let log = transport.log();
        let client = custom_client_with_compatibility(transport, level, None, true);

        client
            .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
            .await
            .unwrap_err();
        assert_eq!(log.len(), 2, "{case} must not trigger a correction");
    }
}

#[tokio::test]
async fn v3_authenticated_compatibility_reply_publishes_time_before_correlation() {
    type Mutate = Box<dyn FnOnce(V3ReplyBuilder) -> V3ReplyBuilder + Send>;
    let cases: Vec<(&str, Mutate)> = vec![
        ("wrong msgID", Box::new(|reply| reply.msg_id(999_999))),
        (
            "wrong context engine ID",
            Box::new(|reply| reply.context_engine_id(Bytes::from_static(b"wrong-context"))),
        ),
        (
            "wrong PDU request ID",
            Box::new(|reply| reply.request_id(999_999)),
        ),
        (
            "wrong PDU type",
            Box::new(|reply| reply.pdu_type(async_snmp::pdu::PduType::GetRequest)),
        ),
    ];

    for (case, mutate) in cases {
        let level = SecurityLevel::AuthNoPriv;
        let engine = engine_for(level);
        let report_engine = engine.clone();
        let advanced_engine = engine.clone().boots_time(9, 300);
        let next_engine = advanced_engine.clone();
        let transport = ScriptedTransport::new(
            engine.clone(),
            vec![
                discovery_step(engine.clone()),
                response_step(engine.clone(), "established"),
                ScriptStep::reply(move |request| {
                    V3ReplyBuilder::report_to(
                        request,
                        &report_engine,
                        report_oids::not_in_time_windows(),
                        1,
                    )
                    .engine_boots(8)
                    .engine_time(200)
                    .build()
                }),
                ScriptStep::reply(move |request| {
                    mutate(V3ReplyBuilder::response_to(request, &advanced_engine)).build()
                }),
                response_step(next_engine, "new authenticated state"),
            ],
            195,
            false,
        );
        let log = transport.log();
        let client = custom_client_with_compatibility(transport, level, None, true);

        client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
        client
            .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
            .await
            .unwrap_err();
        let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
        assert_eq!(
            response.varbinds[0].value.as_str(),
            Some("new authenticated state")
        );

        let requests = log.snapshot();
        assert_eq!(requests.len(), 5, "unexpected request count for {case}");
        assert_eq!(
            requests[4].usm.engine_boots(),
            9,
            "{case} must publish the authenticated tuple without accepting the response"
        );
        assert!(requests[4].usm.engine_time() >= 300);
    }
}

#[tokio::test]
async fn v3_tcp_time_window_report_gets_one_protocol_correction() {
    use SecurityLevel::{AuthNoPriv, AuthPriv, NoAuthNoPriv};

    for (level, report_level) in [(AuthPriv, AuthNoPriv), (AuthNoPriv, NoAuthNoPriv)] {
        let engine = engine_for(level);
        let report_engine = engine.clone().boots_time(8, 20);
        let response_engine = report_engine.clone();
        let peer = ScriptedV3Peer::tcp(
            engine.clone(),
            vec![
                discovery_step(engine),
                ScriptStep::reply(move |request| {
                    V3ReplyBuilder::report_to(
                        request,
                        &report_engine,
                        report_oids::not_in_time_windows(),
                        2,
                    )
                    .security_level(report_level)
                    .build()
                }),
                response_step(response_engine, "TCP corrected response"),
            ],
        )
        .await;
        let log = peer.log();
        let client = Client::builder(peer.addr(), auth_for(level))
            .request_timeout(LOOPBACK_TIMEOUT)
            .retry(Retry::none())
            .allow_unauthenticated_v3_time_correction(report_level == NoAuthNoPriv)
            .connect_tcp()
            .await
            .unwrap();
        let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
        assert_eq!(
            result.varbinds[0].value.as_str(),
            Some("TCP corrected response")
        );

        peer.finish().await.unwrap();
        let requests = log.snapshot();
        let [_, original, corrected] = requests.as_slice() else {
            panic!("expected discovery, request and one correction for {report_level:?}");
        };
        assert_eq!(corrected.usm.engine_boots(), 8);
        if report_level == NoAuthNoPriv {
            assert_eq!(corrected.usm.engine_time(), 20);
        } else {
            assert!(corrected.usm.engine_time() >= 20);
        }
        assert_eq!(corrected.authentication_valid, Some(true));
        assert_eq!(corrected.global_data.msg_flags().security_level, level);
        assert_ne!(
            original.global_data.msg_id(),
            corrected.global_data.msg_id()
        );
        assert_ne!(
            original.scoped_pdu.as_ref().unwrap().pdu.request_id(),
            corrected.scoped_pdu.as_ref().unwrap().pdu.request_id()
        );
    }
}

#[tokio::test]
async fn v3_report_on_final_timeout_attempt_still_gets_correction() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let response_engine = engine.clone().boots_time(8, 40);
    let peer = ScriptedV3Peer::udp(
        engine,
        vec![
            discovery_step(report_engine.clone()),
            ScriptStep::silence(),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    4,
                )
                .security_level(level)
                .engine_boots(8)
                .engine_time(40)
                .build()
            }),
            response_step(response_engine, "corrected after final attempt"),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::fixed(1, Duration::ZERO).unwrap())
        .connect()
        .await
        .unwrap();
    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(
        result.varbinds[0].value.as_str(),
        Some("corrected after final attempt")
    );

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(requests.len(), 4);
    let attempts = &requests[1..];
    assert_eq!(
        attempts[0].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        attempts[1].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        "timeout retransmission reuses the PDU request ID"
    );
    assert_ne!(
        attempts[1].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        attempts[2].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        "protocol correction receives a fresh PDU request ID"
    );
}

#[tokio::test]
async fn v3_repeated_time_window_report_is_typed_and_bounded() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let first_report_engine = engine.clone();
    let second_report_engine = engine.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &first_report_engine,
                    report_oids::not_in_time_windows(),
                    5,
                )
                .security_level(level)
                .engine_boots(8)
                .engine_time(50)
                .build()
            }),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &second_report_engine,
                    report_oids::not_in_time_windows(),
                    6,
                )
                .security_level(level)
                .engine_boots(8)
                .engine_time(50)
                .build()
            }),
        ],
        300,
        false,
    );
    let log = transport.log();
    let client = Client::new(
        transport,
        client_config(
            Auth::Usm(user_for(level)),
            Retry::fixed(5, Duration::ZERO).unwrap(),
            false,
        ),
    )
    .expect("valid client config");

    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(
            &*err,
            async_snmp::Error::Report { status, .. }
                if matches!(status.as_ref(), ReportStatus::NotInTimeWindow { counter: 6 })
        ),
        "repeated Report must retain its status instead of becoming a timeout: {err}"
    );
    assert_eq!(log.len(), 3, "only one corrected request is allowed");
}

#[tokio::test]
async fn v3_malformed_reports_are_rejected_until_timeout_without_correction() {
    type Mutate = Box<dyn Fn(V3ReplyBuilder) -> V3ReplyBuilder + Send>;
    let cases: Vec<(&str, Mutate)> = vec![
        ("nonzero status", Box::new(|reply| reply.error_status(1))),
        ("nonzero index", Box::new(|reply| reply.error_index(1))),
        ("empty varbinds", Box::new(|reply| reply.varbinds(vec![]))),
        (
            "wrong standard value type",
            Box::new(|reply| {
                reply.varbinds(vec![VarBind::new(
                    report_oids::not_in_time_windows(),
                    Value::Integer(1),
                )])
            }),
        ),
        (
            "multiple statuses",
            Box::new(|reply| {
                reply.varbinds(vec![
                    VarBind::new(report_oids::not_in_time_windows(), Value::Counter32(1)),
                    VarBind::new(report_oids::wrong_digests(), Value::Counter32(1)),
                ])
            }),
        ),
    ];

    for (case, mutate) in cases {
        let level = SecurityLevel::AuthNoPriv;
        let engine = engine_for(level);
        let report_engine = engine.clone();
        let transport = ScriptedTransport::new(
            engine.clone(),
            vec![
                discovery_step(engine),
                ScriptStep::reply(move |request| {
                    mutate(
                        V3ReplyBuilder::report_to(
                            request,
                            &report_engine,
                            report_oids::not_in_time_windows(),
                            1,
                        )
                        .security_level(level)
                        .engine_boots(8)
                        .engine_time(60),
                    )
                    .build()
                }),
            ],
            400,
            false,
        );
        let log = transport.log();
        let client = custom_client(transport, level, None);

        let err = client
            .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
            .await
            .unwrap_err();
        assert!(
            matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
            "{case} should be rejected until timeout, got {err}"
        );
        assert_eq!(log.len(), 2, "{case} must not trigger correction");
    }
}

#[tokio::test]
async fn v3_terminal_reports_preserve_known_and_unknown_status() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let digest_engine = engine.clone();
    let other_engine = engine.clone();
    let other_oid = oid!(1, 3, 6, 1, 6, 3, 12, 1, 5, 1);
    let expected_other_oid = other_oid.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(request, &digest_engine, report_oids::wrong_digests(), 9)
                    .security_level(level)
                    .build()
            }),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(request, &other_engine, other_oid.clone(), 11)
                    .security_level(level)
                    .build()
            }),
        ],
        500,
        false,
    );
    let log = transport.log();
    let client = custom_client(transport, level, None);

    let first = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(matches!(
        &*first,
        async_snmp::Error::Report { status, .. }
            if matches!(status.as_ref(), ReportStatus::WrongDigest { counter: 9 })
    ));

    let second = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(matches!(
        &*second,
        async_snmp::Error::Report { status, .. }
            if matches!(
                status.as_ref(),
                ReportStatus::Other {
                    oid,
                    value: Value::Counter32(11),
                } if *oid == expected_other_oid
            )
    ));
    assert_eq!(log.len(), 3, "terminal Reports must not add sends");
}

#[tokio::test]
async fn v3_failed_correction_preserves_authenticated_report_time() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let response_engine = engine.clone().boots_time(8, 70);
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    12,
                )
                .security_level(level)
                .engine_boots(8)
                .engine_time(70)
                .build()
            }),
            ScriptStep::silence(),
            response_step(response_engine, "state retained"),
        ],
        600,
        false,
    );
    let log = transport.log();
    let client = custom_client(transport, level, None);

    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(matches!(
        err.exchange_source(),
        async_snmp::Error::Timeout(timeout) if timeout.retries() == 0
    ));

    let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(response.varbinds[0].value.as_str(), Some("state retained"));
    let requests = log.snapshot();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[3].usm.engine_boots(), 8);
    assert!(requests[3].usm.engine_time() >= 70);
}

/// A client configured without authentication cannot verify a received
/// authenticated Report, so it must reject the candidate instead of acting on
/// the Report's contents (RFC 3412 Section 7.2 processes at the received level;
/// acting requires the claimed authentication to be checked).
#[tokio::test]
async fn v3_noauth_client_rejects_authenticated_report() {
    let engine = engine_for(SecurityLevel::NoAuthNoPriv);
    let report_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .security_level(SecurityLevel::AuthNoPriv)
                .signing_user(user_for(SecurityLevel::AuthNoPriv))
                .engine_boots(8)
                .engine_time(500)
                .build()
            }),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(SecurityLevel::NoAuthNoPriv))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "expected timeout after candidate rejection, got: {err}"
    );

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(
        requests.len(),
        2,
        "the unverifiable Report must not trigger a corrected retry"
    );
}

/// A wire username which does not select the cached user's key must be
/// rejected before its authenticated boots/time or Report status are used.
#[tokio::test]
async fn v3_authenticated_wrong_username_does_not_mutate_time_or_retry() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .username(Bytes::from_static(b"other-user"))
                .signing_user(user_for(level))
                .engine_boots(8)
                .engine_time(500)
                .security_level(level)
                .build()
            }),
            response_step(engine, "state preserved"),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "wrong security name must be rejected until timeout, got: {err}"
    );

    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(result.varbinds[0].value.as_str(), Some("state preserved"));

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(requests.len(), 3, "the invalid Report must not add a retry");
    assert_eq!(
        requests[2].usm.engine_boots(),
        0,
        "wrong-user authentication must not establish trusted engine time"
    );
}

/// An authenticated packet whose wire engine ID does not identify the cached
/// localized key must fail before Report classification.
#[tokio::test]
async fn v3_authenticated_wrong_engine_id_does_not_trigger_report_retry() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let expected_engine_id = engine.engine_id.clone();
    let report_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .engine_id(Bytes::from_static(b"\x80\x00\x7e\xd9\x05foreign-engine"))
                .key_engine_id(expected_engine_id)
                .security_level(level)
                .build()
            }),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "wrong authoritative engine must be rejected until timeout, got: {err}"
    );

    peer.finish().await.unwrap();
    assert_eq!(
        log.len(),
        2,
        "the identity-confused Report must not trigger a corrected send"
    );
}

/// Step 5 rejects a received authPriv level which the configured user cannot
/// support before HMAC-verified time can update the local notion.
#[tokio::test]
async fn v3_auth_no_priv_client_rejects_auth_priv_without_time_mutation() {
    let client_level = SecurityLevel::AuthNoPriv;
    let peer_level = SecurityLevel::AuthPriv;
    let engine = engine_for(peer_level);
    let response_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &response_engine)
                    .security_level(peer_level)
                    .engine_boots(8)
                    .engine_time(500)
                    .build()
            }),
            response_step(engine, "state preserved"),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(client_level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "unsupported authPriv must be rejected until timeout, got: {err}"
    );

    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(result.varbinds[0].value.as_str(), Some("state preserved"));

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[2].usm.engine_boots(),
        0,
        "unsupported privacy must not establish trusted engine time"
    );
}

#[tokio::test]
async fn v3_manager_counts_wrong_digest_lengths_only_for_eligible_users() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let local =
        crate::LocalEngine::new(crate::AuthoritativeEngine::for_test("local-engine", 1)).unwrap();
    let mut config = client_config(Auth::Usm(user_for(level)), Retry::none(), false);
    config.local_engine = Some(local.clone());

    let mut no_key = config.clone();
    no_key.auth = Auth::usm(USERNAME);
    for digest in [b"".as_slice(), b"x", &[0xaa; 25]] {
        for (client_config, engine_id, username, reason) in [
            (&config, ENGINE_ID, USERNAME, RejectionReason::HmacMismatch),
            (
                &config,
                ENGINE_ID,
                b"unknown",
                RejectionReason::SecurityNameMismatch,
            ),
            (
                &config,
                b"other-engine",
                USERNAME,
                RejectionReason::AuthoritativeEngineMismatch,
            ),
            (
                &no_key,
                ENGINE_ID,
                USERNAME,
                RejectionReason::MissingAuthenticationKey,
            ),
        ] {
            let reply_engine = engine.clone();
            let reply = ScriptStep::reply(move |request| {
                // Set the auth flag on an unsigned Response so the builder
                // preserves the supplied digest instead of signing it.
                V3ReplyBuilder::response_to(request, &reply_engine)
                    .security_level(SecurityLevel::NoAuthNoPriv)
                    .raw_msg_flags(level.to_flags())
                    .engine_id(engine_id)
                    .username(username)
                    .auth_params(digest)
                    .build()
            });
            let transport = ScriptedTransport::new(
                engine.clone(),
                vec![discovery_step(engine.clone()), reply],
                100,
                false,
            );
            let client = Client::new(transport, client_config.clone()).unwrap();
            let before = local.usm_stats().wrong_digests;
            let err = client
                .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
                .await
                .unwrap_err();
            let Error::Timeout(timeout) = err.exchange_source() else {
                panic!("expected timeout, got {err}");
            };
            let summary = timeout.rejections().unwrap();
            assert_eq!(summary.count(), 1);
            let rejection = summary.representative();
            assert_eq!(rejection.stage(), RejectionStage::Authentication);
            assert!(!rejection.hmac_verified());
            assert_eq!(
                local.usm_stats().wrong_digests - before,
                u32::from(reason == RejectionReason::HmacMismatch),
                "digest length {}, expected {reason:?}",
                digest.len()
            );
            assert_eq!(rejection.reason(), &reason);
        }
    }
}

/// A failed HMAC must stop processing before malformed plaintext ScopedPDU
/// bytes are parsed or their claimed time can mutate local state.
#[tokio::test]
async fn v3_failed_hmac_precedes_plaintext_parse_and_time_update() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let malformed_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::reply(move |request| {
                let usm = raw_ber::usm_security_params(
                    &malformed_engine.engine_id,
                    &[8],
                    &[0x01, 0xf4],
                    USERNAME,
                    &[0xaa; 24],
                    &[],
                );
                Ok(raw_ber::v3_message(
                    &raw_ber::signed_integer_content(request.global_data.msg_id()),
                    &[0x00, 0xff, 0xe3],
                    &[0x01],
                    &[3],
                    &usm,
                    &raw_ber::tlv(0x30, &[0xde, 0xad, 0xbe, 0xef]),
                ))
            }),
            response_step(engine, "state preserved"),
        ],
    )
    .await;
    let log = peer.log();

    let local =
        crate::LocalEngine::new(crate::AuthoritativeEngine::for_test("local-engine", 1)).unwrap();
    let client = Client::builder(peer.addr(), auth_for(level))
        .local_engine(local.clone())
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    let Error::Timeout(timeout) = err.exchange_source() else {
        panic!("failed HMAC candidate must be rejected until timeout, got {err}");
    };
    let summary = timeout.rejections().unwrap();
    assert_eq!(summary.count(), 1);
    assert_eq!(
        summary.representative().stage(),
        RejectionStage::Authentication
    );
    assert_eq!(
        summary.representative().reason(),
        &RejectionReason::HmacMismatch
    );
    assert!(!summary.representative().hmac_verified());
    assert_eq!(local.usm_stats().wrong_digests, 1);

    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(result.varbinds[0].value.as_str(), Some("state preserved"));

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[2].usm.engine_boots(), 0);
    assert_eq!(local.usm_stats().wrong_digests, 1);
}

#[cfg(feature = "agent")]
#[tokio::test]
async fn shared_manager_counts_auth_priv_failures_once_and_excludes_remote_reports() {
    let service = crate::Agent::builder()
        .listener(crate::ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .authoritative_engine(crate::AuthoritativeEngine::for_test("local-engine", 1))
        .udp_manager()
        .spawn()
        .await
        .unwrap();
    let endpoint = service
        .udp_endpoint(service.bound_addresses()[0].endpoint_id)
        .unwrap();
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level);
    let bad_engine = engine.clone();
    let invalid_salt_engine = engine.clone();
    let unverified_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            // The shared endpoint tries authentication to classify encrypted
            // traffic before the client makes the final security decision.
            ScriptStep::replies(move |request| {
                let bad_reply = |time| {
                    V3ReplyBuilder::response_to(request, &bad_engine)
                        .engine_time(time)
                        .key_engine_id("wrong-signing-engine")
                        .build()
                };
                Ok(vec![bad_reply(100)?, bad_reply(101)?])
            }),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &invalid_salt_engine)
                    .priv_params(Bytes::new())
                    .build()
            }),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &unverified_engine,
                    report_oids::wrong_digests(),
                    7,
                )
                .build()
            }),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(request, &engine, report_oids::wrong_digests(), 8)
                    .security_level(level)
                    .build()
            }),
        ],
    )
    .await;
    let client = Client::builder(peer.addr(), user_for(level))
        .local_engine(service.local_engine())
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .build_with(&endpoint)
        .await
        .unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    for (reason, count, decryption_errors) in [
        (RejectionReason::HmacMismatch, 2, 0),
        (RejectionReason::DecryptionFailed, 1, 1),
        (RejectionReason::UnverifiedWrongDigest { counter: 7 }, 1, 1),
    ] {
        let error = client.get(&oid).await.unwrap_err();
        let Error::Timeout(timeout) = error.exchange_source() else {
            panic!("expected a timeout, got {error}");
        };
        let summary = timeout.rejections().unwrap();
        assert_eq!(summary.count(), count);
        assert_eq!(summary.representative().reason(), &reason);
        assert_eq!(service.usm_wrong_digests(), 2);
        assert_eq!(service.usm_decryption_errors(), decryption_errors);
    }
    let error = client.get(&oid).await.unwrap_err();
    assert!(
        matches!(error.exchange_source(), Error::Report { status, .. }
        if matches!(status.as_ref(), ReportStatus::WrongDigest { counter: 8 }))
    );
    assert_eq!(service.usm_wrong_digests(), 2);
    assert_eq!(service.usm_decryption_errors(), 1);
    // Discovery, three failed encrypted candidates and two Reports.
    assert_eq!(service.local_engine().snmp_in_pkts(), 6);
    peer.finish().await.unwrap();
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn v3_signed_extra_privacy_parameters_preserve_authentication_and_time() {
    check_signed_privacy_rejection(
        SecurityLevel::AuthNoPriv,
        b"unexpected",
        RejectionStage::Authentication,
        RejectionReason::InvalidSecurityParameters,
    )
    .await;
}

#[tokio::test]
async fn v3_signed_invalid_salt_lengths_fail_decryption_after_timeliness() {
    for salt in [b"".as_slice(), b"short", b"too-long!"] {
        check_signed_privacy_rejection(
            SecurityLevel::AuthPriv,
            salt,
            RejectionStage::Decryption,
            RejectionReason::DecryptionFailed,
        )
        .await;
    }
}

async fn check_signed_privacy_rejection(
    level: SecurityLevel,
    priv_params: &'static [u8],
    stage: RejectionStage,
    reason: RejectionReason,
) {
    let engine = engine_for(level);
    let advanced = engine.clone().boots_time(8, 500);
    let stale = engine.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::replies(move |request| {
                Ok(vec![
                    V3ReplyBuilder::response_to(request, &advanced)
                        .priv_params(priv_params)
                        .build()?,
                    // A subsequent unverified Report must not replace verified evidence.
                    V3ReplyBuilder::report_to(request, &advanced, report_oids::wrong_digests(), 9)
                        .build()?,
                ])
            }),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &stale)
                    .priv_params(priv_params)
                    .build()
            }),
        ],
        100,
        false,
    );
    let log = transport.log();
    let local =
        crate::LocalEngine::new(crate::AuthoritativeEngine::for_test("local-engine", 1)).unwrap();
    let mut config = client_config(Auth::Usm(user_for(level)), Retry::none(), false);
    config.local_engine = Some(local.clone());
    let client = Client::new(transport, config).unwrap();
    for (count, stage, reason) in [
        (2, stage, reason),
        (
            1,
            RejectionStage::Timeliness,
            RejectionReason::StaleEngineTime,
        ),
    ] {
        let err = client
            .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
            .await
            .unwrap_err();
        let Error::Timeout(timeout) = err.exchange_source() else {
            panic!("expected timeout, got {err}");
        };
        let summary = timeout.rejections().unwrap();
        assert_eq!(summary.count(), count);
        let rejection = summary.representative();
        assert!(rejection.hmac_verified(), "{rejection:?}");
        assert_eq!(rejection.stage(), stage);
        assert_eq!(rejection.reason(), &reason);
        let stats = local.usm_stats();
        assert_eq!(stats.wrong_digests, 0);
        assert_eq!(stats.decryption_errors, u32::from(level.requires_priv()));
    }
    let requests = log.snapshot();
    assert_eq!(requests[2].usm.engine_boots(), 8);
    assert!(requests[2].usm.engine_time() >= 500);
}

/// Timeliness processing must reject authenticated stale authPriv input before
/// attempting to decrypt or parse its intentionally invalid ciphertext.
#[tokio::test]
async fn v3_auth_priv_timeliness_precedes_decryption() {
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level).boots_time(7, 1000);
    let stale_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            response_step(engine.clone(), "synchronized"),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &stale_engine)
                    .engine_time(100)
                    .ciphertext(Bytes::from_static(b"not a scoped PDU"))
                    .build()
            }),
            response_step(engine, "state preserved"),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let synchronized = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(
        synchronized.varbinds[0].value.as_str(),
        Some("synchronized")
    );

    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "stale ciphertext must be rejected until timeout, got: {err}"
    );

    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(result.varbinds[0].value.as_str(), Some("state preserved"));

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(requests.len(), 4);
    assert_eq!(
        requests[3].usm.engine_id().as_ref(),
        ENGINE_ID,
        "timeliness rejection must not clear an established identity"
    );
    assert_eq!(requests[3].usm.engine_boots(), 7);
}

/// An authenticated session must not accept an unauthenticated reply
/// (received noAuthNoPriv on a configured authNoPriv exchange).
#[tokio::test]
async fn v3_auth_client_rejects_unauthenticated_response() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::reply(move |request| {
                let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                    .oid
                    .clone();
                V3ReplyBuilder::response_to(request, &response_engine)
                    .security_level(SecurityLevel::NoAuthNoPriv)
                    .varbinds(vec![VarBind::new(
                        oid,
                        Value::OctetString(Bytes::from_static(b"unauthenticated")),
                    )])
                    .build()
            }),
        ],
    )
    .await;

    let (observer, mut events) = async_snmp::TransportObserver::channel(32).unwrap();
    let endpoint = async_snmp::UdpEndpoint::builder()
        .observer(observer.clone())
        .spawn()
        .await
        .unwrap();
    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .build_with(&endpoint)
        .await
        .unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "expected timeout after candidate rejection, got: {err}"
    );
    peer.finish().await.unwrap();
    assert_eq!(observer.stats().received_messages, 2);
    assert_eq!(client.stats().expired_registrations, 1);
    assert_eq!(err.response_metadata().unwrap().received_messages.len(), 1);
    let mut rejected = 0;
    while let Ok(event) = events.try_recv() {
        if matches!(
            event,
            async_snmp::ObservationEvent::Disposition {
                disposition: async_snmp::MessageDisposition::CandidateRejected,
                ..
            }
        ) {
            rejected += 1;
        }
    }
    assert_eq!(rejected, 1);
    endpoint.shutdown().await.unwrap();
}

/// An ordinary Response at a lower security level must not use the
/// lower-security Report policy path. It is rejected after processing at its
/// received level.
#[tokio::test]
async fn v3_auth_priv_client_rejects_auth_no_priv_response() {
    let requested_level = SecurityLevel::AuthPriv;
    let received_level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(requested_level);
    let response_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &response_engine)
                    .security_level(received_level)
                    .build()
            }),
        ],
    )
    .await;

    let client = Client::builder(peer.addr(), auth_for(requested_level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "lower-security ordinary Response must not be accepted: {err}"
    );
    peer.finish().await.unwrap();
}

/// An encrypted authPriv Report must be decrypted and classified as a
/// Report (here a terminal credential failure), not rejected as a
/// malformed non-Response.
#[tokio::test]
async fn v3_auth_priv_client_classifies_encrypted_report() {
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::unknown_user_names(),
                    1,
                )
                .security_level(SecurityLevel::AuthPriv)
                .build()
            }),
        ],
    )
    .await;

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(
            &*err,
            async_snmp::Error::Report { status, .. }
                if matches!(status.as_ref(), ReportStatus::UnknownUserName { counter: 1 })
        ),
        "encrypted Report must retain its typed status, got: {err}"
    );
    peer.finish().await.unwrap();
}

/// Reserved and reportable flag bits in a reply do not change the derived
/// security level: an authNoPriv response carrying an extra reserved bit is
/// still verified and accepted.
#[tokio::test]
async fn v3_reserved_flag_bits_in_reply_ignored_for_level() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::reply(move |request| {
                let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                    .oid
                    .clone();
                V3ReplyBuilder::response_to(request, &response_engine)
                    // auth bit plus reportable and a reserved bit
                    .raw_msg_flags(0x01 | 0x04 | 0x08)
                    .varbinds(vec![VarBind::new(
                        oid,
                        Value::OctetString(Bytes::from_static(b"reserved bits ok")),
                    )])
                    .build()
            }),
        ],
    )
    .await;

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(result.varbinds[0].value.as_str(), Some("reserved bits ok"));
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn v3_scripted_udp_timeout_retry_count() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            ScriptStep::silence(),
            ScriptStep::silence(),
            response_step(engine, "after retries"),
        ],
    )
    .await;
    let log = peer.log();
    let tracker = crate::AttemptTracker::default();

    let client = Client::builder(peer.addr(), auth_for(level))
        .track_attempts(tracker.clone())
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::fixed(2, Duration::ZERO).unwrap())
        .connect()
        .await
        .unwrap();
    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(result.varbinds[0].value.as_str(), Some("after retries"));
    assert_eq!(tracker.snapshot().timeout_retries.started, 2);
    assert_eq!(client.stats().expired_registrations, 0);

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    let [_, first, second, third] = requests.as_slice() else {
        panic!("expected discovery and three GET transmissions");
    };
    for (previous, next) in [(first, second), (second, third), (first, third)] {
        assert_ne!(previous.global_data.msg_id(), next.global_data.msg_id());
    }
    let scoped = first.scoped_pdu.as_ref().unwrap();
    assert_eq!(second.scoped_pdu.as_ref(), Some(scoped));
    assert_eq!(third.scoped_pdu.as_ref(), Some(scoped));
}

#[tokio::test]
async fn v3_udp_pending_map_ignores_wrong_ids_before_correlated_response() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::replies(move |request| {
                let stale = V3ReplyBuilder::response_to(request, &response_engine)
                    .msg_id(request.global_data.msg_id() - 1)
                    .build()?;
                let future = V3ReplyBuilder::response_to(request, &response_engine)
                    .msg_id(request.global_data.msg_id() + 1)
                    .build()?;
                let matching = V3ReplyBuilder::response_to(request, &response_engine).build()?;
                Ok(vec![stale, future, matching])
            }),
        ],
    )
    .await;

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn v3_tcp_skips_wrong_response_msg_id_until_timeout() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let peer = ScriptedV3Peer::tcp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &response_engine)
                    .msg_id(request.global_data.msg_id() + 1)
                    .build()
            }),
        ],
    )
    .await;

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .connect_tcp()
        .await
        .unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "wrong TCP msgID must be skipped under the request deadline, got: {err}"
    );
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn v3_tcp_skips_wrong_discovery_msg_id_until_timeout() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let peer = ScriptedV3Peer::tcp(
        engine,
        vec![ScriptStep::reply(move |request| {
            V3ReplyBuilder::report_to(
                request,
                &report_engine,
                report_oids::unknown_engine_ids(),
                1,
            )
            .msg_id(request.global_data.msg_id() - 1)
            .build()
        })],
    )
    .await;

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .connect_tcp()
        .await
        .unwrap();
    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(matches!(
        err.exchange_source(),
        async_snmp::Error::Timeout(_)
    ));
    peer.finish().await.unwrap();
}

#[tokio::test]
async fn v3_custom_transport_rejects_prior_attempt_msg_id() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::response_to(request, &response_engine)
                    .msg_id(request.global_data.msg_id() - 1)
                    .build()
            }),
        ],
        100,
        false,
    );
    let log = transport.log();
    let client = custom_client(transport, level, None);

    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "matching PDU request-id must not rescue a prior msgID: {err}"
    );
    let requests = log.snapshot();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].global_data.msg_id() + 1,
        requests[1].global_data.msg_id()
    );
}

#[tokio::test]
async fn v3_custom_transport_rejects_future_discovery_msg_id() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let transport = ScriptedTransport::new(
        engine,
        vec![ScriptStep::reply(move |request| {
            V3ReplyBuilder::report_to(
                request,
                &report_engine,
                report_oids::unknown_engine_ids(),
                1,
            )
            .msg_id(request.global_data.msg_id() + 1)
            .build()
        })],
        100,
        false,
    );
    let client = custom_client(transport, level, None);

    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(matches!(
        err.exchange_source(),
        async_snmp::Error::Timeout(_)
    ));
}

/// RFC 3412 Section 7.2 processes the Security Model before parsing the
/// scopedPDU and correlating an Internal-class Report by msgID. Peer context is
/// retained while entering the USM security-parameter decoder.
#[tokio::test]
async fn v3_discovery_usm_processing_precedes_parse_and_correlation() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let transport = ScriptedTransport::new(
        engine,
        vec![ScriptStep::reply(move |request| {
            let invalid_usm = raw_ber::usm_security_params(&[], &[0], &[0], &[], &[], &[]);
            Ok(raw_ber::v3_message(
                &raw_ber::signed_integer_content(request.global_data.msg_id() + 1),
                &[0x00, 0xff, 0xe3],
                &[0],
                &[3],
                &invalid_usm,
                &raw_ber::tlv(0x05, &[]),
            ))
        })],
        100,
        false,
    );
    let client = custom_client(transport, level, None);

    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    match err.exchange_source() {
        async_snmp::Error::Timeout(timeout) => {
            assert_eq!(
                timeout.target(),
                std::net::SocketAddr::from(([127, 0, 0, 1], 161))
            );
        }
        _ => panic!("invalid discovery USM parameters must be rejected first: {err}"),
    }
}

#[tokio::test]
async fn v3_wrong_report_msg_id_does_not_trigger_correction() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let valid_response_engine = engine.clone().boots_time(8, 10);
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .security_level(level)
                .engine_boots(8)
                .engine_time(10)
                .msg_id(request.global_data.msg_id() - 1)
                .build()
            }),
            response_step(valid_response_engine, "clock advanced without correction"),
        ],
        100,
        false,
    );
    let log = transport.log();
    let mut config = client_config(Auth::Usm(user_for(level)), Retry::none(), false);
    config.command_context = CommandContext::authoritative("requested-context");
    let client = Client::new(transport, config).expect("valid client config");

    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "wrong-ID Report with request-id zero must not be acted on: {err}"
    );
    assert_eq!(
        log.len(),
        2,
        "wrong-ID Report must not add a corrected send"
    );

    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(
        result.varbinds[0].value.as_str(),
        Some("clock advanced without correction")
    );
    let requests = log.snapshot();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[2].usm.engine_boots(),
        8,
        "the authenticated clock advances even when the Report fails correlation"
    );
    assert!(requests[2].usm.engine_time() >= 10);
}

#[tokio::test]
async fn v3_rejects_wrong_scoped_context_at_every_security_level() {
    #[derive(Clone, Copy, Debug)]
    enum Operation {
        Command,
        Proxy,
        Inform,
    }

    for (level, operation) in [
        (SecurityLevel::NoAuthNoPriv, Operation::Command),
        (SecurityLevel::AuthNoPriv, Operation::Command),
        (SecurityLevel::AuthPriv, Operation::Command),
        (SecurityLevel::AuthPriv, Operation::Proxy),
        (SecurityLevel::AuthPriv, Operation::Inform),
    ] {
        for wrong_context_name in [false, true] {
            let engine = engine_for(level);
            let response_engine = engine.clone();
            let transport = ScriptedTransport::new(
                engine.clone(),
                vec![
                    discovery_step(engine),
                    ScriptStep::replies(move |request| {
                        let response = || {
                            let reply = V3ReplyBuilder::response_to(request, &response_engine);
                            if matches!(operation, Operation::Inform) {
                                return reply;
                            }
                            let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                                .oid
                                .clone();
                            reply.varbinds(vec![VarBind::new(oid, Value::Integer(42))])
                        };
                        let rejected = if wrong_context_name {
                            response().context_name("polling-context").build()
                        } else {
                            let wrong_engine: &'static [u8] = match operation {
                                Operation::Command => b"wrong-context-engine",
                                Operation::Proxy | Operation::Inform => ENGINE_ID,
                            };
                            response()
                                .context_engine_id(Bytes::from_static(wrong_engine))
                                .build()
                        }?;
                        let mut replies = vec![rejected];
                        if level == SecurityLevel::NoAuthNoPriv {
                            // The shallow transport lookup can queue this msgID
                            // even though msgMaxSize fails full header decoding.
                            replies.push(raw_ber::v3_message(
                                &raw_ber::signed_integer_content(request.global_data.msg_id()),
                                &[0],
                                &[0],
                                &[3],
                                &[],
                                &raw_ber::sequence([]),
                            ));
                        }
                        replies.push(response().build()?);
                        Ok(replies)
                    }),
                ],
                100,
                false,
            );
            let log = transport.log();
            let explicit = ScopedContext::new("scope-engine", "requested-context").unwrap();
            let mut config = client_config(auth_for(level), Retry::none(), false);
            config.command_context = match operation {
                Operation::Command => CommandContext::authoritative("requested-context"),
                Operation::Proxy => CommandContext::Explicit(explicit.clone()),
                Operation::Inform => CommandContext::authoritative("polling-context"),
            };
            let client = Client::new(transport, config).unwrap();
            let err = match operation {
                Operation::Command | Operation::Proxy => client
                    .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
                    .await
                    .unwrap_err(),
                Operation::Inform => client
                    .send_inform_with_scope(
                        &explicit,
                        &oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1),
                        0,
                        vec![],
                    )
                    .await
                    .unwrap_err(),
            };
            let Error::Timeout(timeout) = err.exchange_source() else {
                panic!("{level:?}, {operation:?}, wrong_context_name={wrong_context_name}: {err}");
            };
            let summary = timeout.rejections().unwrap();
            assert_eq!(summary.count(), 1);
            let rejection = summary.representative();
            let expected = if wrong_context_name {
                RejectionReason::ContextNameMismatch
            } else {
                RejectionReason::ContextEngineMismatch
            };
            assert_eq!(rejection.reason(), &expected);
            assert_eq!(rejection.hmac_verified(), level.requires_auth());
            assert_eq!(
                rejection.message_id(),
                Some(log.snapshot()[1].global_data.msg_id())
            );
        }
    }
}

#[tokio::test]
async fn v3_custom_transport_accepts_matching_ids_and_context() {
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level);
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine.clone()),
            response_step(engine, "custom response"),
        ],
        100,
        false,
    );
    let client = custom_client(transport, level, Some("requested-context"));

    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(result.varbinds[0].value.as_str(), Some("custom response"));
}

#[tokio::test]
async fn scripted_transport_returns_arbitrary_bytes_without_id_filtering() {
    let request = V3Message::discovery_request(41, async_snmp::UDP_RECEIVE_LIMITS.advertised())
        .unwrap()
        .encode()
        .unwrap();
    let expected = Bytes::from_static(b"arbitrary response bytes");
    let transport = ScriptedTransport::new(
        TestV3Engine::new(Bytes::from_static(ENGINE_ID)),
        vec![ScriptStep::bytes(expected.clone())],
        100,
        false,
    );
    let log = transport.log();

    let (actual, _) = RequestTransport::request_with(
        &transport,
        request.clone(),
        crate::transport::RequestRegistration::v3(
            41,
            tokio::time::Instant::now() + Duration::from_secs(5),
        ),
        |packet| Ok(crate::transport::Candidate::Accept(packet.into_parts())),
    )
    .await
    .unwrap();

    assert_eq!(actual, expected);
    assert_eq!(transport.remaining_steps(), 0);
    let requests = log.snapshot();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].global_data.msg_id(), 41);
}

#[tokio::test]
async fn report_builder_uses_reporting_engine_context() {
    let engine = engine_for(SecurityLevel::NoAuthNoPriv);
    let expected_engine_id = engine.engine_id.clone();
    let transport =
        ScriptedTransport::new(engine.clone(), vec![discovery_step(engine)], 100, false);
    let request = V3Message::discovery_request(41, async_snmp::UDP_RECEIVE_LIMITS.advertised())
        .unwrap()
        .encode()
        .unwrap();

    let (response, _) = RequestTransport::request_with(
        &transport,
        request.clone(),
        crate::transport::RequestRegistration::v3(
            41,
            tokio::time::Instant::now() + Duration::from_secs(5),
        ),
        |packet| Ok(crate::transport::Candidate::Accept(packet.into_parts())),
    )
    .await
    .unwrap();
    let response = V3Message::decode(response, DecodeConfig::default())
        .unwrap()
        .value;
    let V3MessageData::Plaintext(scoped) = response.data() else {
        panic!("Report must have a plaintext scopedPDU");
    };

    assert_eq!(scoped.context_engine_id, expected_engine_id);
    assert!(scoped.context_name.is_empty());
}

#[test]
fn raw_ber_targets_invalid_flags_and_oversized_msg_ids() {
    let original = V3Message::discovery_request(7, async_snmp::UDP_RECEIVE_LIMITS.advertised())
        .unwrap()
        .encode()
        .unwrap()
        .to_vec();
    let mut message = original.clone();
    raw_ber::patch_msg_flags(&mut message, 0x82).unwrap();

    let changes: Vec<_> = original
        .iter()
        .zip(&message)
        .enumerate()
        .filter_map(|(offset, (before, after))| {
            (before != after).then_some((offset, *before, *after))
        })
        .collect();
    assert_eq!(changes.len(), 1);
    let (offset, before, after) = changes[0];
    assert_eq!((before, after), (0x04, 0x82));
    assert_eq!(&message[offset - 2..offset], &[0x04, 0x01]);
    assert!(V3Message::decode(Bytes::from(message), DecodeConfig::default()).is_err());

    let oversized_msg_id = [1, 0, 0, 0, 0];
    let encoded_msg_id = raw_ber::integer_from_content(&oversized_msg_id);
    assert_eq!(encoded_msg_id, vec![0x02, 0x05, 1, 0, 0, 0, 0]);
    let usm = raw_ber::usm_security_params(&[], &[0], &[0], &[], &[], &[]);
    let message = raw_ber::v3_message(
        &oversized_msg_id,
        &[0x00, 0xff, 0xe3],
        &[0x04],
        &[3],
        &usm,
        &raw_ber::tlv(0x05, &[]),
    );
    assert_eq!(
        message
            .windows(encoded_msg_id.len())
            .filter(|window| *window == encoded_msg_id.as_slice())
            .count(),
        1,
        "the complete message must contain the oversized msgID"
    );
}

#[tokio::test]
async fn v3_udp_accepts_late_response_to_prior_attempt() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let first_attempt = Arc::new(Mutex::new(None::<i32>));
    let capture = first_attempt.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::silence_with(move |request| {
                *capture.lock().unwrap() = Some(request.global_data.msg_id());
            }),
            ScriptStep::reply(move |request| {
                let prior = first_attempt.lock().unwrap().take().unwrap();
                V3ReplyBuilder::response_to(request, &response_engine)
                    .msg_id(prior)
                    .build()
            }),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::fixed(1, Duration::ZERO).unwrap())
        .connect()
        .await
        .unwrap();
    client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(requests.len(), 3);
    assert_ne!(
        requests[1].global_data.msg_id(),
        requests[2].global_data.msg_id()
    );
    assert_eq!(
        requests[1].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        requests[2].scoped_pdu.as_ref().unwrap().pdu.request_id()
    );
}

#[tokio::test]
async fn v3_context_mismatch_retires_only_the_affected_timeout_transmission() {
    assert_only_affected_transmission_retired(|reply, _| reply.context_name("wrong-context")).await;
}

#[tokio::test]
async fn v3_request_id_mismatch_retires_only_the_affected_timeout_transmission() {
    assert_only_affected_transmission_retired(|reply, id| reply.request_id(id ^ 1)).await;
}

async fn assert_only_affected_transmission_retired(
    mismatch: fn(V3ReplyBuilder, i32) -> V3ReplyBuilder,
) {
    for retire_first in [true, false] {
        let level = SecurityLevel::AuthNoPriv;
        let engine = engine_for(level);
        let first_attempt = Arc::new(Mutex::new(None));
        let capture = first_attempt.clone();
        let peer = ScriptedV3Peer::udp(
            engine.clone(),
            vec![
                discovery_step(engine.clone()),
                ScriptStep::silence_with(move |request| {
                    *capture.lock().unwrap() = Some(request.global_data.msg_id());
                }),
                ScriptStep::replies(move |request| {
                    let first = first_attempt.lock().unwrap().take().unwrap();
                    let second = request.global_data.msg_id();
                    let (retired, live) = if retire_first {
                        (first, second)
                    } else {
                        (second, first)
                    };
                    let response = |id, value| {
                        let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                            .oid
                            .clone();
                        V3ReplyBuilder::response_to(request, &engine)
                            .msg_id(id)
                            .varbinds(vec![VarBind::new(oid, Value::Integer(value))])
                    };
                    let request_id = request.scoped_pdu.as_ref().unwrap().pdu.request_id();
                    Ok(vec![
                        mismatch(response(retired, 1), request_id).build()?,
                        response(retired, 2).build()?,
                        response(live, 3).build()?,
                    ])
                }),
            ],
        )
        .await;
        let client = Client::builder(peer.addr(), auth_for(level))
            .request_timeout(LOOPBACK_TIMEOUT)
            .retry(Retry::fixed(1, Duration::ZERO).unwrap())
            .connect()
            .await
            .unwrap();
        let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
        assert_eq!(result.varbinds[0].value, Value::Integer(3));
        peer.finish().await.unwrap();
    }
}

#[tokio::test]
async fn v3_udp_accepts_response_during_retry_backoff_without_retransmitting() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let response_engine = engine.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::delayed_reply(Duration::from_millis(300), move |request| {
                V3ReplyBuilder::response_to(request, &response_engine).build()
            }),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::fixed(1, Duration::from_millis(500)).unwrap())
        .connect()
        .await
        .unwrap();

    client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    peer.finish().await.unwrap();

    assert_eq!(
        log.snapshot().len(),
        2,
        "the delayed response must complete the first ordinary transmission"
    );
}

#[tokio::test]
async fn v3_custom_transport_accepts_late_discovery_response_to_prior_attempt() {
    let level = SecurityLevel::NoAuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let response_engine = engine.clone();
    let first_attempt = Arc::new(Mutex::new(None::<i32>));
    let capture = Arc::clone(&first_attempt);
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            ScriptStep::silence_with(move |request| {
                *capture.lock().unwrap() = Some(request.global_data.msg_id());
            }),
            ScriptStep::reply(move |request| {
                let prior = first_attempt.lock().unwrap().take().unwrap();
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::unknown_engine_ids(),
                    1,
                )
                .msg_id(prior)
                .build()
            }),
            response_step(response_engine, "response after delayed discovery"),
        ],
        100,
        false,
    );
    let log = transport.log();
    let client = Client::new(
        transport,
        client_config(
            Auth::Usm(user_for(level)),
            Retry::fixed(1, Duration::ZERO).unwrap(),
            false,
        ),
    )
    .unwrap();

    client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();

    let requests = log.snapshot();
    assert_eq!(requests.len(), 3);
    assert_ne!(
        requests[0].global_data.msg_id(),
        requests[1].global_data.msg_id()
    );
}

#[tokio::test(start_paused = true)]
async fn v3_custom_transport_accepts_late_response_to_prior_attempt() {
    for rediscover in [false, true] {
        assert_late_response_capacity(rediscover).await;
    }
}

async fn assert_late_response_capacity(rediscover: bool) {
    let level = SecurityLevel::AuthNoPriv;
    let mut engine = engine_for(level);
    engine.msg_max_size = 1472;
    let response_engine = engine.clone();
    let first_attempt = Arc::new(Mutex::new(None::<i32>));
    let capture = first_attempt.clone();
    let mut steps = vec![
        discovery_step(engine.clone()),
        ScriptStep::silence_with(move |request| {
            *capture.lock().unwrap() = Some(request.global_data.msg_id());
        }),
    ];
    if rediscover {
        steps.push(discovery_step(engine.clone()));
    }
    steps.push(ScriptStep::reply(move |request| {
        let prior = first_attempt.lock().unwrap().take().unwrap();
        V3ReplyBuilder::response_to(request, &response_engine)
            .msg_id(prior)
            .msg_max_size(484)
            .build()
    }));
    let transport = ScriptedTransport::new(engine, steps, 100, false);
    let log = transport.log();
    let cache = Arc::new(EngineCache::new());
    let client = Client::with_engine_cache(
        transport,
        client_config(
            Auth::Usm(user_for(level)),
            Retry::fixed(1, Duration::from_secs(1)).unwrap(),
            false,
        ),
        cache.clone(),
    )
    .expect("valid client config");

    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let get = client.get(&oid);
    tokio::pin!(get);
    assert!(futures::poll!(get.as_mut()).is_pending());
    assert_eq!(log.len(), 2);
    if rediscover {
        client.rediscover_engine().await.unwrap();
    }
    get.await.unwrap();

    // The old msgID still matches the command, but its capacity belongs
    // to the engine generation that sent it.
    let state = cache.get((TransportKind::Udp, client.peer_addr())).unwrap();
    assert_eq!(state.msg_max_size(), if rediscover { 1472 } else { 484 });
    let requests = log.snapshot();
    assert_eq!(requests.len(), if rediscover { 4 } else { 3 });
    let retry = requests.last().unwrap();
    assert_ne!(requests[1].global_data.msg_id(), retry.global_data.msg_id());
    assert_eq!(
        requests[1].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        retry.scoped_pdu.as_ref().unwrap().pdu.request_id()
    );
}

#[tokio::test]
async fn v3_pre_correction_msg_id_rejected_after_correction() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let response_engine = engine.clone().boots_time(8, 10);
    let first_attempt = Arc::new(Mutex::new(None::<i32>));
    let capture = first_attempt.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                *capture.lock().unwrap() = Some(request.global_data.msg_id());
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .security_level(level)
                .engine_boots(8)
                .engine_time(10)
                .build()
            }),
            ScriptStep::reply(move |request| {
                let stale = first_attempt.lock().unwrap().take().unwrap();
                V3ReplyBuilder::response_to(request, &response_engine)
                    .msg_id(stale)
                    .build()
            }),
        ],
        100,
        false,
    );
    let log = transport.log();
    let client = Client::new(
        transport,
        client_config(Auth::Usm(user_for(level)), Retry::none(), false),
    )
    .expect("valid client config");

    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "correction resets the window; pre-correction msgID must not correlate: {err}"
    );
    assert_eq!(log.snapshot().len(), 3);
}

#[tokio::test]
async fn v3_windowed_report_from_prior_attempt_triggers_correction() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let response_engine = engine.clone().boots_time(8, 10);
    let first_attempt = Arc::new(Mutex::new(None::<i32>));
    let capture = first_attempt.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::silence_with(move |request| {
                *capture.lock().unwrap() = Some(request.global_data.msg_id());
            }),
            ScriptStep::reply(move |request| {
                let prior = first_attempt.lock().unwrap().take().unwrap();
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .security_level(level)
                .engine_boots(8)
                .engine_time(10)
                .msg_id(prior)
                .build()
            }),
            response_step(response_engine, "corrected from windowed report"),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::fixed(1, Duration::ZERO).unwrap())
        .connect()
        .await
        .unwrap();
    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(
        result.varbinds[0].value.as_str(),
        Some("corrected from windowed report")
    );

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[3].usm.engine_boots(), 8);
    assert!(requests[3].usm.engine_time() >= 10);
    assert_eq!(
        requests[1].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        requests[2].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        "timeout retransmission reuses the PDU request ID"
    );
    assert_ne!(
        requests[2].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        requests[3].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        "protocol correction receives a fresh PDU request ID"
    );
}

#[tokio::test]
async fn v3_windowed_unauthenticated_report_from_prior_attempt_triggers_correction() {
    let level = SecurityLevel::AuthPriv;
    let engine = engine_for(level);
    let report_engine = engine.clone();
    let response_engine = engine.clone();
    let first_attempt = Arc::new(Mutex::new(None::<i32>));
    let capture = first_attempt.clone();
    let peer = ScriptedV3Peer::udp(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::silence_with(move |request| {
                *capture.lock().unwrap() = Some(request.global_data.msg_id());
            }),
            ScriptStep::reply(move |request| {
                let prior = first_attempt.lock().unwrap().take().unwrap();
                V3ReplyBuilder::report_to(
                    request,
                    &report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .engine_boots(7)
                .engine_time(100)
                .msg_id(prior)
                .build()
            }),
            response_step(
                response_engine,
                "corrected from windowed compatibility report",
            ),
        ],
    )
    .await;
    let log = peer.log();

    let client = Client::builder(peer.addr(), auth_for(level))
        .request_timeout(LOOPBACK_TIMEOUT)
        .retry(Retry::fixed(1, Duration::ZERO).unwrap())
        .allow_unauthenticated_v3_time_correction(true)
        .connect()
        .await
        .unwrap();
    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(
        result.varbinds[0].value.as_str(),
        Some("corrected from windowed compatibility report")
    );

    peer.finish().await.unwrap();
    let requests = log.snapshot();
    assert_eq!(requests.len(), 4);
    assert_ne!(
        requests[1].global_data.msg_id(),
        requests[2].global_data.msg_id(),
        "timeout retransmission receives a fresh msgID"
    );
    assert_eq!(
        requests[1].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        requests[2].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        "timeout retransmission reuses the PDU request ID"
    );
    assert_ne!(
        requests[2].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        requests[3].scoped_pdu.as_ref().unwrap().pdu.request_id(),
        "protocol correction receives a fresh PDU request ID"
    );
    assert_eq!(
        (
            requests[3].usm.engine_boots(),
            requests[3].usm.engine_time()
        ),
        (7, 100),
        "the earlier attempt's unauthenticated tuple applies to the corrected packet"
    );
    assert_eq!(requests[3].authentication_valid, Some(true));
    assert_eq!(
        requests[3].global_data.msg_flags().security_level,
        SecurityLevel::AuthPriv
    );
}

#[tokio::test]
async fn v3_repeated_report_with_pre_correction_msg_id_is_not_acted_on() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let first_report_engine = engine.clone();
    let second_report_engine = engine.clone();
    let first_attempt = Arc::new(Mutex::new(None::<i32>));
    let capture = first_attempt.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                *capture.lock().unwrap() = Some(request.global_data.msg_id());
                V3ReplyBuilder::report_to(
                    request,
                    &first_report_engine,
                    report_oids::not_in_time_windows(),
                    1,
                )
                .security_level(level)
                .engine_boots(8)
                .engine_time(10)
                .build()
            }),
            ScriptStep::reply(move |request| {
                let stale = first_attempt.lock().unwrap().take().unwrap();
                V3ReplyBuilder::report_to(
                    request,
                    &second_report_engine,
                    report_oids::not_in_time_windows(),
                    2,
                )
                .security_level(level)
                .engine_boots(8)
                .engine_time(10)
                .msg_id(stale)
                .build()
            }),
        ],
        100,
        false,
    );
    let log = transport.log();
    let client = Client::new(
        transport,
        client_config(Auth::Usm(user_for(level)), Retry::none(), false),
    )
    .expect("valid client config");

    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "a Report stamped with the pre-correction msgID must not trigger a second correction: {err}"
    );
    assert_eq!(
        log.snapshot().len(),
        3,
        "no further send should occur after the stale-msgID report is rejected"
    );
}

#[tokio::test]
async fn v3_completed_operation_msg_id_not_accepted_for_next_operation() {
    let level = SecurityLevel::AuthNoPriv;
    let engine = engine_for(level);
    let first_response_engine = engine.clone();
    let second_response_engine = engine.clone();
    let first_op_msg_id = Arc::new(Mutex::new(None::<i32>));
    let capture = first_op_msg_id.clone();
    let transport = ScriptedTransport::new(
        engine.clone(),
        vec![
            discovery_step(engine),
            ScriptStep::reply(move |request| {
                *capture.lock().unwrap() = Some(request.global_data.msg_id());
                let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                    .oid
                    .clone();
                V3ReplyBuilder::response_to(request, &first_response_engine)
                    .varbinds(vec![VarBind::new(
                        oid,
                        Value::OctetString(Bytes::from_static(b"operation one")),
                    )])
                    .build()
            }),
            ScriptStep::reply(move |request| {
                let stale = first_op_msg_id.lock().unwrap().take().unwrap();
                let oid = request.scoped_pdu.as_ref().unwrap().pdu.varbinds()[0]
                    .oid
                    .clone();
                V3ReplyBuilder::response_to(request, &second_response_engine)
                    .msg_id(stale)
                    .varbinds(vec![VarBind::new(
                        oid,
                        Value::OctetString(Bytes::from_static(b"operation two")),
                    )])
                    .build()
            }),
        ],
        100,
        false,
    );
    let log = transport.log();
    let client = Client::new(
        transport,
        client_config(Auth::Usm(user_for(level)), Retry::none(), false),
    )
    .expect("valid client config");

    let first = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await.unwrap();
    assert_eq!(first.varbinds[0].value.as_str(), Some("operation one"));

    let err = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err.exchange_source(), async_snmp::Error::Timeout(_)),
        "a completed operation's msgID must not correlate to the next operation: {err}"
    );
    assert_eq!(log.snapshot().len(), 3);
}
