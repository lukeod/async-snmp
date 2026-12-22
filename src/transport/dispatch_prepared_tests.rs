use super::*;
use crate::message::SecurityLevel;
use crate::v3::prepared::test_counts::{Counts, measure};
use crate::v3::process::{
    UsmFailure, UsmStats, V3Inbound, V3LocalContext, V3Role, process_prepared_v3_inbound,
};

fn security(password: &[u8]) -> crate::UsmConfig {
    crate::UsmConfig::new("prepared-user")
        .auth_priv(
            crate::AuthProtocol::Sha256,
            password,
            crate::PrivProtocol::Aes128,
            b"prepared-privacy",
        )
        .unwrap()
}
fn user(password: &[u8]) -> UsmUser {
    UsmUser::new("prepared-user")
        .with_localized_keys(
            security(password)
                .provision_localized_keys("prepared-engine")
                .unwrap(),
        )
        .unwrap()
}
fn entry(password: &[u8]) -> crate::UsmUserEntry {
    crate::UsmUserEntry::for_engine("prepared-engine", user(password)).unwrap()
}
fn managed_context(users: &HashMap<Bytes, UsmUser>) -> crate::UsmSecurityContext {
    crate::UsmSecurityContext::new(users.values().map(|user| match user.localized_engine_id() {
        Some(id) => {
            crate::UsmUserEntry::for_engine(Bytes::copy_from_slice(id), user.clone()).unwrap()
        }
        None => crate::UsmUserEntry::new(user.clone()),
    }))
    .unwrap()
}
async fn message() -> ReceivedMessage {
    message_with(
        crate::Pdu::get_request(42, &[]),
        security(b"prepared-authentication"),
    )
    .await
}
async fn message_with(pdu: crate::Pdu, config: crate::UsmConfig) -> ReceivedMessage {
    message_at(pdu, config, 7, true).await
}
async fn message_at(
    pdu: crate::Pdu,
    config: crate::UsmConfig,
    boots: u32,
    reportable: bool,
) -> ReceivedMessage {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = "127.0.0.1:9999".parse().unwrap();
    let keys = config.derive_keys(b"prepared-engine").unwrap();
    let wire: Bytes = crate::v3::encode::encode_v3_message(
        &pdu,
        9,
        b"prepared-engine",
        boots,
        1000,
        &config,
        Some(&keys),
        Some(&crate::v3::SaltCounter::new().unwrap()),
        None,
        None,
        reportable,
        crate::MessageSize::new(8192).unwrap(),
    )
    .unwrap()
    .into();
    let info = crate::ReceivedMessageInfo::udp(
        crate::EndpointId::new(),
        socket.local_addr().unwrap(),
        source,
        None,
        tokio::time::Instant::now(),
        wire.len(),
    );
    let responder = Arc::new(crate::udp_responder::UdpResponder::new(socket));
    ReceivedMessage::udp(wire, info, responder, super::super::ProcessingLimits::UDP)
}
fn context<'a>(
    engine: &'a Bytes,
    users: &'a HashMap<Bytes, UsmUser>,
    stats: &'a UsmStats,
    config: crate::DecodeConfig,
) -> V3LocalContext<'a> {
    V3LocalContext {
        engine_id: engine,
        engine_boots: 7,
        engine_time: 1000,
        authoritative_time: None,
        local_receive_capacity: crate::MessageSize::new(8192).unwrap(),
        accepted_receive_size: crate::UDP_RECEIVE_LIMITS.accepted(),
        decode_config: config,
        outbound_limit: 8192,
        usm_users: Some(managed_context(users).snapshot()),
        stats,
        mpd: None,
        source: "127.0.0.1:9999".parse().unwrap(),
    }
}
#[tokio::test]
async fn classifier_binds_remote_clocks_for_receivers_and_exchange_handoffs() {
    let password = b"prepared-authentication";
    let context =
        crate::UsmSecurityContext::with_trap_engine_discovery([entry(password)], 1).unwrap();
    let engine = |id: &'static str| {
        crate::LocalEngine::new(crate::AuthoritativeEngine::for_test(id, 7)).unwrap()
    };
    let dispatcher = |engine: &crate::LocalEngine| {
        DispatchRoles::new(
            None,
            None,
            context.attach(engine, false, true).unwrap(),
            true,
            1,
        )
    };
    let local = dispatcher(&engine("prepared-engine"));
    let receiving_engine = engine("receiving-engine");
    let receiver = dispatcher(&receiving_engine);
    let registration = RequestRegistration::v3(
        9,
        tokio::time::Instant::now() + std::time::Duration::from_secs(5),
    );
    let classify = |roles: &DispatchRoles,
                    message: &mut ReceivedMessage,
                    registration: Option<&RequestRegistration>| {
        let mut buffers = Arc::new(Semaphore::new(8192))
            .try_acquire_many_owned(message.bytes.len() as u32)
            .unwrap()
            .into();
        let envelope = CorrelationEnvelope::parse(&message.bytes);
        let mut client_context = true;
        let class = roles
            .security_context
            .classify(
                message,
                registration,
                envelope,
                &mut client_context,
                &mut buffers,
            )
            .unwrap();
        (class, client_context)
    };
    let trap = crate::Pdu::trap_v2(42, 0, &crate::notification::oids::cold_start(), vec![]);
    for (roles, pdu, remote) in [
        (&local, crate::Pdu::get_request(42, &[]), false),
        (&receiver, trap.clone(), true),
    ] {
        let expected = pdu.pdu_type();
        let mut message = message_with(pdu, security(password)).await;
        assert_eq!(classify(roles, &mut message, None).0, Some(expected));
        assert_eq!(message.prepared.unwrap().remote_clock.is_some(), remote);
    }

    let processor = crate::NotificationProcessor::builder()
        .local_engine(receiving_engine)
        .security_context(context.clone())
        .admit_all_notifications()
        .build()
        .unwrap();
    let input = |message: ReceivedMessage| {
        crate::ProcessingInput::new(message.into_packet(), crate::ProcessingLimits::UDP).unwrap()
    };

    // An exact local user can also be a remote sender for another processor
    // sharing the context. Classification alone must not advance that clock.
    let mut reply = message_at(
        crate::Pdu::response(42, 0, 0, vec![]),
        security(password),
        7,
        false,
    )
    .await;
    assert_eq!(
        classify(&local, &mut reply, Some(&registration)).0,
        Some(PduType::Response)
    );
    let older_trap = || message_at(trap.clone(), security(password), 6, false);
    assert!(matches!(
        processor.process(input(older_trap().await)).unwrap(),
        crate::NotificationProcessResult::Trap(_)
    ));
    assert!(matches!(
        processor.process(input(reply)).unwrap(),
        crate::NotificationProcessResult::Rejected(crate::NotificationRejection::OutsideRole)
    ));
    assert!(matches!(
        processor.process(input(older_trap().await)).unwrap(),
        crate::NotificationProcessResult::RemoteNotInTimeWindow
    ));

    // A remote-only discovery credential leaves this candidate opaque at
    // the originating engine. A public exchange validator can pass the
    // original packet to another processor that shares the context.
    let default = UsmUser::new("prepared-user")
        .auth_priv(
            crate::AuthProtocol::Sha256,
            password,
            crate::PrivProtocol::Aes128,
            b"prepared-privacy",
        )
        .unwrap();
    context
        .replace_users([crate::UsmUserEntry::new(default)])
        .unwrap();
    let mut message = message_with(trap, security(password)).await;
    assert_eq!(
        classify(&local, &mut message, Some(&registration)),
        (None, true)
    );
    assert!(message.prepared.as_ref().unwrap().remote_clock.is_some());
    context.replace_users([]).unwrap();
    assert!(matches!(
        processor.process(input(message)).unwrap(),
        crate::NotificationProcessResult::Trap(_)
    ));
}

#[tokio::test]
async fn prepared_application_reuses_crypto_with_policy_and_budget_fallbacks() {
    let users = HashMap::from([(
        Bytes::from_static(b"prepared-user"),
        user(b"prepared-authentication"),
    )]);
    let roles = DispatchRoles::new(None, None, managed_context(&users), false, 1);
    let engine = Bytes::from_static(b"prepared-engine");
    for (config, retain_plaintext) in [
        (crate::DecodeConfig::DEFAULT, true),
        (crate::DecodeConfig::STRICT, true),
        (crate::DecodeConfig::DEFAULT, false),
    ] {
        let mut message = message().await;
        let capacity = message.bytes.len() * if retain_plaintext { 3 } else { 1 };
        let budget = Arc::new(Semaphore::new(capacity));
        let mut buffers: super::super::framing::BufferPermits = budget
            .clone()
            .try_acquire_many_owned(message.bytes.len() as u32)
            .unwrap()
            .into();
        let stats = UsmStats::default();
        let ctx = context(&engine, &users, &stats, config);
        let (result, counts) = measure(|| {
            let envelope = CorrelationEnvelope::parse(&message.bytes);
            assert_eq!(
                roles
                    .security_context
                    .classify(&mut message, None, envelope, &mut false, &mut buffers)
                    .unwrap(),
                Some(PduType::GetRequest)
            );
            assert_eq!(
                message.prepared.as_ref().unwrap().plaintext_len() > 0,
                retain_plaintext
            );
            let (input, _reply) = message.into_processing().unwrap();
            let (packet, _limits) = input.into_parts();
            let (bytes, _info, prepared) = packet.into_prepared();
            process_prepared_v3_inbound(bytes, &ctx, &V3Role::Authoritative, prepared)
        });
        let V3Inbound::Message(inbound) = result.unwrap() else {
            panic!("expected accepted request")
        };
        assert_eq!(inbound.security_level, SecurityLevel::AuthPriv);
        assert_eq!(inbound.scoped_pdu.pdu.request_id(), 42);
        assert_eq!(
            counts,
            Counts {
                raw: if config == crate::DecodeConfig::STRICT {
                    2
                } else {
                    1
                },
                usm: if config == crate::DecodeConfig::STRICT {
                    2
                } else {
                    1
                },
                auth: 1,
                decrypt: if retain_plaintext { 1 } else { 2 }
            }
        );
        drop(buffers);
        assert_eq!(budget.available_permits(), capacity);
    }
}
#[tokio::test]
async fn udp_command_admission_accounts_for_optional_plaintext() {
    let users = HashMap::from([(
        Bytes::from_static(b"prepared-user"),
        user(b"prepared-authentication"),
    )]);
    let roles = DispatchRoles::new(None, None, managed_context(&users), false, 1);
    for retain_plaintext in [false, true] {
        let mut message = message().await;
        let mut classifier: super::super::framing::BufferPermits = Arc::new(Semaphore::new(8192))
            .try_acquire_many_owned(message.bytes.len() as u32)
            .unwrap()
            .into();
        let envelope = CorrelationEnvelope::parse(&message.bytes);
        roles
            .security_context
            .classify(&mut message, None, envelope, &mut false, &mut classifier)
            .unwrap();
        assert!(message.prepared.as_ref().unwrap().plaintext_len() > 0);
        let capacity = message.bytes.len() * if retain_plaintext { 3 } else { 1 };
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        let ingress = ApplicationIngress {
            sender,
            disabled: tokio_util::sync::CancellationToken::new(),
            capacity: Arc::new(Semaphore::new(1)),
            budget: Arc::new(super::super::framing::BufferBudget::new(capacity)),
            drops: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        ingress.deliver_udp(message);
        drop(classifier);
        let work = receiver
            .try_recv()
            .expect("cache retention must not prevent original-size admission");
        assert_eq!(
            work.message.prepared.as_ref().unwrap().plaintext_len() > 0,
            retain_plaintext
        );
        assert_eq!(
            work._buffers.as_ref().unwrap()._local.num_permits(),
            work.message.buffered_len()
        );
        drop(work);
        assert_eq!(ingress.budget.inbound.available_permits(), capacity);
    }
}

#[tokio::test]
async fn prepared_evidence_does_not_cross_credentials_or_replaced_input() {
    let users = HashMap::from([(
        Bytes::from_static(b"prepared-user"),
        user(b"prepared-authentication"),
    )]);
    let wrong_users = HashMap::from([(
        Bytes::from_static(b"prepared-user"),
        user(b"different-authentication"),
    )]);
    let roles = DispatchRoles::new(None, None, managed_context(&users), false, 1);
    let engine = Bytes::from_static(b"prepared-engine");
    for replace_input in [false, true] {
        let mut message = message().await;
        let mut buffers: super::super::framing::BufferPermits = Arc::new(Semaphore::new(8192))
            .try_acquire_many_owned(message.bytes.len() as u32)
            .unwrap()
            .into();
        let stats = UsmStats::default();
        let ctx = context(
            &engine,
            if replace_input { &users } else { &wrong_users },
            &stats,
            crate::DecodeConfig::DEFAULT,
        );
        let (result, counts) = measure(|| {
            let envelope = CorrelationEnvelope::parse(&message.bytes);
            roles
                .security_context
                .classify(&mut message, None, envelope, &mut false, &mut buffers)
                .unwrap();
            if replace_input {
                let mut bytes = message.bytes.to_vec();
                *bytes.last_mut().unwrap() ^= 1;
                message.bytes = bytes.into();
            }
            process_prepared_v3_inbound(
                message.bytes,
                &ctx,
                &V3Role::Authoritative,
                message.prepared,
            )
        });
        assert!(matches!(
            result.unwrap(),
            V3Inbound::Failed {
                failure: UsmFailure::WrongDigests,
                ..
            }
        ));
        assert_eq!(counts.auth, 2);
        assert_eq!(counts.decrypt, 1);
        assert_eq!(
            stats
                .wrong_digests
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }
}
#[tokio::test]
async fn only_the_receiving_role_warns_about_v3_header_anomalies() {
    let engine = Bytes::from_static(b"prepared-engine");
    let name = Bytes::from_static(b"prepared-user");
    let users = HashMap::from([(name.clone(), UsmUser::new(name.clone()))]);
    let roles = DispatchRoles::new(None, None, managed_context(&users), false, 1);
    let mut targeted = crate::DecodeConfig::STRICT;
    targeted.redundant_integer_sign_octets = true;
    targeted.trailing_bytes = true;
    for config in [
        crate::DecodeConfig::DEFAULT,
        targeted,
        crate::DecodeConfig::STRICT,
    ] {
        let mut message = message_with(
            crate::Pdu::get_request(42, &[]),
            crate::UsmConfig::new(name.clone()),
        )
        .await;
        let mut bytes = message.bytes.to_vec();
        // Pad the version and USM engineTime independently, then append a datagram suffix.
        assert!(bytes[1] < 126);
        assert_eq!(&bytes[2..5], &[2, 1, 3]);
        bytes.splice(2..5, [2, 3, 0, 0, 3]);
        bytes[1] += 2;
        let time = bytes
            .windows(4)
            .position(|tlv| tlv == [2, 2, 3, 0xe8])
            .unwrap();
        bytes[time + 2..time + 4].copy_from_slice(&[0, 7]);
        bytes.push(0);
        message.bytes = bytes.into();

        let log = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(log.reopen().unwrap())
            .finish();
        let result = tracing::subscriber::with_default(subscriber, || {
            let envelope = CorrelationEnvelope::parse(&message.bytes);
            let mut buffers = Arc::new(Semaphore::new(8192))
                .try_acquire_many_owned(message.bytes.len() as u32)
                .unwrap()
                .into();
            assert_eq!(
                roles
                    .security_context
                    .classify(&mut message, None, envelope, &mut false, &mut buffers)
                    .unwrap(),
                Some(PduType::GetRequest)
            );
            assert_eq!(
                log.as_file().metadata().unwrap().len(),
                0,
                "classification emitted a warning"
            );

            let stats = UsmStats::default();
            let ctx = context(&engine, &users, &stats, config);
            process_prepared_v3_inbound(
                message.bytes,
                &ctx,
                &V3Role::Authoritative,
                message.prepared,
            )
        });
        let warnings = std::fs::read_to_string(log.path()).unwrap();
        if config == crate::DecodeConfig::STRICT {
            assert!(matches!(*result.err().unwrap(), Error::Decode(_)));
            assert!(warnings.is_empty(), "{warnings}");
        } else {
            let V3Inbound::Message(inbound) = result.unwrap() else {
                panic!("expected accepted request")
            };
            use crate::DecodeAnomaly::{RedundantIntegerSignOctets, TrailingBytes};
            assert_eq!(
                inbound.decode_anomalies,
                [
                    RedundantIntegerSignOctets {
                        original_length: 3,
                        canonical_length: 1
                    },
                    RedundantIntegerSignOctets {
                        original_length: 2,
                        canonical_length: 1
                    },
                    TrailingBytes {
                        original_length: 1,
                        canonical_length: 0
                    },
                ]
            );
            let entries: Vec<_> = warnings.lines().collect();
            assert_eq!(entries.len(), 3, "{warnings}");
            for length in [2, 3] {
                assert!(
                    entries.iter().any(|entry| {
                        entry.contains("async_snmp::ber")
                            && entry.contains("anomaly=\"redundant_integer_sign_octets\"")
                            && entry.contains(&format!("original_length={length}"))
                            && entry.contains("canonical_length=1")
                    }),
                    "{warnings}"
                );
            }
            assert!(
                entries.iter().any(|entry| {
                    entry.contains("async_snmp::message")
                        && entry.contains("anomaly=\"trailing_bytes\"")
                        && entry.contains("trailing_bytes=1")
                        && entry.contains("peer=Some(127.0.0.1:9999)")
                }),
                "{warnings}"
            );
        }
    }
}

#[tokio::test]
async fn strict_application_rejects_cached_compatible_suffix_before_security_publication() {
    let users = HashMap::from([(
        Bytes::from_static(b"prepared-user"),
        user(b"prepared-authentication"),
    )]);
    let roles = DispatchRoles::new(None, None, managed_context(&users), false, 1);
    let mut message = message().await;
    let mut bytes = message.bytes.to_vec();
    bytes.extend_from_slice(b"suffix");
    message.bytes = bytes.into();
    let mut buffers: super::super::framing::BufferPermits = Arc::new(Semaphore::new(8192))
        .try_acquire_many_owned(message.bytes.len() as u32)
        .unwrap()
        .into();
    let engine = Bytes::from_static(b"prepared-engine");
    let stats = UsmStats::default();
    let ctx = context(&engine, &users, &stats, crate::DecodeConfig::STRICT);
    let (result, counts) = measure(|| {
        let envelope = CorrelationEnvelope::parse(&message.bytes);
        roles
            .security_context
            .classify(&mut message, None, envelope, &mut false, &mut buffers)
            .unwrap();
        process_prepared_v3_inbound(
            message.bytes,
            &ctx,
            &V3Role::Authoritative,
            message.prepared,
        )
    });
    assert!(matches!(*result.err().unwrap(), Error::Decode(_)));
    assert_eq!(
        counts,
        Counts {
            raw: 2,
            usm: 1,
            auth: 1,
            decrypt: 1
        }
    );
    assert_eq!(
        stats
            .wrong_digests
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn credential_selection_survives_success_and_failed_auth_classification() {
    for initially_valid in [true, false] {
        let old_password = if initially_valid {
            b"prepared-authentication".as_slice()
        } else {
            b"different-authentication".as_slice()
        };
        let security_context = crate::UsmSecurityContext::new([entry(old_password)]).unwrap();
        let old = security_context.snapshot();
        let roles = DispatchRoles::new(None, None, security_context.clone(), false, 1);
        let mut message = message().await;
        let mut buffers: super::super::framing::BufferPermits = Arc::new(Semaphore::new(8192))
            .try_acquire_many_owned(message.bytes.len() as u32)
            .unwrap()
            .into();
        let engine = Bytes::from_static(b"prepared-engine");
        let empty = HashMap::new();
        let stats = UsmStats::default();
        let (result, counts) = measure(|| {
            let envelope = CorrelationEnvelope::parse(&message.bytes);
            let classified = roles.security_context.classify(
                &mut message,
                None,
                envelope,
                &mut false,
                &mut buffers,
            );
            assert_eq!(classified.is_ok(), initially_valid);
            let next_password = if initially_valid {
                b"different-authentication".as_slice()
            } else {
                b"prepared-authentication".as_slice()
            };
            security_context
                .replace_users([entry(next_password)])
                .unwrap();
            let (input, _) = message.into_processing().unwrap();
            let (packet, _) = input.into_parts();
            let (bytes, _, prepared) = packet.into_prepared();
            let selected = security_context
                .users_for_input(&bytes, prepared.as_deref())
                .unwrap();
            assert!(Arc::ptr_eq(&old, &selected));
            assert!(!Arc::ptr_eq(&selected, &security_context.snapshot()));
            let mut ctx = context(&engine, &empty, &stats, crate::DecodeConfig::DEFAULT);
            ctx.usm_users = Some(selected);
            process_prepared_v3_inbound(bytes, &ctx, &V3Role::Authoritative, prepared)
        });
        if initially_valid {
            assert!(matches!(result.unwrap(), V3Inbound::Message(_)));
            assert_eq!(counts.auth, 1);
            assert_eq!(counts.decrypt, 1);
        } else {
            assert!(matches!(
                result.unwrap(),
                V3Inbound::Failed {
                    failure: UsmFailure::WrongDigests,
                    ..
                }
            ));
            assert_eq!(counts.auth, 2);
            assert_eq!(counts.decrypt, 0);
        }
    }
}

#[tokio::test]
async fn malformed_v3_selection_survives_without_decoded_headers_or_crypto() {
    let security_context =
        crate::UsmSecurityContext::new([entry(b"prepared-authentication")]).unwrap();
    let old = security_context.snapshot();
    let roles = DispatchRoles::new(None, None, security_context.clone(), false, 1);
    let mut message = message().await;
    message.bytes = Bytes::from_static(&[0x30, 0x03, 0x02, 0x01, 0x03]);
    let info = message.info;
    message.info = crate::ReceivedMessageInfo::udp(
        info.endpoint_id(),
        info.local_addr(),
        info.peer_addr(),
        info.datagram_destination(),
        info.received_at(),
        message.bytes.len(),
    );
    let mut buffers: super::super::framing::BufferPermits = Arc::new(Semaphore::new(8192))
        .try_acquire_many_owned(message.bytes.len() as u32)
        .unwrap()
        .into();
    let envelope = CorrelationEnvelope::parse(&message.bytes);
    assert!(
        roles
            .security_context
            .classify(&mut message, None, envelope, &mut false, &mut buffers)
            .is_err()
    );
    let prepared = message.prepared.as_ref().unwrap();
    assert!(prepared.raw.is_none());
    assert!(prepared.crypto.is_none());
    security_context.replace_users([]).unwrap();
    let (input, _) = message.into_processing().unwrap();
    let (packet, _) = input.into_parts();
    let (bytes, _, prepared) = packet.into_prepared();
    assert!(Arc::ptr_eq(
        &old,
        &security_context
            .users_for_input(&bytes, prepared.as_deref())
            .unwrap()
    ));
    let other = crate::UsmSecurityContext::default();
    assert!(other.users_for_input(&bytes, prepared.as_deref()).is_err());
}

#[tokio::test]
async fn replacement_preserves_colliding_application_pdus_and_rejects_old_client_responses() {
    for encrypted in [false, true] {
        let config = |password: &[u8]| {
            if encrypted {
                security(password)
            } else {
                crate::UsmConfig::new("prepared-user")
                    .auth(crate::AuthProtocol::Sha256, password)
                    .unwrap()
            }
        };
        let security_context =
            crate::UsmSecurityContext::new([entry(b"prepared-authentication")]).unwrap();
        let roles = DispatchRoles::new(None, None, security_context.clone(), true, 1);
        let registration = crate::transport::RequestRegistration::v3(
            9,
            tokio::time::Instant::now() + std::time::Duration::from_secs(10),
        )
        .with_classification_usm(
            config(b"prepared-authentication"),
            Some(Bytes::from_static(b"prepared-engine")),
        );
        roles.validate_registration(&registration).unwrap();
        security_context
            .replace_users([entry(b"different-authentication")])
            .unwrap();
        assert!(roles.validate_registration(&registration).is_err());
        let trap = crate::pdu::NotificationPdu::trap_v2(
            crate::Version::V3,
            42,
            0,
            &crate::notification::oids::snmp_trap_oid(),
            vec![],
        )
        .unwrap()
        .into_raw();
        let inform = crate::pdu::NotificationPdu::inform(
            crate::Version::V3,
            42,
            0,
            &crate::notification::oids::snmp_trap_oid(),
            vec![],
        )
        .unwrap()
        .into_raw();
        for pdu in [crate::Pdu::get_request(42, &[]), trap, inform] {
            let expected = pdu.pdu_type();
            let mut message = message_with(pdu, config(b"different-authentication")).await;
            let mut buffers: super::super::framing::BufferPermits = Arc::new(Semaphore::new(8192))
                .try_acquire_many_owned(message.bytes.len() as u32)
                .unwrap()
                .into();
            let envelope = CorrelationEnvelope::parse(&message.bytes);
            assert_eq!(
                roles
                    .security_context
                    .classify(
                        &mut message,
                        Some(&registration),
                        envelope,
                        &mut true,
                        &mut buffers
                    )
                    .unwrap(),
                Some(expected)
            );
            assert!(
                !message.prepared.as_ref().unwrap().client_conflict,
                "application ownership lost: {expected:?}, encrypted={encrypted}"
            );
        }
        let response =
            crate::Pdu::standard(crate::pdu::StandardPduType::Response, 42, 0, 0, vec![]);
        let mut message = message_with(response, config(b"prepared-authentication")).await;
        let mut buffers: super::super::framing::BufferPermits = Arc::new(Semaphore::new(8192))
            .try_acquire_many_owned(message.bytes.len() as u32)
            .unwrap()
            .into();
        let envelope = CorrelationEnvelope::parse(&message.bytes);
        let class = roles.security_context.classify(
            &mut message,
            Some(&registration),
            envelope,
            &mut true,
            &mut buffers,
        );
        if encrypted {
            assert!(class.is_err());
        } else {
            assert_eq!(class.unwrap(), Some(PduType::Response));
        }
        assert!(
            message.prepared.as_ref().unwrap().client_conflict,
            "old exchange credentials must not be tried after conflicting replacement"
        );
    }
}
