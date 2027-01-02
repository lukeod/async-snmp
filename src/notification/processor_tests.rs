use super::*;
use crate::message::{CommunityMessage, MsgFlags, MsgGlobalData, ScopedPdu, V3Message};
use crate::v3::UsmSecurityParams;
use crate::{
    LocalEngine, NotificationPdu, ProcessingInput, ProcessingLimits, ReceivedMessageInfo,
    ReceivedPacket, Value, oid,
};
#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
use crate::{PrivProtocol, UsmSecurityContext, UsmUser, UsmUserEntry};
#[cfg(feature = "crypto-rustcrypto")]
use std::convert::Infallible;

fn engine() -> LocalEngine {
    LocalEngine::new(AuthoritativeEngine::for_test(
        b"socketless-core-tests".as_slice(),
        1,
    ))
    .unwrap()
}

fn input(bytes: Bytes, limits: ProcessingLimits) -> ProcessingInput {
    let info = ReceivedMessageInfo::udp(
        crate::EndpointId::new(),
        "127.0.0.1:162".parse().unwrap(),
        "127.0.0.1:40000".parse().unwrap(),
        None,
        tokio::time::Instant::now(),
        bytes.len(),
    );
    ProcessingInput::new(ReceivedPacket::new(bytes, info), limits).unwrap()
}

fn pdu(version: Version) -> crate::Pdu {
    NotificationPdu::inform(version, 42, 0, &oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), vec![])
        .unwrap()
        .into_raw()
}

fn response(result: NotificationProcessResult) -> InformResponse {
    let NotificationProcessResult::Inform(inform) = result else {
        panic!("expected accepted Inform")
    };
    inform.response
}

fn ordinary_bytes(pending: InformResponse) -> Bytes {
    let EncodedInformResponse::Response(bytes) = pending.encode().unwrap() else {
        panic!("expected ordinary Inform response");
    };
    bytes
}

#[test]
fn notification_role_counts_only_unhandled_community_commands() {
    use crate::{CommunityVersion, Pdu};

    let processor = NotificationProcessor::builder()
        .community("public")
        .build()
        .unwrap();
    let local = processor.local_engine();
    let mut expected = 0;
    for version in [CommunityVersion::V1, CommunityVersion::V2c] {
        for (community, pdu, reason, counted) in [
            (
                "private",
                Pdu::get_request(42, &[]),
                NotificationRejection::CommunityMismatch,
                false,
            ),
            (
                "public",
                Pdu::get_request(42, &[]),
                NotificationRejection::OutsideRole,
                true,
            ),
            (
                "public",
                Pdu::response(42, 0, 0, vec![]),
                NotificationRejection::OutsideRole,
                false,
            ),
        ] {
            let wire = CommunityMessage::new(version, community, pdu)
                .unwrap()
                .encode()
                .unwrap();
            let result = processor
                .process(input(wire, ProcessingLimits::UDP))
                .unwrap();
            assert!(
                matches!(result, NotificationProcessResult::Rejected(actual) if actual == reason)
            );
            expected += u32::from(counted);
            assert_eq!(local.snmp_unknown_pdu_handlers(), expected);
        }
    }
    assert_eq!(local.snmp_in_pkts(), 6);
    assert_eq!(local.snmp_in_bad_community_names(), 2);
    assert_eq!(local.snmp_in_bad_community_uses(), 0);
}

#[test]
fn socketless_notification_rejections_have_safe_decision_events() {
    let (log, _guard) = crate::util::capture_traces();
    let inform = CommunityMessage::v2c("notification-community-secret", pdu(Version::V2c))
        .unwrap()
        .encode()
        .unwrap();
    let other = CommunityMessage::v2c(
        "notification-community-secret",
        crate::Pdu::get_request(43, &[]),
    )
    .unwrap()
    .encode()
    .unwrap();
    let denied = NotificationProcessor::builder()
        .admission_policy(|_| NotificationAdmissionDecision::Reject)
        .build()
        .unwrap();
    let errored = NotificationProcessor::builder()
        .try_admission_policy(|_: &NotificationAdmissionInfo<'_>| {
            Err(NotificationAdmissionError::new(
                "notification-policy-secret",
            ))
        })
        .build()
        .unwrap();
    let panicked = NotificationProcessor::builder()
        .admission_policy(|_| panic!("notification-panic-secret"))
        .build()
        .unwrap();
    let mismatch = NotificationProcessor::builder()
        .community("configured")
        .build()
        .unwrap();
    let outside = NotificationProcessor::builder().build().unwrap();
    for (processor, wire, expected) in [
        (denied, inform.clone(), NotificationRejection::PolicyDenied),
        (errored, inform.clone(), NotificationRejection::PolicyError),
        (
            panicked,
            inform.clone(),
            NotificationRejection::PolicyPanicked,
        ),
        (mismatch, inform, NotificationRejection::CommunityMismatch),
        (outside, other, NotificationRejection::OutsideRole),
    ] {
        assert!(
            matches!(processor.process(input(wire, ProcessingLimits::UDP)).unwrap(), NotificationProcessResult::Rejected(reason) if reason == expected)
        );
    }
    let output = std::fs::read_to_string(log.path()).unwrap();
    for (reason, level, request_id) in [
        ("PolicyDenied", "DEBUG", "request_id=42"),
        ("PolicyError", "DEBUG", "request_id=42"),
        ("PolicyPanicked", "ERROR", "request_id=42"),
        ("CommunityMismatch", "DEBUG", "request_id=42"),
        ("OutsideRole", "DEBUG", "request_id=43"),
    ] {
        let lines: Vec<_> = output
            .lines()
            .filter(|line| line.contains(reason))
            .collect();
        let [event] = lines.as_slice() else {
            panic!("expected one event for {reason}")
        };
        assert!(event.contains(level));
        assert!(event.contains(request_id));
        assert!(event.contains("transport=Udp"));
        assert!(event.contains("peer=127.0.0.1:40000"));
    }
    assert!(!output.contains("notification-community-secret"));
    assert!(!output.contains("notification-policy-secret"));
    assert!(!output.contains("notification-panic-secret"));
}

// Construct the received bindings directly to exercise values and names that
// the structured outbound Inform constructor rejects.
fn community_notification(
    kind: crate::PduType,
    varbinds: &[crate::VarBind],
    extra_binding: Option<&[u8]>,
) -> Bytes {
    let mut buf = crate::ber::EncodeBuf::new();
    buf.push_sequence(|buf| {
        push_notification_pdu(buf, kind, varbinds, extra_binding, 0)?;
        buf.push_octet_string(b"public")?;
        buf.push_integer(Version::V2c.as_i32());
        Ok(())
    })
    .unwrap();
    buf.finish()
}

fn push_notification_pdu(
    buf: &mut crate::ber::EncodeBuf,
    kind: crate::PduType,
    varbinds: &[VarBind],
    extra_binding: Option<&[u8]>,
    error_index: i32,
) -> crate::Result<()> {
    buf.push_constructed(kind.tag(), |buf| {
        buf.push_sequence(|buf| {
            if let Some(binding) = extra_binding {
                buf.push_sequence(|buf| {
                    buf.push_bytes(binding);
                    Ok(())
                })?;
            }
            for binding in varbinds.iter().rev() {
                binding.encode(buf)?;
            }
            Ok(())
        })?;
        buf.push_integer(error_index);
        buf.push_integer(0);
        buf.push_integer(42);
        Ok(())
    })
}

fn indexed_notification(
    local: &LocalEngine,
    version: Version,
    kind: crate::PduType,
    index: i32,
) -> Bytes {
    let mut buf = crate::ber::EncodeBuf::new();
    let prefix = pdu(version);
    let push = |buf: &mut crate::ber::EncodeBuf| {
        push_notification_pdu(buf, kind, prefix.varbinds(), None, index)
    };
    buf.push_sequence(|buf| {
        if version == Version::V3 {
            let inform = kind == crate::PduType::InformRequest;
            let id = if inform {
                local.engine_id()
            } else {
                b"trap-sender"
            };
            let usm = UsmSecurityParams::new(
                Bytes::copy_from_slice(id),
                u32::from(!inform),
                0,
                b"user".as_slice(),
            )?;
            let header = MsgGlobalData::new(
                71,
                crate::MessageSize::new(8192).unwrap(),
                MsgFlags::new(SecurityLevel::NoAuthNoPriv, inform),
            )?;
            buf.push_sequence(|buf| {
                push(buf)?;
                buf.push_octet_string(&[])?;
                buf.push_octet_string(id)
            })?;
            buf.push_octet_string(&usm.encode()?)?;
            header.encode(buf)?;
        } else {
            push(buf)?;
            buf.push_octet_string(b"public")?;
        }
        buf.push_integer(version.as_i32());
        Ok(())
    })
    .unwrap();
    buf.finish()
}

#[test]
fn notification_index_policy_precedes_delivery_and_preserves_inform_sizing() {
    use crate::{DecodeAnomaly, DecodeConfig, PduType};
    let local = engine();
    let processor = |config| {
        NotificationProcessor::builder()
            .local_engine(local.clone())
            .security_context(
                crate::UsmSecurityContext::new([crate::UsmUserEntry::new(crate::UsmUser::new(
                    "user",
                ))])
                .unwrap(),
            )
            .admit_all_notifications()
            .decode_config(config)
            .build()
            .unwrap()
    };
    let strict = processor(DecodeConfig::STRICT);
    let compatible = processor(DecodeConfig::DEFAULT);
    for version in [Version::V2c, Version::V3] {
        for kind in [PduType::TrapV2, PduType::InformRequest] {
            let packet = |index| {
                input(
                    indexed_notification(&local, version, kind, index),
                    ProcessingLimits::UDP,
                )
            };
            assert!(matches!(
                *strict.process(packet(-1)).unwrap_err(),
                crate::Error::Decode(ref error) if error.kind == crate::DecodeErrorKind::InvalidValue
            ));

            for (processor, index) in [(&compatible, -1), (&strict, 128)] {
                let result = processor.process(packet(index)).unwrap();
                let (event, pending) = match result {
                    NotificationProcessResult::Trap(trap) => (*trap, None),
                    NotificationProcessResult::Inform(inform) => {
                        (inform.event, Some(inform.response))
                    }
                    other => panic!("expected accepted notification, got {other:?}"),
                };
                let expected = (index < 0)
                    .then_some(DecodeAnomaly::NegativeNotificationErrorIndex { original: index });
                assert_eq!(event.notification.decode_anomalies(), expected.as_slice());
                assert_eq!(pending.is_some(), kind == PduType::InformRequest);
                let Some(pending) = pending else { continue };
                let ack = ordinary_bytes(pending);
                let fields = if version == Version::V3 {
                    V3Message::decode(ack.clone(), DecodeConfig::STRICT)
                        .unwrap()
                        .value
                        .scoped_pdu()
                        .unwrap()
                        .pdu
                        .error_fields()
                } else {
                    CommunityMessage::decode(ack.clone(), DecodeConfig::STRICT)
                        .unwrap()
                        .value
                        .pdu()
                        .standard()
                        .unwrap()
                        .error_fields()
                };
                assert_eq!(fields, Some((0, 0)));

                // The normalized ACK fits, but the received two-octet index
                // must be used for preflight (RFC 3416 §4.2.7).
                if index == 128 {
                    let limits =
                        ProcessingLimits::new(crate::UDP_RECEIVE_LIMITS, ack.len()).unwrap();
                    let wire = indexed_notification(&local, version, kind, index);
                    assert!(matches!(
                        strict.process(input(wire, limits)).unwrap(),
                        NotificationProcessResult::InformTooBig { response: Some(_) }
                    ));
                }
            }
        }
    }
}

#[test]
fn inform_preflight_validates_every_echoed_binding() {
    let local = engine();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .build()
        .unwrap();
    let prefix = pdu(Version::V2c);
    use crate::ErrorKind::{InvalidMessage, InvalidOid};
    // Each row contains the BER name and value of the additional binding.
    for (binding, kind) in [
        (&[0x06, 0, 0x05, 0][..], InvalidOid),
        (&[0x06, 1, 43, 0x06, 0], InvalidOid),
        (&[0x06, 1, 43, 0x47, 1, 1], InvalidMessage), // UInteger32
        (&[0x06, 1, 43, 0x45, 1, 1], InvalidMessage), // NsapAddress
        (&[0x06, 1, 43, 0x03, 1, 0], InvalidMessage), // unknown BIT STRING
    ] {
        let wire = community_notification(
            crate::PduType::InformRequest,
            prefix.varbinds(),
            Some(binding),
        );
        let error = processor
            .process(input(wire, ProcessingLimits::UDP))
            .unwrap_err();
        assert_eq!(error.kind(), kind);
    }
    assert_eq!(
        local.inner.snmp_in_asn_parse_errs.load(Ordering::Relaxed),
        0
    );
    assert_eq!(local.inner.snmp_silent_drops.load(Ordering::Relaxed), 0);
}

#[test]
fn receive_only_inform_binding_obeys_admission_and_size_precedence() {
    let local = engine();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .build()
        .unwrap();
    let prefix = pdu(Version::V2c);
    let binding = [0x06, 1, 43, 0x47, 1, 7];
    let wire = community_notification(
        crate::PduType::InformRequest,
        prefix.varbinds(),
        Some(&binding),
    );
    let denied = NotificationProcessor::builder()
        .admission_policy(|_| NotificationAdmissionDecision::Reject)
        .build()
        .unwrap();
    assert!(matches!(
        denied
            .process(input(wire.clone(), ProcessingLimits::UDP))
            .unwrap(),
        NotificationProcessResult::Rejected(NotificationRejection::PolicyDenied)
    ));

    let limits = |limit| ProcessingLimits::new(crate::UDP_RECEIVE_LIMITS, limit).unwrap();
    let ordinary_len = wire.len();
    assert_eq!(
        processor
            .process(input(wire.clone(), limits(ordinary_len)))
            .unwrap_err()
            .kind(),
        crate::ErrorKind::InvalidMessage
    );
    let result = processor
        .process(input(wire.clone(), limits(ordinary_len - 1)))
        .unwrap();
    let NotificationProcessResult::InformTooBig {
        response: Some(reply),
    } = result
    else {
        panic!("expected an empty tooBig alternate");
    };
    let decoded = CommunityMessage::decode(reply.bytes, crate::DecodeConfig::STRICT)
        .unwrap()
        .value;
    let pdu = decoded.pdu().standard().unwrap();
    assert_eq!(pdu.request_id(), 42);
    assert_eq!(
        pdu.error_fields(),
        Some((crate::ErrorStatus::TooBig.as_i32(), 0))
    );
    assert!(pdu.varbinds().is_empty());
    assert_eq!(local.inner.snmp_silent_drops.load(Ordering::Relaxed), 0);
    assert!(matches!(
        processor.process(input(wire, limits(1))).unwrap(),
        NotificationProcessResult::InformTooBig { response: None }
    ));
    assert_eq!(local.inner.snmp_silent_drops.load(Ordering::Relaxed), 1);
    assert_eq!(
        local.inner.snmp_in_asn_parse_errs.load(Ordering::Relaxed),
        0
    );

    let trap = community_notification(crate::PduType::TrapV2, prefix.varbinds(), Some(&binding));
    let NotificationProcessResult::Trap(event) = processor
        .process(input(trap, ProcessingLimits::UDP))
        .unwrap()
    else {
        panic!("expected a Trap");
    };
    assert_eq!(
        event.notification.varbinds()[0].value,
        crate::Value::UInteger32(7)
    );
}

#[test]
fn inform_echo_preserves_renamed_uptime_and_duplicate_payload() {
    let processor = NotificationProcessor::builder().build().unwrap();
    let mut request = pdu(Version::V2c);
    request.varbinds[0].oid = oid!(1, 3, 6, 1, 9);
    request.varbinds.push(request.varbinds[0].clone());
    let wire = community_notification(crate::PduType::InformRequest, request.varbinds(), None);
    let bytes = ordinary_bytes(response(
        processor
            .process(input(wire, ProcessingLimits::UDP))
            .unwrap(),
    ));
    let decoded = CommunityMessage::decode(bytes, crate::DecodeConfig::STRICT)
        .unwrap()
        .value;
    let reply = decoded.pdu().standard().unwrap();
    assert_eq!(reply.pdu_type(), crate::PduType::Response);
    assert_eq!(reply.error_fields(), Some((0, 0)));
    assert_eq!(reply.varbinds(), request.varbinds());
}

#[test]
fn named_identity_v2c_admission_and_delivery_share_prefix_and_echo() {
    let (seen, observations) = std::sync::mpsc::channel();
    let processor = NotificationProcessor::builder()
        .varbind_validation(NotificationVarbindValidation::NamedIdentity)
        .admission_policy(move |info| {
            seen.send((
                info.trap_oid().unwrap(),
                info.uptime(),
                info.prefix_deviations().to_vec(),
            ))
            .unwrap();
            NotificationAdmissionDecision::Admit
        })
        .build()
        .unwrap();
    let identity = VarBind::new(
        oids::snmp_trap_oid(),
        Value::ObjectIdentifier(oids::link_up()),
    );
    let malformed = VarBind::new(oids::sys_uptime(), Value::Integer(17));
    let payload = VarBind::new(oid!(1, 3, 6, 44), Value::TimeTicks(99));
    let bindings = [
        malformed.clone(),
        payload.clone(),
        identity,
        payload.clone(),
    ];
    let expected_payload = [malformed, payload.clone(), payload];
    for kind in [crate::PduType::TrapV2, crate::PduType::InformRequest] {
        let wire = community_notification(kind, &bindings, None);
        let result = processor
            .process(input(wire, ProcessingLimits::UDP))
            .unwrap();
        let (event, response) = match result {
            NotificationProcessResult::Inform(inform) => (inform.event, Some(inform.response)),
            NotificationProcessResult::Trap(trap) => (*trap, None),
            other => panic!("expected accepted {kind:?}, got {other:?}"),
        };
        let notification = &event.notification;
        let (oid, uptime, deviations) = observations.try_recv().unwrap();
        assert_eq!(oid, oids::link_up());
        assert_eq!(uptime, None);
        assert_eq!(
            deviations,
            [
                NotificationPrefixDeviation::WrongUptimeType {
                    index: 0,
                    actual: crate::ValueKind::Integer
                },
                NotificationPrefixDeviation::MisplacedTrapOid { index: 2 },
            ]
        );
        assert_eq!(notification.trap_oid().unwrap(), oid);
        assert_eq!(notification.uptime(), uptime);
        assert_eq!(notification.prefix_deviations(), deviations);
        assert_eq!(notification.varbinds(), expected_payload);
        if kind == crate::PduType::InformRequest {
            let bytes = ordinary_bytes(response.unwrap());
            let reply = CommunityMessage::decode(bytes, crate::DecodeConfig::STRICT)
                .unwrap()
                .value
                .into_pdu()
                .unwrap();
            assert_eq!(reply.pdu_type(), crate::PduType::Response);
            assert_eq!(reply.request_id(), 42);
            assert_eq!(reply.error_fields(), Some((0, 0)));
            assert_eq!(reply.varbinds(), bindings);
        } else {
            assert!(response.is_none());
        }
    }
}

#[test]
fn named_identity_rejects_invalid_identity_before_uptime_policy() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let policy_calls = Arc::clone(&calls);
    let processor = NotificationProcessor::builder()
        .varbind_validation(NotificationVarbindValidation::NamedIdentity)
        .admission_policy(move |info| {
            policy_calls.fetch_add(1, Ordering::Relaxed);
            if info
                .prefix_deviations()
                .contains(&NotificationPrefixDeviation::MissingUptime)
            {
                NotificationAdmissionDecision::Reject
            } else {
                NotificationAdmissionDecision::Admit
            }
        })
        .build()
        .unwrap();
    let kind = crate::PduType::InformRequest;
    let identity = VarBind::new(
        oids::snmp_trap_oid(),
        Value::ObjectIdentifier(oids::link_up()),
    );
    let wire = community_notification(kind, std::slice::from_ref(&identity), None);
    assert!(matches!(
        processor
            .process(input(wire, ProcessingLimits::UDP))
            .unwrap(),
        NotificationProcessResult::Rejected(NotificationRejection::PolicyDenied)
    ));

    let mut empty_identity = crate::ber::EncodeBuf::new();
    empty_identity.push_bytes(&[0x06, 0]);
    empty_identity.push_oid(&oids::snmp_trap_oid()).unwrap();
    use NotificationPrefixRejection as R;
    for (wire, reason) in [
        (community_notification(kind, &[], None), R::MissingTrapOid),
        (
            community_notification(kind, &[identity.clone(), identity], None),
            R::DuplicateTrapOid,
        ),
        (
            community_notification(
                kind,
                &[VarBind::new(oids::snmp_trap_oid(), Value::Integer(7))],
                None,
            ),
            R::WrongTrapOidType,
        ),
        (
            community_notification(kind, &[], Some(&empty_identity.finish())),
            R::UnencodableTrapOid,
        ),
    ] {
        let (log, _guard) = crate::util::capture_traces();
        let outcome = processor
            .process(input(wire, ProcessingLimits::UDP))
            .unwrap();
        assert!(
            matches!(outcome, NotificationProcessResult::Rejected(NotificationRejection::InvalidPrefix(actual)) if actual == reason)
        );
        let output = std::fs::read_to_string(log.path()).unwrap();
        let mut rejections = output
            .lines()
            .filter(|line| line.contains("notification rejected"));
        let event = rejections.next().unwrap();
        assert!(rejections.next().is_none(), "{output}");
        for field in [
            "stage=\"prefix\"",
            "request_id=42",
            "peer=127.0.0.1:40000",
            "transport=Udp",
            &format!("reason=InvalidPrefix({reason:?})"),
        ] {
            assert!(event.contains(field), "missing {field}: {event}");
        }
    }
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

fn wire_no_auth(id: &[u8], user: &str) -> Bytes {
    wire_no_auth_pdu(id, user, pdu(Version::V3))
}

fn wire_no_auth_pdu(id: &[u8], user: &str, request: crate::Pdu) -> Bytes {
    let usm = UsmSecurityParams::new(
        Bytes::copy_from_slice(id),
        0,
        0,
        Bytes::copy_from_slice(user.as_bytes()),
    )
    .unwrap();
    V3Message::new(
        MsgGlobalData::new(
            71,
            crate::MessageSize::new(8192).unwrap(),
            MsgFlags::new(SecurityLevel::NoAuthNoPriv, true),
        )
        .unwrap(),
        usm.encode().unwrap(),
        ScopedPdu::new(Bytes::copy_from_slice(id), Bytes::new(), request),
    )
    .unwrap()
    .encode()
    .unwrap()
}

#[test]
fn v3_command_syntax_precedes_missing_handler_report() {
    for config in [crate::DecodeConfig::DEFAULT, crate::DecodeConfig::STRICT] {
        let local = engine();
        let context =
            crate::UsmSecurityContext::new([crate::UsmUserEntry::new(crate::UsmUser::new("user"))])
                .unwrap();
        let processor = NotificationProcessor::builder()
            .local_engine(local.clone())
            .security_context(context)
            .decode_config(config)
            .admit_all_notifications()
            .build()
            .unwrap();
        let get = |user| {
            let pdu = crate::Pdu::get_request(42, &[oid!(1, 3, 6, 1)]);
            wire_no_auth_pdu(local.engine_id(), user, pdu)
        };
        let malformed = |user| {
            let mut wire = get(user).to_vec();
            let offset = wire.len() - 2;
            assert_eq!(&wire[offset..], &[0x05, 0]);
            wire[offset] = 0x48; // Unknown application tag in place of NULL.
            input(wire.into(), ProcessingLimits::UDP)
        };
        let parse_errors = || local.inner.snmp_in_asn_parse_errs.load(Ordering::Relaxed);

        let result = processor.process(malformed("unknown")).unwrap();
        assert!(matches!(
            result,
            NotificationProcessResult::UsmFailed {
                failure: crate::UsmFailure::UnknownUserNames,
                report: Some(_),
            }
        ));
        assert_eq!(parse_errors(), 0);
        assert_eq!(local.snmp_unknown_pdu_handlers(), 0);

        let result = processor.process(malformed("user")).unwrap();
        assert!(
            matches!(
                result,
                NotificationProcessResult::Rejected(NotificationRejection::MalformedCommand)
            ),
            "{result:?}"
        );
        assert_eq!(parse_errors(), 1);
        assert_eq!(local.snmp_unknown_pdu_handlers(), 0);

        let result = processor
            .process(input(get("user"), ProcessingLimits::UDP))
            .unwrap();
        assert!(matches!(
            result,
            NotificationProcessResult::UnknownPduHandler { report: Some(_) }
        ));
        assert_eq!(parse_errors(), 1);
        assert_eq!(local.snmp_unknown_pdu_handlers(), 1);
    }
}

#[test]
fn fitting_v3_inform_reports_echo_construction_failure_with_original_ids() {
    let local = engine();
    let context =
        crate::UsmSecurityContext::new([crate::UsmUserEntry::new(crate::UsmUser::new("user"))])
            .unwrap();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .security_context(context)
        .admit_all_notifications()
        .build()
        .unwrap();
    let mut request = pdu(Version::V3);
    request
        .varbinds
        .push(crate::VarBind::new(oid!(1, 3), crate::Value::Counter32(7)));
    let mut wire = wire_no_auth_pdu(local.engine_id(), "user", request).to_vec();
    let value_offset = wire.len() - 3;
    assert_eq!(
        &wire[value_offset..],
        &[crate::ber::tag::application::COUNTER32, 1, 7]
    );
    wire[value_offset] = crate::ber::tag::application::UINTEGER32;
    let (log, _guard) = crate::util::capture_traces();
    let error = processor
        .process(input(wire.into(), ProcessingLimits::UDP))
        .unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::InvalidMessage);
    let output = std::fs::read_to_string(log.path()).unwrap();
    assert_reply_construction_failure_trace(&output, "invalid_message", 71);
    assert_eq!(
        local.inner.snmp_in_asn_parse_errs.load(Ordering::Relaxed),
        0
    );
    assert_eq!(local.inner.snmp_silent_drops.load(Ordering::Relaxed), 0);
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
fn signed_input(
    local: &LocalEngine,
    security: &crate::UsmConfig,
    des: Option<&DesSaltState>,
) -> ProcessingInput {
    signed_input_for_pdu(local, security, des, &pdu(Version::V3))
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
fn signed_input_for_pdu(
    local: &LocalEngine,
    security: &crate::UsmConfig,
    des: Option<&DesSaltState>,
    pdu: &crate::Pdu,
) -> ProcessingInput {
    let (boots, time) = local.current_boots_time().unwrap();
    let keys = security.derive_keys(local.engine_id()).unwrap();
    let encoded = crate::v3::encode::encode_v3_message(
        pdu,
        77,
        local.engine_id(),
        boots,
        time,
        security,
        Some(&keys),
        Some(&SaltCounter::new().unwrap()),
        des,
        des.map(DesSaltState::engine_boots),
        true,
        crate::MessageSize::new(8192).unwrap(),
    )
    .unwrap();
    input(Bytes::from(encoded), ProcessingLimits::UDP)
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[test]
fn named_identity_authenticated_v3_trap_and_inform_echo() {
    let local = engine();
    let remote = b"named-trap-sender";
    let security = crate::UsmConfig::new("named-user")
        .auth(crate::AuthProtocol::Sha256, b"named-auth-password")
        .unwrap();
    let entries = [local.engine_id(), remote.as_slice()].map(|id| {
        UsmUserEntry::localized(
            security.username().clone(),
            security.provision_localized_keys(id.to_vec()).unwrap(),
        )
    });
    let context = UsmSecurityContext::new(entries).unwrap();
    let make_processor = |policy| {
        NotificationProcessor::builder()
            .local_engine(local.clone())
            .security_context(context.clone())
            .varbind_validation(policy)
            .admit_all_notifications()
            .build()
            .unwrap()
    };
    let processor = make_processor(NotificationVarbindValidation::default());
    let strict = make_processor(NotificationVarbindValidation::Strict);
    let bindings = [
        VarBind::new(
            oids::snmp_trap_oid(),
            Value::ObjectIdentifier(oids::cold_start()),
        ),
        VarBind::new(oids::sys_uptime(), Value::TimeTicks(0)),
    ];
    for (kind, engine_id, boots, time) in [
        (crate::PduType::TrapV2, remote.as_slice(), 9, 12_345),
        (crate::PduType::InformRequest, local.engine_id(), 1, 42),
    ] {
        let inform = kind == crate::PduType::InformRequest;
        let key = security.derive_keys(engine_id).unwrap().auth_key.unwrap();
        let header = MsgGlobalData::new(
            77,
            crate::MessageSize::new(8192).unwrap(),
            MsgFlags::new(SecurityLevel::AuthNoPriv, inform),
        )
        .unwrap();
        let usm = UsmSecurityParams::new(
            Bytes::copy_from_slice(engine_id),
            boots,
            time,
            security.username().clone(),
        )
        .unwrap()
        .with_auth_placeholder(key.mac_len())
        .unwrap();
        let mut buf = crate::ber::EncodeBuf::new();
        buf.push_sequence(|buf| {
            buf.push_sequence(|buf| {
                push_notification_pdu(buf, kind, &bindings, None, 0)?;
                buf.push_octet_string(&[])?;
                buf.push_octet_string(engine_id)
            })?;
            buf.push_octet_string(&usm.encode()?)?;
            header.encode(buf)?;
            buf.push_integer(3);
            Ok(())
        })
        .unwrap();
        let mut bytes = buf.finish_vec();
        let (offset, len) = UsmSecurityParams::find_auth_params_offset(&bytes).unwrap();
        crate::v3::auth::authenticate_message(&key, &mut bytes, offset, len).unwrap();

        let bytes = Bytes::from(bytes);
        let (log, _guard) = crate::util::capture_traces();
        let rejected = strict
            .process(input(bytes.clone(), ProcessingLimits::UDP))
            .unwrap();
        assert!(matches!(
            rejected,
            NotificationProcessResult::Rejected(NotificationRejection::InvalidPrefix(
                NotificationPrefixRejection::WrongUptimeName
            ))
        ));
        let output = std::fs::read_to_string(log.path()).unwrap();
        let mut rejections = output
            .lines()
            .filter(|line| line.contains("notification rejected"));
        let event = rejections.next().unwrap();
        assert!(rejections.next().is_none());
        assert!(event.contains("InvalidPrefix(WrongUptimeName)"));
        assert!(event.contains("message_id=77") && event.contains("request_id=42"));
        let result = processor
            .process(input(bytes, ProcessingLimits::UDP))
            .unwrap();
        let (event, response) = match result {
            NotificationProcessResult::Inform(inform) => (inform.event, Some(inform.response)),
            NotificationProcessResult::Trap(trap) => (*trap, None),
            other => panic!("expected accepted {kind:?}, got {other:?}"),
        };
        assert_eq!(
            event.notification.security_level(),
            Some(SecurityLevel::AuthNoPriv)
        );
        let identity = event.wire_identity.v3.unwrap();
        assert_eq!(identity.authoritative_engine_id.as_ref(), engine_id);
        assert_eq!(identity.authoritative_engine_boots, boots);
        assert_eq!(identity.authoritative_engine_time, time);
        assert_eq!(event.notification.is_confirmed(), inform);
        assert_eq!(event.notification.trap_oid().unwrap(), oids::cold_start());
        assert_eq!(event.notification.uptime(), Some(0));
        assert!(event.notification.varbinds().is_empty());
        assert_eq!(
            event.notification.prefix_deviations(),
            [
                NotificationPrefixDeviation::MisplacedUptime { index: 1 },
                NotificationPrefixDeviation::MisplacedTrapOid { index: 0 },
            ]
        );
        if inform {
            let bytes = ordinary_bytes(response.unwrap());
            let (offset, len) = UsmSecurityParams::find_auth_params_offset(&bytes).unwrap();
            assert!(crate::v3::auth::verify_message(&key, &bytes, offset, len).unwrap());
            let message = V3Message::decode(bytes, crate::DecodeConfig::STRICT)
                .unwrap()
                .value;
            assert_eq!(message.msg_id(), 77);
            let reply = message.pdu().unwrap();
            assert_eq!(reply.pdu_type(), crate::PduType::Response);
            assert_eq!(reply.request_id(), 42);
            assert_eq!(reply.error_fields(), Some((0, 0)));
            assert_eq!(reply.varbinds(), bindings);
        } else {
            assert!(response.is_none());
        }
    }
}

fn assert_reply_construction_failure_trace(output: &str, reason: &str, message_id: i32) {
    let mut failures = output
        .lines()
        .filter(|line| line.contains("notification reply failed"));
    let event = failures
        .next()
        .expect("expected a reply construction event");
    assert!(
        failures.next().is_none(),
        "duplicate reply failures: {output}"
    );
    for field in [
        "DEBUG",
        "stage=\"reply_construction\"",
        reason,
        &format!("message_id={message_id}"),
        "request_id=42",
        "peer=127.0.0.1:40000",
        "transport=Udp",
    ] {
        assert!(event.contains(field), "missing {field}: {event}");
    }
    assert!(!output.contains("notification rejected"));
    assert!(!output.contains("report-user-secret"));
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
fn encrypted_processor(
    local: &LocalEngine,
    key_engine_id: &[u8],
    protocol: crate::PrivProtocol,
) -> (NotificationProcessor, crate::UsmConfig) {
    let security = crate::UsmConfig::new("report-user-secret")
        .auth_priv(
            crate::AuthProtocol::Sha256,
            b"report-auth-password",
            protocol,
            b"report-privacy-password",
        )
        .unwrap();
    let keys = security
        .provision_localized_keys(key_engine_id.to_vec())
        .unwrap();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .security_context(
            UsmSecurityContext::new([UsmUserEntry::localized(security.username().clone(), keys)])
                .unwrap(),
        )
        .admit_all_notifications()
        .build()
        .unwrap();
    (processor, security)
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[test]
fn encrypted_early_too_big_reply_retains_original_ids() {
    let local = engine();
    let (processor, security) =
        encrypted_processor(&local, local.engine_id(), crate::PrivProtocol::Aes128);
    let mut inform = pdu(Version::V3);
    inform.varbinds.push(crate::VarBind::new(
        oid!(1, 3, 6, 1, 4, 1, 9999, 1, 0),
        crate::Value::OctetString(Bytes::from(vec![0; 1024])),
    ));
    let wire = signed_input_for_pdu(&local, &security, None, &inform);
    let limits = ProcessingLimits::new(crate::UDP_RECEIVE_LIMITS, 484).unwrap();
    let NotificationProcessResult::InformTooBig {
        response: Some(reply),
    } = processor
        .process(input(wire.bytes().clone(), limits))
        .unwrap()
    else {
        panic!("expected an early tooBig reply");
    };
    assert_eq!(reply.request_id, Some(inform.request_id()));
    assert_eq!(reply.message_id, Some(77));
    assert!(reply.bytes.len() <= limits.send());
    assert_eq!(
        crate::transport::diagnostic_ids(&reply.bytes),
        (None, Some(77))
    );

    let message = V3Message::decode(reply.bytes, crate::DecodeConfig::STRICT)
        .unwrap()
        .value;
    let crate::message::V3MessageData::Encrypted(ciphertext) = message.data() else {
        panic!("tooBig reply must retain the Inform's privacy level");
    };
    let usm = UsmSecurityParams::decode(
        message.security_params().clone(),
        crate::DecodeConfig::STRICT,
    )
    .unwrap()
    .value;
    let plaintext = security
        .derive_keys(local.engine_id())
        .unwrap()
        .priv_key
        .unwrap()
        .decrypt(
            ciphertext,
            usm.engine_boots(),
            usm.engine_time(),
            usm.priv_params(),
        )
        .unwrap();
    let scoped = ScopedPdu::decode(&mut crate::ber::Decoder::new(plaintext)).unwrap();
    assert_eq!(scoped.pdu.request_id(), inform.request_id());
    assert_eq!(
        scoped.pdu.error_fields(),
        Some((crate::ErrorStatus::TooBig.as_i32(), 0))
    );
    assert!(scoped.pdu.varbinds().is_empty());
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[test]
fn encrypted_usm_report_retains_request_id_only_when_recovered() {
    let sender = engine();
    let receiver =
        LocalEngine::new(AuthoritativeEngine::for_test("report-receiver-engine", 1)).unwrap();
    let (with_keys, security) =
        encrypted_processor(&receiver, sender.engine_id(), crate::PrivProtocol::Aes128);
    let without_keys = NotificationProcessor::builder()
        .local_engine(receiver.clone())
        .build()
        .unwrap();
    let wire = signed_input(&sender, &security, None);
    assert_eq!(
        crate::transport::diagnostic_ids(wire.bytes()),
        (None, Some(77))
    );
    for (processor, request_id) in [(with_keys, Some(42)), (without_keys, None)] {
        let NotificationProcessResult::UsmFailed {
            failure: crate::UsmFailure::UnknownEngineIds,
            report: Some(report),
        } = processor
            .process(input(wire.bytes().clone(), ProcessingLimits::UDP))
            .unwrap()
        else {
            panic!("expected an unknown-engine Report");
        };
        assert_eq!(report.request_id, request_id);
        assert_eq!(report.message_id, Some(77));
        let message = V3Message::decode(report.bytes, crate::DecodeConfig::STRICT)
            .unwrap()
            .value;
        assert_eq!(message.msg_id(), 77);
        assert_eq!(message.pdu().unwrap().request_id(), request_id.unwrap_or(0));
    }
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[test]
fn encrypted_usm_report_construction_failure_retains_ids_and_persistence_error() {
    let sender = engine();
    let authoritative =
        AuthoritativeEngine::with_rollover_persistence_failure_for_test("report-receiver-engine");
    authoritative.set_elapsed_for_test(0);
    let receiver = LocalEngine::new(authoritative.clone()).unwrap();
    let (processor, security) =
        encrypted_processor(&receiver, sender.engine_id(), crate::PrivProtocol::Aes128);
    let request = signed_input_for_pdu(&sender, &security, None, &crate::Pdu::get_request(42, &[]));
    authoritative.set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);
    let (log, _guard) = crate::util::capture_traces();
    let error = processor.process(request).unwrap_err();
    let persistence = error.authoritative_engine_persistence().unwrap();
    assert_eq!(
        persistence.persistence_source().to_string(),
        "storage unavailable"
    );
    assert_eq!(receiver.usm_stats().unknown_engine_ids, 1);
    let output = std::fs::read_to_string(log.path()).unwrap();
    assert_reply_construction_failure_trace(&output, "authoritative_engine_persistence", 77);
    assert!(!output.contains("storage unavailable"));
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn encrypted_mpd_report_construction_failure_retains_ids_and_encoding_error() {
    let local = engine();
    let (processor, security) =
        encrypted_processor(&local, local.engine_id(), crate::PrivProtocol::Des);
    let sender_salt = DesSaltState::install(|_| Ok::<_, Infallible>(())).unwrap();
    let request = signed_input_for_pdu(
        &local,
        &security,
        Some(&sender_salt),
        &crate::Pdu::get_request(42, &[]),
    );
    let (log, _guard) = crate::util::capture_traces();
    let error = processor.process(request).unwrap_err();
    assert!(
        matches!(*error, Error::Config(ref cause) if cause.contains("durable DES sender state"))
    );
    assert_eq!(local.snmp_unknown_pdu_handlers(), 1);
    let output = std::fs::read_to_string(log.path()).unwrap();
    assert_reply_construction_failure_trace(&output, "configuration", 77);
    assert!(!output.contains("durable DES sender state"));
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn encrypted_inform_too_big_construction_failure_retains_ids_and_encoding_error() {
    let local = engine();
    let (processor, security) = encrypted_processor(&local, local.engine_id(), PrivProtocol::Des);
    let sender_salt = DesSaltState::install(|_| Ok::<_, Infallible>(())).unwrap();
    let mut inform = pdu(Version::V3);
    inform.varbinds.push(crate::VarBind::new(
        oid!(1, 3, 6, 1, 4, 1, 9999, 1, 0),
        crate::Value::OctetString(Bytes::from(vec![0; 1024])),
    ));
    let wire = signed_input_for_pdu(&local, &security, Some(&sender_salt), &inform);
    let limits = ProcessingLimits::new(crate::UDP_RECEIVE_LIMITS, 484).unwrap();
    let request = input(wire.bytes().clone(), limits);
    let (log, _guard) = crate::util::capture_traces();

    let error = processor.process(request).unwrap_err();

    assert!(
        matches!(*error, Error::Config(ref cause) if cause.contains("durable DES sender state"))
    );
    let output = std::fs::read_to_string(log.path()).unwrap();
    assert_reply_construction_failure_trace(&output, "configuration", 77);
    assert!(!output.contains("durable DES sender state"));
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[test]
fn deferred_response_uses_current_clock_and_retains_selected_credentials() {
    let local = engine();
    let user = UsmUser::new("user")
        .auth(crate::AuthProtocol::Sha256, b"old-password")
        .unwrap();
    let context = UsmSecurityContext::new([UsmUserEntry::for_engine(
        local.engine_id().to_vec(),
        user.localize(local.engine_id().to_vec()).unwrap(),
    )
    .unwrap()])
    .unwrap();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .security_context(context.clone())
        .admit_all_notifications()
        .build()
        .unwrap();
    let security = crate::UsmConfig::new("user")
        .auth(crate::AuthProtocol::Sha256, b"old-password")
        .unwrap();
    let received = signed_input(&local, &security, None);
    let original = received.bytes().clone();
    let pending = response(processor.process(received).unwrap());
    context
        .replace_users([UsmUserEntry::for_engine(
            local.engine_id().to_vec(),
            UsmUser::new("user")
                .auth(crate::AuthProtocol::Sha256, b"new-password")
                .unwrap()
                .localize(local.engine_id().to_vec())
                .unwrap(),
        )
        .unwrap()])
        .unwrap();
    local
        .authoritative_engine()
        .unwrap()
        .set_elapsed_for_test(125);
    let encoded = ordinary_bytes(pending);
    let decoded = V3Message::decode(encoded.clone(), crate::DecodeConfig::DEFAULT)
        .unwrap()
        .value;
    let usm = UsmSecurityParams::decode(
        decoded.security_params().clone(),
        crate::DecodeConfig::DEFAULT,
    )
    .unwrap()
    .value;
    assert_eq!(usm.engine_boots(), 1);
    assert!(usm.engine_time() >= 125);
    assert_eq!(
        decoded.global_data().msg_max_size().as_usize(),
        crate::MAX_UDP_PAYLOAD
    );
    let old = security.derive_keys(local.engine_id()).unwrap();
    let new = crate::UsmConfig::new("user")
        .auth(crate::AuthProtocol::Sha256, b"new-password")
        .unwrap()
        .derive_keys(local.engine_id())
        .unwrap();
    let (offset, length) = UsmSecurityParams::find_auth_params_offset(&encoded).unwrap();
    assert!(
        crate::v3::auth::verify_message(old.auth_key.as_ref().unwrap(), &encoded, offset, length)
            .unwrap()
    );
    assert!(
        !crate::v3::auth::verify_message(new.auth_key.as_ref().unwrap(), &encoded, offset, length)
            .unwrap()
    );
    let result = processor
        .process(input(original, ProcessingLimits::UDP))
        .unwrap();
    assert!(matches!(
        result,
        NotificationProcessResult::UsmFailed {
            failure: crate::UsmFailure::WrongDigests,
            report: Some(_)
        }
    ));
    assert_eq!(local.usm_stats().wrong_digests, 1);
}

#[cfg(feature = "crypto-rustcrypto")]
#[tokio::test]
async fn des_user_reload_requires_sender_state_only_while_managed_receiver_is_attached() {
    for protocol in [PrivProtocol::Des, PrivProtocol::Des3] {
        let local = engine();
        let context = UsmSecurityContext::new([UsmUserEntry::new(UsmUser::new("old"))]).unwrap();
        let processor = NotificationProcessor::builder()
            .local_engine(local.clone())
            .security_context(context.clone())
            .admit_all_notifications()
            .build()
            .unwrap();
        let managed = NotificationReceiver::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .local_engine(local.clone())
            .security_context(context.clone())
            .role(NotificationRoleConfig::new().admit_all_notifications())
            .prepare()
            .await
            .unwrap();
        let security = crate::UsmConfig::new("new")
            .auth_priv(
                crate::AuthProtocol::Sha256,
                b"authentication",
                protocol,
                b"privacy-password",
            )
            .unwrap();
        let keys = security
            .provision_localized_keys(local.engine_id().to_vec())
            .unwrap();
        let entry = UsmUserEntry::localized("new", keys);

        let error = context.replace_users([entry.clone()]).unwrap_err();
        assert!(
            matches!(*error, Error::Config(ref cause) if cause.contains("durable DES sender state"))
        );
        let old = input(
            wire_no_auth(local.engine_id(), "old"),
            ProcessingLimits::UDP,
        );
        assert!(matches!(
            processor.process(old).unwrap(),
            NotificationProcessResult::Inform(_)
        ));

        drop(managed);
        context.replace_users([entry.clone()]).unwrap();
        context.replace_users([entry]).unwrap();
        let sender = DesSaltState::install(|_| Ok::<_, Infallible>(())).unwrap();
        let inform = signed_input(&local, &security, Some(&sender));
        let pending = response(processor.process(inform).unwrap());
        assert!(matches!(*pending.encode().unwrap_err(), Error::Config(_)));
    }
}

#[cfg(feature = "crypto-rustcrypto")]
#[test]
fn deferred_des_response_observes_missing_removed_and_replaced_sender_state() {
    let local = engine();
    let state = DesSaltState::install(|_| Ok::<_, Infallible>(())).unwrap();
    let context = UsmSecurityContext::new([UsmUserEntry::for_engine(
        local.engine_id().to_vec(),
        UsmUser::new("user")
            .auth_priv(
                crate::AuthProtocol::Sha1,
                b"authentication",
                PrivProtocol::Des,
                b"privacy-password",
            )
            .unwrap()
            .localize(local.engine_id().to_vec())
            .unwrap(),
    )
    .unwrap()])
    .unwrap();
    let security = crate::UsmConfig::new("user")
        .auth_priv(
            crate::AuthProtocol::Sha1,
            b"authentication",
            PrivProtocol::Des,
            b"privacy-password",
        )
        .unwrap();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .security_context(context)
        .admit_all_notifications()
        .build()
        .unwrap();
    let accept = || {
        response(
            processor
                .process(signed_input(&local, &security, Some(&state)))
                .unwrap(),
        )
    };
    let missing = accept();
    assert!(matches!(*missing.encode().unwrap_err(), Error::Config(_)));
    local.set_des_salt_state(Some(state.clone())).unwrap();

    let exact_len = ordinary_bytes(accept()).len();
    let wire = signed_input(&local, &security, Some(&state))
        .bytes()
        .clone();
    let exact_limit = ProcessingLimits::new(crate::UDP_RECEIVE_LIMITS, exact_len).unwrap();
    let exact = response(processor.process(input(wire.clone(), exact_limit)).unwrap());
    assert_eq!(ordinary_bytes(exact).len(), exact_len);
    let undersized_limit = ProcessingLimits::new(crate::UDP_RECEIVE_LIMITS, exact_len - 1).unwrap();
    assert!(matches!(
        processor.process(input(wire, undersized_limit)).unwrap(),
        NotificationProcessResult::InformTooBig { response: Some(reply) } if reply.bytes.len() < exact_len
    ));

    let removed = accept();
    local.set_des_salt_state(None).unwrap();
    assert!(matches!(*removed.encode().unwrap_err(), Error::Config(_)));
    local.set_des_salt_state(Some(state.clone())).unwrap();
    let stale = accept();
    let replace = accept();
    local
        .authoritative_engine()
        .unwrap()
        .set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);
    assert!(matches!(
        *stale.encode().unwrap_err(),
        Error::Privacy(crate::v3::PrivacyError::DesEngineBootsMismatch {
            state_engine_boots: 1,
            generating_engine_boots: 2
        })
    ));
    let renewed =
        DesSaltState::restart(state.persisted_state(), |_| Ok::<_, Infallible>(())).unwrap();
    local.set_des_salt_state(Some(renewed)).unwrap();
    let encoded = ordinary_bytes(replace);
    let decoded = V3Message::decode(encoded, crate::DecodeConfig::DEFAULT)
        .unwrap()
        .value;
    let usm = UsmSecurityParams::decode(
        decoded.security_params().clone(),
        crate::DecodeConfig::DEFAULT,
    )
    .unwrap()
    .value;
    assert_eq!(usm.engine_boots(), 2);
    assert_eq!(&usm.priv_params()[..4], &2u32.to_be_bytes());
}

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
#[test]
fn notification_processor_provisions_aes_before_selecting_privacy_users() {
    let authoritative = AuthoritativeEngine::for_test(b"unused-notification-aes".as_slice(), 1);
    let local = LocalEngine::from_prepared(
        Some(authoritative),
        Bytes::from_static(b"unused-notification-aes"),
        1,
        None,
        None,
    );
    let context = UsmSecurityContext::new([UsmUserEntry::for_engine(
        local.engine_id().to_vec(),
        UsmUser::new("user")
            .auth_priv(
                crate::AuthProtocol::Sha256,
                b"authentication",
                PrivProtocol::Aes128,
                b"privacy-password",
            )
            .unwrap()
            .localize(local.engine_id().to_vec())
            .unwrap(),
    )
    .unwrap()])
    .unwrap();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .security_context(context)
        .admit_all_notifications()
        .build()
        .unwrap();
    let pending = response(
        processor
            .process(input(
                wire_no_auth(local.engine_id(), "user"),
                ProcessingLimits::UDP,
            ))
            .unwrap(),
    );
    assert!(!ordinary_bytes(pending).is_empty());
    assert!(local.salt_counter().is_some());
}

#[test]
fn suppressed_inform_counts_once_without_producing_response_capability() {
    let local = engine();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .build()
        .unwrap();
    let wire = CommunityMessage::v2c("public", pdu(Version::V2c))
        .unwrap()
        .encode()
        .unwrap();
    let pending = response(
        processor
            .process(input(wire.clone(), ProcessingLimits::UDP))
            .unwrap(),
    );
    drop(pending);
    assert_eq!(local.inner.snmp_silent_drops.load(Ordering::Relaxed), 0);
    let limits = ProcessingLimits::new(crate::UDP_RECEIVE_LIMITS, 1).unwrap();
    assert!(matches!(
        processor.process(input(wire, limits)).unwrap(),
        NotificationProcessResult::InformTooBig { response: None }
    ));
    assert_eq!(local.inner.snmp_silent_drops.load(Ordering::Relaxed), 1);
}

#[test]
fn deferred_response_width_growth_falls_back_to_too_big() {
    let local = engine();
    let authoritative = local.authoritative_engine().unwrap();
    authoritative.set_elapsed_for_test(127);
    let context =
        crate::UsmSecurityContext::new([crate::UsmUserEntry::new(crate::UsmUser::new("user"))])
            .unwrap();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .security_context(context)
        .admit_all_notifications()
        .build()
        .unwrap();
    let wire = wire_no_auth(local.engine_id(), "user");
    let size = ordinary_bytes(response(
        processor
            .process(input(wire.clone(), ProcessingLimits::UDP))
            .unwrap(),
    ))
    .len();
    let limits = ProcessingLimits::new(crate::UDP_RECEIVE_LIMITS, size).unwrap();
    let pending = response(processor.process(input(wire.clone(), limits)).unwrap());
    authoritative.set_elapsed_for_test(128);
    let EncodedInformResponse::TooBig(bytes) = pending.encode().unwrap() else {
        panic!("expected a tooBig reply after the engine time grew");
    };
    assert!(bytes.len() <= size);
    assert!(matches!(
        processor.process(input(wire, limits)).unwrap(),
        NotificationProcessResult::InformTooBig { response: Some(early) }
            if early.bytes == bytes && early.request_id == Some(42) && early.message_id == Some(71)
    ));
    let decoded = V3Message::decode(bytes, crate::DecodeConfig::DEFAULT)
        .unwrap()
        .value;
    assert_eq!(decoded.global_data().msg_id(), 71);
    let reply = &decoded.scoped_pdu().unwrap().pdu;
    assert_eq!(reply.request_id(), 42);
    assert_eq!(
        reply.error_fields(),
        Some((crate::ErrorStatus::TooBig.as_i32(), 0))
    );
    assert!(reply.varbinds().is_empty());
    assert_eq!(local.inner.snmp_silent_drops.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn managed_and_custom_processing_count_decode_errors_once() {
    let local = engine();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .build()
        .unwrap();
    let prepared = NotificationReceiver::builder()
        .listener(crate::ListenerSource::udp("127.0.0.1:0"))
        .local_engine(local.clone())
        .prepare()
        .await
        .unwrap();
    let (receiver, runner) = prepared.into_parts();
    let bad = Bytes::from_static(&[0x30, 0x03, 0x02]);
    assert!(
        processor
            .process(input(bad.clone(), ProcessingLimits::UDP))
            .is_err()
    );
    assert_eq!(
        local.inner.snmp_in_asn_parse_errs.load(Ordering::Relaxed),
        1
    );
    assert!(
        receiver
            .handle_v3(bad, "127.0.0.1:40000".parse().unwrap())
            .await
            .is_err()
    );
    assert_eq!(
        local.inner.snmp_in_asn_parse_errs.load(Ordering::Relaxed),
        2
    );
    assert_eq!(local.snmp_in_pkts(), 2);
    assert_eq!(local.snmp_in_bad_versions(), 0);
    drop(receiver);
    drop(runner);
}

#[test]
fn notification_and_unclaimed_inputs_count_unsupported_versions_once() {
    let local = engine();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .build()
        .unwrap();
    let unsupported = Bytes::from_static(&[0x30, 3, 2, 1, 2]);
    assert!(
        processor
            .process(input(unsupported.clone(), ProcessingLimits::UDP))
            .is_err()
    );
    assert_eq!(local.snmp_in_bad_versions(), 1);
    let supported = CommunityMessage::v2c("public", pdu(Version::V2c))
        .unwrap()
        .encode()
        .unwrap();
    for wire in [unsupported, supported] {
        assert!(
            local
                .report_unknown_engine(
                    input(wire, ProcessingLimits::UDP),
                    crate::DecodeConfig::DEFAULT
                )
                .is_err()
        );
        assert_eq!(local.snmp_in_bad_versions(), 2);
    }
    assert_eq!(local.snmp_in_pkts(), 3);
    assert_eq!(
        local.inner.snmp_in_asn_parse_errs.load(Ordering::Relaxed),
        0
    );
}

#[test]
fn unclaimed_and_receiver_invalid_flags_have_common_mpd_accounting() {
    let local = engine();
    let processor = NotificationProcessor::builder()
        .local_engine(local.clone())
        .build()
        .unwrap();
    let mut wire = wire_no_auth(b"foreign-engine", "unknown").to_vec();
    let flags = wire
        .windows(3)
        .position(|window| window == [0x04, 0x01, 0x04])
        .unwrap()
        + 2;
    wire[flags] = 0x02;
    let wire = Bytes::from(wire);
    assert!(
        processor
            .process(input(wire.clone(), ProcessingLimits::UDP))
            .is_err()
    );
    assert_eq!(local.inner.snmp_invalid_msgs.load(Ordering::Relaxed), 1);
    assert!(
        local
            .report_unknown_engine(
                input(wire, ProcessingLimits::UDP),
                crate::DecodeConfig::DEFAULT
            )
            .is_err()
    );
    assert_eq!(local.inner.snmp_invalid_msgs.load(Ordering::Relaxed), 2);
    assert_eq!(
        local.inner.snmp_in_asn_parse_errs.load(Ordering::Relaxed),
        0
    );
    assert_eq!(local.usm_stats(), crate::UsmStatsSnapshot::default());
}
