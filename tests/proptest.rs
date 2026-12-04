#![cfg(feature = "agent")]
//! Property-based tests for async-snmp.
//!
//! High-level tests exercise the full protocol stack with a shared `TestAgent`
//! per test function (avoids socket exhaustion). Low-level tests validate BER
//! codec round-trips in isolation.

mod common;

use async_snmp::ber::{Decoder, EncodeBuf};
use async_snmp::oid::Oid;
use async_snmp::pdu::{
    GenericTrap, OutboundPdu, Pdu, PduBody, PduType, StandardPduType, TrapV1Notification, TrapV1Pdu,
};
use async_snmp::transport::UdpEndpoint;
use async_snmp::value::Value;
use async_snmp::varbind::VarBind;
use async_snmp::{Auth, Client};
use bytes::Bytes;
use common::TestAgent;
use proptest::prelude::*;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::runtime::Runtime;

// =============================================================================
// Shared Test Environment
// =============================================================================

struct SharedEnv {
    runtime: Runtime,
    agent: TestAgent,
    transport: async_snmp::transport::RunningUdpEndpoint,
    case_counter: AtomicU32,
}

impl SharedEnv {
    fn new() -> Self {
        let runtime = Runtime::new().expect("failed to create runtime");
        let agent = runtime.block_on(TestAgent::new());
        let transport = runtime
            .block_on(UdpEndpoint::spawn("0.0.0.0:0"))
            .expect("bind transport");
        Self {
            runtime,
            agent,
            transport,
            case_counter: AtomicU32::new(0),
        }
    }

    fn next_case_id(&self) -> u32 {
        self.case_counter.fetch_add(1, Ordering::Relaxed)
    }
}

// =============================================================================
// Arbitrary Implementations
// =============================================================================

/// Strategy for generating valid OIDs that can round-trip through BER.
///
/// OID constraints per X.690 Section 8.19:
/// - arc1 must be 0, 1, or 2
/// - arc2 must be <= 39 when arc1 is 0 or 1
/// - arc2 can use the full u32 range when arc1 is 2
/// - BER encoding combines first two arcs as (arc1 * 40) + arc2, so single-arc
///   OIDs cannot round-trip (they become 2-arc OIDs on decode)
/// - Wire OIDs contain 2..=128 arcs
fn arb_oid() -> impl Strategy<Value = Oid> {
    (0u32..=2, prop::collection::vec(any::<u32>(), 1..=127)).prop_filter_map(
        "wire-valid OID",
        |(arc1, remaining_arcs)| {
            let arc2 = if arc1 < 2 {
                remaining_arcs[0] % 40
            } else {
                remaining_arcs[0]
            };

            let mut arcs = vec![arc1, arc2];
            arcs.extend_from_slice(&remaining_arcs[1..]);
            let oid = Oid::from_slice(&arcs);
            oid.validate_for_wire().is_ok().then_some(oid)
        },
    )
}

/// Strategy for generating valid OIDs under the test subtree (1.3.6.1.99).
/// These OIDs are guaranteed to be handled by the `TestAgent`.
fn arb_test_oid() -> impl Strategy<Value = Oid> {
    prop::collection::vec(any::<u32>(), 1..=10).prop_map(|rest| {
        let mut arcs = vec![1, 3, 6, 1, 99];
        arcs.extend(rest);
        Oid::from_slice(&arcs)
    })
}

/// Strategy for generating arbitrary byte data (for `OctetString`, Opaque).
fn arb_bytes() -> impl Strategy<Value = Bytes> {
    prop::collection::vec(any::<u8>(), 0..=256).prop_map(Bytes::from)
}

/// Strategy for generating valid Value variants (excluding exception values
/// which aren't typically stored/retrieved via SET/GET).
fn arb_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        // Integer: full i32 range
        any::<i32>().prop_map(Value::Integer),
        // OctetString: arbitrary bytes
        arb_bytes().prop_map(Value::OctetString),
        // Null
        Just(Value::Null),
        // ObjectIdentifier: valid OID
        arb_oid().prop_map(Value::ObjectIdentifier),
        // IpAddress: 4 bytes
        any::<[u8; 4]>().prop_map(Value::IpAddress),
        // Counter32: full u32 range
        any::<u32>().prop_map(Value::Counter32),
        // Gauge32: full u32 range
        any::<u32>().prop_map(Value::Gauge32),
        // TimeTicks: full u32 range
        any::<u32>().prop_map(Value::TimeTicks),
        // Opaque: arbitrary bytes
        arb_bytes().prop_map(Value::Opaque),
        // Counter64: full u64 range
        any::<u64>().prop_map(Value::Counter64),
    ]
}

fn arb_set_value() -> impl Strategy<Value = Value> {
    arb_value().prop_filter("SET requires a concrete value", |value| {
        !matches!(value, Value::Null)
    })
}

/// Strategy for generating Value variants including exceptions (for BER tests).
fn arb_value_with_exceptions() -> impl Strategy<Value = Value> {
    prop_oneof![
        // Integer: full i32 range
        any::<i32>().prop_map(Value::Integer),
        // OctetString: arbitrary bytes
        arb_bytes().prop_map(Value::OctetString),
        // Null
        Just(Value::Null),
        // ObjectIdentifier: valid OID
        arb_oid().prop_map(Value::ObjectIdentifier),
        // IpAddress: 4 bytes
        any::<[u8; 4]>().prop_map(Value::IpAddress),
        // Counter32: full u32 range
        any::<u32>().prop_map(Value::Counter32),
        // Gauge32: full u32 range
        any::<u32>().prop_map(Value::Gauge32),
        // TimeTicks: full u32 range
        any::<u32>().prop_map(Value::TimeTicks),
        // Opaque: arbitrary bytes
        arb_bytes().prop_map(Value::Opaque),
        // Counter64: full u64 range
        any::<u64>().prop_map(Value::Counter64),
        // Exception values
        Just(Value::NoSuchObject),
        Just(Value::NoSuchInstance),
        Just(Value::EndOfMibView),
    ]
}

/// Strategy for generating `VarBinds`.
fn arb_varbind() -> impl Strategy<Value = VarBind> {
    (arb_oid(), arb_value_with_exceptions()).prop_map(|(oid, value)| VarBind::new(oid, value))
}

/// Strategy for generating a vector of receive-side `VarBinds`.
fn arb_varbinds() -> impl Strategy<Value = Vec<VarBind>> {
    prop::collection::vec(arb_varbind(), 0..=10)
}

fn arb_outbound_varbinds() -> impl Strategy<Value = Vec<VarBind>> {
    prop::collection::vec(
        (arb_oid(), arb_value()).prop_map(|(oid, value)| VarBind::new(oid, value)),
        0..=10,
    )
}

fn arb_v1_varbinds() -> impl Strategy<Value = Vec<VarBind>> {
    prop::collection::vec(
        (arb_oid(), arb_value())
            .prop_filter("SNMPv1 does not carry Counter64", |(_, value)| {
                !matches!(value, Value::Counter64(_))
            })
            .prop_map(|(oid, value)| VarBind::new(oid, value)),
        0..=10,
    )
}

/// Strategy for generating PDU types (excluding `TrapV1` which has different structure).
fn arb_pdu_type() -> impl Strategy<Value = PduType> {
    prop_oneof![
        Just(PduType::GetRequest),
        Just(PduType::GetNextRequest),
        Just(PduType::Response),
        Just(PduType::SetRequest),
        Just(PduType::GetBulkRequest),
        Just(PduType::InformRequest),
        Just(PduType::TrapV2),
        Just(PduType::Report),
    ]
}

/// Strategy for generating canonical outbound PDUs.
fn arb_pdu() -> impl Strategy<Value = Pdu> {
    prop_oneof![
        (
            prop_oneof![
                Just(StandardPduType::GetRequest),
                Just(StandardPduType::GetNextRequest),
                Just(StandardPduType::SetRequest),
                Just(StandardPduType::InformRequest),
                Just(StandardPduType::TrapV2),
                Just(StandardPduType::Report),
            ],
            any::<i32>(),
            arb_outbound_varbinds(),
        )
            .prop_map(|(pdu_type, request_id, varbinds)| {
                Pdu::from_raw_parts(
                    request_id,
                    PduBody::Standard {
                        pdu_type,
                        error_status: 0,
                        error_index: 0,
                    },
                    varbinds,
                )
            }),
        (any::<i32>(), arb_varbinds()).prop_map(|(request_id, varbinds)| Pdu::from_raw_parts(
            request_id,
            PduBody::Standard {
                pdu_type: StandardPduType::Response,
                error_status: 0,
                error_index: 0,
            },
            varbinds,
        )),
        arb_getbulk_pdu(),
    ]
    .prop_filter("valid outbound PDU", |pdu| {
        OutboundPdu::try_from_raw(async_snmp::Version::V3, pdu.clone()).is_ok()
    })
}

/// Strategy for generating typed GETBULK PDUs.
fn arb_getbulk_pdu() -> impl Strategy<Value = Pdu> {
    (
        any::<i32>(),
        0u32..=100,
        0u32..=1000,
        arb_outbound_varbinds(),
    )
        .prop_map(|(request_id, non_repeaters, max_repetitions, varbinds)| {
            Pdu::from_raw_parts(
                request_id,
                PduBody::GetBulk {
                    non_repeaters,
                    max_repetitions,
                },
                varbinds,
            )
        })
}

/// Strategy for generating `TrapV1` PDUs.
fn arb_trap_v1_pdu() -> impl Strategy<Value = TrapV1Pdu> {
    (
        arb_oid(),
        any::<[u8; 4]>(),
        0i32..=6,
        any::<i32>(),
        any::<u32>(),
        arb_v1_varbinds(),
    )
        .prop_map(
            |(enterprise, agent_addr, generic_trap_raw, specific_trap, time_stamp, varbinds)| {
                TrapV1Pdu::from_raw_parts(
                    enterprise,
                    agent_addr,
                    GenericTrap::from_i32(generic_trap_raw),
                    specific_trap,
                    time_stamp,
                    varbinds,
                )
            },
        )
}

// =============================================================================
// High-Level Property Tests (Full Protocol Stack)
// =============================================================================

static SHARED_ENV: OnceLock<SharedEnv> = OnceLock::new();

fn env() -> &'static SharedEnv {
    SHARED_ENV.get_or_init(SharedEnv::new)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn value_survives_full_protocol(value in arb_value()) {
        let env = env();
        let case_id = env.next_case_id();
        let test_oid = Oid::from_slice(&[1, 3, 6, 1, 99, 1, case_id]);

        env.agent.set(test_oid.clone(), value.clone());

        env.runtime.block_on(async {
            let client = Client::builder(env.agent.addr().to_string(), Auth::v2c("public"))
                .build_with(&env.transport)
                .await
                .unwrap();

            let result = client.get(&test_oid).await.unwrap();
            prop_assert!(result.anomalies.is_empty());
            prop_assert_eq!(&result.varbinds[0].value, &value);
            Ok(())
        })?;
    }

    #[test]
    fn oid_queryable(oid in arb_test_oid()) {
        let env = env();
        let value = Value::Integer(42);

        env.agent.set(oid.clone(), value.clone());

        env.runtime.block_on(async {
            let client = Client::builder(env.agent.addr().to_string(), Auth::v2c("public"))
                .build_with(&env.transport)
                .await
                .unwrap();

            let result = client.get(&oid).await.unwrap();
            prop_assert!(result.anomalies.is_empty());
            prop_assert_eq!(&result.varbinds[0].oid, &oid);
            prop_assert_eq!(&result.varbinds[0].value, &value);
            Ok(())
        })?;
    }

    #[test]
    fn values_survive_get_many(values in prop::collection::vec(arb_value(), 1..20)) {
        let env = env();
        let case_id = env.next_case_id();

        let oids: Vec<Oid> = values.iter().enumerate()
            .map(|(i, _)| Oid::from_slice(&[1, 3, 6, 1, 99, 2, case_id, i as u32]))
            .collect();

        for (oid, value) in oids.iter().zip(&values) {
            env.agent.set(oid.clone(), value.clone());
        }

        env.runtime.block_on(async {
            let client = Client::builder(env.agent.addr().to_string(), Auth::v2c("public"))
                .build_with(&env.transport)
                .await
                .unwrap();

            let results = client.get_many(&oids).await.unwrap();
            prop_assert!(results.anomalies.is_empty());

            prop_assert_eq!(results.varbinds.len(), values.len());
            for (result, expected) in results.varbinds.iter().zip(&values) {
                prop_assert_eq!(&result.value, expected);
            }
            Ok(())
        })?;
    }

    #[test]
    fn walk_returns_sorted_oids(values in prop::collection::vec(arb_value(), 2..10)) {
        let env = env();
        let case_id = env.next_case_id();

        for (i, value) in values.iter().enumerate() {
            env.agent.set(
                Oid::from_slice(&[1, 3, 6, 1, 99, 4, case_id, i as u32]),
                value.clone(),
            );
        }

        env.runtime.block_on(async {
            let client = Client::builder(env.agent.addr().to_string(), Auth::v2c("public"))
                .build_with(&env.transport)
                .await
                .unwrap();

            let walk_root = Oid::from_slice(&[1, 3, 6, 1, 99, 4, case_id]);
            let results = client.walk(walk_root).unwrap().collect().await.unwrap();

            prop_assert_eq!(results.len(), values.len());

            let mut prev_oid: Option<Oid> = None;
            for vb in results {
                if let Some(prev) = &prev_oid {
                    prop_assert!(vb.oid > *prev, "OIDs not in order");
                }
                prev_oid = Some(vb.oid);
            }
            Ok(())
        })?;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn set_then_get_round_trip(value in arb_set_value()) {
        let env = env();
        let case_id = env.next_case_id();
        let test_oid = Oid::from_slice(&[1, 3, 6, 1, 99, 3, case_id]);

        env.runtime.block_on(async {
            let client = Client::builder(env.agent.addr().to_string(), Auth::v2c("public"))
                .build_with(&env.transport)
                .await
                .unwrap();

            client.set(&test_oid, value.clone()).await.unwrap();
            let result = client.get(&test_oid).await.unwrap();
            prop_assert!(result.anomalies.is_empty());

            prop_assert_eq!(&result.varbinds[0].value, &value);
            Ok(())
        })?;
    }
}

// =============================================================================
// Low-Level BER Round-trip Property Tests
// =============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    // -------------------------------------------------------------------------
    // OID round-trip tests
    // -------------------------------------------------------------------------

    #[test]
    fn oid_ber_roundtrip(oid in arb_oid()) {
        let encoded = oid.to_ber().unwrap();
        let decoded = Oid::from_ber(&encoded).expect("decode should succeed");
        prop_assert_eq!(oid, decoded, "OID round-trip failed");
    }

    #[test]
    fn oid_display_parse_roundtrip(oid in arb_oid()) {
        // Only test non-empty OIDs since parse("") returns empty
        if !oid.is_empty() {
            let display = oid.to_string();
            let parsed = Oid::parse(&display).expect("parse should succeed");
            prop_assert_eq!(oid, parsed, "OID display/parse round-trip failed");
        }
    }

    // -------------------------------------------------------------------------
    // Value round-trip tests
    // -------------------------------------------------------------------------

    #[test]
    fn value_ber_roundtrip(value in arb_value_with_exceptions()) {
        let mut buf = EncodeBuf::new();
        value.encode(&mut buf).unwrap();
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = Value::decode(&mut decoder).expect("decode should succeed");

        prop_assert_eq!(value, decoded, "Value round-trip failed");
    }

    // -------------------------------------------------------------------------
    // VarBind round-trip tests
    // -------------------------------------------------------------------------

    #[test]
    fn varbind_ber_roundtrip(varbind in arb_varbind()) {
        let mut buf = EncodeBuf::new();
        varbind.encode(&mut buf).unwrap();
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = VarBind::decode(&mut decoder).expect("decode should succeed");

        prop_assert_eq!(varbind, decoded, "VarBind round-trip failed");
    }

    // -------------------------------------------------------------------------
    // PDU round-trip tests
    // -------------------------------------------------------------------------

    #[test]
    fn pdu_ber_roundtrip(pdu in arb_pdu()) {
        let outbound = OutboundPdu::try_from_raw(async_snmp::Version::V3, pdu.clone()).unwrap();
        let mut buf = EncodeBuf::new();
        outbound.encode(&mut buf).unwrap();
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = Pdu::decode(&mut decoder).expect("decode should succeed");

        prop_assert_eq!(pdu, decoded);
    }

    #[test]
    fn getbulk_pdu_ber_roundtrip(pdu in arb_getbulk_pdu()) {
        let outbound = OutboundPdu::try_from_raw(async_snmp::Version::V3, pdu.clone()).unwrap();
        let mut buf = EncodeBuf::new();
        outbound.encode(&mut buf).unwrap();
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = Pdu::decode(&mut decoder).expect("decode should succeed");

        prop_assert_eq!(pdu, decoded);
    }

    #[test]
    fn trap_v1_pdu_ber_roundtrip(pdu in arb_trap_v1_pdu()) {
        let outbound = TrapV1Notification::try_from_raw(pdu.clone()).unwrap();
        let mut buf = EncodeBuf::new();
        outbound.encode(&mut buf).unwrap();
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = TrapV1Pdu::decode(&mut decoder).expect("decode should succeed");

        prop_assert_eq!(pdu.enterprise(), decoded.enterprise());
        prop_assert_eq!(pdu.agent_addr(), decoded.agent_addr());
        prop_assert_eq!(pdu.generic_trap(), decoded.generic_trap());
        prop_assert_eq!(pdu.specific_trap(), decoded.specific_trap());
        prop_assert_eq!(pdu.time_stamp(), decoded.time_stamp());
        prop_assert_eq!(pdu.varbinds(), decoded.varbinds());
    }

    // -------------------------------------------------------------------------
    // BER primitive round-trip tests
    // -------------------------------------------------------------------------

    #[test]
    fn integer_ber_roundtrip(value: i32) {
        let mut buf = EncodeBuf::new();
        buf.push_integer(value);
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = decoder.read_integer().expect("decode should succeed");

        prop_assert_eq!(value, decoded);
    }

    #[test]
    fn unsigned32_ber_roundtrip(value: u32) {
        use async_snmp::ber::tag;

        let mut buf = EncodeBuf::new();
        buf.push_unsigned32(tag::application::COUNTER32, value);
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = decoder.read_unsigned32(tag::application::COUNTER32).expect("decode should succeed");

        prop_assert_eq!(value, decoded);
    }

    #[test]
    fn counter64_ber_roundtrip(value: u64) {
        use async_snmp::ber::tag;

        let mut buf = EncodeBuf::new();
        buf.push_integer64(value);
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = decoder.read_integer64(tag::application::COUNTER64).expect("decode should succeed");

        prop_assert_eq!(value, decoded);
    }

    #[test]
    fn octet_string_ber_roundtrip(data in prop::collection::vec(any::<u8>(), 0..=1024)) {
        let mut buf = EncodeBuf::new();
        buf.push_octet_string(&data).unwrap();
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = decoder.read_octet_string().expect("decode should succeed");

        prop_assert_eq!(&data[..], &decoded[..]);
    }

    #[test]
    fn ip_address_ber_roundtrip(addr: [u8; 4]) {
        let mut buf = EncodeBuf::new();
        buf.push_ip_address(addr);
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = decoder.read_ip_address().expect("decode should succeed");

        prop_assert_eq!(addr, decoded);
    }
}

// =============================================================================
// Edge Case Tests (deterministic, not property-based)
// =============================================================================

#[test]
fn oid_empty_is_receive_only() {
    assert!(Oid::empty().to_ber().is_err());
    assert_eq!(Oid::from_ber(&[]).unwrap(), Oid::empty());
}

#[test]
fn oid_single_arc_encoding_is_rejected() {
    for arc1 in 0..=2 {
        assert!(Oid::from_slice(&[arc1]).to_ber().is_err());
    }
}

#[test]
fn oid_two_arc_roundtrip() {
    // Two-arc OIDs round-trip correctly
    for arc1 in 0..=2 {
        for arc2 in [0, 1, 10, 39] {
            if arc1 < 2 && arc2 >= 40 {
                continue; // Invalid per X.690
            }
            let oid = Oid::from_slice(&[arc1, arc2]);
            let encoded = oid.to_ber().unwrap();
            let decoded = Oid::from_ber(&encoded).unwrap();
            assert_eq!(oid, decoded, "arc1={arc1}, arc2={arc2} failed");
        }
    }
}

#[test]
fn oid_max_arc2_values() {
    // Test arc2 boundary values
    // arc1=0, arc2=39 (max valid)
    let oid = Oid::from_slice(&[0, 39]);
    assert!(oid.validate().is_ok());
    let encoded = oid.to_ber().unwrap();
    let decoded = Oid::from_ber(&encoded).unwrap();
    assert_eq!(oid, decoded);

    // arc1=1, arc2=39 (max valid)
    let oid = Oid::from_slice(&[1, 39]);
    assert!(oid.validate().is_ok());
    let encoded = oid.to_ber().unwrap();
    let decoded = Oid::from_ber(&encoded).unwrap();
    assert_eq!(oid, decoded);

    // arc1=2 permits the full u32 range for arc2.
    for arc2 in [u32::MAX - 80, u32::MAX - 79, u32::MAX] {
        let oid = Oid::from_slice(&[2, arc2]);
        assert!(oid.validate().is_ok());
        let encoded = oid.to_ber().unwrap();
        let decoded = Oid::from_ber(&encoded).unwrap();
        assert_eq!(oid, decoded);
    }
}

#[test]
fn integer_boundary_values() {
    for value in [0i32, 1, -1, 127, 128, -128, -129, i32::MIN, i32::MAX] {
        let mut buf = EncodeBuf::new();
        buf.push_integer(value);
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = decoder.read_integer().unwrap();
        assert_eq!(value, decoded, "integer {value} failed");
    }
}

#[test]
fn unsigned32_boundary_values() {
    use async_snmp::ber::tag;

    for value in [0u32, 1, 127, 128, 255, 256, u32::MAX] {
        let mut buf = EncodeBuf::new();
        buf.push_unsigned32(tag::application::GAUGE32, value);
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = decoder.read_unsigned32(tag::application::GAUGE32).unwrap();
        assert_eq!(value, decoded, "unsigned32 {value} failed");
    }
}

#[test]
fn counter64_boundary_values() {
    use async_snmp::ber::tag;

    for value in [0u64, 1, 127, 128, 255, 256, u32::MAX.into(), u64::MAX] {
        let mut buf = EncodeBuf::new();
        buf.push_integer64(value);
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = decoder.read_integer64(tag::application::COUNTER64).unwrap();
        assert_eq!(value, decoded, "counter64 {value} failed");
    }
}

#[test]
fn value_all_variants_roundtrip() {
    let values = vec![
        Value::Integer(0),
        Value::Integer(i32::MIN),
        Value::Integer(i32::MAX),
        Value::OctetString(Bytes::from_static(b"")),
        Value::OctetString(Bytes::from_static(b"hello world")),
        Value::Null,
        Value::ObjectIdentifier(Oid::from_slice(&[1, 3, 6, 1, 2, 1, 1, 1, 0])),
        Value::IpAddress([0, 0, 0, 0]),
        Value::IpAddress([255, 255, 255, 255]),
        Value::Counter32(0),
        Value::Counter32(u32::MAX),
        Value::Gauge32(0),
        Value::Gauge32(u32::MAX),
        Value::TimeTicks(0),
        Value::TimeTicks(u32::MAX),
        Value::Opaque(Bytes::from_static(b"\x00\x01\x02")),
        Value::Counter64(0),
        Value::Counter64(u64::MAX),
        Value::NoSuchObject,
        Value::NoSuchInstance,
        Value::EndOfMibView,
    ];

    for value in values {
        let mut buf = EncodeBuf::new();
        value.encode(&mut buf).unwrap();
        let bytes = buf.finish();

        let mut decoder = Decoder::new(bytes);
        let decoded = Value::decode(&mut decoder).unwrap();
        assert_eq!(value, decoded, "value {value:?} failed");
    }
}

// =============================================================================
// BER Decoder Malformed Input Tests
// =============================================================================

/// Tests for truncated data - decoder should return `TruncatedData` error
mod truncated_data {
    use super::*;

    #[test]
    fn empty_input() {
        let mut decoder = Decoder::new(Bytes::new());
        let result = decoder.read_tag();
        assert!(result.is_err());
    }

    #[test]
    fn truncated_after_tag() {
        // Tag present, but no length byte
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02])); // INTEGER tag
        let result = decoder.read_integer();
        assert!(result.is_err());
    }

    #[test]
    fn truncated_in_length_long_form() {
        // Tag + long form length indicator, but missing length bytes
        // 0x82 means 2 bytes follow for length, but none provided
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x82]));
        let result = decoder.read_integer();
        assert!(result.is_err());
    }

    #[test]
    fn truncated_in_length_long_form_partial() {
        // Tag + long form length, but only 1 of 2 length bytes
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x82, 0x01]));
        let result = decoder.read_integer();
        assert!(result.is_err());
    }

    #[test]
    fn truncated_in_content() {
        // Tag + length=5, but only 3 content bytes
        let mut decoder = Decoder::new(Bytes::from_static(&[0x04, 0x05, 0x41, 0x42, 0x43]));
        let result = decoder.read_octet_string();
        assert!(result.is_err());
    }

    #[test]
    fn truncated_sequence() {
        // SEQUENCE tag + length=10, but only 5 bytes
        let mut decoder = Decoder::new(Bytes::from_static(&[0x30, 0x0A, 0x02, 0x01, 0x01]));
        let result = decoder.read_sequence();
        assert!(result.is_err());
    }

    #[test]
    fn truncated_oid() {
        // OID tag + length=5, but only 2 content bytes
        let mut decoder = Decoder::new(Bytes::from_static(&[0x06, 0x05, 0x2B, 0x06]));
        let result = decoder.read_oid();
        assert!(result.is_err());
    }

    #[test]
    fn truncated_ip_address() {
        // IP address tag + length=4, but only 2 bytes
        let mut decoder = Decoder::new(Bytes::from_static(&[0x40, 0x04, 0xC0, 0xA8]));
        let result = decoder.read_ip_address();
        assert!(result.is_err());
    }
}

/// Tests for invalid/unexpected tags
mod invalid_tags {
    use super::*;

    #[test]
    fn expect_integer_get_string() {
        // Expecting INTEGER (0x02) but got OCTET STRING (0x04)
        let mut decoder = Decoder::new(Bytes::from_static(&[0x04, 0x03, 0x41, 0x42, 0x43]));
        let result = decoder.read_integer();
        assert!(result.is_err());
    }

    #[test]
    fn expect_null_get_integer() {
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x01, 0x42]));
        let result = decoder.read_null();
        assert!(result.is_err());
    }

    #[test]
    fn expect_sequence_get_integer() {
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x01, 0x42]));
        let result = decoder.read_sequence();
        assert!(result.is_err());
    }

    #[test]
    fn expect_oid_get_string() {
        let mut decoder = Decoder::new(Bytes::from_static(&[0x04, 0x03, 0x41, 0x42, 0x43]));
        let result = decoder.read_oid();
        assert!(result.is_err());
    }
}

/// Tests for corrupted/invalid length values
mod invalid_lengths {
    use super::*;

    #[test]
    fn indefinite_length_rejected() {
        // Indefinite length (0x80) is not supported
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x80]));
        let result = decoder.read_integer();
        assert!(result.is_err());
    }

    #[test]
    fn length_exceeds_data() {
        // Length says 100 bytes, but only 3 available
        let mut decoder = Decoder::new(Bytes::from_static(&[0x04, 0x64, 0x41, 0x42, 0x43]));
        let result = decoder.read_octet_string();
        assert!(result.is_err());
    }

    #[test]
    fn length_too_many_octets() {
        // Length with 5 octets (0x85) - exceeds our 4-byte limit
        let mut decoder = Decoder::new(Bytes::from_static(&[
            0x02, 0x85, 0x01, 0x02, 0x03, 0x04, 0x05, 0x42,
        ]));
        let result = decoder.read_integer();
        assert!(result.is_err());
    }

    #[test]
    fn zero_length_integer() {
        // INTEGER with length 0 is invalid
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x00]));
        let result = decoder.read_integer();
        assert!(result.is_err());
    }

    #[test]
    fn null_with_nonzero_length() {
        // NULL must have length 0
        let mut decoder = Decoder::new(Bytes::from_static(&[0x05, 0x01, 0x00]));
        let result = decoder.read_null();
        assert!(result.is_err());
    }

    #[test]
    fn ip_address_wrong_length() {
        // IP address must be exactly 4 bytes
        let mut decoder = Decoder::new(Bytes::from_static(&[0x40, 0x03, 0xC0, 0xA8, 0x01]));
        let result = decoder.read_ip_address();
        assert!(result.is_err());
    }

    #[test]
    fn integer64_too_long() {
        use async_snmp::ber::tag;
        // Counter64 with more than 9 bytes
        let mut decoder = Decoder::new(Bytes::from_static(&[
            0x46, 0x0A, // tag=Counter64, len=10
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
        ]));
        let result = decoder.read_integer64(tag::application::COUNTER64);
        assert!(result.is_err());
    }
}

/// Tests for TLV overflow (TLV extends past end of container)
mod tlv_overflow {
    use super::*;

    #[test]
    fn skip_tlv_overflow() {
        // Tag + length claims more bytes than available
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x10, 0x42])); // claims 16, has 1
        let result = decoder.skip_tlv();
        assert!(result.is_err());
    }
}

// =============================================================================
// Non-Minimal BER Encoding Tests
// =============================================================================

/// Tests that decoder accepts non-minimal encodings (matches net-snmp behavior)
mod permissive_parsing {
    use super::*;

    #[test]
    fn non_minimal_integer_extra_leading_zero() {
        // Value 127 encoded with extra leading zero: 02 02 00 7F
        // Should decode to 127 (permissive)
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x02, 0x00, 0x7F]));
        let result = decoder.read_integer().unwrap();
        assert_eq!(result, 127);
    }

    #[test]
    fn non_minimal_integer_extra_leading_ff() {
        // Value -1 encoded with extra leading FF: 02 02 FF FF
        // Should decode to -1 (permissive)
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x02, 0xFF, 0xFF]));
        let result = decoder.read_integer().unwrap();
        assert_eq!(result, -1);
    }

    #[test]
    fn non_minimal_integer_many_leading_zeros() {
        // Value 1 encoded with many leading zeros: 02 04 00 00 00 01
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x04, 0x00, 0x00, 0x00, 0x01]));
        let result = decoder.read_integer().unwrap();
        assert_eq!(result, 1);
    }

    #[test]
    fn non_minimal_unsigned32_extra_leading_zero() {
        use async_snmp::ber::tag;
        // Value 255 with extra leading zero: 41 02 00 FF
        let mut decoder = Decoder::new(Bytes::from_static(&[0x41, 0x02, 0x00, 0xFF]));
        let result = decoder
            .read_unsigned32(tag::application::COUNTER32)
            .unwrap();
        assert_eq!(result, 255);
    }

    #[test]
    fn non_minimal_length_encoding() {
        // Length 5 encoded with long form (81 05 instead of just 05)
        // OCTET STRING with non-minimal length
        let mut decoder = Decoder::new(Bytes::from_static(&[
            0x04, 0x81, 0x05, 0x48, 0x65, 0x6C, 0x6C, 0x6F,
        ]));
        let result = decoder.read_octet_string().unwrap();
        assert_eq!(&result[..], b"Hello");
    }

    #[test]
    fn non_minimal_length_two_byte_for_small() {
        // Length 3 encoded with 2-byte long form (82 00 03)
        let mut decoder = Decoder::new(Bytes::from_static(&[
            0x04, 0x82, 0x00, 0x03, 0x41, 0x42, 0x43,
        ]));
        let result = decoder.read_octet_string().unwrap();
        assert_eq!(&result[..], b"ABC");
    }
}

// =============================================================================
// Integer Overflow/Truncation Tests
// =============================================================================

mod integer_overflow {
    use super::*;

    #[test]
    fn out_of_range_integer_truncation_requires_opt_in() {
        let encoded = [0x02, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
        let mut default = Decoder::from_slice(&encoded);
        assert!(default.read_integer().is_err());

        let mut config = async_snmp::DecodeConfig::DEFAULT;
        config.truncate_numeric_values = true;
        let mut compatible = Decoder::from_slice(&encoded).with_decode_config(config);
        assert_eq!(compatible.read_integer().unwrap(), 0x02_03_04_05_i32);
    }

    #[test]
    fn unsigned32_boundary_max() {
        use async_snmp::ber::tag;
        // u32::MAX = 4294967295 = 0xFFFFFFFF
        // Encoded as 5 bytes (leading zero for unsigned): 41 05 00 FF FF FF FF
        let mut decoder = Decoder::new(Bytes::from_static(&[
            0x41, 0x05, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
        ]));
        let result = decoder
            .read_unsigned32(tag::application::COUNTER32)
            .unwrap();
        assert_eq!(result, u32::MAX);
    }

    #[test]
    fn counter64_boundary_max() {
        use async_snmp::ber::tag;
        // u64::MAX = 0xFFFFFFFFFFFFFFFF
        // Encoded as 9 bytes (leading zero): 46 09 00 FF FF FF FF FF FF FF FF
        let mut decoder = Decoder::new(Bytes::from_static(&[
            0x46, 0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ]));
        let result = decoder.read_integer64(tag::application::COUNTER64).unwrap();
        assert_eq!(result, u64::MAX);
    }

    #[test]
    fn integer_min_value() {
        // i32::MIN = -2_147_483_648 = 0x80000000
        // Encoded as: 02 04 80 00 00 00
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x04, 0x80, 0x00, 0x00, 0x00]));
        let result = decoder.read_integer().unwrap();
        assert_eq!(result, i32::MIN);
    }

    #[test]
    fn integer_max_value() {
        // i32::MAX = 2_147_483_647 = 0x7FFFFFFF
        // Encoded as: 02 04 7F FF FF FF
        let mut decoder = Decoder::new(Bytes::from_static(&[0x02, 0x04, 0x7F, 0xFF, 0xFF, 0xFF]));
        let result = decoder.read_integer().unwrap();
        assert_eq!(result, i32::MAX);
    }
}

// =============================================================================
// V3 msgFlags Validation Tests (Invalid msgFlags rejection)
// =============================================================================

mod v3_msg_flags {
    use async_snmp::message::{MsgFlags, SecurityLevel};

    #[test]
    fn invalid_priv_without_auth_rejected() {
        // msgFlags 0x02 = priv=1, auth=0 - this is INVALID per RFC 3412
        let result = MsgFlags::from_byte(0x02);
        assert!(result.is_err(), "priv without auth should be rejected");
    }

    #[test]
    fn invalid_priv_without_auth_with_reportable() {
        // msgFlags 0x06 = priv=1, auth=0, reportable=1 - still invalid
        let result = MsgFlags::from_byte(0x06);
        assert!(result.is_err());
    }

    #[test]
    fn valid_no_auth_no_priv() {
        let result = MsgFlags::from_byte(0x00).unwrap();
        assert_eq!(result.security_level, SecurityLevel::NoAuthNoPriv);
        assert!(!result.reportable);
    }

    #[test]
    fn valid_auth_no_priv() {
        let result = MsgFlags::from_byte(0x01).unwrap();
        assert_eq!(result.security_level, SecurityLevel::AuthNoPriv);
    }

    #[test]
    fn valid_auth_priv() {
        let result = MsgFlags::from_byte(0x03).unwrap();
        assert_eq!(result.security_level, SecurityLevel::AuthPriv);
    }

    #[test]
    fn valid_with_reportable_flag() {
        let result = MsgFlags::from_byte(0x07).unwrap(); // auth=1, priv=1, reportable=1
        assert_eq!(result.security_level, SecurityLevel::AuthPriv);
        assert!(result.reportable);
    }

    #[test]
    fn reserved_bits_ignored() {
        // RFC 3412: reserved bits (3-7) SHOULD be ignored when receiving
        // 0x38 = reserved bits set, no auth/priv
        let result = MsgFlags::from_byte(0x38);
        // Should succeed - reserved bits are ignored
        assert!(result.is_ok(), "reserved bits should be ignored");
        let flags = result.unwrap();
        assert_eq!(flags.security_level, SecurityLevel::NoAuthNoPriv);
    }
}

// =============================================================================
// Request ID Mismatch Tests
// =============================================================================

mod request_id_mismatch {
    use super::*;
    use async_snmp::pdu::{Pdu, ResponsePdu};

    fn make_response(request_id: i32, varbinds: Vec<VarBind>) -> ResponsePdu {
        ResponsePdu::success(async_snmp::Version::V3, request_id, varbinds).unwrap()
    }

    #[test]
    fn pdu_request_id_decode() {
        // Create a Response PDU with request_id=12345
        let pdu = make_response(
            12345,
            vec![VarBind::new(
                Oid::from_slice(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
                Value::OctetString(Bytes::from_static(b"test")),
            )],
        );

        let mut buf = EncodeBuf::new();
        pdu.encode(&mut buf).unwrap();
        let encoded = buf.finish();

        let mut decoder = Decoder::new(encoded);
        let decoded = Pdu::decode(&mut decoder).unwrap();

        assert_eq!(decoded.request_id(), 12345);
    }

    #[test]
    fn pdu_request_id_negative() {
        // Request IDs can be negative (i32)
        let pdu = make_response(-999, vec![]);

        let mut buf = EncodeBuf::new();
        pdu.encode(&mut buf).unwrap();
        let encoded = buf.finish();

        let mut decoder = Decoder::new(encoded);
        let decoded = Pdu::decode(&mut decoder).unwrap();

        assert_eq!(decoded.request_id(), -999);
    }

    #[test]
    fn pdu_request_id_boundary_values() {
        for request_id in [0i32, 1, -1, i32::MIN, i32::MAX] {
            let pdu = make_response(request_id, vec![]);

            let mut buf = EncodeBuf::new();
            pdu.encode(&mut buf).unwrap();
            let encoded = buf.finish();

            let mut decoder = Decoder::new(encoded);
            let decoded = Pdu::decode(&mut decoder).unwrap();

            assert_eq!(
                decoded.request_id(),
                request_id,
                "request_id {request_id} failed"
            );
        }
    }
}

// =============================================================================
// OID Malformed Input Tests
// =============================================================================

mod oid_malformed {
    use super::*;

    #[test]
    fn oid_empty_is_valid() {
        // Empty OID (length 0) is valid
        let result = Oid::from_ber(&[]);
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty());
    }

    #[test]
    fn oid_truncated_subidentifier() {
        // Subidentifier with continuation bit set but no following byte
        // 0x81 means continuation (high bit set), but nothing follows
        let result = Oid::from_ber(&[0x2B, 0x81]); // 1.3 then incomplete subid
        assert!(result.is_err());
    }

    #[test]
    fn oid_very_long_subidentifier() {
        // Second subidentifier's base-128 continuation bytes decode to a 35-bit
        // value (> u32::MAX), so the overflow guard in decode_subidentifier must
        // reject it per the u32 subidentifier cap (X.690 8.19.2).
        let bytes = [0x2B, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F];
        let result = Oid::from_ber(&bytes);
        assert!(
            result.is_err(),
            "subidentifier exceeding u32::MAX must be rejected"
        );
    }

    #[test]
    fn oid_max_u32_subidentifier_is_boundary_valid() {
        // u32::MAX (4294967295) encoded in base-128 is exactly 5 bytes:
        // 0x8F 0xFF 0xFF 0xFF 0x7F (verified by computation). This is the
        // largest subidentifier value the overflow guard must still accept,
        // proving the `> u32::MAX` boundary is precise rather than over-strict.
        let bytes = [0x2B, 0x8F, 0xFF, 0xFF, 0xFF, 0x7F];
        let result = Oid::from_ber(&bytes);
        assert!(result.is_ok(), "u32::MAX subidentifier must decode");
        let oid = result.unwrap();
        assert_eq!(oid.arcs(), &[1, 3, u32::MAX]);
        assert_eq!(oid.to_string(), "1.3.4294967295");
    }
}

// =============================================================================
// Value::Unknown Forward Compatibility Test
// =============================================================================

#[test]
fn unknown_value_tag_preserved() {
    // Unknown tag 0x99 with some data - should be preserved as Value::Unknown
    let mut decoder = Decoder::new(Bytes::from_static(&[0x99, 0x03, 0x01, 0x02, 0x03]));
    let result = Value::decode(&mut decoder).unwrap();

    match result {
        Value::Unknown { tag, data } => {
            assert_eq!(tag, 0x99);
            assert_eq!(&data[..], &[0x01, 0x02, 0x03]);
        }
        _ => panic!("expected Value::Unknown, got {result:?}"),
    }
}

// =============================================================================
// Full-Range Property Tests for Arithmetic/Conversion Safety
// =============================================================================

fn arb_trap_v1_pdu_full_range() -> impl Strategy<Value = TrapV1Pdu> {
    (
        arb_oid(),
        any::<[u8; 4]>(),
        any::<i32>(),
        any::<i32>(),
        any::<u32>(),
        arb_varbinds(),
    )
        .prop_map(
            |(enterprise, agent_addr, generic_trap_raw, specific_trap, time_stamp, varbinds)| {
                TrapV1Pdu::from_raw_parts(
                    enterprise,
                    agent_addr,
                    GenericTrap::from_i32(generic_trap_raw),
                    specific_trap,
                    time_stamp,
                    varbinds,
                )
            },
        )
}

fn arb_pdu_full_range() -> impl Strategy<Value = Pdu> {
    (
        arb_pdu_type(),
        any::<i32>(),
        any::<i32>(),
        any::<i32>(),
        arb_varbinds(),
    )
        .prop_map(
            |(pdu_type, request_id, first_field, second_field, varbinds)| {
                if pdu_type == PduType::GetBulkRequest {
                    Pdu::from_raw_parts(
                        request_id,
                        async_snmp::pdu::PduBody::GetBulk {
                            non_repeaters: first_field as u32,
                            max_repetitions: second_field as u32,
                        },
                        varbinds,
                    )
                } else {
                    Pdu::from_raw_parts(
                        request_id,
                        PduBody::Standard {
                            pdu_type: StandardPduType::try_from(pdu_type).unwrap(),
                            error_status: first_field,
                            error_index: second_field,
                        },
                        varbinds,
                    )
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    #[test]
    fn trap_v1_v2_trap_oid_no_panic(pdu in arb_trap_v1_pdu_full_range()) {
        let result = pdu.v2_trap_oid();
        if let Ok(oid) = result {
            prop_assert!(!oid.is_empty());
            prop_assert!(oid.len() >= 2);
        }
    }

    #[test]
    fn trap_v1_v2_trap_oid_enterprise_specific_structure(
        enterprise in arb_oid(),
        specific_trap in any::<i32>(),
    ) {
        let pdu = TrapV1Pdu::from_raw_parts(
            enterprise.clone(),
            [0, 0, 0, 0],
            GenericTrap::EnterpriseSpecific,
            specific_trap,
            0,
            vec![],
        );

        let result = pdu.v2_trap_oid();

        if specific_trap < 0 {
            prop_assert!(result.is_err());
        } else {
            let mut expected_arcs = enterprise.arcs().to_vec();
            expected_arcs.extend([0, specific_trap as u32]);
            let expected = Oid::new(expected_arcs);
            if expected.validate_for_wire().is_err() {
                prop_assert!(result.is_err());
                return Ok(());
            }
            let oid = result.unwrap();
            prop_assert!(oid.starts_with(&enterprise));
        }
    }

    #[test]
    fn trap_v1_generic_trap_from_i32_no_panic(generic_trap in any::<i32>()) {
        let gt = GenericTrap::from_i32(generic_trap);
        // Round-trip: as_i32() must return the original value
        prop_assert_eq!(gt.as_i32(), generic_trap);
    }

    #[test]
    fn trap_v1_is_enterprise_specific_consistent(generic_trap in any::<i32>()) {
        let pdu = TrapV1Pdu::from_raw_parts(
            Oid::empty(),
            [0, 0, 0, 0],
            GenericTrap::from_i32(generic_trap),
            0,
            0,
            vec![],
        );

        prop_assert_eq!(pdu.is_enterprise_specific(), generic_trap == 6);
    }

    #[test]
    fn pdu_to_response_preserves_fields(pdu in arb_pdu_full_range()) {
        let Ok(response) = async_snmp::ResponsePdu::success(
            async_snmp::Version::V3,
            pdu.request_id(),
            pdu.varbinds().to_vec(),
        ) else {
            return Ok(());
        };
        let response = response.as_raw();

        prop_assert_eq!(response.pdu_type(), PduType::Response);
        prop_assert_eq!(response.request_id(), pdu.request_id());
        prop_assert_eq!(response.error_fields(), Some((0, 0)));
        prop_assert_eq!(response.varbinds(), pdu.varbinds());
    }

    #[test]
    fn pdu_is_error_consistent(pdu in arb_pdu_full_range()) {
        let is_error = pdu.is_error();
        let (_, body, _) = pdu.into_raw_parts();
        let expected = matches!(body, PduBody::Standard {
            pdu_type: StandardPduType::Response,
            error_status,
            ..
        } if error_status != 0);
        prop_assert_eq!(is_error, expected);
    }

    #[test]
    fn raw_pdu_preserves_signed_error_fields(error_status in any::<i32>(), error_index in any::<i32>()) {
        let pdu = Pdu::from_raw_parts(
            0,
            PduBody::Standard {
                pdu_type: StandardPduType::Response,
                error_status,
                error_index,
            },
            vec![],
        );

        prop_assert_eq!(pdu.error_fields(), Some((error_status, error_index)));
        prop_assert_eq!(async_snmp::ErrorStatus::from_i32(error_status).as_i32(), error_status);
    }

    #[test]
    fn generic_trap_from_i32_range(value in any::<i32>()) {
        let result = GenericTrap::from_i32(value);
        // from_i32 always returns a value; as_i32 must round-trip
        prop_assert_eq!(result.as_i32(), value);
        if (0..=6).contains(&value) {
            prop_assert!(!matches!(result, GenericTrap::Unknown(_)));
        } else {
            prop_assert!(matches!(result, GenericTrap::Unknown(_)));
        }
    }

    #[test]
    fn value_as_u32_integer_boundary(value in any::<i32>()) {
        let v = Value::Integer(value);
        let result = v.as_u32();

        if value >= 0 {
            prop_assert_eq!(result, Some(value as u32));
        } else {
            prop_assert_eq!(result, None);
        }
    }

    #[test]
    fn value_as_u64_integer_boundary(value in any::<i32>()) {
        let v = Value::Integer(value);
        let result = v.as_u64();

        if value >= 0 {
            prop_assert_eq!(result, Some(value as u64));
        } else {
            prop_assert_eq!(result, None);
        }
    }

    #[test]
    fn oid_child_length_increases(oid in arb_oid(), arc in any::<u32>()) {
        let child = oid.child(arc);
        prop_assert_eq!(child.len(), oid.len() + 1);
        prop_assert!(child.starts_with(&oid));
    }

    #[test]
    fn oid_parent_length_decreases(oid in arb_oid()) {
        if let Some(parent) = oid.parent() {
            prop_assert_eq!(parent.len(), oid.len() - 1);
            prop_assert!(oid.starts_with(&parent));
        } else {
            prop_assert!(oid.is_empty());
        }
    }
}

// =============================================================================
// Boundary Value Tests for Specific Edge Cases
// =============================================================================

mod trap_v1_boundary {
    use super::*;

    fn make_trap(generic_trap: GenericTrap, specific_trap: i32) -> TrapV1Pdu {
        TrapV1Pdu::from_raw_parts(
            Oid::from_slice(&[1, 3, 6, 1, 4, 1, 9999]),
            [192, 168, 1, 1],
            generic_trap,
            specific_trap,
            0,
            vec![],
        )
    }

    #[test]
    fn v2_trap_oid_generic_trap_max() {
        let trap = make_trap(GenericTrap::Unknown(i32::MAX), 0);
        assert!(trap.v2_trap_oid().is_err());
    }

    #[test]
    fn v2_trap_oid_generic_trap_min() {
        let trap = make_trap(GenericTrap::Unknown(i32::MIN), 0);
        assert!(trap.v2_trap_oid().is_err());
    }

    #[test]
    fn v2_trap_oid_generic_trap_negative() {
        let trap = make_trap(GenericTrap::Unknown(-1), 0);
        assert!(trap.v2_trap_oid().is_err());
    }

    #[test]
    fn v2_trap_oid_specific_trap_negative() {
        let trap = make_trap(GenericTrap::EnterpriseSpecific, -1);
        assert!(trap.v2_trap_oid().is_err());
    }

    #[test]
    fn v2_trap_oid_specific_trap_min() {
        let trap = make_trap(GenericTrap::EnterpriseSpecific, i32::MIN);
        assert!(trap.v2_trap_oid().is_err());
    }

    #[test]
    fn v2_trap_oid_both_max() {
        let trap = make_trap(GenericTrap::Unknown(i32::MAX), i32::MAX);
        assert!(trap.v2_trap_oid().is_err());
    }
}

// =============================================================================
// USM Security Parameters Validation Tests
// =============================================================================

mod usm_params_boundary {
    use super::*;
    use async_snmp::v3::UsmSecurityParams;

    fn encode_usm_with_boots_time(boots: i32, time: i32) -> Bytes {
        let mut buf = EncodeBuf::new();
        buf.push_sequence(|buf| {
            buf.push_octet_string(&[])?;
            buf.push_octet_string(&[])?;
            buf.push_octet_string(&[])?;
            buf.push_integer(time);
            buf.push_integer(boots);
            buf.push_octet_string(b"engine")
        })
        .unwrap();
        buf.finish()
    }

    #[test]
    fn usm_engine_boots_min_rejected() {
        let encoded = encode_usm_with_boots_time(i32::MIN, 0);
        assert!(UsmSecurityParams::decode(encoded, async_snmp::DecodeConfig::default()).is_err());
    }

    #[test]
    fn usm_engine_time_min_rejected() {
        let encoded = encode_usm_with_boots_time(0, i32::MIN);
        assert!(UsmSecurityParams::decode(encoded, async_snmp::DecodeConfig::default()).is_err());
    }

    #[test]
    fn usm_both_negative_rejected() {
        let encoded = encode_usm_with_boots_time(-1, -1);
        assert!(UsmSecurityParams::decode(encoded, async_snmp::DecodeConfig::default()).is_err());
    }

    #[test]
    fn usm_max_values_accepted() {
        let encoded = encode_usm_with_boots_time(i32::MAX, i32::MAX);
        let decoded = UsmSecurityParams::decode(encoded, async_snmp::DecodeConfig::default())
            .unwrap()
            .value;
        assert_eq!(decoded.engine_boots(), i32::MAX as u32);
        assert_eq!(decoded.engine_time(), i32::MAX as u32);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn usm_params_decode_no_panic(boots in any::<i32>(), time in any::<i32>()) {
        let mut buf = EncodeBuf::new();
        buf.push_sequence(|buf| {
            buf.push_octet_string(&[])?;
            buf.push_octet_string(&[])?;
            buf.push_octet_string(&[])?;
            buf.push_integer(time);
            buf.push_integer(boots);
            buf.push_octet_string(b"engine")
        }).unwrap();
        let encoded = buf.finish();

        let result = async_snmp::v3::UsmSecurityParams::decode(
            encoded,
            async_snmp::DecodeConfig::default(),
        );

        if boots < 0 || time < 0 {
            prop_assert!(result.is_err());
        } else {
            let decoded = result.unwrap();
            prop_assert_eq!(decoded.value.engine_boots(), boots as u32);
            prop_assert_eq!(decoded.value.engine_time(), time as u32);
        }
    }
}
