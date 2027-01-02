//! Exact outbound response-size finalization shared by responders.

#[cfg(any(test, feature = "agent"))]
use std::sync::atomic::{AtomicU32, Ordering};

use bytes::Bytes;

#[cfg(any(test, feature = "agent"))]
use crate::{
    Version,
    error::{ErrorStatus, Result},
    pdu::{Pdu, PduType, ResponsePdu},
};

/// The result of exact response finalization.
#[cfg(any(test, feature = "agent"))]
#[derive(Debug)]
pub(crate) enum FinalizedResponse {
    /// The requested candidate fit the effective limit.
    Candidate(Bytes),
    /// The candidate did not fit, but the protocol's alternate did.
    Alternate(Bytes),
    /// Neither the candidate nor its alternate fit.
    Dropped,
}

#[cfg(any(test, feature = "agent"))]
impl FinalizedResponse {
    pub(crate) fn into_bytes(self) -> Option<Bytes> {
        match self {
            Self::Candidate(bytes) | Self::Alternate(bytes) => Some(bytes),
            Self::Dropped => None,
        }
    }

    #[cfg(all(test, feature = "agent"))]
    pub(crate) fn is_none(&self) -> bool {
        matches!(self, Self::Dropped)
    }

    #[cfg(all(test, feature = "agent"))]
    pub(crate) fn is_some(&self) -> bool {
        !self.is_none()
    }

    #[cfg(all(test, feature = "agent"))]
    pub(crate) fn expect(self, message: &str) -> Bytes {
        self.into_bytes().expect(message)
    }
}

/// Return the smaller local/originator response limit.
pub(crate) fn effective_limit(local_limit: usize, originator_limit: Option<usize>) -> usize {
    originator_limit.map_or(local_limit, |limit| local_limit.min(limit))
}

/// Apply the request-specific fallback when a response exceeds the effective
/// limit. The encoder returns `None` for oversized messages so it can check
/// the envelope before consuming a privacy salt.
#[cfg(any(test, feature = "agent"))]
pub(crate) fn finalize_response(
    version: Version,
    request: &Pdu,
    candidate: Pdu,
    silent_drops: &AtomicU32,
    mut encode_if_fits: impl FnMut(Pdu) -> Result<Option<Bytes>>,
) -> Result<FinalizedResponse> {
    if version != Version::V1
        && request.pdu_type() == PduType::GetBulkRequest
        && candidate.pdu_type() == PduType::Response
    {
        return finalize_get_bulk(version, candidate, silent_drops, encode_if_fits);
    }
    if let Some(bytes) = encode_if_fits(candidate)? {
        return Ok(FinalizedResponse::Candidate(bytes));
    }

    finalize_too_big(version, request, silent_drops, encode_if_fits)
}

/// The conservative prefix budget admits the first binding for exact sizing.
/// RFC 3416 §4.2.3 allows an empty success if that binding does not fit.
/// Oversized error responses retain the original bindings and are dropped.
#[cfg(any(test, feature = "agent"))]
fn finalize_get_bulk(
    version: Version,
    candidate: Pdu,
    silent_drops: &AtomicU32,
    mut encode_if_fits: impl FnMut(Pdu) -> Result<Option<Bytes>>,
) -> Result<FinalizedResponse> {
    let request_id = candidate.request_id();
    let nonempty_success = !candidate.varbinds.is_empty()
        && candidate.error_fields() == Some((ErrorStatus::NoError.as_i32(), 0));
    if let Some(bytes) = encode_if_fits(candidate)? {
        return Ok(FinalizedResponse::Candidate(bytes));
    }
    if nonempty_success {
        let empty = ResponsePdu::success(version, request_id, Vec::new())?;
        if let Some(bytes) = encode_if_fits(empty.into_raw())? {
            return Ok(FinalizedResponse::Alternate(bytes));
        }
    }
    silent_drops.fetch_add(1, Ordering::Relaxed);
    Ok(FinalizedResponse::Dropped)
}

/// Encode the version-specific alternate for a response already known to be too large.
#[cfg(any(test, feature = "agent"))]
pub(crate) fn finalize_too_big(
    version: Version,
    request: &Pdu,
    silent_drops: &AtomicU32,
    encode_if_fits: impl FnOnce(Pdu) -> Result<Option<Bytes>>,
) -> Result<FinalizedResponse> {
    let varbinds = if version == Version::V1 {
        request.varbinds.clone()
    } else {
        Vec::new()
    };
    let alternate = ResponsePdu::too_big(version, request.request_id(), varbinds)?.into_raw();
    if let Some(bytes) = encode_if_fits(alternate)? {
        Ok(FinalizedResponse::Alternate(bytes))
    } else {
        silent_drops.fetch_add(1, Ordering::Relaxed);
        Ok(FinalizedResponse::Dropped)
    }
}

/// Apply the exact local/originator limit to a Report. Oversized Reports
/// have no alternate Response and do not affect `snmpSilentDrops`.
pub(crate) fn finalize_report(
    report: Bytes,
    local_limit: usize,
    originator_limit: Option<usize>,
) -> Option<Bytes> {
    (report.len() <= effective_limit(local_limit, originator_limit)).then_some(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oid;
    use crate::{ErrorStatus, Value, VarBind};

    fn request() -> Pdu {
        Pdu::standard(
            crate::pdu::StandardPduType::GetRequest,
            7,
            0,
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1),
                Value::OctetString(Bytes::from_static(b"request-value")),
            )],
        )
    }

    fn encode_structured_response(version: Version, pdu: Pdu) -> Result<Bytes> {
        match version {
            Version::V1 | Version::V2c => {
                let version = match version {
                    Version::V1 => crate::CommunityVersion::V1,
                    Version::V2c => crate::CommunityVersion::V2c,
                    Version::V3 => unreachable!("V3 handled separately"),
                };
                crate::message::CommunityMessage::new(version, "public", pdu)?.encode()
            }
            Version::V3 => {
                crate::message::ScopedPdu::new(Bytes::from_static(b"engine"), Bytes::new(), pdu)
                    .encode_to_bytes()
            }
        }
    }

    fn finalize_at_limit(
        version: Version,
        request: &Pdu,
        candidate: Pdu,
        local_limit: usize,
        originator_limit: Option<usize>,
        silent_drops: &AtomicU32,
        mut encode: impl FnMut(Pdu) -> Result<Bytes>,
    ) -> Result<FinalizedResponse> {
        let limit = effective_limit(local_limit, originator_limit);
        finalize_response(version, request, candidate, silent_drops, |pdu| {
            let bytes = encode(pdu)?;
            Ok((bytes.len() <= limit).then_some(bytes))
        })
    }

    #[test]
    fn exact_candidate_boundaries_and_local_originator_minimum() {
        let request = request();
        for (local, originator, expected) in [
            (99, Some(100), FinalizedResponseKind::Alternate),
            (100, Some(101), FinalizedResponseKind::Candidate),
            (101, Some(100), FinalizedResponseKind::Candidate),
        ] {
            let counter = AtomicU32::new(0);
            let result = finalize_at_limit(
                Version::V2c,
                &request,
                Pdu::response(7, 0, 0, vec![]),
                local,
                originator,
                &counter,
                |pdu| {
                    let (status, _) = pdu.error_fields().unwrap();
                    let len = if status == ErrorStatus::TooBig.as_i32() {
                        40
                    } else {
                        100
                    };
                    Ok(Bytes::from(vec![0; len]))
                },
            )
            .unwrap();
            assert_eq!(FinalizedResponseKind::from(&result), expected);
            assert_eq!(counter.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn counter_changes_only_when_alternate_cannot_fit() {
        let request = request();
        let counter = AtomicU32::new(0);
        let result = finalize_at_limit(
            Version::V2c,
            &request,
            Pdu::response(7, 0, 0, request.varbinds.clone()),
            39,
            None,
            &counter,
            |pdu| {
                let (status, _) = pdu.error_fields().unwrap();
                let len = if status == ErrorStatus::TooBig.as_i32() {
                    40
                } else {
                    100
                };
                Ok(Bytes::from(vec![0; len]))
            },
        )
        .unwrap();
        assert!(matches!(result, FinalizedResponse::Dropped));
        assert_eq!(counter.load(Ordering::Relaxed), 1);

        assert!(finalize_report(Bytes::from(vec![0; 100]), 99, None).is_none());
        assert_eq!(counter.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn v1_alternate_keeps_identical_varbinds() {
        let request = request();
        let counter = AtomicU32::new(0);
        let result = finalize_at_limit(
            Version::V1,
            &request,
            Pdu::response(7, 0, 0, vec![]),
            50,
            None,
            &counter,
            |pdu| {
                let (status, _) = pdu.error_fields().unwrap();
                if status == ErrorStatus::TooBig.as_i32() {
                    assert_eq!(pdu.varbinds, request.varbinds);
                    Ok(Bytes::from(vec![0; 50]))
                } else {
                    Ok(Bytes::from(vec![0; 51]))
                }
            },
        )
        .unwrap();
        assert!(matches!(result, FinalizedResponse::Alternate(_)));
        assert_eq!(result.into_bytes().unwrap().len(), 50);
    }

    #[test]
    fn generated_alternates_pass_version_specific_structured_validation() {
        for version in [Version::V1, Version::V2c, Version::V3] {
            let request = request();
            let candidate = Pdu::response(
                request.request_id,
                0,
                0,
                vec![VarBind::new(
                    oid!(1, 3, 6, 1, 4, 1),
                    Value::OctetString(Bytes::from(vec![0x55; 300])),
                )],
            );
            let candidate_size = encode_structured_response(version, candidate.clone())
                .unwrap()
                .len();
            let counter = AtomicU32::new(0);
            let mut saw_alternate = false;
            let result = finalize_at_limit(
                version,
                &request,
                candidate,
                candidate_size - 1,
                None,
                &counter,
                |pdu| {
                    let (status, index) = pdu.error_fields().unwrap();
                    if status == ErrorStatus::TooBig.as_i32() {
                        saw_alternate = true;
                        assert_eq!(index, 0);
                        if version == Version::V1 {
                            assert_eq!(pdu.varbinds, request.varbinds);
                        } else {
                            assert!(pdu.varbinds.is_empty());
                        }
                    }
                    encode_structured_response(version, pdu)
                },
            )
            .unwrap();

            assert!(saw_alternate, "{version:?}");
            assert!(matches!(result, FinalizedResponse::Alternate(_)));
            assert_eq!(counter.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn community_exact_limit_minus_one_limit_and_plus_one() {
        let community = Bytes::from(vec![b'c'; 220]);
        for version in [Version::V1, Version::V2c] {
            let request = request();
            let candidate = Pdu::response(
                request.request_id,
                0,
                0,
                vec![VarBind::new(
                    oid!(1, 3, 6, 1, 4, 1),
                    Value::OctetString(Bytes::from(vec![0x55; 300])),
                )],
            );
            let encode = |pdu| {
                let version = match version {
                    Version::V1 => crate::CommunityVersion::V1,
                    Version::V2c => crate::CommunityVersion::V2c,
                    Version::V3 => unreachable!("V3 handled separately"),
                };
                crate::message::CommunityMessage::new(version, community.clone(), pdu)?.encode()
            };
            let exact = encode(candidate.clone()).unwrap().len();

            for (limit, candidate_fits) in [(exact - 1, false), (exact, true), (exact + 1, true)] {
                let counter = AtomicU32::new(0);
                let result = finalize_at_limit(
                    version,
                    &request,
                    candidate.clone(),
                    limit,
                    None,
                    &counter,
                    encode,
                )
                .unwrap();
                if candidate_fits {
                    assert!(matches!(result, FinalizedResponse::Candidate(_)));
                } else {
                    assert!(matches!(result, FinalizedResponse::Alternate(_)));
                }
            }
        }
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn v3_all_security_levels_use_exact_boundaries_with_long_envelope_fields() {
        use crate::message::{MsgFlags, MsgGlobalData};
        use crate::v3::encode::{DesResponseSalt, encode_v3_response, v3_response_encoded_size};
        use crate::v3::{
            AuthProtocol, DesSaltState, PrivProtocol, SaltCounter, UsmConfig, UsmSecurityParams,
        };
        use FinalizedResponseKind::{Alternate, Candidate, Dropped};

        let engine_id = Bytes::from(vec![0x81; 32]);
        let username = Bytes::from(vec![b'u'; 32]);
        let context_name = Bytes::from(vec![b'x'; 240]);
        let request = request();
        let candidate = Pdu::response(
            request.request_id,
            0,
            0,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1),
                Value::OctetString(Bytes::from(vec![0x77; 300])),
            )],
        );
        let alternate = ResponsePdu::too_big(Version::V3, request.request_id(), vec![])
            .unwrap()
            .into_raw();
        let usm = UsmSecurityParams::new(engine_id.clone(), 127, 128, username.clone()).unwrap();
        let capacity = crate::UDP_RECEIVE_LIMITS.advertised();
        let target = "127.0.0.1:161".parse().unwrap();
        let private = |protocol| {
            UsmConfig::new(username.clone())
                .auth_priv(
                    AuthProtocol::Sha256,
                    b"long-auth-password",
                    protocol,
                    b"long-privacy-password",
                )
                .unwrap()
        };
        for config in [
            UsmConfig::new(username.clone()),
            UsmConfig::new(username.clone())
                .auth(AuthProtocol::Sha256, b"long-auth-password")
                .unwrap(),
            private(PrivProtocol::Aes128),
            #[cfg(feature = "crypto-rustcrypto")]
            private(PrivProtocol::Des),
        ] {
            let level = config.security_level();
            let keys = config.derive_keys(&engine_id).unwrap();
            let salt = SaltCounter::new().unwrap();
            let des = DesSaltState::with_last_salt_for_test(usm.engine_boots(), 0);
            let incoming = MsgGlobalData::new(
                32_768,
                crate::MessageSize::new(crate::MESSAGE_SIZE_MINIMUM).unwrap(),
                MsgFlags::new(level, true),
            )
            .unwrap();
            let size = |pdu: &Pdu| {
                v3_response_encoded_size(
                    pdu.standard_encoded_size(),
                    &incoming,
                    capacity,
                    &usm,
                    (&engine_id, &context_name),
                    Some(&keys),
                    target,
                )
                .unwrap()
            };
            let encode = |pdu| {
                encode_v3_response(
                    ResponsePdu::try_from_raw(Version::V3, pdu).unwrap(),
                    incoming.msg_id(),
                    capacity,
                    level,
                    usm.clone(),
                    &engine_id,
                    &context_name,
                    Some(&keys),
                    Some(&salt),
                    Some(DesResponseSalt::State(&des)),
                    target,
                )
            };
            let exact = encode(candidate.clone()).unwrap().len();
            let minimum = encode(alternate.clone()).unwrap().len();
            assert_eq!(size(&candidate), exact);
            assert_eq!(size(&alternate), minimum);
            for (local_limit, originator_limit, expected) in [
                (exact - 1, exact + 10, Alternate),
                (exact, exact + 10, Candidate),
                (exact + 1, exact + 10, Candidate),
                (exact + 10, exact - 1, Alternate),
                (exact + 10, exact, Candidate),
                (exact + 10, exact + 1, Candidate),
                (minimum, exact, Alternate),
                (minimum - 1, exact, Dropped),
            ] {
                let counter = AtomicU32::new(0);
                let limit = effective_limit(local_limit, Some(originator_limit));
                let result =
                    finalize_response(Version::V3, &request, candidate.clone(), &counter, |pdu| {
                        if size(&pdu) <= limit {
                            encode(pdu).map(Some)
                        } else {
                            Ok(None)
                        }
                    })
                    .unwrap();
                assert_eq!(FinalizedResponseKind::from(&result), expected);
                assert_eq!(
                    counter.load(Ordering::Relaxed),
                    u32::from(expected == Dropped)
                );
            }
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum FinalizedResponseKind {
        Candidate,
        Alternate,
        Dropped,
    }

    impl From<&FinalizedResponse> for FinalizedResponseKind {
        fn from(value: &FinalizedResponse) -> Self {
            match value {
                FinalizedResponse::Candidate(_) => Self::Candidate,
                FinalizedResponse::Alternate(_) => Self::Alternate,
                FinalizedResponse::Dropped => Self::Dropped,
            }
        }
    }
}
