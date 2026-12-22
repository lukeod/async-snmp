//! Fixed-cardinality response-shape validation.

use crate::{ErrorStatus, Oid, Pdu, PduBody, StandardPduType, Value, VarBind, Version};
use std::ops::Range;

/// Receive-side handling for malformed fixed-cardinality responses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ResponseShapePolicy {
    /// Preserve all decoded bindings and describe any shape anomalies.
    #[default]
    Compatible,
    /// Reject a response containing any shape anomaly.
    Strict,
}

/// The request operation associated with a fixed-cardinality response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FixedCardinalityOperation {
    Get,
    GetNext,
    Set,
}

/// Accepted received messages contributing to a logical operation, in exchange order.
///
/// Records include discovery and correction Reports, successful and SNMP-error
/// Responses, and Inform acknowledgements. Rejected candidates and local failures
/// do not create records. Batched operations concatenate their exchange histories.
/// Shared discovery can contribute the same reception to several operations;
/// these histories describe provenance, not unique endpoint traffic. Compare
/// [`ReceivedMessageInfo::reception_id`](crate::ReceivedMessageInfo::reception_id)
/// when identifying that reuse.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseMetadata {
    /// Individual messages accepted while carrying out this operation.
    pub received_messages: Vec<ReceivedResponse>,
}

/// One accepted message in a client operation's response history.
///
/// A Report is recorded with its actual PDU kind. No raw packet is retained.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceivedResponse {
    /// Original complete-input metadata, before SNMP decoding or USM decryption.
    pub info: crate::ReceivedMessageInfo,
    /// Actual received PDU kind, including Reports and error Responses.
    pub pdu_type: crate::PduType,
    /// The Response PDU's error-status, including [`ErrorStatus::NoError`] on
    /// success and [`ErrorStatus::TooBig`] even when a smaller request succeeds.
    /// Reports carry their reason in a variable binding and have `None` here.
    pub error_status: Option<ErrorStatus>,
    /// Raw signed Response error-index, including zero, invalid indexes and
    /// values accompanying noError. Reports have `None` here.
    pub error_index: Option<i32>,
    /// Accepted BER/value deviations for this message, in decode order.
    pub decode_anomalies: Vec<crate::DecodeAnomaly>,
}

impl ResponseMetadata {
    /// Iterate over accepted deviations in message order, then decode order.
    ///
    /// This borrows each record's anomalies without retaining a second copy.
    /// V3 decode order is outer header/security fields, scoped-PDU fields, then
    /// any accepted top-level UDP suffix.
    pub fn decode_anomalies(&self) -> impl Iterator<Item = &crate::DecodeAnomaly> {
        self.received_messages
            .iter()
            .flat_map(|message| &message.decode_anomalies)
    }

    pub(crate) fn from_received(
        info: crate::ReceivedMessageInfo,
        pdu: &Pdu,
        decode_anomalies: Vec<crate::DecodeAnomaly>,
    ) -> Self {
        let (error_status, error_index) = match pdu.raw_body() {
            PduBody::Standard {
                pdu_type: StandardPduType::Response,
                error_status,
                error_index,
            } => (
                Some(ErrorStatus::from_i32(*error_status)),
                Some(*error_index),
            ),
            _ => (None, None),
        };
        Self {
            received_messages: vec![ReceivedResponse {
                info,
                pdu_type: pdu.pdu_type(),
                error_status,
                error_index,
                decode_anomalies,
            }],
        }
    }

    pub(crate) fn append(&mut self, mut other: Self) {
        if self.received_messages.capacity() == 0 {
            self.received_messages = other.received_messages;
        } else {
            self.received_messages.append(&mut other.received_messages);
        }
    }
}

/// A GETBULK response and its wire-decode metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkResponse {
    /// Every decoded binding in received order.
    pub varbinds: Vec<VarBind>,
    /// Wire-decode metadata.
    pub metadata: ResponseMetadata,
}

/// A decoded fixed-cardinality response and its shape diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct FixedCardinalityResponse {
    pub operation: FixedCardinalityOperation,
    /// Every decoded response binding, in received order.
    pub varbinds: Vec<VarBind>,
    /// Shape anomalies. Empty means the response exactly satisfied the request shape.
    pub anomalies: Vec<ResponseShapeAnomaly>,
    /// Accepted BER/value deviations from the wire response, in decode order.
    pub metadata: ResponseMetadata,
}

impl std::fmt::Debug for FixedCardinalityResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FixedCardinalityResponse")
            .field("operation", &self.operation)
            .field("binding_count", &self.varbinds.len())
            .field("anomalies", &format_args!("{}", self.shape_summary()))
            .finish()
    }
}

impl FixedCardinalityResponse {
    pub(crate) fn shape_summary(&self) -> ShapeSummary<'_> {
        ShapeSummary(self)
    }

    pub(crate) fn empty(operation: FixedCardinalityOperation) -> Self {
        Self {
            operation,
            varbinds: Vec::new(),
            anomalies: Vec::new(),
            metadata: ResponseMetadata::default(),
        }
    }

    /// Returns the sole response binding when the response has exactly one
    /// binding and no shape anomalies.
    ///
    /// Compatible response-shape handling can preserve empty, excess, renamed,
    /// or otherwise anomalous responses. Callers that require a valid singleton
    /// can use this method without discarding those diagnostics.
    #[must_use]
    pub fn single(&self) -> Option<&VarBind> {
        if self.anomalies.is_empty() {
            let [varbind] = self.varbinds.as_slice() else {
                return None;
            };
            Some(varbind)
        } else {
            None
        }
    }

    /// Consumes this response and returns its sole binding when it has exactly
    /// one binding and no shape anomalies.
    ///
    /// On failure, the original response is returned so that every received
    /// binding and shape diagnostic remains available to the caller.
    pub fn into_single(mut self) -> Result<VarBind, Self> {
        if self.anomalies.is_empty() && self.varbinds.len() == 1 {
            Ok(self.varbinds.remove(0))
        } else {
            Err(self)
        }
    }
}

/// A bounded, structured diagnostic for a fixed-cardinality response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResponseShapeAnomaly {
    /// A response batch contained fewer bindings than requested.
    Truncated {
        request_range: Range<usize>,
        response_range: Range<usize>,
        expected: usize,
        actual: usize,
    },
    /// A response batch contained more bindings than requested.
    Excess {
        request_range: Range<usize>,
        response_range: Range<usize>,
        expected: usize,
        actual: usize,
    },
    /// An exact-count response is a uniquely provable non-identity permutation.
    Reordered {
        request_range: Range<usize>,
        response_range: Range<usize>,
    },
    /// An exact-count GET or SET response changed a positional OID.
    OidMismatch {
        request_index: usize,
        response_index: usize,
        expected: Oid,
        actual: Oid,
    },
    /// An ordinary GETNEXT result did not advance lexicographically.
    GetNextNotSuccessor {
        request_index: usize,
        response_index: usize,
        cursor: Oid,
        actual: Oid,
    },
    /// EndOfMibView was returned under a name other than the request cursor.
    GetNextEndOfMibNameMismatch {
        request_index: usize,
        response_index: usize,
        cursor: Oid,
        actual: Oid,
    },
    /// A single-cursor SNMPv1 walk received noSuchName without index 1
    /// and an exact echo of the cursor's NULL binding.
    InvalidNoSuchName { cursor: Oid, error_index: i32 },
    /// The exception is invalid for this operation or SNMP version.
    UnexpectedException {
        request_index: usize,
        response_index: usize,
        value: Value,
    },
    /// A successful GET or GETNEXT used Counter64 in SNMPv1 or NULL in SNMPv2c/v3.
    InvalidInstanceValue {
        request_index: usize,
        response_index: usize,
        kind: crate::ValueKind,
    },
    /// An exact-count, positionally named SET echo changed a value.
    SetValueMismatch {
        request_index: usize,
        response_index: usize,
        expected: Value,
        actual: Value,
    },
}

pub(crate) struct ShapeSummary<'a>(&'a FixedCardinalityResponse);

impl std::fmt::Display for ShapeSummary<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} response", self.0.operation)?;
        let Some((first, rest)) = self.0.anomalies.split_first() else {
            return Ok(());
        };
        match first {
            ResponseShapeAnomaly::Truncated {
                expected, actual, ..
            }
            | ResponseShapeAnomaly::Excess {
                expected, actual, ..
            } => {
                write!(
                    f,
                    " expected {expected} bindings in a batch and received {actual}"
                )?;
            }
            ResponseShapeAnomaly::Reordered { .. } => f.write_str(" reordered bindings")?,
            ResponseShapeAnomaly::OidMismatch { response_index, .. } => {
                write!(
                    f,
                    " changed the OID of binding {}",
                    response_index.saturating_add(1)
                )?;
            }
            ResponseShapeAnomaly::GetNextNotSuccessor { response_index, .. } => {
                write!(
                    f,
                    " did not advance at binding {}",
                    response_index.saturating_add(1)
                )?;
            }
            ResponseShapeAnomaly::GetNextEndOfMibNameMismatch { response_index, .. } => {
                write!(
                    f,
                    " changed the endOfMibView OID of binding {}",
                    response_index.saturating_add(1)
                )?;
            }
            ResponseShapeAnomaly::InvalidNoSuchName { error_index, .. } => {
                if *error_index == 1 {
                    f.write_str(" did not echo the cursor and NULL binding for noSuchName")?;
                } else {
                    write!(
                        f,
                        " used noSuchName with error-index {error_index} instead of 1"
                    )?;
                }
            }
            ResponseShapeAnomaly::UnexpectedException { response_index, .. } => {
                write!(
                    f,
                    " used an unexpected exception at binding {}",
                    response_index.saturating_add(1)
                )?;
            }
            ResponseShapeAnomaly::InvalidInstanceValue {
                response_index,
                kind,
                ..
            } => {
                write!(
                    f,
                    " used {kind} as an instance value at binding {}",
                    response_index.saturating_add(1)
                )?;
            }
            ResponseShapeAnomaly::SetValueMismatch { response_index, .. } => {
                write!(
                    f,
                    " changed the value of binding {}",
                    response_index.saturating_add(1)
                )?;
            }
        }
        if !rest.is_empty() {
            write!(f, " ({} more anomalies)", rest.len())?;
        }
        Ok(())
    }
}

pub(crate) enum RequestShape<'a> {
    Get(&'a [Oid]),
    GetNext(&'a [Oid]),
    Set(&'a [(Oid, Value)]),
}

impl RequestShape<'_> {
    fn operation(&self) -> FixedCardinalityOperation {
        match self {
            Self::Get(_) => FixedCardinalityOperation::Get,
            Self::GetNext(_) => FixedCardinalityOperation::GetNext,
            Self::Set(_) => FixedCardinalityOperation::Set,
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Get(oids) | Self::GetNext(oids) => oids.len(),
            Self::Set(varbinds) => varbinds.len(),
        }
    }

    fn oid(&self, index: usize) -> &Oid {
        match self {
            Self::Get(oids) | Self::GetNext(oids) => &oids[index],
            Self::Set(varbinds) => &varbinds[index].0,
        }
    }
}

// RFC 3584 §4.2.2.1 excludes Counter64 from SNMPv1. NULL is part of
// SNMPv1 SimpleSyntax (RFC 1155 §6) but only a retrieval placeholder in
// SNMPv2 (RFC 3416 §§3, 4.2.1–3). Exception rules depend on the operation.
pub(super) fn invalid_instance_value(version: Version, value: &Value) -> bool {
    matches!(
        (version, value),
        (Version::V1, Value::Counter64(_)) | (Version::V2c | Version::V3, Value::Null)
    )
}

/// Classify one successful response batch. Count mismatches deliberately skip
/// semantic checks because positional correspondence is then ambiguous.
pub(crate) fn classify(
    version: Version,
    request: RequestShape<'_>,
    varbinds: Vec<VarBind>,
    request_offset: usize,
    response_offset: usize,
) -> FixedCardinalityResponse {
    let operation = request.operation();
    let expected = request.len();
    let actual = varbinds.len();
    let request_range = request_offset..request_offset + expected;
    let response_range = response_offset..response_offset + actual;
    let mut anomalies = Vec::new();

    if actual != expected {
        anomalies.push(if actual < expected {
            ResponseShapeAnomaly::Truncated {
                request_range,
                response_range,
                expected,
                actual,
            }
        } else {
            ResponseShapeAnomaly::Excess {
                request_range,
                response_range,
                expected,
                actual,
            }
        });
        return FixedCardinalityResponse {
            operation,
            varbinds,
            anomalies,
            metadata: ResponseMetadata::default(),
        };
    }

    match &request {
        RequestShape::Get(_) | RequestShape::Set(_) => {
            let positionally_ordered = varbinds
                .iter()
                .enumerate()
                .all(|(index, varbind)| varbind.oid == *request.oid(index));
            if !positionally_ordered && unique_permutation(&request, &varbinds) {
                anomalies.push(ResponseShapeAnomaly::Reordered {
                    request_range,
                    response_range,
                });
            } else {
                for (index, vb) in varbinds.iter().enumerate() {
                    let expected_oid = request.oid(index);
                    if vb.oid != *expected_oid {
                        anomalies.push(ResponseShapeAnomaly::OidMismatch {
                            request_index: request_offset + index,
                            response_index: response_offset + index,
                            expected: expected_oid.clone(),
                            actual: vb.oid.clone(),
                        });
                    } else if matches!(request, RequestShape::Get(_))
                        && (vb.value == Value::EndOfMibView
                            || (version == Version::V1 && vb.value.is_exception()))
                    {
                        anomalies.push(ResponseShapeAnomaly::UnexpectedException {
                            request_index: request_offset + index,
                            response_index: response_offset + index,
                            value: vb.value.clone(),
                        });
                    } else if matches!(request, RequestShape::Get(_))
                        && invalid_instance_value(version, &vb.value)
                    {
                        anomalies.push(ResponseShapeAnomaly::InvalidInstanceValue {
                            request_index: request_offset + index,
                            response_index: response_offset + index,
                            kind: vb.value.kind(),
                        });
                    } else if let RequestShape::Set(values) = &request
                        && vb.value != values[index].1
                    {
                        anomalies.push(ResponseShapeAnomaly::SetValueMismatch {
                            request_index: request_offset + index,
                            response_index: response_offset + index,
                            expected: values[index].1.clone(),
                            actual: vb.value.clone(),
                        });
                    }
                }
            }
        }
        RequestShape::GetNext(cursors) => {
            for (index, (cursor, vb)) in cursors.iter().zip(&varbinds).enumerate() {
                let request_index = request_offset + index;
                let response_index = response_offset + index;
                match vb.value {
                    Value::EndOfMibView if version != Version::V1 && vb.oid != *cursor => {
                        anomalies.push(ResponseShapeAnomaly::GetNextEndOfMibNameMismatch {
                            request_index,
                            response_index,
                            cursor: cursor.clone(),
                            actual: vb.oid.clone(),
                        });
                    }
                    Value::EndOfMibView if version != Version::V1 => {}
                    Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView => {
                        anomalies.push(ResponseShapeAnomaly::UnexpectedException {
                            request_index,
                            response_index,
                            value: vb.value.clone(),
                        });
                    }
                    _ if invalid_instance_value(version, &vb.value) => {
                        anomalies.push(ResponseShapeAnomaly::InvalidInstanceValue {
                            request_index,
                            response_index,
                            kind: vb.value.kind(),
                        });
                    }
                    _ if vb.oid <= *cursor => {
                        anomalies.push(ResponseShapeAnomaly::GetNextNotSuccessor {
                            request_index,
                            response_index,
                            cursor: cursor.clone(),
                            actual: vb.oid.clone(),
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    FixedCardinalityResponse {
        operation,
        varbinds,
        anomalies,
        metadata: ResponseMetadata::default(),
    }
}

fn unique_permutation(request: &RequestShape<'_>, varbinds: &[VarBind]) -> bool {
    if (0..request.len()).any(|i| (i + 1..request.len()).any(|j| request.oid(i) == request.oid(j)))
        || (0..varbinds.len())
            .any(|i| (i + 1..varbinds.len()).any(|j| varbinds[i].oid == varbinds[j].oid))
    {
        return false;
    }

    varbinds
        .iter()
        .all(|varbind| (0..request.len()).any(|index| request.oid(index) == &varbind.oid))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(last: u32) -> Oid {
        Oid::from_slice(&[1, 3, 6, 1, last])
    }

    fn fixed_response(
        varbinds: Vec<VarBind>,
        anomalies: Vec<ResponseShapeAnomaly>,
    ) -> FixedCardinalityResponse {
        FixedCardinalityResponse {
            operation: FixedCardinalityOperation::Get,
            varbinds,
            anomalies,
            metadata: ResponseMetadata::default(),
        }
    }

    #[test]
    fn response_shape_error_formats_the_violation_without_values() {
        let expected = Value::OctetString(bytes::Bytes::from_static(b"shape-request-secret"));
        let actual = Value::OctetString(bytes::Bytes::from_static(b"shape-response-secret"));
        let error = crate::Error::ResponseShape {
            target: "127.0.0.1:161".parse().unwrap(),
            response: Box::new(FixedCardinalityResponse {
                operation: FixedCardinalityOperation::Set,
                varbinds: vec![VarBind::new(oid(1), actual.clone())],
                anomalies: vec![ResponseShapeAnomaly::SetValueMismatch {
                    request_index: 0,
                    response_index: 0,
                    expected: expected.clone(),
                    actual: actual.clone(),
                }],
                metadata: ResponseMetadata::default(),
            }),
        };
        for rendered in [error.to_string(), format!("{error:?}")] {
            assert!(rendered.contains("Set"));
            assert!(rendered.contains("changed the value of binding 1"));
            assert!(!rendered.contains("shape-request-secret"));
            assert!(!rendered.contains("shape-response-secret"));
        }
        let crate::Error::ResponseShape { response, .. } = error else {
            unreachable!()
        };
        assert!(
            matches!(response.anomalies.as_slice(), [ResponseShapeAnomaly::SetValueMismatch { expected: requested, actual: received, .. }] if *requested == expected && *received == actual)
        );
    }

    #[test]
    fn singleton_extractors_return_clean_single_binding() {
        let varbind = VarBind::new(oid(1), Value::Integer(42));
        let response = fixed_response(vec![varbind.clone()], Vec::new());

        assert_eq!(response.single(), Some(&varbind));
        assert_eq!(response.into_single(), Ok(varbind));
    }

    #[test]
    fn singleton_extractors_reject_other_cardinalities_and_preserve_response() {
        let responses = [
            fixed_response(Vec::new(), Vec::new()),
            fixed_response(
                vec![
                    VarBind::new(oid(1), Value::Integer(1)),
                    VarBind::new(oid(2), Value::Integer(2)),
                ],
                Vec::new(),
            ),
        ];

        for response in responses {
            assert_eq!(response.single(), None);
            assert_eq!(response.clone().into_single(), Err(response));
        }
    }

    #[test]
    fn singleton_extractors_reject_every_anomaly_and_preserve_response() {
        let anomalies = [
            ResponseShapeAnomaly::Truncated {
                request_range: 0..2,
                response_range: 0..1,
                expected: 2,
                actual: 1,
            },
            ResponseShapeAnomaly::Excess {
                request_range: 0..0,
                response_range: 0..1,
                expected: 0,
                actual: 1,
            },
            ResponseShapeAnomaly::Reordered {
                request_range: 0..1,
                response_range: 0..1,
            },
            ResponseShapeAnomaly::OidMismatch {
                request_index: 0,
                response_index: 0,
                expected: oid(1),
                actual: oid(2),
            },
            ResponseShapeAnomaly::GetNextNotSuccessor {
                request_index: 0,
                response_index: 0,
                cursor: oid(2),
                actual: oid(1),
            },
            ResponseShapeAnomaly::GetNextEndOfMibNameMismatch {
                request_index: 0,
                response_index: 0,
                cursor: oid(1),
                actual: oid(2),
            },
            ResponseShapeAnomaly::InvalidNoSuchName {
                cursor: oid(1),
                error_index: -1,
            },
            ResponseShapeAnomaly::UnexpectedException {
                request_index: 0,
                response_index: 0,
                value: Value::NoSuchInstance,
            },
            ResponseShapeAnomaly::InvalidInstanceValue {
                request_index: 0,
                response_index: 0,
                kind: crate::ValueKind::Null,
            },
            ResponseShapeAnomaly::SetValueMismatch {
                request_index: 0,
                response_index: 0,
                expected: Value::Integer(1),
                actual: Value::Integer(2),
            },
        ];

        for anomaly in anomalies {
            let response = fixed_response(
                vec![VarBind::new(oid(1), Value::Integer(42))],
                vec![anomaly],
            );
            assert_eq!(response.single(), None);
            assert_eq!(response.clone().into_single(), Err(response));
        }
    }

    #[test]
    fn count_mismatch_does_not_infer_positional_semantics() {
        let response = classify(
            Version::V2c,
            RequestShape::Get(&[oid(1), oid(2)]),
            vec![VarBind::null(oid(9))],
            4,
            7,
        );
        assert_eq!(response.varbinds, vec![VarBind::null(oid(9))]);
        assert!(matches!(
            response.anomalies.as_slice(),
            [ResponseShapeAnomaly::Truncated {
                request_range,
                response_range,
                expected: 2,
                actual: 1,
            }] if request_range == &(4..6) && response_range == &(7..8)
        ));
    }

    #[test]
    fn unique_reorder_is_distinguished_from_ambiguous_duplicates() {
        let reordered = classify(
            Version::V2c,
            RequestShape::Get(&[oid(1), oid(2)]),
            vec![VarBind::null(oid(2)), VarBind::null(oid(1))],
            0,
            0,
        );
        assert!(matches!(
            reordered.anomalies[0],
            ResponseShapeAnomaly::Reordered { .. }
        ));

        let ambiguous = classify(
            Version::V2c,
            RequestShape::Get(&[oid(1), oid(1)]),
            vec![
                VarBind::new(oid(1), Value::Integer(1)),
                VarBind::new(oid(2), Value::Integer(2)),
            ],
            0,
            0,
        );
        assert!(matches!(
            ambiguous.anomalies[0],
            ResponseShapeAnomaly::OidMismatch { .. }
        ));
    }

    #[test]
    fn retrieval_value_checks_distinguish_v1_and_v2_syntax() {
        for (version, value) in [
            (Version::V1, Value::Null),
            (Version::V2c, Value::Counter64(9)),
            (Version::V3, Value::Counter64(9)),
        ] {
            for request in [
                RequestShape::Get(&[oid(2)]),
                RequestShape::GetNext(&[oid(1)]),
            ] {
                let response = classify(
                    version,
                    request,
                    vec![VarBind::new(oid(2), value.clone())],
                    0,
                    0,
                );
                assert!(response.anomalies.is_empty());
            }
        }
    }

    #[test]
    fn get_missing_object_exceptions_require_v2c_or_v3() {
        for version in [Version::V1, Version::V2c, Version::V3] {
            let response = classify(
                version,
                RequestShape::Get(&[oid(1), oid(2)]),
                vec![
                    VarBind::new(oid(1), Value::NoSuchInstance),
                    VarBind::new(oid(2), Value::NoSuchObject),
                ],
                4,
                7,
            );
            if version == Version::V1 {
                assert!(matches!(
                    response.anomalies.as_slice(),
                    [
                        ResponseShapeAnomaly::UnexpectedException {
                            request_index: 4,
                            response_index: 7,
                            ..
                        },
                        ResponseShapeAnomaly::UnexpectedException {
                            request_index: 5,
                            response_index: 8,
                            ..
                        }
                    ]
                ));
            } else {
                assert!(response.anomalies.is_empty());
            }
        }
    }

    #[test]
    fn getnext_exception_and_successor_rules_are_checked() {
        let cursors = [oid(1), oid(2), oid(3), oid(4), oid(6)];
        let response = classify(
            Version::V2c,
            RequestShape::GetNext(&cursors),
            vec![
                VarBind::new(oid(1), Value::Integer(1)),
                VarBind::new(oid(9), Value::EndOfMibView),
                VarBind::new(oid(3), Value::NoSuchInstance),
                VarBind::new(oid(5), Value::Integer(1)),
                VarBind::new(Oid::empty(), Value::EndOfMibView),
            ],
            0,
            0,
        );
        assert_eq!(response.anomalies.len(), 4);
        assert!(matches!(
            response.anomalies[0],
            ResponseShapeAnomaly::GetNextNotSuccessor { .. }
        ));
        assert!(matches!(
            response.anomalies[1],
            ResponseShapeAnomaly::GetNextEndOfMibNameMismatch { .. }
        ));
        assert!(matches!(
            response.anomalies[2],
            ResponseShapeAnomaly::UnexpectedException { .. }
        ));
        assert!(matches!(
            &response.anomalies[3],
            ResponseShapeAnomaly::GetNextEndOfMibNameMismatch { actual, .. } if actual.is_empty()
        ));
    }

    #[test]
    fn set_changed_value_is_reported() {
        let requested = [(oid(1), Value::Integer(1))];
        let response = classify(
            Version::V2c,
            RequestShape::Set(&requested),
            vec![VarBind::new(oid(1), Value::Integer(2))],
            0,
            0,
        );
        assert!(matches!(
            response.anomalies[0],
            ResponseShapeAnomaly::SetValueMismatch { .. }
        ));

        let requested = [(oid(1), Value::Integer(1)), (oid(2), Value::Integer(2))];
        let reordered = classify(
            Version::V2c,
            RequestShape::Set(&requested),
            vec![
                VarBind::new(oid(2), Value::Integer(9)),
                VarBind::new(oid(1), Value::Integer(1)),
            ],
            0,
            0,
        );
        // Reordering is observable, but the classifier does not infer a
        // request-to-response mapping for value comparison.
        assert!(matches!(
            reordered.anomalies.as_slice(),
            [ResponseShapeAnomaly::Reordered { .. }]
        ));
    }
}
