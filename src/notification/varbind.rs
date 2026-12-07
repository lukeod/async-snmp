//! Varbind extraction and validation for SNMP notifications.
//!
//! Per RFC 3416, notification PDUs have a specific varbind structure:
//! - First varbind: sysUpTime.0 (1.3.6.1.2.1.1.3.0) with `TimeTicks` value
//! - Second varbind: snmpTrapOID.0 (1.3.6.1.6.3.1.1.4.1.0) with OID value
//! - Remaining varbinds: notification-specific data

use crate::oid::Oid;
use crate::pdu::Pdu;
use crate::value::{Value, ValueKind};
use crate::varbind::VarBind;

use super::oids;

/// How a receiver identifies the bindings of an SNMPv2c/v3 Trap or Inform.
/// Both policies require a wire-encodable identity and leave every binding
/// following a valid RFC 3416 prefix in the application payload.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum NotificationVarbindValidation {
    /// Use the RFC 3416 prefix when present. Otherwise recover a unique, named
    /// `snmpTrapOID.0` and extract uptime from a unique, typed `sysUpTime.0`.
    #[default]
    NamedIdentity,
    /// Require TimeTicks-valued `sysUpTime.0` and OID-valued `snmpTrapOID.0`
    /// as the first two bindings.
    Strict,
}

/// Why the receiver could not extract a notification under its selected policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotificationPrefixRejection {
    /// Strict validation found fewer than two bindings.
    IncompletePrefix,
    /// Strict validation expected `sysUpTime.0` first.
    WrongUptimeName,
    /// Strict validation expected a TimeTicks uptime.
    WrongUptimeType,
    /// Strict validation expected `snmpTrapOID.0` second.
    WrongTrapOidName,
    /// Named recovery found no `snmpTrapOID.0`.
    MissingTrapOid,
    /// Named recovery found more than one `snmpTrapOID.0`.
    DuplicateTrapOid,
    /// The selected identity was not an OBJECT IDENTIFIER.
    WrongTrapOidType,
    /// The selected OBJECT IDENTIFIER cannot be encoded on the wire.
    UnencodableTrapOid,
}

/// A departure from the RFC 3416 prefix accepted by a notification receiver.
///
/// Indexes are zero-based positions in the complete received binding list.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotificationPrefixDeviation {
    /// The named `sysUpTime.0` appeared after index zero.
    MisplacedUptime {
        /// Received position.
        index: usize,
    },
    /// The named `snmpTrapOID.0` appeared at a position other than index one.
    MisplacedTrapOid {
        /// Received position.
        index: usize,
    },
    /// No binding was named `sysUpTime.0`.
    MissingUptime,
    /// The sole `sysUpTime.0` had a value of another type.
    WrongUptimeType {
        /// Received position.
        index: usize,
        /// Received value type.
        actual: ValueKind,
    },
    /// Multiple bindings were named `sysUpTime.0`. All are retained as payload.
    DuplicateUptime {
        /// Total occurrences of the name.
        count: usize,
    },
}

/// Identity, uptime and application bindings extracted from a v2c/v3 notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationBindings {
    /// Trap or Inform identity selected by the receiver's validation policy.
    pub trap_oid: Oid,
    /// Uptime in hundredths of a second, when the policy found a usable value.
    pub uptime: Option<u32>,
    /// All unconsumed bindings, in wire order.
    pub varbinds: Vec<VarBind>,
    /// Accepted departures from the expected notification prefix, with uptime
    /// diagnostics first, followed by any trap OID diagnostic.
    pub prefix_deviations: Vec<NotificationPrefixDeviation>,
}

pub(crate) fn extract_notification_varbinds(
    varbinds: &[VarBind],
    policy: NotificationVarbindValidation,
) -> Result<NotificationBindings, NotificationPrefixRejection> {
    match strict_prefix(varbinds) {
        Ok((uptime, trap_oid)) => Ok(NotificationBindings {
            uptime: Some(uptime),
            trap_oid: trap_oid.clone(),
            varbinds: varbinds[2..].to_vec(),
            prefix_deviations: Vec::new(),
        }),
        Err(reason) => match policy {
            NotificationVarbindValidation::Strict => Err(reason),
            NotificationVarbindValidation::NamedIdentity => recover_named_bindings(varbinds),
        },
    }
}

fn strict_prefix(varbinds: &[VarBind]) -> Result<(u32, &Oid), NotificationPrefixRejection> {
    let [first, second, ..] = varbinds else {
        return Err(NotificationPrefixRejection::IncompletePrefix);
    };
    if first.oid != oids::sys_uptime() {
        return Err(NotificationPrefixRejection::WrongUptimeName);
    }
    let Value::TimeTicks(uptime) = first.value else {
        return Err(NotificationPrefixRejection::WrongUptimeType);
    };
    if second.oid != oids::snmp_trap_oid() {
        return Err(NotificationPrefixRejection::WrongTrapOidName);
    }
    Ok((uptime, trap_identity(&second.value)?))
}

fn trap_identity(value: &Value) -> Result<&Oid, NotificationPrefixRejection> {
    let Value::ObjectIdentifier(oid) = value else {
        return Err(NotificationPrefixRejection::WrongTrapOidType);
    };
    oid.validate_for_wire()
        .map_err(|_| NotificationPrefixRejection::UnencodableTrapOid)?;
    Ok(oid)
}

fn recover_named_bindings(
    varbinds: &[VarBind],
) -> Result<NotificationBindings, NotificationPrefixRejection> {
    let identity_name = oids::snmp_trap_oid();
    let uptime_name = oids::sys_uptime();
    let mut identity = None;
    let mut uptime_binding = None;
    let mut uptime_count = 0;
    for (index, binding) in varbinds.iter().enumerate() {
        if binding.oid == identity_name {
            if identity.replace((index, &binding.value)).is_some() {
                return Err(NotificationPrefixRejection::DuplicateTrapOid);
            }
        } else if binding.oid == uptime_name {
            uptime_count += 1;
            uptime_binding = Some((index, &binding.value));
        }
    }
    let (identity_index, value) = identity.ok_or(NotificationPrefixRejection::MissingTrapOid)?;
    let trap_oid = trap_identity(value)?;

    let mut deviations = Vec::new();
    let usable_uptime = match uptime_binding {
        None => {
            deviations.push(NotificationPrefixDeviation::MissingUptime);
            None
        }
        Some(_) if uptime_count > 1 => {
            deviations.push(NotificationPrefixDeviation::DuplicateUptime {
                count: uptime_count,
            });
            None
        }
        Some((index, value)) => {
            if index != 0 {
                deviations.push(NotificationPrefixDeviation::MisplacedUptime { index });
            }
            if let Value::TimeTicks(ticks) = value {
                Some((index, *ticks))
            } else {
                deviations.push(NotificationPrefixDeviation::WrongUptimeType {
                    index,
                    actual: value.kind(),
                });
                None
            }
        }
    };
    if identity_index != 1 {
        deviations.push(NotificationPrefixDeviation::MisplacedTrapOid {
            index: identity_index,
        });
    }
    let (uptime_index, uptime) = usable_uptime.unzip();
    let mut remaining = Vec::with_capacity(varbinds.len() - 1 - usize::from(uptime.is_some()));
    for (index, binding) in varbinds.iter().enumerate() {
        if index != identity_index && Some(index) != uptime_index {
            remaining.push(binding.clone());
        }
    }
    Ok(NotificationBindings {
        trap_oid: trap_oid.clone(),
        uptime,
        varbinds: remaining,
        prefix_deviations: deviations,
    })
}

/// Check the names and value types of the initial RFC 3416 notification bindings.
///
/// Returns `true` if the first two varbinds have the correct OIDs:
/// - First: sysUpTime.0 (1.3.6.1.2.1.1.3.0) with `TimeTicks` value
/// - Second: snmpTrapOID.0 (1.3.6.1.6.3.1.1.4.1.0) with a wire-encodable OID value
///
/// This is useful for validating incoming notifications before processing.
#[must_use]
pub fn validate_notification_varbinds(pdu: &Pdu) -> bool {
    strict_prefix(pdu.varbinds()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::NotificationPrefixDeviation::*;
    use super::NotificationVarbindValidation::{NamedIdentity, Strict};
    use super::*;
    use crate::oid;

    fn uptime() -> VarBind {
        VarBind::new(oids::sys_uptime(), Value::TimeTicks(0))
    }

    fn identity() -> VarBind {
        VarBind::new(
            oids::snmp_trap_oid(),
            Value::ObjectIdentifier(oids::link_down()),
        )
    }

    #[test]
    fn canonical_prefix_consumes_only_the_two_mandatory_bindings() {
        let extra = [
            VarBind::new(oids::sys_uptime(), Value::TimeTicks(77)),
            VarBind::new(
                oids::snmp_trap_oid(),
                Value::ObjectIdentifier(oids::link_up()),
            ),
        ];
        let mut varbinds = vec![uptime(), identity()];
        varbinds.extend_from_slice(&extra);
        let pdu = Pdu::standard(crate::pdu::StandardPduType::TrapV2, 1, 0, 0, varbinds);
        assert!(validate_notification_varbinds(&pdu));
        for policy in [NamedIdentity, Strict] {
            assert_eq!(
                extract_notification_varbinds(pdu.varbinds(), policy).unwrap(),
                NotificationBindings {
                    uptime: Some(0),
                    trap_oid: oids::link_down(),
                    varbinds: extra.to_vec(),
                    prefix_deviations: vec![],
                }
            );
        }
    }

    #[test]
    fn strict_prefix_rejections() {
        use NotificationPrefixRejection as R;
        for (wire, reason) in [
            (vec![identity()], R::IncompletePrefix),
            (vec![identity(), uptime()], R::WrongUptimeName),
            (
                vec![
                    VarBind::new(oids::sys_uptime(), Value::Integer(0)),
                    identity(),
                ],
                R::WrongUptimeType,
            ),
            (
                vec![uptime(), VarBind::new(oid!(1, 2, 4), identity().value)],
                R::WrongTrapOidName,
            ),
            (
                vec![
                    uptime(),
                    VarBind::new(oids::snmp_trap_oid(), Value::Integer(1)),
                ],
                R::WrongTrapOidType,
            ),
            (
                vec![
                    uptime(),
                    VarBind::new(oids::snmp_trap_oid(), Value::ObjectIdentifier(Oid::empty())),
                ],
                R::UnencodableTrapOid,
            ),
        ] {
            let pdu = Pdu::standard(crate::pdu::StandardPduType::TrapV2, 1, 0, 0, wire);
            assert_eq!(
                extract_notification_varbinds(pdu.varbinds(), Strict),
                Err(reason)
            );
            assert!(!validate_notification_varbinds(&pdu));
        }
    }

    #[test]
    fn named_identity_extracts_only_unambiguous_typed_bindings() {
        let other_ticks = VarBind::new(oid!(1, 2, 3), Value::TimeTicks(41));
        let other_oid = VarBind::new(oid!(1, 2, 4), Value::ObjectIdentifier(oids::link_up()));
        let bad_uptime = VarBind::new(oids::sys_uptime(), Value::Integer(17));
        for (wire, ticks, extra, deviations) in [
            (vec![uptime(), identity()], Some(0), vec![], vec![]),
            (
                vec![other_ticks.clone(), identity()],
                None,
                vec![other_ticks.clone()],
                vec![MissingUptime],
            ),
            (
                vec![identity()],
                None,
                vec![],
                vec![MissingUptime, MisplacedTrapOid { index: 0 }],
            ),
            (
                vec![
                    identity(),
                    VarBind::new(oids::sys_uptime(), Value::TimeTicks(42)),
                ],
                Some(42),
                vec![],
                vec![MisplacedUptime { index: 1 }, MisplacedTrapOid { index: 0 }],
            ),
            (
                vec![
                    other_ticks.clone(),
                    identity(),
                    other_oid.clone(),
                    uptime(),
                    other_ticks.clone(),
                ],
                Some(0),
                vec![other_ticks.clone(), other_oid, other_ticks],
                vec![MisplacedUptime { index: 3 }],
            ),
            (
                vec![bad_uptime.clone(), identity()],
                None,
                vec![bad_uptime.clone()],
                vec![WrongUptimeType {
                    index: 0,
                    actual: ValueKind::Integer,
                }],
            ),
            (
                vec![identity(), bad_uptime.clone()],
                None,
                vec![bad_uptime.clone()],
                vec![
                    MisplacedUptime { index: 1 },
                    WrongUptimeType {
                        index: 1,
                        actual: ValueKind::Integer,
                    },
                    MisplacedTrapOid { index: 0 },
                ],
            ),
            (
                vec![uptime(), uptime(), identity()],
                None,
                vec![uptime(), uptime()],
                vec![DuplicateUptime { count: 2 }, MisplacedTrapOid { index: 2 }],
            ),
            (
                vec![bad_uptime.clone(), identity(), uptime(), uptime()],
                None,
                vec![bad_uptime, uptime(), uptime()],
                vec![DuplicateUptime { count: 3 }],
            ),
        ] {
            assert_eq!(
                extract_notification_varbinds(&wire, NamedIdentity).unwrap(),
                NotificationBindings {
                    trap_oid: oids::link_down(),
                    uptime: ticks,
                    varbinds: extra,
                    prefix_deviations: deviations
                },
                "received {wire:?}"
            );
        }
    }

    #[test]
    fn named_identity_requires_one_encodable_identity_by_name() {
        let wrong_type = VarBind::new(oids::snmp_trap_oid(), Value::Integer(17));
        use NotificationPrefixRejection as R;
        for (wire, reason) in [
            (vec![], R::MissingTrapOid),
            (
                vec![uptime(), VarBind::new(oid!(1, 2, 3), identity().value)],
                R::MissingTrapOid,
            ),
            (vec![uptime(), wrong_type.clone()], R::WrongTrapOidType),
            (
                vec![
                    uptime(),
                    VarBind::new(oids::snmp_trap_oid(), Value::ObjectIdentifier(Oid::empty())),
                ],
                R::UnencodableTrapOid,
            ),
            (vec![identity(), identity()], R::DuplicateTrapOid),
            (vec![identity(), wrong_type.clone()], R::DuplicateTrapOid),
            (vec![wrong_type, identity()], R::DuplicateTrapOid),
        ] {
            assert_eq!(
                extract_notification_varbinds(&wire, NamedIdentity),
                Err(reason),
                "received {wire:?}"
            );
        }
    }
}
