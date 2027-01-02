//! V3 message encoding.
//!
//! Standalone V3 message building used by both the client and agent.
//! Takes explicit parameters rather than reading from a specific owner's state.

use std::net::SocketAddr;

use bytes::Bytes;

use super::{DerivedKeys, UsmConfig};
use crate::ber::EncodeBuf;
use crate::error::internal::{AuthErrorKind, CryptoErrorKind, EncodeErrorKind};
use crate::error::{Error, Result};
use crate::message::{
    EncodedScopedPdu, MsgFlags, MsgGlobalData, ScopedPdu, SecurityLevel, V3Message,
};
use crate::message_size::MessageSize;
use crate::oid::Oid;
use crate::pdu::{Pdu, ResponsePdu};
use crate::v3::auth::authenticate_message;
use crate::v3::{
    DesSaltReservation, DesSaltState, LocalizedKey, PrivProtocol, PrivacyEncryptContext,
    SaltCounter, UsmSecurityParams,
};
use crate::value::Value;
use crate::varbind::VarBind;

/// Commands and Informs can reuse their pre-discovery encoding. Traps and
/// retransmissions encode the borrowed PDU after reserving any DES salt.
pub(crate) enum OutboundPdu<'a> {
    Structured(&'a Pdu),
    Prepared(PreparedRequest),
}

/// Keep the correlation ID paired with the bytes produced by request validation.
pub(crate) struct PreparedRequest {
    request_id: i32,
    buf: EncodeBuf,
}

impl<'a> From<&'a Pdu> for OutboundPdu<'a> {
    fn from(pdu: &'a Pdu) -> Self {
        Self::Structured(pdu)
    }
}

impl OutboundPdu<'_> {
    pub(crate) fn prepare_request(pdu: &Pdu) -> Result<Self> {
        let mut buf = EncodeBuf::new();
        pdu.encode_for(
            &mut buf,
            crate::Version::V3,
            crate::pdu::PduDirection::Request,
        )?;
        Ok(Self::Prepared(PreparedRequest {
            request_id: pdu.request_id,
            buf,
        }))
    }

    pub(crate) fn request_id(&self) -> i32 {
        match self {
            Self::Structured(pdu) => pdu.request_id,
            Self::Prepared(request) => request.request_id,
        }
    }

    fn encode_scoped(self, scope: &crate::ScopedContext) -> Result<EncodeBuf> {
        let mut buf = match self {
            Self::Structured(pdu) => {
                let mut buf = EncodeBuf::new();
                pdu.encode_for(&mut buf, crate::Version::V3, pdu.outbound_direction())?;
                buf
            }
            Self::Prepared(request) => request.buf,
        };
        ScopedPdu::encode_context(&mut buf, scope.engine_id(), scope.context_name())?;
        buf.wrap_sequence()?;
        Ok(buf)
    }
}

/// Encode fixtures in the authoritative engine's default context.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn encode_v3_message(
    pdu: &Pdu,
    msg_id: i32,
    engine_id: &[u8],
    engine_boots: u32,
    engine_time: u32,
    security: &UsmConfig,
    derived_keys: Option<&DerivedKeys>,
    salt_counter: Option<&SaltCounter>,
    des_salt_state: Option<&DesSaltState>,
    des_generating_engine_boots: Option<u32>,
    reportable: bool,
    msg_max_size: MessageSize,
) -> Result<Vec<u8>> {
    let scope = crate::ScopedContext::new(Bytes::copy_from_slice(engine_id), "")?;
    encode_v3_message_scoped(
        pdu.into(),
        msg_id,
        &crate::RemoteEngineIdPolicy::Standard.admit_slice(engine_id)?,
        engine_boots,
        engine_time,
        security,
        &scope,
        derived_keys,
        salt_counter,
        des_salt_state,
        des_generating_engine_boots,
        reportable,
        msg_max_size,
    )
}

/// Encode a request or Trap with an independent scoped identity.
///
/// USM uses `engine_id`, its clock and the keys localized to that engine.
/// `des_generating_engine_boots` is the local sender's boots value for
/// DES-family privacy. `msg_max_size` advertises the sender's receive limit.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_v3_message_scoped(
    pdu: OutboundPdu<'_>,
    msg_id: i32,
    engine_id: &crate::RemoteEngineId,
    engine_boots: u32,
    engine_time: u32,
    security: &UsmConfig,
    scope: &crate::ScopedContext,
    derived_keys: Option<&DerivedKeys>,
    salt_counter: Option<&SaltCounter>,
    des_salt_state: Option<&DesSaltState>,
    des_generating_engine_boots: Option<u32>,
    reportable: bool,
    msg_max_size: MessageSize,
) -> Result<Vec<u8>> {
    let security_level = security.security_level();

    let privacy = if security_level.requires_priv() {
        let priv_key = derived_keys
            .and_then(|d| d.priv_key.as_ref())
            .ok_or_else(|| Error::Config("privacy key not available".into()).boxed())?;
        let context = match priv_key.protocol() {
            PrivProtocol::Des | PrivProtocol::Des3 => {
                let state = des_salt_state.ok_or_else(|| {
                    Error::Config(
                        "durable DES sender state is required for DES/3DES privacy".into(),
                    )
                    .boxed()
                })?;
                let generating_engine_boots = des_generating_engine_boots.ok_or_else(|| {
                    Error::Config(
                        "local generating-engine boots are required for DES/3DES privacy".into(),
                    )
                    .boxed()
                })?;
                state
                    .validate_generating_engine_boots(generating_engine_boots)
                    .map_err(|error| Error::Privacy(error).boxed())?;
                PrivacyEncryptContext::Des(
                    state
                        .reserve()
                        .map_err(|error| Error::Privacy(error).boxed())?,
                )
            }
            _ => PrivacyEncryptContext::Aes {
                engine_boots,
                engine_time,
                salt_counter: salt_counter.ok_or_else(|| {
                    Error::Config("AES privacy salt counter not initialized".into()).boxed()
                })?,
            },
        };
        Some((priv_key, context))
    } else {
        None
    };

    // Build scoped PDU after DES allocation so any later failure burns it.
    let scoped = pdu.encode_scoped(scope)?;
    let (msg_data, priv_params) = match privacy {
        Some((key, context)) => encrypt_scoped(scoped, key, context)?,
        None => (EncodedScopedPdu::Plaintext(scoped), Bytes::new()),
    };

    // Resolve auth key if authentication is required.
    let auth_key = if security_level.requires_auth() {
        Some(
            derived_keys
                .and_then(|d| d.auth_key.as_ref())
                .ok_or_else(|| Error::Config("auth key not available".into()).boxed())?,
        )
    } else {
        None
    };

    let auth_params = auth_key.map_or_else(Bytes::new, |key| {
        super::usm::auth_placeholder(key.mac_len())
    });
    let usm = super::usm::OutboundUsm::new(
        engine_id,
        engine_boots,
        engine_time,
        security.username().clone(),
        auth_params,
        priv_params,
    );
    let msg_flags = MsgFlags::new(security_level, reportable);
    let global_data = MsgGlobalData::new(msg_id, msg_max_size, msg_flags)?;
    let mut encoded = V3Message::encode_with_usm(global_data, usm, msg_data)?;

    // Apply authentication if needed
    if let Some(key) = &auth_key {
        if let Some((offset, len)) = UsmSecurityParams::find_auth_params_offset(&encoded) {
            authenticate_message(key, &mut encoded, offset, len)
                .map_err(|e| Error::Config(e.to_string().into()).boxed())?;
        } else {
            return Err(Error::Config("could not find auth params position".into()).boxed());
        }
    }

    Ok(encoded)
}

fn encrypt_scoped(
    scoped: EncodeBuf,
    key: &super::PrivKey,
    context: PrivacyEncryptContext<'_>,
) -> Result<(EncodedScopedPdu, Bytes)> {
    let (ciphertext, salt) = key
        .encrypt_with_context(scoped.finish_vec(), context)
        .map_err(|error| Error::Privacy(error).boxed())?;
    Ok((EncodedScopedPdu::Encrypted(ciphertext), salt))
}

/// Fill in the HMAC of an encoded V3 message built with an auth placeholder.
///
/// `target` is only used as the error's target address.
pub(crate) fn sign_v3_message(
    auth_key: &LocalizedKey,
    message: &mut [u8],
    target: SocketAddr,
) -> Result<()> {
    let (auth_offset, auth_len) =
        UsmSecurityParams::find_auth_params_offset(message).ok_or_else(|| {
            tracing::trace!(target: "async_snmp::v3", { kind = %EncodeErrorKind::MissingAuthParams }, "could not find auth params in outgoing V3 message");
            Error::InvalidMessage(
                format!("could not locate authentication parameters for {target}").into(),
            )
            .boxed()
        })?;
    authenticate_message(auth_key, message, auth_offset, auth_len).map_err(|e| {
        tracing::trace!(target: "async_snmp::v3", "failed to authenticate outgoing V3 message");
        Error::Config(e.to_string().into()).boxed()
    })
}

/// Build and encode a V3 Report message (RFC 3412 Section 7.1 Step 3).
///
/// Shared by the agent and the notification receiver. `usm` carries the
/// responder's engine ID/boots/time and echoes the requester's username;
/// `msg_id` correlates the incoming message, while `local_receive_capacity`
/// advertises the Report sender's own receive capability. With `auth_key` the
/// report is sent authenticated at authNoPriv, as RFC 3414 Section 3.2 Step 7a
/// requires for notInTimeWindows reports so the sender can authenticate the
/// tuple and apply normal Step 7(b) timeliness processing. Otherwise it is
/// noAuthNoPriv.
///
/// The caller determines Report eligibility from the PDU type or reportableFlag.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_v3_report(
    msg_id: i32,
    request_id: Option<i32>,
    local_receive_capacity: MessageSize,
    usm: UsmSecurityParams,
    report_oid: Oid,
    counter_value: u32,
    auth_key: Option<&LocalizedKey>,
    target: SocketAddr,
) -> Result<Bytes> {
    // RFC 3412 Section 7.1 Step 3c4: request-id is copied when recoverable.
    // The correlated msgID is carried separately in the header.
    let report_pdu = ResponsePdu::report(
        request_id.unwrap_or(0),
        vec![VarBind::new(report_oid, Value::Counter32(counter_value))],
    )?;

    let security_level = if auth_key.is_some() {
        SecurityLevel::AuthNoPriv
    } else {
        SecurityLevel::NoAuthNoPriv
    };
    let global = MsgGlobalData::new(
        msg_id,
        local_receive_capacity,
        MsgFlags::new(security_level, false),
    )?;

    let scoped = encode_scoped_response(&report_pdu, &usm.engine_id, &[])?;

    let usm = match auth_key {
        Some(key) => usm.with_auth_placeholder(key.mac_len())?,
        None => usm,
    };
    finish_reply(
        global,
        usm,
        EncodedScopedPdu::Plaintext(scoped),
        auth_key,
        target,
    )
}

fn finish_reply(
    global: MsgGlobalData,
    usm: UsmSecurityParams,
    data: EncodedScopedPdu,
    auth_key: Option<&LocalizedKey>,
    target: SocketAddr,
) -> Result<Bytes> {
    let mut bytes = V3Message::encode_reply(global, &usm, data)?;
    if let Some(key) = auth_key {
        sign_v3_message(key, &mut bytes, target)?;
    }
    Ok(Bytes::from(bytes))
}

/// Size the response envelope from its structured fields without signing,
/// encrypting or reserving a privacy salt.
pub(crate) fn v3_response_encoded_size(
    pdu_size: usize,
    incoming: &MsgGlobalData,
    msg_max_size: MessageSize,
    usm: &UsmSecurityParams,
    (context_engine_id, context_name): (&[u8], &[u8]),
    derived_keys: Option<&DerivedKeys>,
    target: SocketAddr,
) -> Result<usize> {
    use crate::ber::{integer_content_len, tlv_encoded_len, unsigned32_content_len};

    let integer_size = |value| tlv_encoded_len(integer_content_len(value));
    let unsigned_size = |value| tlv_encoded_len(unsigned32_content_len(value));
    let level = incoming.msg_flags.security_level;
    let auth_len = if level.requires_auth() {
        require_auth_key(derived_keys, target)?.1.mac_len()
    } else {
        0
    };
    let scoped_size = tlv_encoded_len(
        tlv_encoded_len(context_engine_id.len()) + tlv_encoded_len(context_name.len()) + pdu_size,
    );
    let (data_size, priv_len) = if level.requires_priv() {
        let privacy = derived_keys
            .and_then(|keys| keys.priv_key.as_ref())
            .ok_or_else(|| Error::Auth { target }.boxed())?
            .protocol();
        let ciphertext_size = if privacy.is_des_family() {
            scoped_size.next_multiple_of(8)
        } else {
            scoped_size
        };
        (tlv_encoded_len(ciphertext_size), 8)
    } else {
        (scoped_size, 0)
    };
    let usm_sequence_size = tlv_encoded_len(
        tlv_encoded_len(usm.engine_id.len())
            + unsigned_size(usm.engine_boots)
            + unsigned_size(usm.engine_time)
            + tlv_encoded_len(usm.username.len())
            + tlv_encoded_len(auth_len)
            + tlv_encoded_len(priv_len),
    );
    let global_size = tlv_encoded_len(
        integer_size(incoming.msg_id)
            + integer_size(msg_max_size.as_i32())
            + tlv_encoded_len(1)
            + integer_size(incoming.msg_security_model.as_i32()),
    );
    Ok(tlv_encoded_len(
        integer_size(3) + global_size + tlv_encoded_len(usm_sequence_size) + data_size,
    ))
}

pub(crate) enum DesResponseSalt<'a> {
    State(&'a DesSaltState),
    #[cfg(feature = "agent")]
    Reserved(DesSaltReservation),
}

pub(crate) fn reserve_des_response_salt(
    state: Option<&DesSaltState>,
    engine_boots: u32,
) -> Result<DesSaltReservation> {
    let state = state.ok_or_else(|| {
        Error::Config("durable DES sender state is required for DES/3DES privacy".into()).boxed()
    })?;
    state
        .validate_generating_engine_boots(engine_boots)
        .map_err(|error| Error::Privacy(error).boxed())?;
    state
        .reserve()
        .map_err(|error| Error::Privacy(error).boxed())
}

fn encode_scoped_response(
    response: &ResponsePdu,
    context_engine_id: &[u8],
    context_name: &[u8],
) -> Result<EncodeBuf> {
    let mut buf = EncodeBuf::new();
    response.encode(&mut buf)?;
    ScopedPdu::encode_context(&mut buf, context_engine_id, context_name)?;
    buf.wrap_sequence()?;
    Ok(buf)
}

/// Build and encode a V3 Response message at the incoming security level.
///
/// Shared by the agent and the notification receiver (Inform acks). `usm`
/// carries the authoritative engine ID/boots/time the response will claim
/// and echoes the requester's username. `msg_id` and `security_level` correspond
/// to the incoming message, while `msg_max_size` advertises the responder's local
/// receive capacity (it is not the requester's value). Encryption (authPriv) uses
/// the boots/time already present in `usm`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_v3_response(
    response_pdu: ResponsePdu,
    msg_id: i32,
    msg_max_size: MessageSize,
    security_level: SecurityLevel,
    usm: UsmSecurityParams,
    context_engine_id: &[u8],
    context_name: &[u8],
    derived_keys: Option<&DerivedKeys>,
    salt_counter: Option<&SaltCounter>,
    des_salt: Option<DesResponseSalt<'_>>,
    target: SocketAddr,
) -> Result<Bytes> {
    if response_pdu.version() != crate::Version::V3 {
        return Err(
            Error::InvalidMessage("SNMPv3 reply requires a V3 response PDU".into()).boxed(),
        );
    }

    // Same security level as the request, but reportable=false
    let global = MsgGlobalData::new(msg_id, msg_max_size, MsgFlags::new(security_level, false))?;
    let encode_scoped = || encode_scoped_response(&response_pdu, context_engine_id, context_name);

    let (usm, data, auth_key) = match security_level {
        SecurityLevel::NoAuthNoPriv => (usm, EncodedScopedPdu::Plaintext(encode_scoped()?), None),
        SecurityLevel::AuthNoPriv => {
            let (_, auth_key) = require_auth_key(derived_keys, target)?;
            let usm = usm.with_auth_placeholder(auth_key.mac_len())?;
            (
                usm,
                EncodedScopedPdu::Plaintext(encode_scoped()?),
                Some(auth_key),
            )
        }
        SecurityLevel::AuthPriv => {
            let (keys, auth_key) = require_auth_key(derived_keys, target)?;
            let priv_key = keys.priv_key.as_ref().ok_or_else(|| {
                tracing::trace!(target: "async_snmp::v3", { kind = %CryptoErrorKind::NoPrivKey }, "no privacy key for response");
                Error::Auth { target }.boxed()
            })?;
            let privacy_context = match priv_key.protocol() {
                PrivProtocol::Des | PrivProtocol::Des3 => {
                    let reservation = match des_salt {
                        #[cfg(feature = "agent")]
                        Some(DesResponseSalt::Reserved(reservation)) => reservation,
                        Some(DesResponseSalt::State(state)) => {
                            reserve_des_response_salt(Some(state), usm.engine_boots)?
                        }
                        None => reserve_des_response_salt(None, usm.engine_boots)?,
                    };
                    PrivacyEncryptContext::Des(reservation)
                }
                _ => PrivacyEncryptContext::Aes {
                    engine_boots: usm.engine_boots,
                    engine_time: usm.engine_time,
                    salt_counter: salt_counter.ok_or_else(|| {
                        Error::Config("AES privacy salt counter not initialized".into()).boxed()
                    })?,
                },
            };

            // DES reservation deliberately precedes fallible scoped-PDU encoding.
            let scoped = encode_scoped()?;
            let (data, priv_params) = encrypt_scoped(scoped, priv_key, privacy_context)
                .inspect_err(
                    |_| tracing::trace!(target: "async_snmp::v3", "encryption failed for response"),
                )?;

            let usm = usm
                .with_auth_placeholder(auth_key.mac_len())?
                .with_priv_params(priv_params)?;
            (usm, data, Some(auth_key))
        }
    };
    finish_reply(global, usm, data, auth_key, target)
}

/// Validate `derived_keys` and return them along with the auth key.
fn require_auth_key(
    derived_keys: Option<&DerivedKeys>,
    target: SocketAddr,
) -> Result<(&DerivedKeys, &LocalizedKey)> {
    let keys = derived_keys.ok_or_else(|| {
        tracing::trace!(target: "async_snmp::v3", { kind = %AuthErrorKind::NoCredentials }, "no credentials for response");
        Error::Auth { target }.boxed()
    })?;
    let auth_key = keys.auth_key.as_ref().ok_or_else(|| {
        tracing::trace!(target: "async_snmp::v3", { kind = %AuthErrorKind::NoAuthKey }, "no auth key for response");
        Error::Auth { target }.boxed()
    })?;
    Ok((keys, auth_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oid;
    use crate::varbind::VarBind;

    fn message_size() -> MessageSize {
        MessageSize::new(65_507).unwrap()
    }

    #[test]
    fn prepared_and_retransmitted_requests_match_the_scoped_encoder() {
        let scope = crate::ScopedContext::new("proxy-engine", "site").unwrap();
        for (id, len) in [(127, 0), (128, 128), (i32::MAX, 1024)] {
            let pdu = Pdu::set_request(
                id,
                vec![VarBind::new(
                    oid!(1, 3, 6, 1, 4, 1, 8072, 1, 0),
                    Value::OctetString(vec![0x81; len].into()),
                )],
            );
            let expected = ScopedPdu::new(
                scope.engine_id().clone(),
                scope.context_name().clone(),
                pdu.clone(),
            )
            .encode_to_bytes()
            .unwrap();
            for outgoing in [
                OutboundPdu::prepare_request(&pdu).unwrap(),
                OutboundPdu::Structured(&pdu),
            ] {
                assert_eq!(outgoing.request_id(), id);
                assert_eq!(outgoing.encode_scoped(&scope).unwrap().finish(), expected);
            }
        }
    }

    #[test]
    fn shared_v3_request_encoder_rejects_malformed_pdu_without_mutation() {
        let pdu = Pdu {
            request_id: 7,
            body: crate::pdu::PduBody::GetBulk {
                non_repeaters: crate::pdu::MAX_GET_BULK_VALUE + 1,
                max_repetitions: 0,
            },
            varbinds: vec![VarBind::null(oid!(1, 3, 6, 1))],
        };
        let original = pdu.clone();
        let security = UsmConfig::new("user");
        let salt = SaltCounter::from_value(1);

        let result = encode_v3_message(
            &pdu,
            11,
            b"engine-id",
            1,
            1,
            &security,
            None,
            Some(&salt),
            None,
            None,
            true,
            message_size(),
        );

        assert!(result.is_err());
        assert_eq!(pdu, original);
    }

    #[test]
    fn shared_v3_notification_encoder_rejects_exception_values() {
        let pdu = Pdu::standard(
            crate::pdu::StandardPduType::TrapV2,
            7,
            0,
            0,
            vec![VarBind::new(oid!(1, 3, 6, 1), Value::EndOfMibView)],
        );
        let security = UsmConfig::new("user");
        let salt = SaltCounter::from_value(1);

        let result = encode_v3_message(
            &pdu,
            11,
            b"engine-id",
            1,
            1,
            &security,
            None,
            Some(&salt),
            None,
            None,
            false,
            message_size(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn shared_response_encoder_rejects_community_response() {
        let pdu = ResponsePdu::success(crate::Version::V2c, 7, vec![]).unwrap();
        let usm = UsmSecurityParams::new(
            Bytes::from_static(b"engine-id"),
            1,
            1,
            Bytes::from_static(b"user"),
        )
        .unwrap();
        let salt = SaltCounter::from_value(1);

        let result = encode_v3_response(
            pdu,
            11,
            message_size(),
            SecurityLevel::NoAuthNoPriv,
            usm,
            b"engine-id",
            &[],
            None,
            Some(&salt),
            None,
            "127.0.0.1:161".parse().unwrap(),
        );

        assert!(result.is_err());
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn polling_des_uses_local_sender_boots_not_remote_authoritative_boots() {
        let pdu = Pdu::get_request(7, &[oid!(1, 3, 6, 1)]);
        let mut security = UsmConfig::new("user")
            .auth_priv(
                crate::v3::AuthProtocol::Sha1,
                b"auth-password",
                PrivProtocol::Des,
                b"priv-password",
            )
            .unwrap();
        security.validate_and_precompute().unwrap();
        let keys = security.derive_keys(b"remote-engine-id").unwrap();
        let state = DesSaltState::install(|_| Ok::<(), std::convert::Infallible>(())).unwrap();

        let encoded = encode_v3_message(
            &pdu,
            11,
            b"remote-engine-id",
            77,
            123,
            &security,
            Some(&keys),
            None,
            Some(&state),
            Some(state.engine_boots()),
            true,
            message_size(),
        )
        .unwrap();
        let message =
            crate::message::V3Message::decode(Bytes::from(encoded), crate::DecodeConfig::default())
                .unwrap()
                .value;
        let usm = UsmSecurityParams::decode(
            message.security_params().clone(),
            crate::DecodeConfig::default(),
        )
        .unwrap()
        .value;

        assert_eq!(usm.engine_boots, 77);
        assert_eq!(&usm.priv_params()[..4], &state.engine_boots().to_be_bytes());
        assert_ne!(&usm.priv_params()[..4], &77_u32.to_be_bytes());
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn authoritative_des_message_rejects_stale_sender_epoch_before_reservation() {
        let pdu = Pdu::get_request(7, &[oid!(1, 3, 6, 1)]);
        let mut security = UsmConfig::new("user")
            .auth_priv(
                crate::v3::AuthProtocol::Sha1,
                b"auth-password",
                PrivProtocol::Des,
                b"priv-password",
            )
            .unwrap();
        security.validate_and_precompute().unwrap();
        let keys = security.derive_keys(b"local-engine-id").unwrap();
        let state = DesSaltState::install(|_| Ok::<(), std::convert::Infallible>(())).unwrap();

        let error = encode_v3_message(
            &pdu,
            11,
            b"local-engine-id",
            2,
            0,
            &security,
            Some(&keys),
            None,
            Some(&state),
            Some(2),
            false,
            message_size(),
        )
        .unwrap_err();

        assert!(matches!(
            *error,
            Error::Privacy(crate::v3::PrivacyError::DesEngineBootsMismatch {
                state_engine_boots: 1,
                generating_engine_boots: 2,
            })
        ));
        assert_eq!(state.reserve().unwrap().salt(), 1);
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn authoritative_des_response_rejects_stale_sender_epoch_before_reservation() {
        let response =
            ResponsePdu::success(crate::Version::V3, 7, vec![VarBind::null(oid!(1, 3, 6, 1))])
                .unwrap();
        let security = UsmConfig::new("user")
            .auth_priv(
                crate::v3::AuthProtocol::Sha1,
                b"auth-password",
                PrivProtocol::Des,
                b"priv-password",
            )
            .unwrap();
        let keys = security.derive_keys(b"local-engine-id").unwrap();
        let state = DesSaltState::install(|_| Ok::<(), std::convert::Infallible>(())).unwrap();
        let usm = UsmSecurityParams::new(
            Bytes::from_static(b"local-engine-id"),
            2,
            0,
            Bytes::from_static(b"user"),
        )
        .unwrap();

        let error = encode_v3_response(
            response,
            11,
            message_size(),
            SecurityLevel::AuthPriv,
            usm,
            b"local-engine-id",
            &[],
            Some(&keys),
            None,
            Some(DesResponseSalt::State(&state)),
            "127.0.0.1:161".parse().unwrap(),
        )
        .unwrap_err();

        assert!(matches!(
            *error,
            Error::Privacy(crate::v3::PrivacyError::DesEngineBootsMismatch {
                state_engine_boots: 1,
                generating_engine_boots: 2,
            })
        ));
        assert_eq!(state.reserve().unwrap().salt(), 1);
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn des_reservation_is_burned_before_later_encoding_failure() {
        let pdu = Pdu {
            request_id: 7,
            body: crate::pdu::PduBody::GetBulk {
                non_repeaters: crate::pdu::MAX_GET_BULK_VALUE + 1,
                max_repetitions: 0,
            },
            varbinds: vec![VarBind::null(oid!(1, 3, 6, 1))],
        };
        let mut security = UsmConfig::new("user")
            .auth_priv(
                crate::v3::AuthProtocol::Sha1,
                b"auth-password",
                PrivProtocol::Des,
                b"priv-password",
            )
            .unwrap();
        security.validate_and_precompute().unwrap();
        let keys = security.derive_keys(b"engine-id").unwrap();
        let state = DesSaltState::install(|_| Ok::<(), std::convert::Infallible>(())).unwrap();

        let result = encode_v3_message(
            &pdu,
            11,
            b"engine-id",
            77,
            123,
            &security,
            Some(&keys),
            None,
            Some(&state),
            Some(state.engine_boots()),
            true,
            message_size(),
        );

        assert!(result.is_err());
        assert_eq!(state.reserve().unwrap().salt(), 2);
    }
}
