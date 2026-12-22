//! Shared inbound `SNMPv3` message processing.
//!
//! Implements the RFC 3412 Section 7.2 dispatch checks and the RFC 3414
//! Section 3.2 USM step sequence once, for every receiving role. The agent
//! (authoritative engine) and the notification receiver (non-authoritative
//! for traps, authoritative for informs) both collapse onto
//! [`process_prepared_v3_inbound`]; role-legitimate differences are carried by
//! [`V3Role`].

#[cfg(test)]
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use bytes::Bytes;

use super::DerivedKeys;
#[cfg(test)]
use super::UsmUser;
use super::prepared::{PduPrefix, PreparedCrypto};
use crate::error::{Error, Result};
use crate::message::{
    MsgGlobalData, RawMsgData, RawV3Message, ScopedPdu, SecurityLevel, combine_staged_v3_anomalies,
    decode_scoped_pdu,
};
use crate::message_size::MessageSize;
use crate::oid::Oid;
use crate::v3::auth::verify_message;
use crate::v3::encode::encode_v3_report;
use crate::v3::{
    LocalizedKey, UsmSecurityParams, in_authoritative_time_window, report_oids, validate_engine_id,
};

/// RFC 3414 usmStats counters, shared by every receiving role.
#[derive(Debug, Default)]
pub(crate) struct UsmStats {
    /// usmStatsUnknownEngineIDs (1.3.6.1.6.3.15.1.1.4)
    pub(crate) unknown_engine_ids: AtomicU32,
    /// usmStatsUnknownUserNames (1.3.6.1.6.3.15.1.1.3)
    pub(crate) unknown_usernames: AtomicU32,
    /// usmStatsWrongDigests (1.3.6.1.6.3.15.1.1.5)
    pub(crate) wrong_digests: AtomicU32,
    /// usmStatsNotInTimeWindows (1.3.6.1.6.3.15.1.1.2)
    pub(crate) not_in_time_windows: AtomicU32,
    /// usmStatsUnsupportedSecLevels (1.3.6.1.6.3.15.1.1.1)
    pub(crate) unsupported_sec_levels: AtomicU32,
    /// usmStatsDecryptionErrors (1.3.6.1.6.3.15.1.1.6)
    pub(crate) decryption_errors: AtomicU32,
}

impl UsmStats {
    pub(crate) fn snapshot(&self) -> UsmStatsSnapshot {
        UsmStatsSnapshot {
            unknown_engine_ids: self.unknown_engine_ids.load(Ordering::Relaxed),
            unknown_usernames: self.unknown_usernames.load(Ordering::Relaxed),
            wrong_digests: self.wrong_digests.load(Ordering::Relaxed),
            not_in_time_windows: self.not_in_time_windows.load(Ordering::Relaxed),
            unsupported_sec_levels: self.unsupported_sec_levels.load(Ordering::Relaxed),
            decryption_errors: self.decryption_errors.load(Ordering::Relaxed),
        }
    }
    fn counter(&self, failure: UsmFailure) -> &AtomicU32 {
        match failure {
            UsmFailure::UnknownEngineIds => &self.unknown_engine_ids,
            UsmFailure::UnknownUserNames => &self.unknown_usernames,
            UsmFailure::WrongDigests => &self.wrong_digests,
            UsmFailure::NotInTimeWindows => &self.not_in_time_windows,
            UsmFailure::UnsupportedSecLevels => &self.unsupported_sec_levels,
            UsmFailure::DecryptionErrors => &self.decryption_errors,
        }
    }

    /// Increment the counter for `failure` and return the new value.
    pub(crate) fn count(&self, failure: UsmFailure) -> u32 {
        self.counter(failure)
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }
}

/// Snapshot of local RFC 3414 USM counters. Fields are sampled independently;
/// this is not an atomic snapshot of concurrent message processing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsmStatsSnapshot {
    /// usmStatsUnknownEngineIDs.
    pub unknown_engine_ids: u32,
    /// usmStatsUnknownUserNames.
    pub unknown_usernames: u32,
    /// usmStatsWrongDigests, including wrong digest lengths and HMAC mismatches
    /// on manager exchanges. A peer's wrong-digest Report describes its own counter.
    pub wrong_digests: u32,
    /// usmStatsNotInTimeWindows (local-authoritative failures).
    pub not_in_time_windows: u32,
    /// usmStatsUnsupportedSecLevels.
    pub unsupported_sec_levels: u32,
    /// usmStatsDecryptionErrors, including local failures to decrypt manager
    /// replies after authentication and timeliness validation.
    pub decryption_errors: u32,
}

/// A USM processing failure, binding the usmStats counter to the report OID
/// sent for it (RFC 3414 Section 3.2) so the pair cannot be mismatched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsmFailure {
    /// Missing, invalid or unrecognized authoritative engine identity.
    UnknownEngineIds,
    /// Username has no matching credential entry.
    UnknownUserNames,
    /// Authentication digest verification failed.
    WrongDigests,
    /// Local-authoritative timeliness validation failed.
    NotInTimeWindows,
    /// Requested security level is unsupported by the selected user.
    UnsupportedSecLevels,
    /// Privacy processing failed after authentication/timeliness.
    DecryptionErrors,
}

impl UsmFailure {
    fn report_oid(self) -> Oid {
        match self {
            Self::UnknownEngineIds => report_oids::unknown_engine_ids(),
            Self::UnknownUserNames => report_oids::unknown_user_names(),
            Self::WrongDigests => report_oids::wrong_digests(),
            Self::NotInTimeWindows => report_oids::not_in_time_windows(),
            Self::UnsupportedSecLevels => report_oids::unsupported_sec_levels(),
            Self::DecryptionErrors => report_oids::decryption_errors(),
        }
    }
}

/// Counters updated during RFC 3412 message processing.
pub(crate) struct MpdCounters<'a> {
    /// snmpInvalidMsgs (1.3.6.1.6.3.11.2.1.2)
    pub(crate) invalid_msgs: &'a AtomicU32,
    /// snmpUnknownSecurityModels (1.3.6.1.6.3.11.2.1.1)
    pub(crate) unknown_security_models: &'a AtomicU32,
    /// snmpInASNParseErrs (1.3.6.1.2.1.11.6)
    pub(crate) asn_parse_errs: &'a AtomicU32,
}

/// Receiving role for [`process_prepared_v3_inbound`], carrying the differences the
/// RFC assigns to each engine role.
pub(crate) enum V3Role<'a> {
    /// Exercise authoritative-only USM processing in isolation.
    #[cfg(test)]
    Authoritative,
    /// Process USM before selecting a command or notification application.
    /// Local authority uses Step 7a. Remote authority uses Step 7b against
    /// the selected engine's timeliness state.
    Receiver(&'a super::UsmSecurityContext),
    /// An endpoint answering discovery before selecting an application.
    Unclaimed,
}

/// Local engine identity, user table, and counters for USM processing.
pub(crate) struct V3LocalContext<'a> {
    pub(crate) engine_id: &'a Bytes,
    /// A persisted authority supplies a current or pre-sampled clock.
    /// Community-only engines without one can count USM failures but cannot
    /// advertise a process-local identity in a Report (RFC 3414 §2.2).
    pub(crate) authoritative_time: Option<&'a (dyn Fn() -> Result<(u32, u32)> + Send + Sync)>,
    /// Wire-valid `msgMaxSize` advertising this receiver's local capacity.
    pub(crate) local_receive_capacity: MessageSize,
    /// Hard total-message bound for inbound decoding.
    pub(crate) accepted_receive_size: usize,
    /// Decode configuration snapshot for every inbound stage.
    pub(crate) decode_config: crate::DecodeConfig,
    /// Local policy bound for outbound responses and Reports.
    pub(crate) outbound_limit: usize,
    pub(crate) usm_users: Option<Arc<super::security::UsmUsers>>,
    pub(crate) stats: &'a UsmStats,
    pub(crate) mpd: Option<MpdCounters<'a>>,
    pub(crate) source: SocketAddr,
}

/// A fully USM-processed inbound message.
pub(crate) struct V3InboundMessage {
    pub(crate) global_data: MsgGlobalData,
    pub(crate) usm_params: UsmSecurityParams,
    pub(crate) scoped_pdu: ScopedPdu,
    pub(crate) security_level: SecurityLevel,
    pub(crate) derived_keys: DerivedKeys,
    pub(crate) decode_anomalies: Vec<crate::DecodeAnomaly>,
}

/// Report status produced by MPD or an application after successful USM.
pub(crate) enum DispatchFailure {
    UnknownPduHandler,
    #[cfg(feature = "agent")]
    UnknownContext,
}

impl DispatchFailure {
    pub(crate) fn report(
        self,
        engine: &super::LocalEngine,
        inbound: &V3InboundMessage,
        limits: crate::transport::ProcessingLimits,
        local_limit: usize,
        source: SocketAddr,
    ) -> Result<Option<Bytes>> {
        use crate::pdu::ResponsePdu;
        use crate::v3::encode::{DesResponseSalt, encode_v3_response, v3_response_encoded_size};

        let (counter, oid, context_name) = match self {
            Self::UnknownPduHandler => (
                &engine.inner.snmp_unknown_pdu_handlers,
                super::report_oids::unknown_pdu_handlers(),
                Bytes::new(),
            ),
            #[cfg(feature = "agent")]
            Self::UnknownContext => (
                &engine.inner.snmp_unknown_contexts,
                super::report_oids::unknown_contexts(),
                inbound.scoped_pdu.context_name.clone(),
            ),
        };
        let value = counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1);

        // RFC 3412 §7.1 step 3 uses the decoded PDU's Confirmed class,
        // independently of the original reportableFlag.
        if engine.authoritative_engine().is_none()
            || !inbound.scoped_pdu.pdu.pdu_type().is_confirmed()
        {
            return Ok(None);
        }

        let (boots, time) = engine.current_boots_time()?;
        if inbound.security_level.requires_auth() && boots == super::MAX_ENGINE_TIME {
            return Ok(None);
        }

        // Explicit status overrides under §7.1 step 3d retain the validated
        // security level and place the Report in the reporting engine's scope.
        let context_engine_id = engine.inner.engine_id.clone();
        let usm = UsmSecurityParams::new(
            context_engine_id.clone(),
            boots,
            time,
            inbound.usm_params.username.clone(),
        )?;
        let pdu = ResponsePdu::report(
            inbound.scoped_pdu.pdu.request_id(),
            vec![crate::VarBind::new(oid, crate::Value::Counter32(value))],
        )?
        .into_raw();
        let receive_capacity = limits.receive().advertised();
        let originator_limit = Some(inbound.global_data.msg_max_size.as_usize());
        let local_limit = local_limit.min(limits.send());
        let derived_keys = Some(&inbound.derived_keys);
        let size = v3_response_encoded_size(
            pdu.standard_encoded_size(),
            &inbound.global_data,
            receive_capacity,
            &usm,
            (&context_engine_id, &context_name),
            derived_keys,
            source,
        )?;
        if size > crate::response_finalizer::effective_limit(local_limit, originator_limit) {
            return Ok(None);
        }

        if inbound.security_level.requires_priv()
            && inbound
                .derived_keys
                .priv_key
                .as_ref()
                .is_some_and(|key| !key.protocol().is_des_family())
        {
            engine.ensure_salt_counter(super::SaltCounter::new)?;
        }
        let des_state = engine.des_salt_state();
        let bytes = encode_v3_response(
            pdu,
            inbound.global_data.msg_id,
            receive_capacity,
            inbound.security_level,
            usm,
            context_engine_id,
            context_name,
            derived_keys,
            engine.salt_counter().as_deref(),
            des_state.as_ref().map(DesResponseSalt::State),
            source,
        )?;
        Ok(crate::response_finalizer::finalize_report(
            bytes,
            local_limit,
            originator_limit,
        ))
    }
}

/// Outcome of inbound USM processing.
pub(crate) enum V3Inbound {
    /// All security checks passed; the scoped PDU is decoded (and decrypted).
    Message(Box<V3InboundMessage>),
    /// A USM step failed: the usmStats counter has been incremented and a
    /// Report is encoded when RFC 3412 Section 7.1 Step 3 permits one.
    Failed {
        failure: UsmFailure,
        report: Option<Bytes>,
        request_id: Option<i32>,
        message_id: i32,
    },
    /// USM rejected the input and construction failed for its Report.
    ReportConstructionFailed {
        cause: Box<Error>,
        request_id: Option<i32>,
        message_id: i32,
    },
    /// RFC 3414 Section 3.2 Step 7b failure for a remote authoritative
    /// engine: a bare error indication. usmStatsNotInTimeWindows and the
    /// notInTimeWindows Report apply only to the authoritative case (7a).
    RemoteNotInTimeWindow {
        request_id: Option<i32>,
        message_id: i32,
    },
    /// USM succeeded, but the command contained an unsupported value tag.
    /// The parse error has been counted; no application or Report is selected.
    MalformedCommand { request_id: i32, message_id: i32 },
    /// The discovery fallback received its own engine ID.
    Ignored,
}

/// Run the RFC 3414 Section 3.2 step sequence over an inbound V3 message.
///
/// Steps run in fixed order: decode, engine-ID handling (Step 3, including
/// discovery), user lookup (Step 4), security-level support (Step 5),
/// authentication (Step 6), timeliness (Step 7a/7b per role, with 7a also
/// covering the RFC 3414 Section 2.3 latched-boots state), decryption, and
/// scoped-PDU decode.
#[cfg(test)]
pub(crate) fn process_v3_inbound(
    data: Bytes,
    ctx: &V3LocalContext<'_>,
    role: &V3Role<'_>,
) -> Result<V3Inbound> {
    process_prepared_v3_inbound(data, ctx, role, None)
}

pub(crate) fn process_prepared_v3_inbound(
    data: Bytes,
    ctx: &V3LocalContext<'_>,
    role: &V3Role<'_>,
    prepared: Option<Box<super::prepared::PreparedV3>>,
) -> Result<V3Inbound> {
    let source = ctx.source;
    let mut prepared = prepared.filter(|p| p.matches(&data));

    let prepared_users = match (role, prepared.as_deref()) {
        (V3Role::Receiver(context), Some(packet)) if packet.selected_users.is_some() => {
            Some(context.users_for_input(&data, Some(packet))?)
        }
        _ => None,
    };

    let decode = match prepared.as_mut() {
        Some(prepared) => prepared.decode_raw(
            data.clone(),
            ctx.accepted_receive_size,
            source,
            ctx.decode_config,
            &mut None,
        ),
        None => RawV3Message::decode_bounded_with_target(
            data.clone(),
            ctx.accepted_receive_size,
            source,
            ctx.decode_config,
            &mut None,
        ),
    };
    let decoded = match decode {
        Ok(outcome) => outcome,
        Err(e) => {
            // Count the decoder's first failure exactly once (RFC 3412 §7.2).
            if let (Some(mpd), Error::Decode(error)) = (&ctx.mpd, &*e) {
                match error.kind {
                    crate::DecodeErrorKind::UnknownSecurityModel(_) => {
                        mpd.unknown_security_models.fetch_add(1, Ordering::Relaxed);
                    }
                    crate::DecodeErrorKind::InvalidMsgFlags => {
                        mpd.invalid_msgs.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
            return Err(e);
        }
    };
    let trailing_bytes = decoded
        .anomalies
        .iter()
        .find_map(|anomaly| match anomaly {
            crate::DecodeAnomaly::TrailingBytes {
                original_length, ..
            } => Some(*original_length),
            _ => None,
        })
        .unwrap_or(0);
    let authenticated_data = data.slice(..data.len() - trailing_bytes);
    let mut decode_anomalies = decoded.anomalies;
    let msg = decoded.value;
    let security_level = msg.global_data.msg_flags.security_level;
    let usm_params = match prepared.as_mut() {
        Some(prepared) => prepared.decode_usm(&msg, source, ctx.decode_config),
        None => UsmSecurityParams::decode_with_context(
            msg.security_params.clone(),
            msg.security_params_offset,
            source,
            ctx.decode_config,
        ),
    }?;
    decode_anomalies = combine_staged_v3_anomalies(decode_anomalies, usm_params.anomalies);
    let usm_params = usm_params.value;

    let engine_is_local = usm_params.engine_id == *ctx.engine_id;
    if engine_is_local && matches!(role, V3Role::Unclaimed) {
        return Ok(V3Inbound::Ignored);
    }
    let engine_is_valid = validate_engine_id(&usm_params.engine_id).is_ok();
    // Socketless receivers select after header decoding. A classified input
    // already carries the same per-engine binding selected with its credentials.
    let selected = match role {
        V3Role::Receiver(context) if prepared_users.is_none() => Some(context.select_input(
            &usm_params.engine_id,
            &usm_params.username,
            !engine_is_local && security_level.requires_auth(),
        )),
        _ => None,
    };
    let users = selected
        .as_ref()
        .map(|(users, _)| users)
        .or(prepared_users.as_ref())
        .or(ctx.usm_users.as_ref());
    let mut prefix = match &msg.msg_data {
        RawMsgData::Plaintext { data, offset } => {
            PduPrefix::read(data.clone(), *offset, source).ok()
        }
        RawMsgData::Encrypted(_) => None,
    };

    // Route evidence can be recovered with the selected application credentials
    // even when the result will be an authoritative-engine mismatch. Any work
    // here is speculative until the ordered USM path below publishes its result.
    let lookup_user = || {
        let users = users?;
        if engine_is_local {
            users.lookup_local(&usm_params.engine_id, &usm_params.username)
        } else {
            users.lookup(&usm_params.engine_id, &usm_params.username)
        }
    };
    let mut crypto = None;
    let mut user = None;
    if let RawMsgData::Encrypted(_) = &msg.msg_data {
        crypto = prepared
            .as_mut()
            .and_then(|prepared| prepared.crypto.take());
        let mixed_foreign =
            engine_is_valid && !engine_is_local && matches!(role, V3Role::Receiver(_));
        if engine_is_valid && (mixed_foreign || crypto.is_some()) {
            user = lookup_user();
            crypto = crypto.filter(|crypto| {
                user.is_some_and(|user| crypto.matches_user(user, &usm_params.engine_id))
            });
        }
        if mixed_foreign && crypto.is_none() {
            crypto = user.and_then(|user| {
                let keys = user.derive_keys(&usm_params.engine_id).ok()?;
                PreparedCrypto::authenticate_and_decrypt(
                    &data,
                    &authenticated_data,
                    &msg,
                    &usm_params,
                    keys,
                    user.credential_identity(),
                    source,
                )
                .ok()
                .map(|(crypto, _)| crypto)
            });
        }
        // The prefix decoder has no policy-dependent fields and the envelope
        // above has already been accepted under the current receive policy.
        prefix = crypto.as_ref().and_then(|crypto| crypto.prefix);
    }
    let reportable = |prefix: Option<PduPrefix>| {
        prefix.map_or(msg.global_data.msg_flags.reportable, |prefix| {
            prefix.kind.is_confirmed()
        })
    };

    // Encodes the Report for `failure` (counting it first), unauthenticated
    // unless `auth_key` is given (notInTimeWindows, RFC 3414 3.2 Step 7a).
    let fail = |failure: UsmFailure, auth_key: Option<&LocalizedKey>, prefix: Option<PduPrefix>| {
        let count = ctx.stats.count(failure);
        let request_id = prefix.and_then(|prefix| prefix.request_id);
        let message_id = msg.global_data.msg_id;
        // RFC 3412 Section 7.1 Step 3 uses the PDU type when available.
        let report = (|| {
            let Some(clock) = ctx.authoritative_time.filter(|_| reportable(prefix)) else {
                return Ok(None);
            };
            let (engine_boots, engine_time) = clock()?;
            let encoded = encode_v3_report(
                message_id,
                request_id,
                ctx.local_receive_capacity,
                UsmSecurityParams::new(
                    ctx.engine_id.clone(),
                    engine_boots,
                    engine_time,
                    usm_params.username.clone(),
                )?,
                failure.report_oid(),
                count,
                auth_key,
                source,
            )?;
            Ok(crate::response_finalizer::finalize_report(
                encoded,
                ctx.outbound_limit,
                Some(msg.global_data.msg_max_size.as_usize()),
            ))
        })();
        match report {
            Ok(report) => V3Inbound::Failed {
                failure,
                report,
                request_id,
                message_id,
            },
            Err(cause) => V3Inbound::ReportConstructionFailed {
                cause,
                request_id,
                message_id,
            },
        }
    };

    // RFC 3414 Section 3.2 Step 3: engine-ID handling. An empty engine ID is
    // a discovery request (RFC 3414 Section 4). Count both cases as
    // usmStatsUnknownEngineIDs. Do not validate authentication/privacy field
    // relationships here: Steps 3 and 4 take precedence over those semantics.
    if !engine_is_valid {
        tracing::trace!(target: "async_snmp::v3", { snmp.source = %source, length = usm_params.engine_id.len() }, "invalid engine ID");
        return Ok(fail(UsmFailure::UnknownEngineIds, None, prefix));
    }
    if !engine_is_local {
        let accepts_remote = matches!((role, users), (V3Role::Receiver(context), Some(users))
            if context.accepts_remote_engine(users, &usm_params.engine_id));
        if reportable(prefix) || !accepts_remote {
            tracing::trace!(target: "async_snmp::v3", { snmp.source = %source }, "engine ID mismatch");
            return Ok(fail(UsmFailure::UnknownEngineIds, None, prefix));
        }
    }

    // RFC 3414 Section 3.2 Step 4: the user must exist in the local user
    // database regardless of security level.
    let Some(user_config) = user.or_else(lookup_user) else {
        tracing::trace!(target: "async_snmp::v3", { snmp.source = %source }, "unknown user");
        return Ok(fail(UsmFailure::UnknownUserNames, None, prefix));
    };
    // Keys are localized to the message's (authoritative) engine ID: the
    // local engine ID for the authoritative role and informs, the sender's
    // for traps from a remote authoritative engine.
    let (derived_keys, mut plaintext, authenticated) = if let Some(crypto) = crypto {
        (crypto.keys, crypto.plaintext, true)
    } else {
        (
            user_config
                .derive_keys(&usm_params.engine_id)
                .map_err(|e| Error::Config(e.to_string().into()).boxed())?,
            None,
            false,
        )
    };

    // RFC 3414 Section 3.2 Step 5: the user must support the requested
    // security level, checked before authentication (Step 6) and
    // timeliness (Step 7).
    if security_level.requires_auth() {
        let supported = derived_keys.auth_key.is_some()
            && (security_level != SecurityLevel::AuthPriv || derived_keys.priv_key.is_some());
        if !supported {
            tracing::trace!(target: "async_snmp::v3", { snmp.source = %source }, "user does not support requested security level");
            return Ok(fail(UsmFailure::UnsupportedSecLevels, None, prefix));
        }
    }

    if security_level.requires_auth() {
        // RFC 3414 Section 3.2 Step 6: verify authentication. The auth key
        // is guaranteed present by the Step 5 check above.
        let auth_key = derived_keys
            .auth_key
            .as_ref()
            .expect("authenticated message without an auth key is rejected at Step 5");
        if !authenticated {
            let Some((auth_offset, auth_len)) = UsmSecurityParams::find_auth_params_offset(&data)
            else {
                // The USM sequence was structurally decoded above, so this is
                // defensive. At Step 6 an unusable authentication field is
                // authentication failure, not an uncounted local decode error.
                tracing::trace!(target: "async_snmp::v3", { source = %source }, "could not locate authentication parameters");
                return Ok(fail(UsmFailure::WrongDigests, None, prefix));
            };
            if !verify_message(auth_key, &authenticated_data, auth_offset, auth_len)
                .map_err(|_| Error::Auth { target: source }.boxed())?
            {
                tracing::trace!(target: "async_snmp::v3", { snmp.source = %source }, "authentication failed");
                return Ok(fail(UsmFailure::WrongDigests, None, prefix));
            }
        }

        // RFC 3414 Section 3.2 Step 7: timeliness.
        if engine_is_local {
            // Step 7a: this engine is authoritative for the message; local
            // boots must not be latched at maximum (RFC 3414 Section 2.3),
            // boots must match, and time must be within 150 seconds.
            let clock = ctx.authoritative_time.ok_or_else(|| {
                Error::Config(
                    "authenticated local USM processing requires persisted engine state".into(),
                )
                .boxed()
            })?;
            let (engine_boots, engine_time) = clock()?;
            if !in_authoritative_time_window(
                engine_boots,
                engine_time,
                usm_params.engine_boots,
                usm_params.engine_time,
            ) {
                tracing::trace!(target: "async_snmp::v3", { snmp.source = %source, snmp.msg_boots = usm_params.engine_boots, snmp.msg_time = usm_params.engine_time, snmp.our_boots = engine_boots, snmp.our_time = engine_time }, "message outside time window");
                // RFC 3414 Section 3.2 Step 7a: the report must be
                // authenticated at authNoPriv so the sender can authenticate
                // the tuple and apply normal Step 7(b) timeliness processing.
                let report_prefix = prefix.or_else(|| {
                    // The digest already passed. Recover a private PDU's
                    // prefix even on the path with no transport classifier.
                    let RawMsgData::Encrypted(ciphertext) = &msg.msg_data else {
                        return None;
                    };
                    let plaintext = match plaintext.take() {
                        Some(plaintext) => plaintext,
                        None => derived_keys
                            .priv_key
                            .as_ref()?
                            .decrypt(
                                ciphertext,
                                usm_params.engine_boots,
                                usm_params.engine_time,
                                &usm_params.priv_params,
                            )
                            .ok()?,
                    };
                    PduPrefix::read(plaintext, 0, source).ok()
                });
                return Ok(fail(
                    UsmFailure::NotInTimeWindows,
                    Some(auth_key),
                    report_prefix,
                ));
            }
        } else {
            // Step 3 selected remote authority. Step 7b applies even when
            // Step 8 will fail to decrypt or the PDU type remains unknown.
            let clock = selected
                .as_ref()
                .and_then(|(_, clock)| clock.as_ref())
                .or_else(|| prepared.as_ref().and_then(|p| p.remote_clock.as_ref()))
                .ok_or_else(|| {
                    Error::Config("missing remote USM clock for authenticated input".into()).boxed()
                })?;
            let (timely, estimated) = clock.check(usm_params.engine_boots, usm_params.engine_time);
            if !timely {
                if let Some((our_boots, our_time)) = estimated {
                    tracing::trace!(target: "async_snmp::v3", { snmp.source = %source, snmp.msg_boots = usm_params.engine_boots, snmp.msg_time = usm_params.engine_time, snmp.our_boots = our_boots, snmp.our_time = our_time }, "message outside time window");
                }
                return Ok(V3Inbound::RemoteNotInTimeWindow {
                    request_id: prefix.and_then(|prefix| prefix.request_id),
                    message_id: msg.global_data.msg_id,
                });
            }
        }
    }

    // RFC 3414 does not assign a failure counter to extra auth/priv fields at
    // a lower requested security level. Receive permissively after all
    // applicable ordered steps have passed: the fields are bounded by the
    // enclosing message limit, ignored, and made observable through tracing.
    let ignored_auth_params = !security_level.requires_auth() && !usm_params.auth_params.is_empty();
    let ignored_priv_params = !security_level.requires_priv() && !usm_params.priv_params.is_empty();
    if ignored_auth_params || ignored_priv_params {
        tracing::trace!(
            target: "async_snmp::v3",
            {
                snmp.source = %source,
                security_level = ?security_level,
                ignored_auth_params,
                auth_params_length = usm_params.auth_params.len(),
                ignored_priv_params,
                priv_params_length = usm_params.priv_params.len(),
            },
            "ignoring USM fields above requested security level"
        );
    }

    // Parse (and for authPriv decrypt) the scoped PDU only after every
    // security check has passed. The msgData form is tied to the received
    // privacy flag by RawV3Message::decode, so the match is total.
    let scoped_outcome = match &msg.msg_data {
        RawMsgData::Encrypted(encrypted_data) => {
            let priv_key = derived_keys
                .priv_key
                .as_ref()
                .expect("authPriv without a privacy key is rejected at Step 5");
            let decrypt = match plaintext.take() {
                Some(plaintext) => Ok(plaintext),
                None => priv_key.decrypt(
                    encrypted_data,
                    usm_params.engine_boots,
                    usm_params.engine_time,
                    &usm_params.priv_params,
                ),
            };
            let decrypted = match decrypt {
                Ok(data) => data,
                Err(_) => {
                    tracing::trace!(target: "async_snmp::v3", { source = %source }, "decryption failed");
                    return Ok(fail(UsmFailure::DecryptionErrors, None, prefix));
                }
            };

            decode_scoped_pdu(
                decrypted,
                0,
                source,
                Some(priv_key.protocol()),
                ctx.decode_config,
            )?
        }
        RawMsgData::Plaintext { data, offset } => {
            decode_scoped_pdu(data.clone(), *offset, source, None, ctx.decode_config)?
        }
    };
    decode_anomalies = combine_staged_v3_anomalies(decode_anomalies, scoped_outcome.anomalies);
    let scoped_pdu = scoped_outcome.value;

    // RFC 3412 §7.2 step 7: raw decoding retains unsupported tags, but
    // command syntax must be valid before dispatch to either receiving role.
    let pdu = &scoped_pdu.pdu;
    if pdu.pdu_type().is_command() && pdu.has_unsupported_command_values(crate::Version::V3) {
        if let Some(mpd) = &ctx.mpd {
            mpd.asn_parse_errs.fetch_add(1, Ordering::Relaxed);
        }
        return Ok(V3Inbound::MalformedCommand {
            request_id: pdu.request_id,
            message_id: msg.global_data.msg_id,
        });
    }

    Ok(V3Inbound::Message(Box::new(V3InboundMessage {
        global_data: msg.global_data,
        usm_params,
        scoped_pdu,
        security_level,
        derived_keys,
        decode_anomalies,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usm_report_counter_wraps_at_counter32_rollover() {
        let stats = UsmStats::default();
        stats
            .unknown_engine_ids
            .store(u32::MAX - 1, Ordering::Relaxed);

        assert_eq!(stats.count(UsmFailure::UnknownEngineIds), u32::MAX);
        assert_eq!(stats.count(UsmFailure::UnknownEngineIds), 0);
        assert_eq!(stats.unknown_engine_ids.load(Ordering::Relaxed), 0);
    }
    use crate::message::{MsgFlags, MsgGlobalData, V3Message};
    use crate::pdu::{Pdu, PduType};

    fn local_engine_id() -> Bytes {
        Bytes::from_static(b"\x80\x00\x00\x00\x01local")
    }

    fn test_ctx<'a>(
        engine_id: &'a Bytes,
        usm_users: &HashMap<Bytes, UsmUser>,
        stats: &'a UsmStats,
        mpd: Option<MpdCounters<'a>>,
    ) -> V3LocalContext<'a> {
        let users = usm_users.values().cloned().map(|user| {
            if user.auth_protocol().is_some() {
                super::super::UsmUserEntry::for_engine(
                    engine_id.clone(),
                    user.localize(engine_id.clone()).unwrap(),
                )
                .unwrap()
            } else {
                super::super::UsmUserEntry::new(user)
            }
        });
        V3LocalContext {
            engine_id,
            authoritative_time: Some(&|| Ok((7, 1000))),
            local_receive_capacity: MessageSize::new(8192).unwrap(),
            accepted_receive_size: crate::UDP_RECEIVE_LIMITS.accepted(),
            decode_config: crate::DecodeConfig::default(),
            outbound_limit: 8192,
            usm_users: Some(
                super::super::UsmSecurityContext::new(users)
                    .unwrap()
                    .snapshot(),
            ),
            stats,
            mpd,
            source: "127.0.0.1:9999".parse().unwrap(),
        }
    }

    /// Build a plaintext noAuthNoPriv V3 message carrying a GetRequest.
    fn build_msg(engine_id: &[u8], username: &[u8], reportable: bool) -> Bytes {
        build_msg_with_pdu(engine_id, username, reportable, Pdu::get_request(42, &[]))
    }

    fn build_msg_with_pdu(engine_id: &[u8], username: &[u8], reportable: bool, pdu: Pdu) -> Bytes {
        let global = MsgGlobalData::new(
            1,
            crate::MessageSize::new(65507).unwrap(),
            MsgFlags::new(SecurityLevel::NoAuthNoPriv, reportable),
        )
        .unwrap();
        let usm = if engine_id.is_empty() {
            UsmSecurityParams::discovery()
        } else {
            UsmSecurityParams::new(
                Bytes::copy_from_slice(engine_id),
                0,
                0,
                Bytes::copy_from_slice(username),
            )
            .unwrap()
        };
        let scoped = ScopedPdu::new(Bytes::copy_from_slice(engine_id), Bytes::new(), pdu);
        V3Message::new(global, usm.encode().unwrap(), scoped)
            .unwrap()
            .encode()
            .unwrap()
    }

    /// Build a structurally valid message without applying outbound USM field
    /// relationship validation. This models contradictory peer input for the
    /// RFC 3414 Section 3.2 precedence tests.
    fn build_raw_usm_msg(
        engine_id: &[u8],
        username: &[u8],
        level: SecurityLevel,
        reportable: bool,
        auth_params: &[u8],
        priv_params: &[u8],
    ) -> Bytes {
        let global = MsgGlobalData::new(
            1,
            crate::MessageSize::new(65507).unwrap(),
            MsgFlags::new(level, reportable),
        )
        .unwrap();
        let mut usm = crate::ber::EncodeBuf::new();
        usm.push_sequence(|buf| {
            buf.push_octet_string(priv_params)?;
            buf.push_octet_string(auth_params)?;
            buf.push_octet_string(username)?;
            buf.push_integer(1000);
            buf.push_integer(7);
            buf.push_octet_string(engine_id)
        })
        .unwrap();

        let mut message = crate::ber::EncodeBuf::new();
        message
            .push_sequence(|buf| {
                if level.requires_priv() {
                    buf.push_octet_string(b"ciphertext")?;
                } else {
                    let scoped = ScopedPdu::new(
                        Bytes::copy_from_slice(engine_id),
                        Bytes::new(),
                        Pdu::get_request(42, &[]),
                    )
                    .encode_to_bytes()
                    .unwrap();
                    buf.push_bytes(&scoped);
                }
                buf.push_octet_string(&usm.finish())?;
                global.encode(buf).unwrap();
                buf.push_integer(3);
                Ok(())
            })
            .unwrap();
        message.finish()
    }

    fn assert_report(
        outcome: V3Inbound,
        expected_failure: UsmFailure,
        expected_oid: Oid,
        expected_count: u32,
    ) {
        let V3Inbound::Failed {
            failure, report, ..
        } = outcome
        else {
            panic!("expected USM failure");
        };
        assert_eq!(failure, expected_failure);
        let report = V3Message::decode(
            report.expect("reportable failure gets a Report"),
            crate::DecodeConfig::default(),
        )
        .unwrap()
        .value;
        let pdu = report.pdu().expect("failure Report is plaintext");
        assert_eq!(pdu.pdu_type(), PduType::Report);
        assert_eq!(pdu.varbinds.len(), 1);
        assert_eq!(pdu.varbinds[0].oid, expected_oid);
        assert_eq!(
            pdu.varbinds[0].value,
            crate::Value::Counter32(expected_count)
        );
    }

    /// Patch the first occurrence of `pattern` in `data` at `offset` within
    /// the pattern to `value`.
    fn patch(data: &Bytes, pattern: &[u8], offset: usize, value: u8) -> Bytes {
        let mut bytes = data.to_vec();
        let pos = bytes
            .windows(pattern.len())
            .position(|w| w == pattern)
            .expect("pattern not found");
        bytes[pos + offset] = value;
        Bytes::from(bytes)
    }

    /// RFC 3412 §7.2 step 5: msgFlags with priv-without-auth (0x02) is
    /// counted as snmpInvalidMsgs before the message is discarded.
    #[test]
    fn test_invalid_msg_flags_counts_snmp_invalid_msgs() {
        let engine_id = local_engine_id();
        let users = HashMap::new();
        let stats = UsmStats::default();
        let invalid_msgs = AtomicU32::new(0);
        let unknown_models = AtomicU32::new(0);
        let asn_parse_errs = AtomicU32::new(0);
        let ctx = test_ctx(
            &engine_id,
            &users,
            &stats,
            Some(MpdCounters {
                invalid_msgs: &invalid_msgs,
                unknown_security_models: &unknown_models,
                asn_parse_errs: &asn_parse_errs,
            }),
        );

        // noAuthNoPriv reportable=true encodes msgFlags 0x04; patch to 0x02.
        let data = build_msg(&engine_id, b"user", true);
        let data = patch(&data, &[0x04, 0x01, 0x04], 2, 0x02);

        let result = process_v3_inbound(data, &ctx, &V3Role::Authoritative);
        assert!(result.is_err(), "invalid msgFlags must be discarded");
        assert_eq!(invalid_msgs.load(Ordering::Relaxed), 1);
        assert_eq!(unknown_models.load(Ordering::Relaxed), 0);
        assert_eq!(asn_parse_errs.load(Ordering::Relaxed), 0);
    }

    /// RFC 3412 §7.2 step 4: an unrecognized msgSecurityModel is counted
    /// as snmpUnknownSecurityModels before the message is discarded.
    #[test]
    fn test_unknown_security_model_counts_snmp_unknown_security_models() {
        let engine_id = local_engine_id();
        let users = HashMap::new();
        let stats = UsmStats::default();
        let invalid_msgs = AtomicU32::new(0);
        let unknown_models = AtomicU32::new(0);
        let asn_parse_errs = AtomicU32::new(0);
        let ctx = test_ctx(
            &engine_id,
            &users,
            &stats,
            Some(MpdCounters {
                invalid_msgs: &invalid_msgs,
                unknown_security_models: &unknown_models,
                asn_parse_errs: &asn_parse_errs,
            }),
        );

        // msgSecurityModel INTEGER 3 follows the msgFlags octet string;
        // patch the model to 99.
        let data = build_msg(&engine_id, b"user", true);
        let data = patch(&data, &[0x04, 0x01, 0x04, 0x02, 0x01, 0x03], 5, 99);

        let result = process_v3_inbound(data, &ctx, &V3Role::Authoritative);
        assert!(result.is_err(), "unknown security model must be discarded");
        assert_eq!(unknown_models.load(Ordering::Relaxed), 1);
        assert_eq!(invalid_msgs.load(Ordering::Relaxed), 0);
        assert_eq!(asn_parse_errs.load(Ordering::Relaxed), 0);
    }

    /// RFC 3414 Section 4: an empty engine ID is a discovery request and is
    /// answered with a usmStatsUnknownEngineIDs Report carrying the local
    /// engine ID.
    #[test]
    fn test_discovery_produces_unknown_engine_ids_report() {
        let engine_id = local_engine_id();
        let users = HashMap::new();
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);

        let data = V3Message::discovery_request(5, crate::UDP_RECEIVE_LIMITS.advertised())
            .unwrap()
            .encode()
            .unwrap();
        let request = V3Message::decode(data.clone(), crate::DecodeConfig::default())
            .unwrap()
            .value;
        assert_ne!(
            request.global_data.msg_max_size, ctx.local_receive_capacity,
            "test requires distinct requester and local capacities"
        );
        let outcome = process_v3_inbound(data, &ctx, &V3Role::Authoritative).unwrap();

        let V3Inbound::Failed {
            failure, report, ..
        } = outcome
        else {
            panic!("discovery must fail USM processing");
        };
        assert_eq!(failure, UsmFailure::UnknownEngineIds);
        assert_eq!(stats.unknown_engine_ids.load(Ordering::Relaxed), 1);

        let report = V3Message::decode(
            report.expect("reportable message gets a report"),
            crate::DecodeConfig::default(),
        )
        .unwrap()
        .value;
        assert_eq!(report.global_data.msg_id, 5);
        assert_eq!(
            report.global_data.msg_max_size, 8192,
            "Report must advertise the local receive capacity, not the requester's value"
        );
        let report_usm = UsmSecurityParams::decode(
            report.security_params.clone(),
            crate::DecodeConfig::default(),
        )
        .unwrap()
        .value;
        assert_eq!(report_usm.engine_id, engine_id);
        assert_eq!(report_usm.engine_boots, 7);
        let pdu = report.pdu().unwrap();
        assert_eq!(pdu.pdu_type(), PduType::Report);
        assert_eq!(pdu.varbinds[0].oid, report_oids::unknown_engine_ids());
    }

    #[test]
    fn report_clock_error_preserves_original_cause_and_wire_ids() {
        let engine_id = local_engine_id();
        let stats = UsmStats::default();
        let mut context = test_ctx(&engine_id, &HashMap::new(), &stats, None);
        let clock = || {
            Err(Error::Network {
                target: context.source,
                source: std::io::Error::other("test Report clock cause"),
            }
            .boxed())
        };
        context.authoritative_time = Some(&clock);
        let outcome =
            process_v3_inbound(build_msg(b"", b"", true), &context, &V3Role::Authoritative)
                .unwrap();
        let V3Inbound::ReportConstructionFailed {
            cause,
            request_id,
            message_id,
        } = outcome
        else {
            panic!("expected Report construction failure");
        };
        assert_eq!(message_id, 1);
        assert_eq!(request_id, Some(42));
        let Error::Network { source, .. } = *cause else {
            panic!("expected original clock error")
        };
        assert_eq!(source.to_string(), "test Report clock cause");
        assert_eq!(stats.unknown_engine_ids.load(Ordering::Relaxed), 1);
    }

    /// RFC 3414 Section 3.2 Step 3 precedes field semantics: even an empty
    /// engine ID carrying auth/priv material at noAuthNoPriv is counted and
    /// reported as unknownEngineID.
    #[test]
    fn empty_engine_id_precedes_contradictory_usm_fields() {
        let engine_id = local_engine_id();
        let users = HashMap::new();
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let data = build_raw_usm_msg(
            b"",
            b"unexpected",
            SecurityLevel::NoAuthNoPriv,
            true,
            b"unexpected-auth",
            b"unexpected-priv",
        );

        let outcome = process_v3_inbound(data, &ctx, &V3Role::Authoritative).unwrap();
        assert_report(
            outcome,
            UsmFailure::UnknownEngineIds,
            report_oids::unknown_engine_ids(),
            1,
        );
        assert_eq!(stats.unknown_engine_ids.load(Ordering::Relaxed), 1);
        assert_eq!(stats.unknown_usernames.load(Ordering::Relaxed), 0);
        assert_eq!(stats.wrong_digests.load(Ordering::Relaxed), 0);
        assert_eq!(stats.decryption_errors.load(Ordering::Relaxed), 0);
    }

    /// The authoritative engine's Step 3 foreign-ID failure likewise wins
    /// over missing fields required by authPriv.
    #[test]
    fn foreign_engine_id_precedes_missing_auth_priv_fields() {
        let engine_id = local_engine_id();
        let users = HashMap::new();
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let data = build_raw_usm_msg(
            b"\x80\x00\x00\x00\x01remote",
            b"nobody",
            SecurityLevel::AuthPriv,
            true,
            b"",
            b"",
        );

        let outcome = process_v3_inbound(data, &ctx, &V3Role::Authoritative).unwrap();
        assert_report(
            outcome,
            UsmFailure::UnknownEngineIds,
            report_oids::unknown_engine_ids(),
            1,
        );
        assert_eq!(stats.unknown_engine_ids.load(Ordering::Relaxed), 1);
        assert_eq!(stats.unknown_usernames.load(Ordering::Relaxed), 0);
        assert_eq!(stats.unsupported_sec_levels.load(Ordering::Relaxed), 0);
        assert_eq!(stats.wrong_digests.load(Ordering::Relaxed), 0);
        assert_eq!(stats.decryption_errors.load(Ordering::Relaxed), 0);
    }

    /// The clear flag of an opaque packet selects the remote failure path.
    /// Step 4 unknown-user processing precedes contradictory required fields.
    #[test]
    fn receiver_unknown_user_precedes_missing_auth_priv_fields() {
        let engine_id = local_engine_id();
        let users = HashMap::new();
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let data = build_raw_usm_msg(
            b"\x80\x00\x00\x00\x01remote",
            b"nobody",
            SecurityLevel::AuthPriv,
            false,
            b"",
            b"",
        );
        let security = crate::UsmSecurityContext::with_trap_engine_discovery(
            [],
            crate::v3::DEFAULT_REMOTE_ENGINE_LIMIT,
        )
        .unwrap();
        let role = V3Role::Receiver(&security);

        let outcome = process_v3_inbound(data, &ctx, &role).unwrap();
        assert!(matches!(
            outcome,
            V3Inbound::Failed {
                failure: UsmFailure::UnknownUserNames,
                report: None,
                ..
            }
        ));
        assert!(
            security
                .remote_engines()
                .lock()
                .unwrap()
                .discovered
                .is_empty()
        );
        assert_eq!(stats.unknown_engine_ids.load(Ordering::Relaxed), 0);
        assert_eq!(stats.unknown_usernames.load(Ordering::Relaxed), 1);
        assert_eq!(stats.unsupported_sec_levels.load(Ordering::Relaxed), 0);
        assert_eq!(stats.wrong_digests.load(Ordering::Relaxed), 0);
        assert_eq!(stats.decryption_errors.load(Ordering::Relaxed), 0);
    }

    /// RFC 3414 Step 4 wins once the engine ID is local, irrespective of
    /// contradictory security fields.
    #[test]
    fn local_engine_unknown_user_precedes_missing_auth_priv_fields() {
        let engine_id = local_engine_id();
        let users = HashMap::new();
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let data = build_raw_usm_msg(
            &engine_id,
            b"nobody",
            SecurityLevel::AuthPriv,
            true,
            b"",
            b"",
        );

        let outcome = process_v3_inbound(data, &ctx, &V3Role::Authoritative).unwrap();
        assert_report(
            outcome,
            UsmFailure::UnknownUserNames,
            report_oids::unknown_user_names(),
            1,
        );
        assert_eq!(stats.unknown_engine_ids.load(Ordering::Relaxed), 0);
        assert_eq!(stats.unknown_usernames.load(Ordering::Relaxed), 1);
        assert_eq!(stats.unsupported_sec_levels.load(Ordering::Relaxed), 0);
        assert_eq!(stats.wrong_digests.load(Ordering::Relaxed), 0);
        assert_eq!(stats.decryption_errors.load(Ordering::Relaxed), 0);
    }

    /// RFC 3414 Step 5 precedes authentication/privacy field processing.
    #[test]
    fn local_engine_unsupported_level_precedes_missing_auth_priv_fields() {
        let engine_id = local_engine_id();
        let mut users = HashMap::new();
        users.insert(Bytes::from_static(b"user"), UsmUser::new("user"));
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let data = build_raw_usm_msg(&engine_id, b"user", SecurityLevel::AuthPriv, true, b"", b"");

        let outcome = process_v3_inbound(data, &ctx, &V3Role::Authoritative).unwrap();
        assert_report(
            outcome,
            UsmFailure::UnsupportedSecLevels,
            report_oids::unsupported_sec_levels(),
            1,
        );
        assert_eq!(stats.unsupported_sec_levels.load(Ordering::Relaxed), 1);
        assert_eq!(stats.wrong_digests.load(Ordering::Relaxed), 0);
        assert_eq!(stats.decryption_errors.load(Ordering::Relaxed), 0);
    }

    /// At RFC 3414 Step 6, missing authentication material is a wrong digest;
    /// an extra privacy field cannot turn it into an earlier generic error.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn local_engine_missing_auth_with_extra_priv_counts_wrong_digest() {
        use crate::v3::AuthProtocol;

        let engine_id = local_engine_id();
        let mut users = HashMap::new();
        users.insert(
            Bytes::from_static(b"user"),
            UsmUser::new("user")
                .auth(AuthProtocol::Sha256, b"auth-password")
                .unwrap(),
        );
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let data = build_raw_usm_msg(
            &engine_id,
            b"user",
            SecurityLevel::AuthNoPriv,
            true,
            b"",
            b"unexpected-priv",
        );

        let outcome = process_v3_inbound(data, &ctx, &V3Role::Authoritative).unwrap();
        assert_report(
            outcome,
            UsmFailure::WrongDigests,
            report_oids::wrong_digests(),
            1,
        );
        assert_eq!(stats.wrong_digests.load(Ordering::Relaxed), 1);
        assert_eq!(stats.decryption_errors.load(Ordering::Relaxed), 0);
    }

    /// An extra bounded privacy field does not invalidate an authNoPriv message
    /// once the required authentication and timeliness checks succeed.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn authenticated_no_priv_message_permits_extra_privacy_field() {
        use crate::v3::AuthProtocol;

        let engine_id = local_engine_id();
        let user = UsmUser::new("user")
            .auth(AuthProtocol::Sha256, b"auth-password")
            .unwrap();
        let keys = user.derive_keys(&engine_id).unwrap();
        let auth_key = keys.auth_key.as_ref().unwrap();
        let mut users = HashMap::new();
        users.insert(Bytes::from_static(b"user"), user);
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let mut data = build_raw_usm_msg(
            &engine_id,
            b"user",
            SecurityLevel::AuthNoPriv,
            true,
            &vec![0; auth_key.mac_len()],
            b"ignored-privacy",
        )
        .to_vec();
        let (auth_offset, auth_len) = UsmSecurityParams::find_auth_params_offset(&data).unwrap();
        crate::v3::auth::authenticate_message(auth_key, &mut data, auth_offset, auth_len).unwrap();

        let outcome = process_v3_inbound(data.into(), &ctx, &V3Role::Authoritative).unwrap();
        let V3Inbound::Message(message) = outcome else {
            panic!("valid authNoPriv message with an extra privacy field must be accepted");
        };
        assert_eq!(message.security_level, SecurityLevel::AuthNoPriv);
        assert_eq!(
            message.usm_params.priv_params,
            b"ignored-privacy".as_slice()
        );
        assert_eq!(stats.wrong_digests.load(Ordering::Relaxed), 0);
        assert_eq!(stats.not_in_time_windows.load(Ordering::Relaxed), 0);
        assert_eq!(stats.decryption_errors.load(Ordering::Relaxed), 0);
    }

    /// Once authentication and timeliness pass, malformed required privacy
    /// material is RFC 3414 Step 8 decryptionError.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn local_engine_malformed_privacy_material_counts_decryption_error() {
        use crate::v3::{AuthProtocol, PrivProtocol};

        let engine_id = local_engine_id();
        let user = UsmUser::new("user")
            .auth_priv(
                AuthProtocol::Sha256,
                b"auth-password",
                PrivProtocol::Aes128,
                b"priv-password",
            )
            .unwrap();
        let keys = user.derive_keys(&engine_id).unwrap();
        let auth_key = keys.auth_key.as_ref().unwrap();
        let mut users = HashMap::new();
        users.insert(Bytes::from_static(b"user"), user);
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let mut data = build_raw_usm_msg(
            &engine_id,
            b"user",
            SecurityLevel::AuthPriv,
            true,
            &vec![0; auth_key.mac_len()],
            b"bad",
        )
        .to_vec();
        let (auth_offset, auth_len) = UsmSecurityParams::find_auth_params_offset(&data).unwrap();
        crate::v3::auth::authenticate_message(auth_key, &mut data, auth_offset, auth_len).unwrap();

        let outcome = process_v3_inbound(data.into(), &ctx, &V3Role::Authoritative).unwrap();
        assert_report(
            outcome,
            UsmFailure::DecryptionErrors,
            report_oids::decryption_errors(),
            1,
        );
        assert_eq!(stats.wrong_digests.load(Ordering::Relaxed), 0);
        assert_eq!(stats.not_in_time_windows.load(Ordering::Relaxed), 0);
        assert_eq!(stats.decryption_errors.load(Ordering::Relaxed), 1);
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn remote_timeliness_precedes_decryption_after_authority_selection() {
        use crate::v3::{AuthProtocol, PrivProtocol, SaltCounter, UsmConfig};

        let foreign = b"remote-sender-engine";
        let security = UsmConfig::new("user")
            .auth_priv(
                AuthProtocol::Sha256,
                b"auth-password",
                PrivProtocol::Aes128,
                b"priv-password",
            )
            .unwrap();
        let keys = security.derive_keys(foreign).unwrap();
        let auth_key = keys.auth_key.as_ref().unwrap();
        let users = HashMap::from([(
            Bytes::from_static(b"user"),
            UsmUser::new("user")
                .auth_priv(
                    AuthProtocol::Sha256,
                    b"auth-password",
                    PrivProtocol::Aes128,
                    b"priv-password",
                )
                .unwrap(),
        )]);
        let engine_id = local_engine_id();
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &HashMap::new(), &stats, None);
        let security_context = crate::UsmSecurityContext::with_trap_engine_discovery(
            users.into_values().map(crate::UsmUserEntry::new),
            crate::v3::DEFAULT_REMOTE_ENGINE_LIMIT,
        )
        .unwrap();
        let role = V3Role::Receiver(&security_context);
        let trap = crate::NotificationPdu::trap_v2(
            crate::Version::V3,
            42,
            1000,
            &crate::notification::oids::cold_start(),
            vec![],
        )
        .unwrap();
        let trap: Bytes = crate::v3::encode::encode_v3_message(
            &trap.into_raw(),
            71,
            foreign,
            6,
            1000,
            &security,
            Some(&keys),
            Some(&SaltCounter::from_value(1)),
            None,
            None,
            false,
            crate::UDP_RECEIVE_LIMITS.advertised(),
        )
        .unwrap()
        .into();
        assert!(matches!(
            process_v3_inbound(trap.clone(), &ctx, &role).unwrap(),
            V3Inbound::Message(_)
        ));

        // The AES salt is malformed, so only the flag can select authority.
        let opaque = |reportable, boots, valid_digest| {
            let data = build_raw_usm_msg(
                foreign,
                b"user",
                SecurityLevel::AuthPriv,
                reportable,
                &vec![0; auth_key.mac_len()],
                b"bad",
            );
            let mut data = patch(&data, &[2, 1, 7, 2, 2, 3, 0xe8], 2, boots).to_vec();
            if valid_digest {
                let (offset, len) = UsmSecurityParams::find_auth_params_offset(&data).unwrap();
                crate::v3::auth::authenticate_message(auth_key, &mut data, offset, len).unwrap();
            }
            process_v3_inbound(data.into(), &ctx, &role).unwrap()
        };
        let V3Inbound::Failed {
            failure, report, ..
        } = opaque(true, 7, true)
        else {
            panic!("expected a local unknown-engine failure");
        };
        assert_eq!(failure, UsmFailure::UnknownEngineIds);
        let report = V3Message::decode(report.unwrap(), crate::DecodeConfig::DEFAULT)
            .unwrap()
            .value;
        assert_eq!(report.pdu().unwrap().request_id, 0);
        assert!(matches!(
            opaque(false, 7, false),
            V3Inbound::Failed {
                failure: UsmFailure::WrongDigests,
                report: None,
                ..
            }
        ));
        // Neither the local unknown-engine path nor a failed HMAC moved the clock.
        assert!(matches!(
            process_v3_inbound(trap.clone(), &ctx, &role).unwrap(),
            V3Inbound::Message(_)
        ));
        assert!(matches!(
            opaque(false, 7, true),
            V3Inbound::Failed {
                failure: UsmFailure::DecryptionErrors,
                report: None,
                ..
            }
        ));
        assert!(matches!(
            process_v3_inbound(trap, &ctx, &role).unwrap(),
            V3Inbound::RemoteNotInTimeWindow {
                request_id: Some(42),
                ..
            }
        ));
        assert!(matches!(
            opaque(false, 6, true),
            V3Inbound::RemoteNotInTimeWindow {
                request_id: None,
                ..
            }
        ));
        assert_eq!(
            stats.snapshot(),
            UsmStatsSnapshot {
                unknown_engine_ids: 1,
                wrong_digests: 1,
                decryption_errors: 1,
                ..UsmStatsSnapshot::default()
            }
        );
    }

    /// Once valid authPriv input reaches scoped-PDU parsing, any structural
    /// failure is measured in decrypted plaintext rather than packet bytes.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn inbound_decrypted_scoped_pdu_error_uses_plaintext_origin() {
        use crate::error::DecodeErrorOrigin;
        use crate::v3::{AuthProtocol, PrivProtocol, SaltCounter, UsmConfig};

        let engine_id = local_engine_id();
        let user = UsmUser::new("user")
            .auth_priv(
                AuthProtocol::Sha256,
                b"auth-password",
                PrivProtocol::Aes128,
                b"priv-password",
            )
            .unwrap();
        let security = UsmConfig::new("user")
            .auth_priv(
                AuthProtocol::Sha256,
                b"auth-password",
                PrivProtocol::Aes128,
                b"priv-password",
            )
            .unwrap();
        let keys = security.derive_keys(&engine_id).unwrap();
        let auth_key = keys.auth_key.as_ref().unwrap();
        let mut users = HashMap::new();
        users.insert(Bytes::from_static(b"user"), user);
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let mut data = crate::v3::encode::encode_v3_message(
            &Pdu::get_request(42, &[]),
            1,
            &engine_id,
            7,
            1000,
            &security,
            Some(&keys),
            Some(&SaltCounter::from_value(1)),
            None,
            None,
            true,
            crate::UDP_RECEIVE_LIMITS.advertised(),
        )
        .unwrap();
        let raw = RawV3Message::decode(
            Bytes::copy_from_slice(&data),
            crate::DecodeConfig::default(),
        )
        .unwrap()
        .value;
        let RawMsgData::Encrypted(ciphertext) = raw.msg_data else {
            panic!("authPriv encoder must produce ciphertext");
        };
        let ciphertext_offset = data
            .windows(ciphertext.len())
            .position(|window| window == ciphertext.as_ref())
            .unwrap();
        data[ciphertext_offset..ciphertext_offset + ciphertext.len()].fill(0);
        let (auth_offset, auth_len) = UsmSecurityParams::find_auth_params_offset(&data).unwrap();
        data[auth_offset..auth_offset + auth_len].fill(0);
        crate::v3::auth::authenticate_message(auth_key, &mut data, auth_offset, auth_len).unwrap();

        let error = match process_v3_inbound(data.into(), &ctx, &V3Role::Authoritative) {
            Err(error) => error,
            Ok(_) => panic!("malformed decrypted scoped PDU must fail"),
        };
        assert!(matches!(&*error, Error::Decode(error)
            if error.origin == DecodeErrorOrigin::DecryptedScopedPdu
                && error.peer == Some(ctx.source)));
    }

    /// Lower-level extra fields have no RFC 3414 failure counter. Once the
    /// ordered engine and user checks pass, bounded extra fields are ignored.
    #[test]
    fn local_no_auth_message_permits_bounded_extra_security_fields() {
        let engine_id = local_engine_id();
        let mut users = HashMap::new();
        users.insert(Bytes::from_static(b"user"), UsmUser::new("user"));
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let data = build_raw_usm_msg(
            &engine_id,
            b"user",
            SecurityLevel::NoAuthNoPriv,
            true,
            b"ignored-auth",
            b"ignored-priv",
        );

        let outcome = process_v3_inbound(data, &ctx, &V3Role::Authoritative).unwrap();
        assert!(matches!(outcome, V3Inbound::Message(_)));
        assert_eq!(stats.unknown_engine_ids.load(Ordering::Relaxed), 0);
        assert_eq!(stats.unknown_usernames.load(Ordering::Relaxed), 0);
        assert_eq!(stats.unsupported_sec_levels.load(Ordering::Relaxed), 0);
        assert_eq!(stats.wrong_digests.load(Ordering::Relaxed), 0);
        assert_eq!(stats.decryption_errors.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn report_exact_limit_minus_one_limit_and_plus_one() {
        let engine_id = local_engine_id();
        let users = HashMap::new();

        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let outcome =
            process_v3_inbound(build_msg(b"", b"", true), &ctx, &V3Role::Authoritative).unwrap();
        let V3Inbound::Failed {
            report: Some(report),
            ..
        } = outcome
        else {
            panic!("discovery must produce a Report with the unrestricted limit");
        };
        let exact = report.len();

        for (limit, report_fits) in [(exact - 1, false), (exact, true), (exact + 1, true)] {
            let stats = UsmStats::default();
            let mut ctx = test_ctx(&engine_id, &users, &stats, None);
            ctx.outbound_limit = limit;
            let outcome =
                process_v3_inbound(build_msg(b"", b"", true), &ctx, &V3Role::Authoritative)
                    .unwrap();
            let V3Inbound::Failed {
                failure, report, ..
            } = outcome
            else {
                panic!("discovery must fail USM processing");
            };
            assert_eq!(failure, UsmFailure::UnknownEngineIds);
            assert_eq!(
                report.is_some(),
                report_fits,
                "limit {limit}, exact {exact}"
            );
            assert_eq!(stats.unknown_engine_ids.load(Ordering::Relaxed), 1);
        }
    }

    /// RFC 3412 Section 7.1 Step 3: with reportable=false the counter is
    /// still incremented but no Report is generated.
    #[test]
    fn test_unreportable_failure_counts_without_report() {
        let engine_id = local_engine_id();
        let users = HashMap::new();
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);

        let data = build_raw_usm_msg(
            &engine_id,
            b"nobody",
            SecurityLevel::AuthPriv,
            false,
            b"",
            b"",
        );
        let outcome = process_v3_inbound(data, &ctx, &V3Role::Authoritative).unwrap();

        let V3Inbound::Failed {
            failure, report, ..
        } = outcome
        else {
            panic!("unknown user must fail USM processing");
        };
        assert_eq!(failure, UsmFailure::UnknownUserNames);
        assert!(
            report.is_none(),
            "reportable=false must suppress the report"
        );
        assert_eq!(stats.unknown_usernames.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn malformed_request_id_preserves_the_confirmed_class_for_reports() {
        let engine_id = local_engine_id();
        let users = HashMap::new();
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let message = build_msg(b"foreign-engine", b"user", true);
        // Simulate a peer clearing reportableFlag on a confirmed PDU.
        let message = patch(&message, &[0x04, 0x01, 0x04, 0x02, 0x01, 0x03], 2, 0);
        let message = patch(&message, &[0x02, 0x01, 42, 0x02, 0x01, 0], 0, 0x04);
        let V3Inbound::Failed {
            failure: UsmFailure::UnknownEngineIds,
            report: Some(report),
            ..
        } = process_v3_inbound(message, &ctx, &V3Role::Authoritative).unwrap()
        else {
            panic!("confirmed PDU type must be usable without a request ID");
        };
        let report = V3Message::decode(report, crate::DecodeConfig::DEFAULT)
            .unwrap()
            .value;
        assert_eq!(report.pdu().unwrap().request_id, 0);
    }

    /// RFC 3414 Section 3.2 Step 6 precedes scoped-PDU parsing: a message
    /// whose digest fails must be answered with usmStatsWrongDigests even
    /// when its plaintext scoped PDU is malformed garbage. Parsing the
    /// plaintext before authentication would turn this into a bare decode
    /// error and skip the counter and Report.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn test_wrong_digest_reported_before_plaintext_pdu_parse() {
        use crate::ber::EncodeBuf;
        use crate::v3::AuthProtocol;

        let engine_id = local_engine_id();
        let mut users = HashMap::new();
        users.insert(
            Bytes::from_static(b"user"),
            UsmUser::new("user")
                .auth(AuthProtocol::Sha1, "authpass12345678")
                .unwrap(),
        );
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);

        let usm = UsmSecurityParams::new(engine_id.clone(), 7, 1000, Bytes::from_static(b"user"))
            .unwrap()
            .with_auth_params(vec![0xAA; 12])
            .unwrap(); // not a valid HMAC
        let mut buf = EncodeBuf::new();
        buf.push_sequence(|buf| {
            // msgData: SEQUENCE TLV wrapping garbage, not a parsable ScopedPDU
            buf.push_sequence(|buf| {
                buf.push_bytes(&[0xDE, 0xAD, 0xBE, 0xEF]);
                Ok(())
            })?;
            buf.push_octet_string(&usm.encode().unwrap())?;
            crate::message::MsgGlobalData::new(
                1,
                crate::MessageSize::new(65507).unwrap(),
                MsgFlags::new(SecurityLevel::AuthNoPriv, true),
            )
            .unwrap()
            .encode(buf)
            .unwrap();
            buf.push_integer(3);
            Ok(())
        })
        .unwrap();
        let data = buf.finish();

        let outcome = process_v3_inbound(data, &ctx, &V3Role::Authoritative).unwrap();
        let V3Inbound::Failed {
            failure, report, ..
        } = outcome
        else {
            panic!("failed authentication must be a USM failure, not a decode error");
        };
        assert_eq!(failure, UsmFailure::WrongDigests);
        assert!(report.is_some(), "reportable message gets a report");
        assert_eq!(stats.wrong_digests.load(Ordering::Relaxed), 1);
    }

    fn build_raw_msg_with_engine_id(engine_id: &[u8]) -> Bytes {
        let global = MsgGlobalData::new(
            1,
            crate::MessageSize::new(65507).unwrap(),
            MsgFlags::new(SecurityLevel::NoAuthNoPriv, true),
        )
        .unwrap();
        let scoped = ScopedPdu::new(
            Bytes::copy_from_slice(engine_id),
            Bytes::new(),
            Pdu::get_request(42, &[]),
        )
        .encode_to_bytes()
        .unwrap();
        let mut usm = crate::ber::EncodeBuf::new();
        usm.push_sequence(|buf| {
            buf.push_octet_string(&[])?;
            buf.push_octet_string(&[])?;
            buf.push_octet_string(b"user")?;
            buf.push_integer(0);
            buf.push_integer(0);
            buf.push_octet_string(engine_id)
        })
        .unwrap();
        let mut message = crate::ber::EncodeBuf::new();
        message
            .push_sequence(|buf| {
                buf.push_bytes(&scoped);
                buf.push_octet_string(&usm.finish())?;
                global.encode(buf).unwrap();
                buf.push_integer(3);
                Ok(())
            })
            .unwrap();
        message.finish()
    }

    #[test]
    fn invalid_engine_ids_are_rejected_before_role_lookup_or_state() {
        let engine_id = local_engine_id();
        let users = HashMap::new();
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let security = crate::UsmSecurityContext::with_trap_engine_discovery(
            [],
            crate::v3::DEFAULT_REMOTE_ENGINE_LIMIT,
        )
        .unwrap();
        let receiver = V3Role::Receiver(&security);

        for invalid in [
            b"abcd".as_slice(),
            [0_u8; 8].as_slice(),
            [0xff_u8; 8].as_slice(),
            [1_u8; 33].as_slice(),
        ] {
            for role in [&V3Role::Authoritative, &receiver] {
                let outcome =
                    process_v3_inbound(build_raw_msg_with_engine_id(invalid), &ctx, role).unwrap();
                let V3Inbound::Failed { failure, .. } = outcome else {
                    panic!("invalid engine ID must fail before role processing");
                };
                assert_eq!(failure, UsmFailure::UnknownEngineIds);
            }
        }
        assert!(
            security
                .remote_engines()
                .lock()
                .unwrap()
                .discovered
                .is_empty()
        );
        assert_eq!(stats.unknown_usernames.load(Ordering::Relaxed), 0);
        assert_eq!(stats.unknown_engine_ids.load(Ordering::Relaxed), 8);
    }

    /// RFC 3414 Section 3.2 Step 3: the authoritative role rejects messages
    /// under a foreign engine ID; the receiver role defers them to Step 7b
    /// (and accepts unauthenticated ones).
    #[test]
    fn test_foreign_engine_id_role_split() {
        let engine_id = local_engine_id();
        let mut users = HashMap::new();
        users.insert(Bytes::from_static(b"user"), UsmUser::new("user"));
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);

        let trap = crate::NotificationPdu::trap_v2(
            crate::Version::V3,
            42,
            0,
            &crate::notification::oids::snmp_trap_oid(),
            vec![],
        )
        .unwrap()
        .into_raw();
        let data = build_msg_with_pdu(b"\x80\x00\x00\x00\x01remote", b"user", false, trap);

        let outcome = process_v3_inbound(data.clone(), &ctx, &V3Role::Authoritative).unwrap();
        let V3Inbound::Failed { failure, .. } = outcome else {
            panic!("authoritative role must reject a foreign engine ID");
        };
        assert_eq!(failure, UsmFailure::UnknownEngineIds);

        let security = crate::UsmSecurityContext::with_trap_engine_discovery(
            [crate::UsmUserEntry::new(UsmUser::new("user"))],
            crate::v3::DEFAULT_REMOTE_ENGINE_LIMIT,
        )
        .unwrap();
        let role = V3Role::Receiver(&security);
        let outcome = process_v3_inbound(data, &ctx, &role).unwrap();
        assert!(
            matches!(outcome, V3Inbound::Message(_)),
            "receiver role must accept a noAuthNoPriv message under a remote engine ID"
        );
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn keyed_inbound_users_accept_supported_lower_security_levels() {
        use crate::v3::{AuthProtocol, PrivProtocol, UsmConfig};

        let engine_id = local_engine_id();
        for user in [
            UsmUser::new("user")
                .auth(AuthProtocol::Sha256, b"auth-password")
                .unwrap(),
            UsmUser::new("user")
                .auth_priv(
                    AuthProtocol::Sha256,
                    b"auth-password",
                    PrivProtocol::Aes128,
                    b"priv-password",
                )
                .unwrap(),
        ] {
            let mut users = HashMap::new();
            users.insert(Bytes::from_static(b"user"), user);
            let stats = UsmStats::default();
            let ctx = test_ctx(&engine_id, &users, &stats, None);
            let outcome = process_v3_inbound(
                build_msg(&engine_id, b"user", true),
                &ctx,
                &V3Role::Authoritative,
            )
            .unwrap();
            let V3Inbound::Message(message) = outcome else {
                panic!("supported lower security level must be accepted");
            };
            assert_eq!(message.security_level, SecurityLevel::NoAuthNoPriv);
            assert_eq!(stats.unsupported_sec_levels.load(Ordering::Relaxed), 0);
        }

        let inbound_user = UsmUser::new("user")
            .auth_priv(
                AuthProtocol::Sha256,
                b"auth-password",
                PrivProtocol::Aes128,
                b"priv-password",
            )
            .unwrap();
        let mut users = HashMap::new();
        users.insert(Bytes::from_static(b"user"), inbound_user);
        let outbound = UsmConfig::new("user")
            .auth(AuthProtocol::Sha256, b"auth-password")
            .unwrap();
        let keys = outbound.derive_keys(&engine_id).unwrap();
        let data = crate::v3::encode::encode_v3_message(
            &Pdu::get_request(42, &[]),
            1,
            &engine_id,
            7,
            1000,
            &outbound,
            Some(&keys),
            None,
            None,
            None,
            true,
            crate::UDP_RECEIVE_LIMITS.advertised(),
        )
        .unwrap();
        let stats = UsmStats::default();
        let ctx = test_ctx(&engine_id, &users, &stats, None);
        let outcome = process_v3_inbound(data.into(), &ctx, &V3Role::Authoritative).unwrap();
        let V3Inbound::Message(message) = outcome else {
            panic!("authPriv-capable user must accept authNoPriv");
        };
        assert_eq!(message.security_level, SecurityLevel::AuthNoPriv);
        assert_eq!(stats.unsupported_sec_levels.load(Ordering::Relaxed), 0);
    }
}
