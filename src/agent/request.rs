//! Request handling for different SNMP versions.

use bytes::Bytes;
use std::net::SocketAddr;

use crate::Value;
use crate::error::{Error, Result};
use crate::handler::{RequestContext, RequestLifecycle, SetOutcome};
use crate::message::CommunityMessage;
#[cfg(test)]
use crate::pdu::ResponsePdu;
use crate::pdu::{Pdu, PduType};
use crate::response_finalizer::{FinalizedResponse, finalize_response, finalize_too_big};
use crate::v3::process::{
    DispatchFailure, MpdCounters, V3Inbound, V3LocalContext, V3Role, process_prepared_v3_inbound,
};
use crate::version::{CommunityVersion, Version};

use super::AgentProcessor;
#[cfg(test)]
use super::RESPONSE_OVERHEAD;
use super::response::V3SetPreflight;
use super::set_handler::{CommandResult, set_reply_error};

pub(super) struct CommandReply {
    pub(super) encoded: Result<(Bytes, Option<SetOutcome>)>,
    pub(super) request_id: Option<i32>,
    pub(super) message_id: Option<i32>,
}

impl CommandReply {
    fn plain(bytes: Bytes, request_id: Option<i32>, message_id: Option<i32>) -> Self {
        Self {
            encoded: Ok((bytes, None)),
            request_id,
            message_id,
        }
    }

    fn from_reply(
        encoded: Result<Option<Bytes>>,
        request_id: Option<i32>,
        message_id: Option<i32>,
    ) -> Option<Self> {
        match encoded {
            Ok(Some(bytes)) => Some(Self::plain(bytes, request_id, message_id)),
            Ok(None) => None,
            Err(error) => Some(Self {
                encoded: Err(error),
                request_id,
                message_id,
            }),
        }
    }

    fn finish(
        encoded: Result<FinalizedResponse>,
        set_outcome: Option<SetOutcome>,
        request_id: i32,
        message_id: Option<i32>,
    ) -> Option<Self> {
        let encoded = match (encoded.map(FinalizedResponse::into_bytes), set_outcome) {
            (Ok(Some(bytes)), set_outcome) => Ok((bytes, set_outcome)),
            (Ok(None), None) => return None,
            (Err(cause), None) => Err(cause),
            (encoded, Some(outcome)) => {
                let cause = encoded.err().unwrap_or_else(|| {
                    Error::InvalidMessage("SET reply could not fit after processing".into()).boxed()
                });
                Err(set_reply_error(outcome, cause, request_id, message_id))
            }
        };
        Some(Self {
            encoded,
            request_id: Some(request_id),
            message_id,
        })
    }

    #[cfg(test)]
    pub(super) fn into_bytes(reply: Option<Self>) -> Result<Option<Bytes>> {
        reply
            .map(|reply| reply.encoded.map(|(bytes, _)| bytes))
            .transpose()
    }
}

impl AgentProcessor {
    /// Handle `SNMPv1` request.
    #[cfg(test)]
    pub(super) async fn handle_v1(&self, data: Bytes, source: SocketAddr) -> Result<Option<Bytes>> {
        self.handle_v1_with_lifecycle(data, source, RequestLifecycle::standalone())
            .await
            .and_then(CommandReply::into_bytes)
    }

    pub(super) async fn handle_v1_with_lifecycle(
        &self,
        data: Bytes,
        source: SocketAddr,
        lifecycle: RequestLifecycle,
    ) -> Result<Option<CommandReply>> {
        self.handle_community(data, source, CommunityVersion::V1, lifecycle)
            .await
    }

    /// Handle `SNMPv2c` request.
    #[cfg(test)]
    pub(super) async fn handle_v2c(
        &self,
        data: Bytes,
        source: SocketAddr,
    ) -> Result<Option<Bytes>> {
        self.handle_v2c_with_lifecycle(data, source, RequestLifecycle::standalone())
            .await
            .and_then(CommandReply::into_bytes)
    }

    pub(super) async fn handle_v2c_with_lifecycle(
        &self,
        data: Bytes,
        source: SocketAddr,
        lifecycle: RequestLifecycle,
    ) -> Result<Option<CommandReply>> {
        self.handle_community(data, source, CommunityVersion::V2c, lifecycle)
            .await
    }

    /// Handle an `SNMPv1` or `SNMPv2c` community-based request.
    async fn handle_community(
        &self,
        data: Bytes,
        source: SocketAddr,
        community_version: CommunityVersion,
        lifecycle: RequestLifecycle,
    ) -> Result<Option<CommandReply>> {
        let limits = lifecycle.endpoint_limits;
        let state = &self.inner.state;
        let silent_drops = &state.local_engine.inner.snmp_silent_drops;
        let version = Version::from(community_version);
        let decoded =
            CommunityMessage::decode_with_target(data, Some(source), state.decode_config)?;
        let decode_anomalies = decoded.anomalies;
        let msg = decoded.value;

        // Validate community
        if !self.validate_community(msg.community().as_bytes()) {
            state.local_engine.count_bad_community_name();
            let transport = lifecycle.receive_info.map(|info| info.transport());
            let request_id = msg.pdu().standard().map(Pdu::request_id);
            tracing::debug!(target: "async_snmp::agent", stage = "security", reason = "community_mismatch", peer = %source, transport = transport.map(tracing::field::debug), request_id, "command security validation failed");
            return Ok(None);
        }

        let Some(pdu) = msg
            .pdu()
            .standard()
            .filter(|pdu| accepts_request_pdu(pdu.pdu_type()))
        else {
            state
                .local_engine
                .count_unhandled_community_pdu(msg.pdu().pdu_type());
            return Ok(None);
        };

        if !self.accepts_command_values(version, pdu, source) {
            return Ok(None);
        }

        // Build request context
        let mut ctx = RequestContext::community_with_lifecycle(
            source,
            community_version,
            msg.community().clone(),
            pdu.request_id,
            pdu.pdu_type(),
            decode_anomalies,
            lifecycle,
        );

        let local_limit = state.max_message_size.min(limits.send);
        let encode_if_fits = |response_pdu| {
            let response_msg = match version {
                Version::V1 => CommunityMessage::v1(msg.community().clone(), response_pdu),
                Version::V2c => CommunityMessage::v2c(msg.community().clone(), response_pdu),
                Version::V3 => unreachable!("handle_community called with V3"),
            }?;
            let bytes = response_msg.encode()?;
            Ok((bytes.len() <= local_limit).then_some(bytes))
        };

        // RFC 3416 §4.2.5 requires the largest possible echoed response to
        // fit before processing. Apply the same preflight to SNMPv1 so an
        // indexed application error can also be transmitted.
        if pdu.pdu_type() == PduType::SetRequest {
            use crate::ber::{integer_content_len, tlv_encoded_len};

            let preflight = (|| {
                let success = pdu.to_response(version)?;
                if tlv_encoded_len(
                    tlv_encoded_len(integer_content_len(version.as_i32()))
                        + tlv_encoded_len(msg.community().as_bytes().len())
                        + pdu.max_set_response_pdu_size()?,
                ) > local_limit
                {
                    finalize_too_big(version, pdu, silent_drops, encode_if_fits)
                } else {
                    finalize_response(version, pdu, success, silent_drops, encode_if_fits)
                }
            })();
            match preflight {
                Ok(FinalizedResponse::Candidate(_)) => {}
                finalized => {
                    return Ok(CommandReply::finish(finalized, None, pdu.request_id, None));
                }
            }
        }

        let command = if self.resolve_vacm(&mut ctx) {
            let Some(response) = self.process_command(&ctx, pdu, None).await? else {
                return Ok(None);
            };
            response
        } else {
            let (status, error_index) = if version == Version::V1 {
                if pdu.varbinds.is_empty() {
                    return Ok(None);
                }
                // RFC 3584 §4.4 applies only when translating authorizationError.
                state.local_engine.count_bad_community_use();
                (crate::error::ErrorStatus::NoSuchName, 1)
            } else {
                (crate::error::ErrorStatus::AuthorizationError, 0)
            };
            CommandResult::plain(pdu.to_error_response(version, status, error_index)?)
        };
        Ok(CommandReply::finish(
            finalize_response(version, pdu, command.pdu, silent_drops, encode_if_fits),
            command.set_outcome,
            pdu.request_id,
            None,
        ))
    }

    /// Handle `SNMPv3` request.
    ///
    /// USM processing (RFC 3414 Section 3.2) runs in the shared
    /// [`process_prepared_v3_inbound`] core in the authoritative role.
    #[cfg(test)]
    pub(super) async fn handle_v3(&self, data: Bytes, source: SocketAddr) -> Result<Option<Bytes>> {
        self.handle_v3_with_lifecycle(data, source, RequestLifecycle::standalone())
            .await
    }

    #[cfg(test)]
    pub(super) async fn handle_v3_with_lifecycle(
        &self,
        data: Bytes,
        source: SocketAddr,
        lifecycle: RequestLifecycle,
    ) -> Result<Option<Bytes>> {
        self.handle_prepared_v3_with_lifecycle(data, source, lifecycle, None)
            .await
            .and_then(CommandReply::into_bytes)
    }

    pub(super) async fn handle_prepared_v3_with_lifecycle(
        &self,
        data: Bytes,
        source: SocketAddr,
        lifecycle: RequestLifecycle,
        prepared: Option<Box<crate::v3::prepared::PreparedV3>>,
    ) -> Result<Option<CommandReply>> {
        let limits = lifecycle.endpoint_limits;
        let state = &self.inner.state;
        let engine = &state.local_engine.inner;
        let sampled = state.authoritative_boots_time()?;
        let clock = || Ok(sampled);
        let usm_ctx = V3LocalContext {
            engine_id: &engine.engine_id,
            authoritative_time: engine.authoritative_engine.as_ref().map(|_| &clock as _),
            local_receive_capacity: limits.receive.advertised(),
            accepted_receive_size: limits.receive.accepted(),
            decode_config: state.decode_config,
            outbound_limit: state.max_message_size.min(limits.send),
            usm_users: None,
            stats: &engine.usm_stats,
            mpd: Some(MpdCounters {
                invalid_msgs: &engine.snmp_invalid_msgs,
                unknown_security_models: &engine.snmp_unknown_security_models,
            }),
            source,
        };

        // The engine processes USM before selecting the scoped application.
        // Enrolled remote Traps pass USM even when there is no Trap handler.
        let role = V3Role::Receiver(&self.inner.security_context);
        let inbound = match process_prepared_v3_inbound(data, &usm_ctx, &role, prepared)? {
            V3Inbound::Failed {
                failure,
                report,
                request_id,
                message_id,
            } => {
                let transport = lifecycle.receive_info.map(|info| info.transport());
                tracing::debug!(target: "async_snmp::agent", stage = "security", reason = ?failure, peer = %source, transport = transport.map(tracing::field::debug), request_id, message_id, "command security validation failed");
                return Ok(CommandReply::from_reply(
                    Ok(report),
                    request_id,
                    Some(message_id),
                ));
            }
            V3Inbound::ReportConstructionFailed {
                cause,
                request_id,
                message_id,
            } => {
                return Ok(CommandReply::from_reply(
                    Err(cause),
                    request_id,
                    Some(message_id),
                ));
            }
            V3Inbound::RemoteNotInTimeWindow {
                request_id,
                message_id,
            } => {
                let transport = lifecycle.receive_info.map(|info| info.transport());
                tracing::debug!(target: "async_snmp::agent", stage = "security", reason = "remote_not_in_time_window", peer = %source, transport = transport.map(tracing::field::debug), request_id, message_id, "command security validation failed");
                return Ok(None);
            }
            V3Inbound::Ignored => return Ok(None),
            V3Inbound::Message(inbound) => inbound,
        };
        let global_data = &inbound.global_data;
        let usm_params = &inbound.usm_params;
        let scoped_pdu = &inbound.scoped_pdu;
        let security_level = inbound.security_level;

        let pdu = &scoped_pdu.pdu;
        let message_id = Some(global_data.msg_id());

        if matches!(pdu.pdu_type(), PduType::Response | PduType::Report) {
            return Ok(None);
        }

        // RFC 3412 §7.2 step 7: reject malformed commands before dispatch.
        let is_command = accepts_request_pdu(pdu.pdu_type());
        if is_command && !self.accepts_command_values(Version::V3, pdu, source) {
            return Ok(None);
        }

        // Select the registered command application before checking the
        // context name or invoking VACM (RFC 3413 §3.2).
        // RFC 5343 §§3.1, 5 registers an alias for the default context
        // under the same access controls as the engine's own ID.
        let local_alias = scoped_pdu.context_engine_id == crate::v3::LOCAL_ENGINE_ID;
        if !is_command || (!local_alias && scoped_pdu.context_engine_id != engine.engine_id) {
            return Ok(CommandReply::from_reply(
                DispatchFailure::UnknownPduHandler.report(
                    &state.local_engine,
                    &inbound,
                    limits,
                    state.max_message_size,
                    source,
                ),
                Some(pdu.request_id),
                message_id,
            ));
        }
        if !scoped_pdu.context_name.is_empty()
            && (local_alias
                || !self
                    .inner
                    .command_contexts
                    .contains(&scoped_pdu.context_name))
        {
            return Ok(CommandReply::from_reply(
                DispatchFailure::UnknownContext.report(
                    &state.local_engine,
                    &inbound,
                    limits,
                    state.max_message_size,
                    source,
                ),
                Some(pdu.request_id),
                message_id,
            ));
        }

        // Build request context
        let mut ctx = RequestContext::usm_with_lifecycle(
            source,
            usm_params.username.clone(),
            security_level,
            scoped_pdu.context_name.clone(),
            pdu.request_id,
            pdu.pdu_type(),
            global_data.msg_max_size.as_usize(),
            inbound.decode_anomalies.clone(),
            lifecycle,
        );
        ctx.message_id = message_id;

        let response = self.v3_response(
            limits,
            source,
            global_data,
            usm_params,
            (&scoped_pdu.context_engine_id, &scoped_pdu.context_name),
            Some(&inbound.derived_keys),
        );
        let reserved_des_salt = if pdu.pdu_type() == PduType::SetRequest {
            match response.preflight_set(pdu) {
                Ok(V3SetPreflight::Ready(salt)) => salt,
                Ok(V3SetPreflight::Rejected(bytes)) => {
                    return Ok(CommandReply::from_reply(
                        Ok(bytes),
                        Some(pdu.request_id),
                        message_id,
                    ));
                }
                Err(error) => {
                    return Ok(CommandReply::from_reply(
                        Err(error),
                        Some(pdu.request_id),
                        message_id,
                    ));
                }
            }
        } else {
            None
        };

        let command = if self.resolve_vacm(&mut ctx) {
            let Some(response) = self.process_command(&ctx, pdu, message_id).await? else {
                return Ok(None);
            };
            response
        } else {
            CommandResult::plain(pdu.to_error_response(
                Version::V3,
                crate::error::ErrorStatus::AuthorizationError,
                0,
            )?)
        };
        Ok(CommandReply::finish(
            response.finalize(
                pdu,
                command.pdu,
                reserved_des_salt,
                command.set_outcome.is_some(),
            ),
            command.set_outcome,
            pdu.request_id,
            message_id,
        ))
    }

    // Even ignored values need valid syntax (RFC 3416 §§3, 4.2). Raw
    // decoding preserves unknown and historic tags for inspection. SNMPv1
    // also excludes Counter64 and exceptions (RFC 1155 §6, RFC 3584 §4.2.2.1).
    fn accepts_command_values(&self, version: Version, pdu: &Pdu, source: SocketAddr) -> bool {
        let unsupported = pdu.varbinds.iter().any(|vb| match vb.value {
            Value::Unknown { .. } | Value::Nsap(_) | Value::UInteger32(_) => true,
            Value::Counter64(_)
            | Value::NoSuchObject
            | Value::NoSuchInstance
            | Value::EndOfMibView => version == Version::V1,
            _ => false,
        });
        if unsupported {
            self.inner.state.local_engine.increment_asn_parse_errs();
            tracing::debug!(
                target: "async_snmp::agent",
                source = %source,
                ?version,
                pdu_type = ?pdu.pdu_type(),
                "dropping command containing an unsupported value tag"
            );
        }
        !unsupported
    }

    async fn process_command(
        &self,
        ctx: &RequestContext,
        pdu: &Pdu,
        message_id: Option<i32>,
    ) -> Result<Option<CommandResult>> {
        if pdu.pdu_type() == PduType::SetRequest {
            self.handle_set(ctx, pdu, message_id).await
        } else {
            self.dispatch_request(ctx, pdu)
                .await
                .map(|response| response.map(CommandResult::plain))
        }
    }

    /// Populate VACM group and view fields on a request context.
    fn resolve_vacm(&self, ctx: &mut RequestContext) -> bool {
        let Some(vacm) = self.inner.authorization.vacm() else {
            return true;
        };
        let Some(group) = vacm.get_group(ctx.security_model(), ctx.security_name().as_bytes())
        else {
            tracing::warn!(target: "async_snmp::agent", security_model = ?ctx.security_model(), "VACM has no group for accepted security name");
            return false;
        };
        let Some(access) = vacm.get_access(
            group,
            ctx.context_name(),
            ctx.security_model(),
            ctx.security_level(),
        ) else {
            tracing::warn!(
                target: "async_snmp::agent",
                group = %String::from_utf8_lossy(group),
                context = %String::from_utf8_lossy(ctx.context_name()),
                security_model = ?ctx.security_model(),
                security_level = ?ctx.security_level(),
                "VACM group has no matching access entry"
            );
            return false;
        };

        ctx.set_vacm_access(
            group.clone(),
            access.read_view.clone(),
            access.write_view.clone(),
        );
        let required_view = match ctx.pdu_type() {
            PduType::GetRequest | PduType::GetNextRequest | PduType::GetBulkRequest => {
                &access.read_view
            }
            PduType::SetRequest => &access.write_view,
            _ => return false,
        };
        if required_view.is_empty() || !vacm.has_view(required_view) {
            tracing::warn!(
                target: "async_snmp::agent",
                group = %String::from_utf8_lossy(group),
                pdu_type = ?ctx.pdu_type(),
                "VACM access entry has no defined view for request class"
            );
            return false;
        }
        true
    }
}

/// Returns whether the command application handles this PDU type.
///
/// RFC 3413 Section 3.4 assigns Informs to notification receivers.
fn accepts_request_pdu(pdu_type: PduType) -> bool {
    matches!(
        pdu_type,
        PduType::GetRequest
            | PduType::GetNextRequest
            | PduType::GetBulkRequest
            | PduType::SetRequest
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Agent;
    use crate::agent::PreparedAgent;
    use crate::handler::{
        BoxFuture, GetNextResult, GetResult, HandlerResult, MibHandler, RequestContext,
        SecurityModel, SetFailure, SetHandler, SetRequest, SetResult,
    };
    use crate::message::{MsgFlags, MsgGlobalData, ScopedPdu, SecurityLevel, V3Message};
    use crate::oid;
    use crate::oid::Oid;
    use crate::pdu::Pdu;
    use crate::v3::{MAX_ENGINE_TIME, UsmSecurityParams};
    use crate::varbind::VarBind;
    use bytes::Bytes;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct CallbackCounts {
        get: AtomicU32,
        get_next: AtomicU32,
        set_calls: AtomicU32,
        commit_set: AtomicU32,
        received_bindings: Mutex<Vec<(u32, VarBind)>>,
        decode_anomalies: Mutex<Vec<Vec<crate::DecodeAnomaly>>>,
    }

    impl MibHandler for CallbackCounts {
        fn get<'a>(
            &'a self,
            ctx: &'a RequestContext,
            _oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            self.get.fetch_add(1, Ordering::Relaxed);
            self.decode_anomalies
                .lock()
                .unwrap()
                .push(ctx.decode_anomalies().to_vec());
            Box::pin(async { Ok(GetResult::Value(Value::Integer(7))) })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _prefix: &'a Oid,
            _oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            self.get_next.fetch_add(1, Ordering::Relaxed);
            Box::pin(async {
                Ok(GetNextResult::Value(VarBind::new(
                    oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0),
                    Value::Integer(8),
                )))
            })
        }
    }

    impl SetHandler for CallbackCounts {
        fn set<'a>(&'a self, request: SetRequest<'a>) -> BoxFuture<'a, SetResult> {
            self.set_calls.fetch_add(1, Ordering::Relaxed);
            *self.received_bindings.lock().unwrap() = observed_bindings(&request);
            self.decode_anomalies
                .lock()
                .unwrap()
                .push(request.context().decode_anomalies().to_vec());
            self.commit_set.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Ok(()) })
        }
    }

    fn observed_bindings(request: &SetRequest<'_>) -> Vec<(u32, VarBind)> {
        request
            .bindings()
            .map(|binding| {
                (
                    binding.index().get(),
                    VarBind::new(binding.oid().clone(), binding.value().clone()),
                )
            })
            .collect()
    }

    fn assert_observed_bindings(observed: &Mutex<Vec<(u32, VarBind)>>, expected: &[VarBind]) {
        let bindings = observed.lock().unwrap();
        assert_eq!(bindings.len(), expected.len());
        for (offset, ((index, binding), expected)) in bindings.iter().zip(expected).enumerate() {
            assert_eq!(*index as usize, offset + 1);
            assert_eq!(binding, expected);
        }
    }

    fn encode_community_pdu(version: Version, community: &[u8], pdu: &Pdu) -> Bytes {
        let mut buf = crate::ber::EncodeBuf::new();
        buf.push_sequence(|buf| {
            let (pdu_type, first, second) = match pdu.body {
                crate::pdu::PduBody::Standard {
                    pdu_type,
                    error_status,
                    error_index,
                } => (pdu_type.pdu_type(), error_status, error_index),
                crate::pdu::PduBody::GetBulk {
                    non_repeaters,
                    max_repetitions,
                } => (
                    PduType::GetBulkRequest,
                    i32::try_from(non_repeaters).unwrap(),
                    i32::try_from(max_repetitions).unwrap(),
                ),
            };
            buf.push_constructed(pdu_type.tag(), |buf| {
                crate::varbind::encode_varbind_list(buf, &pdu.varbinds)?;
                buf.push_integer(second);
                buf.push_integer(first);
                buf.push_integer(pdu.request_id);
                Ok(())
            })?;
            buf.push_octet_string(community)?;
            buf.push_integer(version.as_i32());
            Ok(())
        })
        .unwrap();
        buf.finish()
    }

    fn community_request(
        version: Version,
        pdu_type: PduType,
        community: &'static [u8],
        value: Value,
    ) -> Bytes {
        encode_community_pdu(
            version,
            community,
            &Pdu::standard(
                crate::pdu::StandardPduType::try_from(pdu_type).unwrap(),
                41,
                0,
                0,
                vec![VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0), value)],
            ),
        )
    }

    fn community_set_with_integer_content(version: Version, content: &[u8]) -> Bytes {
        let mut buf = crate::ber::EncodeBuf::new();
        buf.push_sequence(|buf| {
            buf.push_constructed(PduType::SetRequest.tag(), |buf| {
                buf.push_sequence(|buf| {
                    buf.push_sequence(|buf| {
                        let mut encoded = vec![crate::ber::tag::universal::INTEGER];
                        encoded.push(u8::try_from(content.len()).unwrap());
                        encoded.extend_from_slice(content);
                        buf.push_bytes(&encoded);
                        buf.push_oid(&oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0))
                    })
                })?;
                buf.push_integer(0);
                buf.push_integer(0);
                buf.push_integer(41);
                Ok(())
            })?;
            buf.push_octet_string(b"public")?;
            buf.push_integer(version.as_i32());
            Ok(())
        })
        .unwrap();
        buf.finish()
    }

    async fn community_test_agent(callbacks: Arc<CallbackCounts>) -> PreparedAgent {
        Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), callbacks.clone())
            .set_handler(callbacks)
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn command_role_counts_only_unhandled_community_notifications() {
        let (agent, _runner, _) = community_test_agent(Arc::new(CallbackCounts::default()))
            .await
            .into_parts();
        let source = "127.0.0.1:9999".parse().unwrap();
        let trap_oid = crate::notification::oids::cold_start();
        let mut expected = 0;
        for community in ["private", "public"] {
            let trap = crate::TrapV1Pdu::new(
                oid!(1, 3, 6, 1, 4, 1, 9999),
                [192, 0, 2, 1],
                crate::GenericTrap::ColdStart,
                0,
                1,
                vec![],
            );
            for message in [
                CommunityMessage::v1_trap(community, trap),
                CommunityMessage::v2c(community, Pdu::trap_v2(42, 1, &trap_oid, vec![])),
                CommunityMessage::v2c(community, Pdu::inform_request(42, 1, &trap_oid, vec![])),
                CommunityMessage::v1(community, Pdu::response(42, 0, 0, vec![])),
                CommunityMessage::v2c(community, Pdu::response(42, 0, 0, vec![])),
            ] {
                let message = message.unwrap();
                if community == "public" && message.pdu().pdu_type() != PduType::Response {
                    expected += 1;
                }
                let wire = message.encode().unwrap();
                assert!(
                    agent
                        .processor()
                        .handle_request(wire, source)
                        .await
                        .unwrap()
                        .is_none()
                );
                assert_eq!(agent.snmp_unknown_pdu_handlers(), expected);
            }
        }
    }

    #[tokio::test]
    async fn community_agent_envelope_policy_covers_v1_and_v2c() {
        let source = "127.0.0.1:9999".parse().unwrap();
        for version in [Version::V1, Version::V2c] {
            let callbacks = Arc::new(CallbackCounts::default());
            let (strict, _runner, _) = Agent::builder()
                .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                .community(b"public")
                .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), callbacks.clone())
                .set_handler(callbacks)
                .allow_all_access()
                .decode_config(crate::DecodeConfig::STRICT)
                .prepare()
                .await
                .unwrap()
                .into_parts();
            let mut request =
                community_request(version, PduType::GetRequest, b"public", Value::Null).to_vec();
            request.extend_from_slice(&[0x05, 0]);
            let result = match version {
                Version::V1 => {
                    strict
                        .processor()
                        .handle_v1(Bytes::from(request), source)
                        .await
                }
                Version::V2c => {
                    strict
                        .processor()
                        .handle_v2c(Bytes::from(request), source)
                        .await
                }
                Version::V3 => unreachable!(),
            };
            assert!(result.is_err(), "strict {version:?} accepted a suffix");
        }
    }

    #[tokio::test]
    async fn community_agent_rejects_integer_overflow_before_set() {
        use crate::error::internal::DecodeErrorKind;
        use crate::{DecodeAnomaly, DecodeConfig};

        let source = "127.0.0.1:9999".parse().unwrap();
        let targeted = DecodeConfig {
            redundant_integer_sign_octets: true,
            ..DecodeConfig::STRICT
        };
        for version in [Version::V1, Version::V2c] {
            for config in [DecodeConfig::DEFAULT, DecodeConfig::STRICT, targeted] {
                let callbacks = Arc::new(CallbackCounts::default());
                let (agent, _runner, _) = Agent::builder()
                    .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                    .community(b"public")
                    .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), callbacks.clone())
                    .set_handler(callbacks.clone())
                    .allow_all_access()
                    .decode_config(config)
                    .prepare()
                    .await
                    .unwrap()
                    .into_parts();
                let process = |content: &[u8]| {
                    let request = community_set_with_integer_content(version, content);
                    let processor = agent.processor();
                    async move {
                        match version {
                            Version::V1 => processor.handle_v1(request, source).await,
                            Version::V2c => processor.handle_v2c(request, source).await,
                            Version::V3 => unreachable!(),
                        }
                    }
                };

                let error = process(&[1, 0, 0, 0, 9]).await.unwrap_err();
                assert!(matches!(
                    error.as_ref(),
                    Error::Decode(crate::DecodeError {
                        kind: DecodeErrorKind::IntegerOutOfRange {
                            value: 4_294_967_305,
                            ..
                        },
                        ..
                    })
                ));
                assert_eq!(callbacks.set_calls.load(Ordering::Relaxed), 0);

                let padded = process(&[0, 9]).await;
                if config.redundant_integer_sign_octets {
                    assert!(padded.unwrap().is_some());
                    assert_eq!(callbacks.set_calls.load(Ordering::Relaxed), 1);
                    assert_eq!(callbacks.commit_set.load(Ordering::Relaxed), 1);
                    assert_observed_bindings(
                        &callbacks.received_bindings,
                        &[VarBind::new(
                            oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
                            Value::Integer(9),
                        )],
                    );
                    assert_eq!(
                        *callbacks.decode_anomalies.lock().unwrap(),
                        [vec![DecodeAnomaly::RedundantIntegerSignOctets {
                            original_length: 2,
                            canonical_length: 1,
                        }]]
                    );
                } else {
                    assert!(matches!(
                        padded,
                        Err(error) if matches!(error.as_ref(), Error::Decode(crate::DecodeError {
                            kind: DecodeErrorKind::RedundantIntegerSignOctets,
                            ..
                        }))
                    ));
                    assert_eq!(callbacks.set_calls.load(Ordering::Relaxed), 0);
                }
            }
        }
    }

    #[derive(Clone, Copy)]
    enum MissingVacmState {
        Group,
        Access,
        View,
    }

    async fn vacm_denial_agent(
        state: MissingVacmState,
        callbacks: Arc<CallbackCounts>,
    ) -> PreparedAgent {
        let builder = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), callbacks.clone())
            .set_handler(callbacks);
        let builder = match state {
            MissingVacmState::Group => builder.vacm(|vacm| vacm),
            MissingVacmState::Access => {
                builder.vacm(|vacm| vacm.group("public", SecurityModel::V2c, "readers"))
            }
            MissingVacmState::View => builder.vacm(|vacm| {
                vacm.group("public", SecurityModel::V2c, "readers").access(
                    "readers",
                    SecurityModel::V2c,
                    SecurityLevel::NoAuthNoPriv,
                    |access| access.read_view("undefined"),
                )
            }),
        };
        builder.prepare().await.unwrap()
    }

    #[tokio::test]
    async fn missing_vacm_group_access_or_view_returns_authorization_error() {
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        for state in [
            MissingVacmState::Group,
            MissingVacmState::Access,
            MissingVacmState::View,
        ] {
            let callbacks = Arc::new(CallbackCounts::default());
            let (agent, _runner, _) = vacm_denial_agent(state, Arc::clone(&callbacks))
                .await
                .into_parts();
            let request =
                community_request(Version::V2c, PduType::GetRequest, b"public", Value::Null);
            let response = agent
                .processor()
                .handle_v2c(request, source)
                .await
                .unwrap()
                .expect("VACM denial returns a response");
            let response = CommunityMessage::decode(response, crate::DecodeConfig::default())
                .unwrap()
                .value;
            let response = response.pdu().standard().unwrap();
            assert_eq!(
                response.error_fields(),
                Some((crate::ErrorStatus::AuthorizationError.as_i32(), 0))
            );
            assert_no_callbacks(&callbacks);
        }
    }

    #[tokio::test]
    async fn vacm_denied_set_never_reaches_callbacks() {
        let callbacks = Arc::new(CallbackCounts::default());
        let (agent, _runner, _) =
            vacm_denial_agent(MissingVacmState::Group, Arc::clone(&callbacks))
                .await
                .into_parts();
        let request = community_request(
            Version::V2c,
            PduType::SetRequest,
            b"public",
            Value::Integer(9),
        );
        let response = agent
            .processor()
            .handle_v2c(request, "127.0.0.1:9999".parse().unwrap())
            .await
            .unwrap()
            .expect("VACM denial returns a response");
        let response = CommunityMessage::decode(response, crate::DecodeConfig::default())
            .unwrap()
            .value;
        let response = response.pdu().standard().unwrap();
        assert_eq!(
            response.error_fields(),
            Some((crate::ErrorStatus::AuthorizationError.as_i32(), 0))
        );
        assert_no_callbacks(&callbacks);
    }

    fn assert_no_callbacks(callbacks: &CallbackCounts) {
        assert_eq!(callbacks.get.load(Ordering::Relaxed), 0);
        assert_eq!(callbacks.get_next.load(Ordering::Relaxed), 0);
        assert_eq!(callbacks.set_calls.load(Ordering::Relaxed), 0);
        assert_eq!(callbacks.commit_set.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn command_pdu_selection_excludes_notifications() {
        for pdu in [
            PduType::GetRequest,
            PduType::GetNextRequest,
            PduType::GetBulkRequest,
            PduType::SetRequest,
        ] {
            assert!(accepts_request_pdu(pdu));
        }
        assert!(!accepts_request_pdu(PduType::Response));
        assert!(!accepts_request_pdu(PduType::TrapV2));
        assert!(!accepts_request_pdu(PduType::InformRequest));
    }

    async fn command_test_agent(
        callbacks: Arc<CallbackCounts>,
        config: crate::DecodeConfig,
    ) -> PreparedAgent {
        Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .engine_id(BULK_ENGINE_ID.to_vec())
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("bulkuser")))
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), callbacks.clone())
            .set_handler(callbacks)
            .allow_all_access()
            .decode_config(config)
            .prepare()
            .await
            .unwrap()
    }

    fn encode_command(version: Version, pdu: Pdu) -> Bytes {
        match version {
            Version::V1 | Version::V2c => encode_community_pdu(version, b"public", &pdu),
            Version::V3 => build_noauth_pdu(
                BULK_ENGINE_ID,
                b"bulkuser",
                BULK_ENGINE_ID,
                0,
                0,
                pdu,
                65507,
            ),
        }
    }

    #[tokio::test]
    async fn unsupported_command_tags_are_inspectable_but_never_reach_callbacks() {
        let source = "127.0.0.1:9999".parse().unwrap();
        let name = oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0);
        for config in [crate::DecodeConfig::STRICT, crate::DecodeConfig::DEFAULT] {
            let callbacks = Arc::new(CallbackCounts::default());
            let (agent, _runner, _) = command_test_agent(callbacks.clone(), config)
                .await
                .into_parts();
            let mut discarded = 0;
            for version in [Version::V1, Version::V2c, Version::V3] {
                let mut requests = vec![
                    Pdu::get_request(41, std::slice::from_ref(&name)),
                    Pdu::get_next_request(42, std::slice::from_ref(&name)),
                    Pdu::set_request(
                        43,
                        vec![VarBind::new(name.clone(), Value::OctetString(Bytes::new()))],
                    ),
                ];
                if version != Version::V1 {
                    requests
                        .push(Pdu::get_bulk(44, 0, 1, vec![VarBind::null(name.clone())]).unwrap());
                }
                for mut request in requests {
                    let calls = match request.pdu_type() {
                        PduType::GetRequest => &callbacks.get,
                        PduType::SetRequest => &callbacks.set_calls,
                        _ => &callbacks.get_next,
                    };
                    let empty = encode_command(version, request.clone());
                    request.varbinds[0].value = Value::Integer(23);
                    let integer = encode_command(version, request);

                    // Only replace the tag, preserving the enclosing lengths.
                    for (tag, template, width) in [
                        (0x00, &empty, 2),   // end-of-contents
                        (0x22, &empty, 2),   // constructed INTEGER
                        (0x48, &empty, 2),   // unknown application tag
                        (0x45, &empty, 2),   // historic Nsap
                        (0x47, &integer, 3), // historic UInteger32
                    ] {
                        let mut wire = template.to_vec();
                        let offset = wire.len() - width;
                        wire[offset] = tag;
                        let wire = Bytes::from(wire);
                        if tag == 0x48 && version == Version::V2c {
                            let raw = CommunityMessage::decode(wire.clone(), config)
                                .unwrap()
                                .value;
                            assert!(matches!(
                                raw.pdu().standard().unwrap().varbinds[0].value,
                                Value::Unknown { tag: 0x48, .. }
                            ));
                        }
                        assert!(
                            agent
                                .processor()
                                .handle_request(wire, source)
                                .await
                                .unwrap()
                                .is_none()
                        );
                        discarded += 1;
                        assert_eq!(agent.snmp_in_asn_parse_errs(), discarded);
                        assert_no_callbacks(&callbacks);
                    }

                    // Retrieval ignores both NULL and concrete values.
                    for valid in [empty, integer] {
                        let reply = agent
                            .processor()
                            .handle_request(valid, source)
                            .await
                            .unwrap();
                        assert!(reply.is_some());
                        assert_eq!(calls.swap(0, Ordering::Relaxed), 1);
                    }
                    callbacks.commit_set.store(0, Ordering::Relaxed);
                }
            }
        }
    }

    #[tokio::test]
    async fn v1_invalid_values_count_one_asn_parse_error_per_discarded_pdu() {
        let callbacks = Arc::new(CallbackCounts::default());
        let (agent, _runner, _) = community_test_agent(Arc::clone(&callbacks))
            .await
            .into_parts();
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();

        for (expected_errors, pdu_type, value) in [
            (1, PduType::GetRequest, Value::Counter64(1_u64 << 40)),
            (2, PduType::GetNextRequest, Value::Counter64(1_u64 << 40)),
            (3, PduType::SetRequest, Value::Counter64(1_u64 << 40)),
            (4, PduType::GetRequest, Value::EndOfMibView),
            (5, PduType::GetNextRequest, Value::NoSuchInstance),
            (6, PduType::SetRequest, Value::NoSuchObject),
        ] {
            let request = community_request(Version::V1, pdu_type, b"public", value);
            assert!(
                agent
                    .processor()
                    .handle_request(request, source)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(agent.snmp_in_asn_parse_errs(), expected_errors);
            assert_no_callbacks(&callbacks);
        }

        let multiple_counter64s = encode_community_pdu(
            Version::V1,
            b"public",
            &Pdu::standard(
                crate::pdu::StandardPduType::SetRequest,
                42,
                0,
                0,
                vec![
                    VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0), Value::Integer(7)),
                    VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0), Value::Counter64(1)),
                    VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 3, 0), Value::Counter64(2)),
                ],
            ),
        );
        assert!(
            agent
                .processor()
                .handle_request(multiple_counter64s, source)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(agent.snmp_in_asn_parse_errs(), 7);
        assert_eq!(agent.snmp_silent_drops(), 0);
        assert_no_callbacks(&callbacks);
    }

    #[tokio::test]
    async fn agent_counts_wire_decode_failures_but_not_unknown_versions() {
        let callbacks = Arc::new(CallbackCounts::default());
        let (agent, _runner, _) = community_test_agent(callbacks).await.into_parts();
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();

        for malformed in [
            Bytes::from_static(&[0x30, 0x01, 0x02]),
            Bytes::from_static(&[0x30, 0x03, 0x02, 0x01, 0x01]),
            Bytes::from_static(&[0x30, 0x03, 0x02, 0x01, 0x03]),
        ] {
            assert!(
                agent
                    .processor()
                    .handle_request(malformed, source)
                    .await
                    .is_err()
            );
        }
        assert_eq!(agent.snmp_in_asn_parse_errs(), 3);

        let unknown_version = Bytes::from_static(&[0x30, 0x03, 0x02, 0x01, 0x09]);
        assert!(
            agent
                .processor()
                .handle_request(unknown_version, source)
                .await
                .is_err()
        );
        assert_eq!(agent.snmp_in_asn_parse_errs(), 3);
    }

    fn patch_first(data: &Bytes, pattern: &[u8], offset: usize, value: u8) -> Bytes {
        let mut bytes = data.to_vec();
        let position = bytes
            .windows(pattern.len())
            .position(|window| window == pattern)
            .expect("encoded pattern must be present");
        bytes[position + offset] = value;
        Bytes::from(bytes)
    }

    #[tokio::test]
    async fn agent_keeps_mpd_failures_out_of_asn_parse_errors() {
        let engine_id = b"\x80\x00\x00\x00\x01mpdstats".to_vec();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(engine_id.clone())
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("noauthuser")))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let source = "127.0.0.1:9999".parse().unwrap();
        let request = build_noauth_msg(&engine_id, b"noauthuser", &engine_id);

        let invalid_flags = patch_first(&request, &[0x04, 0x01, 0x04], 2, 0x02);
        assert!(
            agent
                .processor()
                .handle_request(invalid_flags, source)
                .await
                .is_err()
        );
        assert_eq!(agent.snmp_invalid_msgs(), 1);
        assert_eq!(agent.snmp_unknown_security_models(), 0);
        assert_eq!(agent.snmp_in_asn_parse_errs(), 0);

        let unknown_model = patch_first(&request, &[0x04, 0x01, 0x04, 0x02, 0x01, 0x03], 5, 99);
        let both = patch_first(&unknown_model, &[0x04, 0x01, 0x04], 2, 0x02);
        for (count, packet) in [(1, unknown_model), (2, both)] {
            assert!(
                agent
                    .processor()
                    .handle_request(packet, source)
                    .await
                    .is_err()
            );
            assert_eq!(agent.snmp_invalid_msgs(), 1);
            assert_eq!(agent.snmp_unknown_security_models(), count);
            assert_eq!(agent.snmp_in_asn_parse_errs(), 0);
        }

        let invalid_flags_length = patch_first(&request, &[0x04, 0x01, 0x04], 1, 0);
        assert!(
            agent
                .processor()
                .handle_request(invalid_flags_length, source)
                .await
                .is_err()
        );
        assert_eq!(agent.snmp_invalid_msgs(), 1);
        assert_eq!(agent.snmp_unknown_security_models(), 2);
        assert_eq!(agent.snmp_in_asn_parse_errs(), 1);
    }

    #[tokio::test]
    async fn test_v1_non_counter64_request_is_dispatched() {
        let callbacks = Arc::new(CallbackCounts::default());
        let (agent, _runner, _) = community_test_agent(Arc::clone(&callbacks))
            .await
            .into_parts();
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let request = community_request(Version::V1, PduType::GetRequest, b"public", Value::Null);

        let response = agent
            .processor()
            .handle_request(request, source)
            .await
            .unwrap()
            .expect("ordinary SNMPv1 GET should produce a response");
        let decoded = CommunityMessage::decode(response, crate::DecodeConfig::default())
            .unwrap()
            .value;
        assert_eq!(decoded.pdu().pdu_type(), PduType::Response);
        assert_eq!(callbacks.get.load(Ordering::Relaxed), 1);
        assert_eq!(agent.snmp_in_asn_parse_errs(), 0);
    }

    const BULK_ENGINE_ID: &[u8] = b"\x80\x00\x00\x00\x01bulkagent";

    fn getbulk_message(version: Version, pdu: Pdu, peer_max_size: i32) -> Bytes {
        match version {
            Version::V2c => CommunityMessage::v2c("public", pdu)
                .unwrap()
                .encode()
                .unwrap(),
            Version::V3 => build_noauth_pdu(
                BULK_ENGINE_ID,
                b"bulkuser",
                BULK_ENGINE_ID,
                u32::from(!pdu.is_confirmed()),
                0,
                pdu,
                peer_max_size,
            ),
            Version::V1 => unreachable!(),
        }
    }

    async fn getbulk_call_path_agent(max_message_size: usize) -> PreparedAgent {
        Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .engine_id(BULK_ENGINE_ID.to_vec())
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("bulkuser")))
            .max_response_size(max_message_size)
            .read_handler(
                oid!(1, 3, 6, 1, 4, 1, 99999),
                Arc::new(CallbackCounts::default()),
            )
            .without_builtin_handlers()
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn getbulk_first_candidates_use_exact_envelope_even_at_zero_bindings() {
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let next_vb = VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0), Value::Integer(8));
        let udp_max = crate::UDP_RECEIVE_LIMITS.advertised().as_i32();

        for version in [Version::V2c, Version::V3] {
            let candidate = Pdu::response(41, 0, 0, vec![next_vb.clone()]);
            let empty = Pdu::response(41, 0, 0, vec![]);
            let exact = getbulk_message(version, candidate.clone(), udp_max).len();
            let empty_size = getbulk_message(version, empty.clone(), udp_max).len();
            assert!(
                RESPONSE_OVERHEAD
                    + next_vb.encoded_size()
                    + match version {
                        Version::V2c => b"public".len(),
                        Version::V3 => 2 * BULK_ENGINE_ID.len() + b"bulkuser".len(),
                        Version::V1 => unreachable!(),
                    }
                    > exact,
                "the conservative GETBULK budget should reject the exact-fit candidate"
            );

            for (non_repeaters, max_repetitions) in [(1, 0), (0, 1), (0, 0)] {
                let request = getbulk_message(
                    version,
                    Pdu::get_bulk(
                        41,
                        non_repeaters,
                        max_repetitions,
                        vec![VarBind::null(oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0))],
                    )
                    .unwrap(),
                    udp_max,
                );
                for (limit, expected) in [
                    (
                        exact,
                        Some(if (non_repeaters, max_repetitions) == (0, 0) {
                            &empty
                        } else {
                            &candidate
                        }),
                    ),
                    (exact - 1, Some(&empty)),
                    (empty_size, Some(&empty)),
                    (empty_size - 1, None),
                ] {
                    let (agent, _runner, _) = getbulk_call_path_agent(limit).await.into_parts();
                    agent.inner.state.set_authoritative_elapsed_for_test(0);
                    let response = agent
                        .processor()
                        .handle_request(request.clone(), source)
                        .await
                        .unwrap();
                    if let Some(expected) = expected {
                        let response = response.expect("GETBULK response should fit");
                        let expected_size =
                            getbulk_message(version, expected.clone(), udp_max).len();
                        assert_eq!(response.len(), expected_size, "{version:?}");
                        let decoded =
                            crate::message::Message::decode(response, crate::DecodeConfig::DEFAULT)
                                .unwrap()
                                .value;
                        assert_eq!(decoded.pdu(), Some(expected), "{version:?}");
                        assert_eq!(agent.snmp_silent_drops(), 0);
                    } else {
                        assert!(response.is_none(), "{version:?}");
                        assert_eq!(agent.snmp_silent_drops(), 1);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn oversized_indexed_getbulk_error_is_counted_and_dropped() {
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let udp_max = crate::UDP_RECEIVE_LIMITS.advertised().as_i32();
        let request = Pdu::get_bulk(
            41,
            50,
            0,
            (1..=50)
                .map(|index| VarBind::null(oid!(1, 3, 6, 1, 4, 1, 99999, index, 0)))
                .collect(),
        )
        .unwrap();
        for version in [Version::V2c, Version::V3] {
            // The callback returns a non-increasing OID for the second cursor.
            let expected = request
                .to_error_response(version, crate::ErrorStatus::GenErr, 2)
                .unwrap();
            let exact = getbulk_message(version, expected.clone(), udp_max).len();
            for use_peer_limit in [false, true] {
                if version == Version::V2c && use_peer_limit {
                    continue;
                }
                for limit in [exact, exact - 1] {
                    let (local, peer) = if use_peer_limit {
                        (exact + 1, i32::try_from(limit).unwrap())
                    } else {
                        (limit, udp_max)
                    };
                    let request = getbulk_message(version, request.clone(), peer);
                    let (agent, _runner, _) = getbulk_call_path_agent(local).await.into_parts();
                    agent.inner.state.set_authoritative_elapsed_for_test(0);
                    let response = agent
                        .processor()
                        .handle_request(request, source)
                        .await
                        .unwrap();
                    if limit == exact {
                        let response = response.expect("indexed genErr should fit");
                        assert_eq!(response.len(), exact, "{version:?}");
                        let decoded =
                            crate::message::Message::decode(response, crate::DecodeConfig::DEFAULT)
                                .unwrap()
                                .value;
                        assert_eq!(decoded.pdu(), Some(&expected), "{version:?}");
                        assert_eq!(agent.snmp_silent_drops(), 0);
                    } else {
                        assert!(response.is_none(), "{version:?}");
                        assert_eq!(agent.snmp_silent_drops(), 1);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn set_rejects_empty_counter64_but_dispatches_encoded_zero() {
        let source = "127.0.0.1:9999".parse().unwrap();
        for version in [Version::V2c, Version::V3] {
            for config in [crate::DecodeConfig::DEFAULT, crate::DecodeConfig::STRICT] {
                let callbacks = Arc::new(CallbackCounts::default());
                let (agent, _runner, _) = command_test_agent(callbacks.clone(), config)
                    .await
                    .into_parts();
                let mut bindings = vec![
                    VarBind::new(oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0), Value::Integer(42)),
                    VarBind::new(
                        oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0),
                        Value::OctetString(Bytes::new()),
                    ),
                ];
                // Retag the empty string without changing any enclosing lengths.
                let mut wire =
                    encode_command(version, Pdu::set_request(41, bindings.clone())).to_vec();
                let tag = wire.len() - 2;
                assert_eq!(&wire[tag..], &[0x04, 0]);
                wire[tag] = 0x46;
                let error = agent
                    .processor()
                    .handle_request(wire.into(), source)
                    .await
                    .unwrap_err();
                assert!(matches!(
                    error.as_ref(),
                    Error::Decode(error) if error.kind == crate::DecodeErrorKind::ZeroLengthInteger
                ));
                assert_eq!(agent.snmp_in_asn_parse_errs(), 1);
                assert_no_callbacks(&callbacks);

                bindings[1].value = Value::Counter64(0);
                let valid = encode_command(version, Pdu::set_request(42, bindings.clone()));
                assert!(valid.ends_with(&[0x46, 1, 0]));
                let reply = agent
                    .processor()
                    .handle_request(valid, source)
                    .await
                    .unwrap();
                assert!(reply.is_some());
                assert_eq!(callbacks.set_calls.load(Ordering::Relaxed), 1);
                assert_observed_bindings(&callbacks.received_bindings, &bindings);
                assert_eq!(agent.snmp_in_asn_parse_errs(), 1);
            }
        }
    }

    #[tokio::test]
    async fn test_v2c_counter64_set_is_dispatched() {
        let callbacks = Arc::new(CallbackCounts::default());
        let (agent, _runner, _) = community_test_agent(Arc::clone(&callbacks))
            .await
            .into_parts();
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let request = community_request(
            Version::V2c,
            PduType::SetRequest,
            b"public",
            Value::Counter64(1_u64 << 40),
        );

        let response = agent
            .processor()
            .handle_request(request, source)
            .await
            .unwrap()
            .expect("SNMPv2c Counter64 SET should produce a response");
        let decoded = CommunityMessage::decode(response, crate::DecodeConfig::default())
            .unwrap()
            .value;
        assert_eq!(decoded.pdu().pdu_type(), PduType::Response);
        assert_eq!(callbacks.set_calls.load(Ordering::Relaxed), 1);
        assert_eq!(callbacks.commit_set.load(Ordering::Relaxed), 1);
        assert_eq!(agent.snmp_in_asn_parse_errs(), 0);
    }

    #[tokio::test]
    async fn test_invalid_community_counter64_is_not_counted() {
        let callbacks = Arc::new(CallbackCounts::default());
        let (agent, _runner, _) = community_test_agent(Arc::clone(&callbacks))
            .await
            .into_parts();
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let request = community_request(
            Version::V1,
            PduType::SetRequest,
            b"private",
            Value::Counter64(1_u64 << 40),
        );

        assert!(
            agent
                .processor()
                .handle_request(request, source)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(agent.snmp_in_asn_parse_errs(), 0);
        assert_no_callbacks(&callbacks);
    }

    /// Build an authPriv V3 message for `username` whose HMAC is computed with
    /// `auth_password` (pass a wrong password to force a digest mismatch). The
    /// ciphertext is deliberately invalid; callers exercising Step 5 never
    /// reach decryption.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    fn build_authpriv_bad_hmac(engine_id: &[u8], username: &[u8], auth_password: &[u8]) -> Bytes {
        use crate::v3::auth::authenticate_message;
        use crate::v3::{AuthProtocol, LocalizedKey};

        let auth_key =
            LocalizedKey::from_password(AuthProtocol::Sha1, auth_password, engine_id).unwrap();

        let global = MsgGlobalData::new(
            1,
            crate::MessageSize::new(65507).unwrap(),
            MsgFlags::new(SecurityLevel::AuthPriv, true),
        )
        .unwrap();
        let usm_params = UsmSecurityParams::new(
            Bytes::copy_from_slice(engine_id),
            7,
            123_456,
            Bytes::copy_from_slice(username),
        )
        .unwrap()
        .with_auth_placeholder(auth_key.mac_len())
        .unwrap()
        .with_priv_params(Bytes::from_static(b"bad"))
        .unwrap();

        let msg = V3Message::new_with_opaque_encrypted_scoped_pdu(
            global,
            usm_params.encode().unwrap(),
            Bytes::from_static(b"not-a-valid-ciphertext"),
        )
        .unwrap();
        let mut msg_bytes = msg.encode().unwrap().to_vec();
        let (auth_offset, auth_len) =
            UsmSecurityParams::find_auth_params_offset(&msg_bytes).unwrap();
        authenticate_message(&auth_key, &mut msg_bytes, auth_offset, auth_len).unwrap();
        Bytes::from(msg_bytes)
    }

    /// Build an authNoPriv V3 message for `username` with a plaintext scoped PDU
    /// and an arbitrary auth-parameter placeholder. Callers exercising the
    /// auth-key-missing half of Step 5 never reach authentication, so the digest
    /// value is irrelevant.
    fn build_authnopriv_msg(engine_id: &[u8], username: &[u8]) -> Bytes {
        let global = MsgGlobalData::new(
            1,
            crate::MessageSize::new(65507).unwrap(),
            MsgFlags::new(SecurityLevel::AuthNoPriv, true),
        )
        .unwrap();
        let usm_params = UsmSecurityParams::new(
            Bytes::copy_from_slice(engine_id),
            7,
            123_456,
            Bytes::copy_from_slice(username),
        )
        .unwrap()
        .with_auth_params(Bytes::from_static(&[0u8; 12]))
        .unwrap();

        let scoped = ScopedPdu::new(
            Bytes::copy_from_slice(engine_id),
            Bytes::new(),
            Pdu::standard(crate::pdu::StandardPduType::GetRequest, 99, 0, 0, vec![]),
        );
        let msg = V3Message::new(global, usm_params.encode().unwrap(), scoped).unwrap();
        msg.encode().unwrap()
    }

    /// Build a noAuthNoPriv GetRequest whose scopedPDU carries an explicit
    /// `context_engine_id`. The USM engine ID always matches the agent so the
    /// message passes Step 3; only the scopedPDU context varies.
    fn build_noauth_msg(engine_id: &[u8], username: &[u8], context_engine_id: &[u8]) -> Bytes {
        build_noauth_pdu(
            engine_id,
            username,
            context_engine_id,
            0,
            0,
            Pdu::standard(crate::pdu::StandardPduType::GetRequest, 77, 0, 0, vec![]),
            65507,
        )
    }

    fn build_noauth_pdu(
        engine_id: &[u8],
        username: &[u8],
        context_engine_id: &[u8],
        engine_boots: u32,
        engine_time: u32,
        pdu: Pdu,
        msg_max_size: i32,
    ) -> Bytes {
        let scoped = ScopedPdu::new(Bytes::copy_from_slice(context_engine_id), Bytes::new(), pdu);
        build_noauth_scoped_pdu(
            engine_id,
            username,
            engine_boots,
            engine_time,
            scoped,
            msg_max_size,
        )
    }

    fn build_noauth_scoped_pdu(
        engine_id: &[u8],
        username: &[u8],
        engine_boots: u32,
        engine_time: u32,
        scoped: ScopedPdu,
        msg_max_size: i32,
    ) -> Bytes {
        let global = MsgGlobalData::new(
            1,
            crate::MessageSize::from_i32(msg_max_size).unwrap(),
            MsgFlags::new(SecurityLevel::NoAuthNoPriv, scoped.pdu.is_confirmed()),
        )
        .unwrap();
        let usm_params = UsmSecurityParams::new(
            Bytes::copy_from_slice(engine_id),
            engine_boots,
            engine_time,
            Bytes::copy_from_slice(username),
        )
        .unwrap();
        V3Message::new(global, usm_params.encode().unwrap(), scoped)
            .unwrap()
            .encode()
            .unwrap()
    }

    #[tokio::test]
    async fn strict_v3_agent_rejects_message_suffix() {
        let engine_id = b"\x80\x00\x00\x00\x01strictagt".to_vec();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(engine_id.clone())
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("noauthuser")))
            .allow_all_access()
            .decode_config(crate::DecodeConfig::STRICT)
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let mut request = build_noauth_msg(&engine_id, b"noauthuser", &engine_id).to_vec();
        request.extend_from_slice(&[0x05, 0]);
        assert!(
            agent
                .processor()
                .handle_v3(Bytes::from(request), "127.0.0.1:9999".parse().unwrap())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn accepted_v3_anomalies_reach_request_context_after_usm_processing() {
        let engine_id = b"\x80\x00\x00\x00\x01contexta".to_vec();
        let callbacks = Arc::new(CallbackCounts::default());
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(engine_id.clone())
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("noauthuser")))
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), callbacks.clone())
            .set_handler(callbacks.clone())
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let pdu = Pdu::get_request(77, &[oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)]);
        let mut request =
            build_noauth_pdu(&engine_id, b"noauthuser", &engine_id, 0, 0, pdu, 65507).to_vec();
        request.extend_from_slice(&[0x05, 0]);

        let response = agent
            .processor()
            .handle_v3(Bytes::from(request), "127.0.0.1:9999".parse().unwrap())
            .await
            .unwrap();

        assert!(response.is_some());
        assert_eq!(callbacks.get.load(Ordering::Relaxed), 1);
        assert_eq!(
            callbacks.decode_anomalies.lock().unwrap().as_slice(),
            [vec![crate::DecodeAnomaly::TrailingBytes {
                original_length: 2,
                canonical_length: 0,
            }]]
        );
    }

    async fn check_v3_dispatch(
        config: crate::DecodeConfig,
        context_engine_id: &'static [u8],
        context_name: &'static [u8],
    ) {
        let source = "127.0.0.1:9999".parse().unwrap();
        let callbacks = Arc::new(CallbackCounts::default());
        let (agent, _runner, _) = command_test_agent(callbacks.clone(), config)
            .await
            .into_parts();
        let get = Pdu::get_request(77, &[oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)]);
        let scoped = ScopedPdu::new(context_engine_id, context_name, get);
        let valid = build_noauth_scoped_pdu(BULK_ENGINE_ID, b"bulkuser", 0, 0, scoped, 65507);
        let mut malformed = valid.to_vec();
        let offset = malformed.len() - 2;
        assert_eq!(&malformed[offset..], &[0x05, 0]);
        malformed[offset] = 0x48; // Unknown application tag in place of NULL.

        let malformed = Bytes::from(malformed);
        let raw = V3Message::decode(malformed.clone(), config).unwrap().value;
        assert!(matches!(
            raw.pdu().unwrap().varbinds[0].value,
            Value::Unknown { tag: 0x48, .. }
        ));

        let processor = agent.processor();
        let reply = processor.handle_request(malformed, source).await.unwrap();
        assert!(reply.is_none());
        assert_eq!(agent.snmp_in_asn_parse_errs(), 1);
        assert_eq!(agent.snmp_unknown_contexts(), 0);
        assert_eq!(agent.snmp_unknown_pdu_handlers(), 0);
        assert_no_callbacks(&callbacks);

        let report = processor
            .handle_request(valid, source)
            .await
            .unwrap()
            .unwrap();
        let decoded = V3Message::decode(report, config).unwrap().value;
        assert_eq!(decoded.pdu().unwrap().pdu_type(), PduType::Report);
        assert_eq!(agent.snmp_in_asn_parse_errs(), 1);
        assert_eq!(
            agent.snmp_unknown_contexts(),
            u32::from(!context_name.is_empty())
        );
        assert_eq!(
            agent.snmp_unknown_pdu_handlers(),
            u32::from(context_engine_id != BULK_ENGINE_ID)
        );
        assert_no_callbacks(&callbacks);
    }

    #[tokio::test]
    async fn v3_syntax_before_unknown_context() {
        check_v3_dispatch(crate::DecodeConfig::DEFAULT, BULK_ENGINE_ID, b"undeclared").await;
    }

    #[tokio::test]
    async fn v3_syntax_before_unknown_context_strict() {
        check_v3_dispatch(crate::DecodeConfig::STRICT, BULK_ENGINE_ID, b"undeclared").await;
    }

    #[tokio::test]
    async fn v3_syntax_before_foreign_engine() {
        check_v3_dispatch(crate::DecodeConfig::DEFAULT, b"foreign", b"").await;
    }

    #[tokio::test]
    async fn v3_syntax_before_foreign_engine_strict() {
        check_v3_dispatch(crate::DecodeConfig::STRICT, b"foreign", b"").await;
    }

    /// RFC 3412 §4.2.2.1: a foreign scoped engine has no command registration.
    #[tokio::test]
    async fn test_v3_mismatched_context_engine_id_reports_unknown_pdu_handler() {
        let engine_id = b"\x80\x00\x00\x00\x01agenteng".to_vec();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(engine_id.clone())
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("noauthuser")))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let msg = build_noauth_msg(&engine_id, b"noauthuser", b"\x80\x00\x00\x00\x01otherengn");
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();

        let report = agent
            .processor()
            .handle_v3(msg, source)
            .await
            .unwrap()
            .expect("mismatched contextEngineID must produce a Report");
        assert_eq!(agent.snmp_unknown_contexts(), 0);
        assert_eq!(agent.snmp_unknown_pdu_handlers(), 1);

        let decoded = V3Message::decode(report, crate::DecodeConfig::default())
            .unwrap()
            .value;
        let pdu = decoded.pdu().expect("report carries a PDU");
        assert_eq!(pdu.pdu_type(), PduType::Report);
        assert_eq!(pdu.varbinds[0].oid, oid!(1, 3, 6, 1, 6, 3, 11, 2, 1, 3, 0));
        // The report is generated by the local engine, so it must carry the
        // local engine ID as its contextEngineID, not echo the rejected value.
        let scoped = decoded.scoped_pdu().expect("report has a scoped PDU");
        assert_eq!(scoped.context_engine_id.as_ref(), engine_id.as_slice());
    }

    #[tokio::test]
    async fn v3_default_context_echoes_selector_and_reports_real_engine_id() {
        let engine_id = b"\x80\x00\x00\x00\x01agenteng".to_vec();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(engine_id.clone())
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("noauthuser")))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        for selector in [engine_id.as_slice(), crate::v3::LOCAL_ENGINE_ID] {
            let get = Pdu::get_request(77, &[oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0)]);
            let msg = build_noauth_pdu(&engine_id, b"noauthuser", selector, 0, 0, get, 65507);
            let response = agent
                .processor()
                .handle_v3(msg, source)
                .await
                .unwrap()
                .unwrap();
            let decoded = V3Message::decode(response, crate::DecodeConfig::STRICT)
                .unwrap()
                .value;
            let usm = UsmSecurityParams::decode(
                decoded.security_params().clone(),
                crate::DecodeConfig::STRICT,
            )
            .unwrap()
            .value;
            assert_eq!(usm.engine_id().as_ref(), engine_id);
            let scoped = decoded.scoped_pdu().unwrap();
            assert_eq!(scoped.context_engine_id.as_ref(), selector);
            assert_eq!(scoped.pdu.pdu_type(), PduType::Response);
            assert_eq!(
                scoped.pdu.varbinds[0].value,
                Value::OctetString(Bytes::copy_from_slice(&engine_id))
            );
        }
        assert_eq!(agent.snmp_unknown_contexts(), 0);
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[tokio::test]
    async fn unrestricted_agent_accepts_keyed_user_at_noauth_level() {
        use crate::v3::AuthProtocol;

        let engine_id = b"\x80\x00\x00\x00\x01agenteng".to_vec();
        let callbacks = Arc::new(CallbackCounts::default());
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(engine_id.clone())
            .usm_user(crate::UsmUserEntry::localized(
                "keyed-user",
                crate::UsmConfig::new("keyed-user")
                    .auth(AuthProtocol::Sha256, b"auth-password")
                    .unwrap()
                    .provision_localized_keys(engine_id.clone())
                    .unwrap(),
            ))
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), callbacks.clone())
            .set_handler(callbacks.clone())
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let pdu = Pdu::get_request(77, &[oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)]);
        let request = build_noauth_pdu(&engine_id, b"keyed-user", &engine_id, 0, 0, pdu, 65507);
        let response = agent
            .processor()
            .handle_v3(request, "127.0.0.1:9999".parse().unwrap())
            .await
            .unwrap()
            .expect("explicit unrestricted policy accepts the request");
        let response = V3Message::decode(response, crate::DecodeConfig::default())
            .unwrap()
            .value;
        assert_eq!(
            response.global_data.msg_flags.security_level,
            SecurityLevel::NoAuthNoPriv
        );
        assert_eq!(response.pdu().unwrap().error_fields(), Some((0, 0)));
        assert_eq!(callbacks.get.load(Ordering::Relaxed), 1);
        assert_eq!(agent.usm_unsupported_sec_levels(), 0);
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[tokio::test]
    async fn vacm_denial_uses_actual_v3_level_without_usm_failure() {
        use crate::v3::AuthProtocol;

        let engine_id = b"\x80\x00\x00\x00\x01agenteng".to_vec();
        let callbacks = Arc::new(CallbackCounts::default());
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(engine_id.clone())
            .usm_user(crate::UsmUserEntry::localized(
                "keyed-user",
                crate::UsmConfig::new("keyed-user")
                    .auth(AuthProtocol::Sha256, b"auth-password")
                    .unwrap()
                    .provision_localized_keys(engine_id.clone())
                    .unwrap(),
            ))
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), callbacks.clone())
            .set_handler(callbacks.clone())
            .vacm(|vacm| {
                vacm.group("keyed-user", SecurityModel::Usm, "operators")
                    .access(
                        "operators",
                        SecurityModel::Usm,
                        SecurityLevel::AuthNoPriv,
                        |access| access.read_view("all"),
                    )
                    .view("all", |view| view.include(oid!(1, 3, 6)))
            })
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let request = build_noauth_pdu(
            &engine_id,
            b"keyed-user",
            &engine_id,
            0,
            0,
            Pdu::get_request(77, &[oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)]),
            65507,
        );
        let response = agent
            .processor()
            .handle_v3(request, "127.0.0.1:9999".parse().unwrap())
            .await
            .unwrap()
            .expect("authorization denial returns a protected response");
        let response = V3Message::decode(response, crate::DecodeConfig::default())
            .unwrap()
            .value;
        assert_eq!(
            response.global_data.msg_flags.security_level,
            SecurityLevel::NoAuthNoPriv
        );
        let pdu = response.pdu().unwrap();
        assert_eq!(
            pdu.error_fields(),
            Some((crate::ErrorStatus::AuthorizationError.as_i32(), 0))
        );
        assert_no_callbacks(&callbacks);
        assert_eq!(agent.usm_unsupported_sec_levels(), 0);
    }

    #[tokio::test]
    async fn discovery_failure_precedes_agent_authorization() {
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(b"\x80\x00\x00\x00\x01agenteng".to_vec())
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("user")))
            .vacm(|vacm| vacm)
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let request = V3Message::discovery_request(9, crate::UDP_RECEIVE_LIMITS.advertised())
            .unwrap()
            .encode()
            .unwrap();
        let response = agent
            .processor()
            .handle_v3(request, "127.0.0.1:9999".parse().unwrap())
            .await
            .unwrap()
            .expect("reportable discovery returns a Report");
        let response = V3Message::decode(response, crate::DecodeConfig::default())
            .unwrap()
            .value;
        let pdu = response.pdu().unwrap();
        assert_eq!(pdu.pdu_type(), PduType::Report);
        assert_eq!(
            pdu.varbinds[0].oid,
            crate::v3::report_oids::unknown_engine_ids()
        );
        assert_eq!(agent.usm_unknown_engine_ids(), 1);
    }

    struct BoundarySetHandler {
        state: Mutex<Option<Arc<crate::agent::AgentState>>>,
        commits: Arc<AtomicU32>,
        set_calls: AtomicU32,
        received_bindings: Mutex<Vec<(u32, VarBind)>>,
        fail_commit: bool,
    }

    #[tokio::test]
    async fn set_preflight_checks_maximum_error_index_width_before_handlers() {
        use crate::error::ErrorStatus;
        use crate::v3::encode::encode_v3_response;

        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let engine_id = Bytes::from_static(b"\x80\x00\x00\x00\x01setwidth");
        let username = Bytes::from_static(b"setuser");
        // An echoed response can have a two-octet error-index when the 128th
        // binding fails. A success response uses one octet for index zero.
        let set = Pdu::set_request(
            91,
            (1..=128)
                .map(|index| {
                    let oid = Oid::from(&[1, 3, 6, 1, 4, 1, 99999, index, 0][..]);
                    VarBind::new(oid, Value::Integer(1))
                })
                .collect(),
        );

        for version in [Version::V1, Version::V2c, Version::V3] {
            let reply_size = |reply| {
                match version {
                    Version::V2c => CommunityMessage::v2c("public", reply).unwrap().encode(),
                    Version::V3 => encode_v3_response(
                        reply,
                        1,
                        crate::UDP_RECEIVE_LIMITS.advertised(),
                        SecurityLevel::NoAuthNoPriv,
                        UsmSecurityParams::new(
                            engine_id.clone(),
                            MAX_ENGINE_TIME,
                            MAX_ENGINE_TIME,
                            username.clone(),
                        )
                        .unwrap(),
                        engine_id.clone(),
                        Bytes::new(),
                        None,
                        None,
                        None,
                        source,
                    ),
                    Version::V1 => CommunityMessage::v1("public", reply).unwrap().encode(),
                }
                .unwrap()
                .len()
            };
            let success_size = reply_size(set.to_response(version).unwrap());
            let widest_status = if version == Version::V1 {
                ErrorStatus::GenErr
            } else {
                ErrorStatus::InconsistentName
            };
            let max_size = reply_size(set.to_error_response(version, widest_status, 128).unwrap());
            assert_eq!(max_size, success_size + 1, "{version:?}");

            for (limit, status, calls) in [
                (success_size, ErrorStatus::TooBig, 0),
                (max_size, ErrorStatus::NoError, 1),
            ] {
                let callbacks = Arc::new(CallbackCounts::default());
                let (agent, _runner, _) = Agent::builder()
                    .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                    .community(b"public")
                    .engine_id(engine_id.to_vec())
                    .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new(
                        username.clone(),
                    )))
                    .max_response_size(limit)
                    .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), callbacks.clone())
                    .set_handler(callbacks.clone())
                    .without_builtin_handlers()
                    .allow_all_access()
                    .prepare()
                    .await
                    .unwrap()
                    .into_parts();
                agent.inner.state.set_authoritative_elapsed_for_test(0);
                let request = match version {
                    Version::V2c => CommunityMessage::v2c("public", set.clone())
                        .unwrap()
                        .encode()
                        .unwrap(),
                    Version::V3 => build_noauth_pdu(
                        &engine_id,
                        &username,
                        &engine_id,
                        0,
                        0,
                        set.clone(),
                        i32::try_from(limit).unwrap(),
                    ),
                    Version::V1 => CommunityMessage::v1("public", set.clone())
                        .unwrap()
                        .encode()
                        .unwrap(),
                };

                let reply = agent
                    .processor()
                    .handle_request(request, source)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(reply.len() <= limit, "{version:?}");
                let decoded =
                    crate::message::Message::decode(reply, crate::DecodeConfig::default())
                        .unwrap()
                        .value;
                let reply = decoded.pdu().unwrap();
                assert_eq!(
                    reply.error_fields(),
                    Some((status.as_i32(), 0)),
                    "{version:?}"
                );
                let expected = if status == ErrorStatus::TooBig && version != Version::V1 {
                    &[][..]
                } else {
                    &set.varbinds
                };
                assert_eq!(reply.varbinds, expected, "{version:?}");
                assert_observed_bindings(
                    &callbacks.received_bindings,
                    if calls == 0 { &[] } else { &set.varbinds },
                );
                assert_eq!(
                    callbacks.set_calls.load(Ordering::Relaxed),
                    calls,
                    "{version:?}"
                );
                assert_eq!(
                    callbacks.commit_set.load(Ordering::Relaxed),
                    calls,
                    "{version:?}"
                );
            }
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn v3_des_set_preflight_accounts_for_padding_and_reserves_the_reply_salt() {
        use crate::message::{V3MessageData, decode_scoped_pdu};
        use crate::v3::auth::verify_message;
        use crate::v3::encode::{DesResponseSalt, encode_v3_message, encode_v3_response};
        use crate::v3::{AuthProtocol, DesSaltState, PrivProtocol, PrivacyError, UsmConfig};
        use crate::{DecodeConfig, Error, ErrorStatus, MessageSize};

        let source = "127.0.0.1:9999".parse().unwrap();
        let engine_id = Bytes::from_static(b"\x80\x00\x00\x00\x01setdes");
        let username = Bytes::from_static(b"setuser");
        let boots = MAX_ENGINE_TIME - 1;
        let time = 127;
        let auth = AuthProtocol::Sha256;
        let auth_password = b"long-auth-password";
        let priv_password = b"long-priv-password";
        let config = UsmConfig::new(username.clone())
            .auth_priv(auth, auth_password, PrivProtocol::Des, priv_password)
            .unwrap();
        let keys = config.derive_keys(&engine_id).unwrap();
        let mut set = Pdu::set_request(
            91,
            (1..=128)
                .map(|index| {
                    VarBind::new(
                        Oid::from(&[1, 3, 6, 1, 4, 1, 99999, index, 0][..]),
                        Value::OctetString(Bytes::new()),
                    )
                })
                .collect(),
        );
        let scoped_len = |reply| {
            ScopedPdu::new(engine_id.clone(), Bytes::new(), reply)
                .encode_to_bytes()
                .unwrap()
                .len()
        };
        // Land the success reply on a block boundary so the wider error-index
        // forces an additional DES block, even though the PDU grows by one byte.
        let padding = (8 - scoped_len(set.to_response(Version::V3).unwrap()) % 8) % 8;
        set.varbinds[127].value = Value::OctetString(Bytes::from(vec![0x5a; padding]));
        let success = set.to_response(Version::V3).unwrap();
        let error = set
            .to_error_response(Version::V3, ErrorStatus::CommitFailed, 128)
            .unwrap();
        let success_scoped_len = scoped_len(success.clone());
        assert_eq!(success_scoped_len % 8, 0);
        assert_eq!(scoped_len(error.clone()), success_scoped_len + 1);

        let sizing_state = DesSaltState::with_last_salt_for_test(boots, 0);
        let reply_size = |reply| {
            encode_v3_response(
                reply,
                1,
                crate::UDP_RECEIVE_LIMITS.advertised(),
                SecurityLevel::AuthPriv,
                UsmSecurityParams::new(engine_id.clone(), boots, MAX_ENGINE_TIME, username.clone())
                    .unwrap(),
                engine_id.clone(),
                Bytes::new(),
                Some(&keys),
                None,
                Some(DesResponseSalt::State(&sizing_state)),
                source,
            )
            .unwrap()
            .len()
        };
        let success_size = reply_size(success);
        let max_size = reply_size(error);
        assert_eq!(max_size, success_size + 8);

        let request_salts = DesSaltState::with_last_salt_for_test(1, 0);
        for (local_limit, peer_limit, last_salt, expected_status) in [
            (
                max_size - 1,
                max_size + 1,
                u32::MAX - 1,
                Some(ErrorStatus::TooBig),
            ),
            (
                max_size + 1,
                max_size - 1,
                u32::MAX - 1,
                Some(ErrorStatus::TooBig),
            ),
            (
                max_size,
                max_size + 1,
                u32::MAX - 1,
                Some(ErrorStatus::NoError),
            ),
            (
                max_size + 1,
                max_size,
                u32::MAX - 1,
                Some(ErrorStatus::NoError),
            ),
            (max_size, max_size, u32::MAX, None),
        ] {
            let handler = Arc::new(BoundarySetHandler {
                state: Mutex::new(None),
                commits: Arc::new(AtomicU32::new(0)),
                set_calls: AtomicU32::new(0),
                received_bindings: Mutex::new(Vec::new()),
                fail_commit: false,
            });
            let (agent, _runner, _) = Agent::builder()
                .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                .engine_id(engine_id.to_vec())
                .engine_boots(boots)
                .des_salt_state(DesSaltState::with_last_salt_for_test(boots, last_salt))
                .usm_user(crate::UsmUserEntry::localized(
                    username.clone(),
                    crate::UsmConfig::new(username.clone())
                        .auth_priv(auth, auth_password, PrivProtocol::Des, priv_password)
                        .unwrap()
                        .provision_localized_keys(engine_id.clone())
                        .unwrap(),
                ))
                .max_response_size(local_limit)
                .set_handler(handler.clone())
                .without_builtin_handlers()
                .allow_all_access()
                .prepare()
                .await
                .unwrap()
                .into_parts();
            *handler.state.lock().unwrap() = Some(agent.inner.state.clone());
            agent
                .inner
                .state
                .set_authoritative_elapsed_for_test(u64::from(time));

            let request = encode_v3_message(
                &set,
                1,
                &engine_id,
                boots,
                time,
                &config,
                Some(&keys),
                None,
                Some(&request_salts),
                Some(1),
                true,
                MessageSize::new(peer_limit).unwrap(),
            )
            .unwrap();
            let result = agent
                .processor()
                .handle_request(Bytes::from(request), source)
                .await;
            let calls = u32::from(expected_status == Some(ErrorStatus::NoError));
            assert_eq!(handler.set_calls.load(Ordering::Relaxed), calls);
            assert_eq!(handler.commits.load(Ordering::Relaxed), calls);
            assert_observed_bindings(
                &handler.received_bindings,
                if calls == 0 { &[] } else { &set.varbinds },
            );

            let Some(status) = expected_status else {
                assert!(matches!(
                    *result.unwrap_err(),
                    Error::Privacy(PrivacyError::DesSaltExhausted { engine_boots }) if engine_boots == boots
                ));
                continue;
            };
            let reply = result.unwrap().unwrap();
            assert!(reply.len() <= local_limit.min(peer_limit));
            let (offset, len) = UsmSecurityParams::find_auth_params_offset(&reply).unwrap();
            assert!(verify_message(keys.auth_key.as_ref().unwrap(), &reply, offset, len).unwrap());
            let decoded = V3Message::decode(reply, DecodeConfig::default())
                .unwrap()
                .value;
            let usm = UsmSecurityParams::decode(
                decoded.security_params().clone(),
                DecodeConfig::default(),
            )
            .unwrap()
            .value;
            assert_eq!(
                usm.engine_time(),
                if status == ErrorStatus::NoError {
                    128
                } else {
                    time
                }
            );
            assert_eq!(&usm.priv_params()[4..], &u32::MAX.to_be_bytes());
            let V3MessageData::Encrypted(ciphertext) = decoded.data() else {
                panic!("expected encrypted reply");
            };
            let plaintext = keys
                .priv_key
                .as_ref()
                .unwrap()
                .decrypt(
                    ciphertext,
                    usm.engine_boots(),
                    usm.engine_time(),
                    usm.priv_params(),
                )
                .unwrap();
            let scoped = decode_scoped_pdu(
                plaintext,
                0,
                source,
                Some(PrivProtocol::Des),
                DecodeConfig::default(),
            )
            .unwrap()
            .value;
            assert_eq!(scoped.pdu.error_fields(), Some((status.as_i32(), 0)));
        }
    }

    impl SetHandler for BoundarySetHandler {
        fn set<'a>(&'a self, request: SetRequest<'a>) -> BoxFuture<'a, SetResult> {
            Box::pin(async move {
                self.set_calls.fetch_add(1, Ordering::Relaxed);
                *self.received_bindings.lock().unwrap() = observed_bindings(&request);
                self.commits.fetch_add(1, Ordering::Relaxed);
                self.state
                    .lock()
                    .unwrap()
                    .as_ref()
                    .expect("test state installed")
                    .set_authoritative_elapsed_for_test(128);
                if self.fail_commit {
                    Err(SetFailure::RolledBack {
                        index: request.bindings().next().map(crate::SetBinding::index),
                        cause: Box::new(std::io::Error::other("test assignment failed")),
                    })
                } else {
                    Ok(())
                }
            })
        }
    }

    #[tokio::test]
    async fn v3_set_reserves_reply_space_across_engine_time_width_boundary() {
        use crate::ErrorStatus;
        use crate::v3::encode::encode_v3_response;

        let source = "127.0.0.1:9999".parse().unwrap();
        let engine_id = Bytes::from_static(b"\x80\x00\x00\x00\x01setclock");
        let username = Bytes::from_static(b"setuser");
        let set_pdu = Pdu::set_request(
            91,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
                Value::OctetString(Bytes::from(vec![0x5a; 400])),
            )],
        );
        let encode_reply = |reply, boots, time| {
            encode_v3_response(
                reply,
                1,
                crate::UDP_RECEIVE_LIMITS.advertised(),
                SecurityLevel::NoAuthNoPriv,
                UsmSecurityParams::new(engine_id.clone(), boots, time, username.clone()).unwrap(),
                engine_id.clone(),
                Bytes::new(),
                None,
                None,
                None,
                source,
            )
            .unwrap()
        };
        let success = set_pdu.to_response(Version::V3).unwrap();
        let commit_failed = set_pdu
            .to_error_response(Version::V3, ErrorStatus::CommitFailed, 1)
            .unwrap();
        let too_big = ResponsePdu::too_big(Version::V3, set_pdu.request_id(), Vec::new())
            .unwrap()
            .into_raw();

        let initial_size = encode_reply(commit_failed.clone(), 1, 127).len();
        let max_size = encode_reply(commit_failed.clone(), MAX_ENGINE_TIME, MAX_ENGINE_TIME).len();
        let error_reply = encode_reply(commit_failed, 1, 128);
        assert_eq!(error_reply.len(), initial_size + 1);

        for (limit, fail_commit, callbacks, expected) in [
            (initial_size, true, 0, encode_reply(too_big, 1, 127)),
            (max_size, true, 1, error_reply),
            (max_size, false, 1, encode_reply(success, 1, 128)),
        ] {
            let handler = Arc::new(BoundarySetHandler {
                state: Mutex::new(None),
                commits: Arc::new(AtomicU32::new(0)),
                set_calls: AtomicU32::new(0),
                received_bindings: Mutex::new(Vec::new()),
                fail_commit,
            });
            let (agent, _runner, _) = Agent::builder()
                .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                .engine_id(engine_id.to_vec())
                .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new(
                    username.clone(),
                )))
                .max_response_size(limit)
                .set_handler(handler.clone())
                .without_builtin_handlers()
                .allow_all_access()
                .prepare()
                .await
                .unwrap()
                .into_parts();
            *handler.state.lock().unwrap() = Some(agent.inner.state.clone());
            agent.inner.state.set_authoritative_elapsed_for_test(127);

            let request = build_noauth_pdu(
                &engine_id,
                &username,
                &engine_id,
                0,
                0,
                set_pdu.clone(),
                i32::try_from(limit).unwrap(),
            );
            let response = agent
                .processor()
                .handle_v3(request, source)
                .await
                .unwrap()
                .unwrap();

            assert_eq!(handler.set_calls.load(Ordering::Relaxed), callbacks);
            assert_eq!(handler.commits.load(Ordering::Relaxed), callbacks);
            assert_eq!(response, expected);
            assert_eq!(agent.snmp_silent_drops(), 0);
        }
    }

    struct RolloverWriter {
        engine: crate::AuthoritativeEngine,
        value: std::sync::atomic::AtomicI32,
        cleaned_up: std::sync::atomic::AtomicBool,
        des_state: Option<(crate::LocalEngine, crate::DesSaltState)>,
    }

    impl SetHandler for RolloverWriter {
        fn set<'a>(&'a self, request: SetRequest<'a>) -> BoxFuture<'a, SetResult> {
            Box::pin(async move {
                let binding = request.bindings().next().unwrap();
                let Value::Integer(value) = binding.value() else {
                    return Err(binding.reject(crate::SetValidationError::WrongType));
                };
                self.value.store(*value, Ordering::Relaxed);
                self.engine
                    .set_elapsed_for_test(u64::from(MAX_ENGINE_TIME) + 1);
                if let Some((local, state)) = &self.des_state {
                    local.set_des_salt_state(Some(state.clone())).unwrap();
                }
                self.cleaned_up.store(true, Ordering::Relaxed);
                Ok(())
            })
        }
    }

    fn socketless_udp_input(
        endpoint: &crate::CommandEndpoint,
        bytes: Bytes,
        peer: SocketAddr,
    ) -> crate::ReceivedPacket {
        let info = crate::ReceivedMessageInfo::udp(
            endpoint.endpoint_id(),
            "127.0.0.1:1161".parse().unwrap(),
            peer,
            None,
            tokio::time::Instant::now(),
            bytes.len(),
        );
        crate::ReceivedPacket::new(bytes, info)
    }

    #[tokio::test]
    async fn command_delivery_counts_bad_names_and_only_translated_v1_denials() {
        let processor = crate::CommandProcessor::builder()
            .community("public")
            .vacm(|vacm| vacm)
            .build()
            .unwrap();
        let local = processor.local_engine();
        let endpoint = processor.endpoint(crate::EndpointId::new(), crate::ProcessingLimits::UDP);
        let peer = "127.0.0.1:9999".parse().unwrap();
        let send = |bytes| endpoint.process(socketless_udp_input(&endpoint, bytes, peer));
        let get = Pdu::get_request(42, &[oid!(1, 3, 6, 1), oid!(1, 3, 6, 2)]);
        for version in [CommunityVersion::V1, CommunityVersion::V2c] {
            let wire = CommunityMessage::new(version, "private", get.clone())
                .unwrap()
                .encode()
                .unwrap();
            assert!(send(wire).await.unwrap().is_none());
        }
        assert_eq!(local.snmp_in_bad_community_names(), 2);
        let empty = CommunityMessage::v1("public", Pdu::get_request(43, &[]))
            .unwrap()
            .encode()
            .unwrap();
        assert!(send(empty).await.unwrap().is_none());
        assert_eq!(local.snmp_in_bad_community_uses(), 0);
        for (version, fields) in [
            (
                CommunityVersion::V2c,
                (crate::ErrorStatus::AuthorizationError.as_i32(), 0),
            ),
            (
                CommunityVersion::V1,
                (crate::ErrorStatus::NoSuchName.as_i32(), 1),
            ),
        ] {
            let wire = CommunityMessage::new(version, "public", get.clone())
                .unwrap()
                .encode()
                .unwrap();
            let response = send(wire).await.unwrap().unwrap();
            let reply = CommunityMessage::decode(response.bytes, crate::DecodeConfig::STRICT)
                .unwrap()
                .value
                .into_pdu()
                .unwrap();
            assert_eq!(reply.error_fields(), Some(fields));
            assert_eq!(
                local.snmp_in_bad_community_uses(),
                u32::from(version == CommunityVersion::V1)
            );
        }
        assert_eq!(local.snmp_in_pkts(), 5);
        assert_eq!(local.snmp_in_bad_community_names(), 2);
        assert_eq!(local.snmp_in_bad_versions(), 0);
    }

    #[tokio::test]
    async fn socketless_handler_diagnostics_omit_application_error_and_panic_text() {
        struct FaultingReader;

        impl MibHandler for FaultingReader {
            fn get<'a>(
                &'a self,
                _: &'a RequestContext,
                oid: &'a Oid,
            ) -> BoxFuture<'a, HandlerResult<GetResult>> {
                Box::pin(async move {
                    match oid.arcs().last() {
                        Some(1) => Err(crate::HandlerError::new("private-handler-error")),
                        Some(2) => Err(crate::HandlerError::drop_request("private-drop-reason")),
                        _ => panic!("private-handler-panic"),
                    }
                })
            }
            fn get_next<'a>(
                &'a self,
                _: &'a RequestContext,
                _prefix: &'a Oid,
                _: &'a Oid,
                _before: Option<&'a Oid>,
            ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
                Box::pin(async { Ok(GetNextResult::EndOfMibView) })
            }
        }

        let (log, _guard) = crate::util::capture_traces();
        let processor = crate::CommandProcessor::builder()
            .community("public")
            .allow_all_access()
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(FaultingReader))
            .build()
            .unwrap();
        let endpoint = processor.endpoint(crate::EndpointId::new(), crate::ProcessingLimits::UDP);
        let request = |last| {
            let pdu = Pdu::get_request(31, &[oid!(1, 3, 6, 1, 4, 1, 99999, last)]);
            let bytes = CommunityMessage::v2c("public", pdu)
                .unwrap()
                .encode()
                .unwrap();
            socketless_udp_input(&endpoint, bytes, "127.0.0.1:9999".parse().unwrap())
        };
        let response = endpoint.process(request(1)).await.unwrap().unwrap();
        let pdu = CommunityMessage::decode(response.bytes, crate::DecodeConfig::STRICT)
            .unwrap()
            .value
            .into_pdu()
            .unwrap();
        assert_eq!(
            pdu.error_fields(),
            Some((crate::ErrorStatus::GenErr.as_i32(), 1))
        );
        assert!(endpoint.process(request(2)).await.unwrap().is_none());
        let panic = endpoint.process(request(3)).await.unwrap_err();
        assert!(panic.to_string().contains("command task panicked"));
        assert!(!format!("{panic:?}").contains("private-handler-panic"));
        let output = std::fs::read_to_string(log.path()).unwrap();
        let failures: Vec<_> = output
            .lines()
            .filter(|line| line.contains("command handler failed"))
            .collect();
        assert_eq!(failures.len(), 2);
        assert!(failures[0].contains("handler_failure"));
        assert!(failures[1].contains("drop_request"));
        assert!(
            failures
                .iter()
                .all(|line| line.contains("transport=Udp") && line.contains("request_id=31"))
        );
        assert!(!output.contains("private-handler-error"));
        assert!(!output.contains("private-drop-reason"));
        assert!(!output.contains("private-handler-panic"));
    }

    #[tokio::test]
    async fn socketless_committed_set_retains_clock_persistence_error() {
        let _tracing =
            tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::default());
        let engine_id = b"set-rollover-engine".as_slice();
        let engine =
            crate::AuthoritativeEngine::with_rollover_persistence_failure_for_test(engine_id);
        engine.set_elapsed_for_test(u64::from(MAX_ENGINE_TIME));
        let handler = Arc::new(RolloverWriter {
            engine: engine.clone(),
            value: 0.into(),
            cleaned_up: false.into(),
            des_state: None,
        });
        let processor = crate::CommandProcessor::builder()
            .local_engine(crate::LocalEngine::new(engine).unwrap())
            .security_context(
                crate::UsmSecurityContext::new([crate::UsmUserEntry::new(crate::UsmUser::new(
                    "setuser",
                ))])
                .unwrap(),
            )
            .set_handler(handler.clone())
            .allow_all_access()
            .build()
            .unwrap();
        let endpoint = processor.endpoint(crate::EndpointId::new(), crate::ProcessingLimits::UDP);
        let set = Pdu::set_request(
            91,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
                Value::Integer(7),
            )],
        );
        let request = build_noauth_pdu(engine_id, b"setuser", engine_id, 0, 0, set, 65507);
        let error = endpoint
            .process(socketless_udp_input(
                &endpoint,
                request,
                "127.0.0.1:9999".parse().unwrap(),
            ))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::SetReply);
        assert_eq!(error.kind().as_str(), "set_reply");
        let Error::SetReply(reply) = error.exchange_source() else {
            panic!("expected a structured SET reply failure, got {error:?}");
        };
        assert!(matches!(reply.outcome(), SetOutcome::Committed));
        assert_eq!(reply.request_id(), 91);
        assert_eq!(
            reply
                .cause()
                .authoritative_engine_persistence()
                .unwrap()
                .operation(),
            crate::AuthoritativeEnginePersistenceOperation::EngineTimeRollover
        );
        assert!(std::ptr::eq(
            error.authoritative_engine_persistence().unwrap(),
            reply.cause().authoritative_engine_persistence().unwrap(),
        ));
        assert_eq!(handler.value.load(Ordering::Relaxed), 7);
        assert!(handler.cleaned_up.load(Ordering::Relaxed));
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    fn authenticated_set_before_boots_latch() -> (
        crate::LocalEngine,
        Arc<RolloverWriter>,
        crate::UsmSecurityContext,
        Bytes,
    ) {
        use crate::v3::encode::encode_v3_message;
        use crate::v3::{AuthProtocol, UsmConfig};

        let engine_id = Bytes::from_static(b"set-clock-latch-engine");
        let last_authenticated_boots = MAX_ENGINE_TIME - 1;
        let engine =
            crate::AuthoritativeEngine::for_test(engine_id.clone(), last_authenticated_boots);
        engine.set_elapsed_for_test(u64::from(MAX_ENGINE_TIME));
        let local = crate::LocalEngine::new(engine.clone()).unwrap();
        let handler = Arc::new(RolloverWriter {
            engine,
            value: 0.into(),
            cleaned_up: false.into(),
            des_state: None,
        });
        let password = b"local-test-auth-password";
        let security = UsmConfig::new("setuser")
            .auth(AuthProtocol::Sha256, password)
            .unwrap();
        let keys = security.derive_keys(&engine_id).unwrap();
        let user = crate::UsmUser::new("setuser")
            .auth(AuthProtocol::Sha256, password)
            .unwrap()
            .localize(engine_id.clone())
            .unwrap();
        let users = crate::UsmSecurityContext::new([crate::UsmUserEntry::for_engine(
            engine_id.clone(),
            user,
        )
        .unwrap()])
        .unwrap();
        let capacity = crate::UDP_RECEIVE_LIMITS.advertised();
        let set = Pdu::set_request(
            19,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
                Value::Integer(7),
            )],
        );
        let bytes = encode_v3_message(
            &set,
            20,
            &engine_id,
            last_authenticated_boots,
            MAX_ENGINE_TIME,
            &security,
            Some(&keys),
            None,
            None,
            None,
            true,
            capacity,
        )
        .unwrap();
        (local, handler, users, Bytes::from(bytes))
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[tokio::test]
    async fn socketless_committed_set_reports_latched_authenticated_reply_clock() {
        let (local, handler, users, bytes) = authenticated_set_before_boots_latch();
        let processor = crate::CommandProcessor::builder()
            .local_engine(local.clone())
            .security_context(users)
            .set_handler(handler.clone())
            .allow_all_access()
            .build()
            .unwrap();
        let endpoint = processor.endpoint(crate::EndpointId::new(), crate::ProcessingLimits::UDP);
        let error = endpoint
            .process(socketless_udp_input(
                &endpoint,
                bytes,
                "127.0.0.1:9999".parse().unwrap(),
            ))
            .await
            .unwrap_err();
        let Error::SetReply(reply) = error.as_ref() else {
            panic!("{error:?}")
        };
        assert!(matches!(reply.outcome(), SetOutcome::Committed));
        assert!(matches!(
            reply.cause(),
            Error::AuthoritativeEngineBootsLatched
        ));
        assert_eq!(reply.message_id(), Some(20));
        assert_eq!(local.current_boots_time().unwrap().0, MAX_ENGINE_TIME);
        assert_eq!(handler.value.load(Ordering::Relaxed), 7);
        assert!(handler.cleaned_up.load(Ordering::Relaxed));
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[tokio::test]
    async fn managed_command_reports_usm_rejection_and_committed_reply_construction_failure() {
        let (local, handler, users, set) = authenticated_set_before_boots_latch();
        let (log, _guard) = crate::util::capture_traces();
        let agent = crate::Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .local_engine(local.clone())
            .security_context(users)
            .set_handler(handler.clone())
            .allow_all_access()
            .spawn()
            .await
            .unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let discovery = crate::message::V3Message::discovery_request(
            80,
            crate::UDP_RECEIVE_LIMITS.advertised(),
        )
        .unwrap()
        .encode()
        .unwrap();
        peer.send_to(&discovery, agent.local_addr()).await.unwrap();
        let mut response = [0; 2048];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer.recv_from(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        let report = crate::message::V3Message::decode(
            Bytes::copy_from_slice(&response[..len]),
            crate::DecodeConfig::STRICT,
        )
        .unwrap()
        .value;
        assert_eq!(report.global_data().msg_id(), 80);
        assert!(matches!(
            crate::v3::classify_report(report.pdu().unwrap()).unwrap(),
            crate::v3::ReportStatus::UnknownEngineId { .. }
        ));

        peer.send_to(&set, agent.local_addr()).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !std::fs::read_to_string(log.path())
                .unwrap()
                .contains("command reply failed")
            {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        agent.shutdown().await.unwrap();
        assert_eq!(local.current_boots_time().unwrap().0, MAX_ENGINE_TIME);
        assert_eq!(handler.value.load(Ordering::Relaxed), 7);
        assert!(handler.cleaned_up.load(Ordering::Relaxed));
        assert!(peer.try_recv_from(&mut response).is_err());

        let output = std::fs::read_to_string(log.path()).unwrap();
        let security: Vec<_> = output
            .lines()
            .filter(|line| line.contains("command security validation failed"))
            .collect();
        let failures: Vec<_> = output
            .lines()
            .filter(|line| line.contains("command reply failed"))
            .collect();
        let [security] = security.as_slice() else {
            panic!("expected one command security event")
        };
        let [failure] = failures.as_slice() else {
            panic!("expected one reply construction event")
        };
        for field in [
            "DEBUG",
            "UnknownEngineIds",
            "message_id=80",
            "request_id=0",
            "transport=Udp",
        ] {
            assert!(security.contains(field), "missing {field}: {security}");
        }
        for field in [
            "DEBUG",
            "stage=\"construction\"",
            "SET committed",
            "authoritative_engine_boots_latched",
            "message_id=20",
            "request_id=19",
            "transport=Udp",
        ] {
            assert!(failure.contains(field), "missing {field}: {failure}");
        }
        let peer = peer.local_addr().unwrap().to_string();
        assert!(security.contains(&peer));
        assert!(failure.contains(&peer));
        assert!(!output.contains("engine boots at maximum, refusing authenticated response"));
        assert!(!output.contains("local-test-auth-password"));
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn socketless_set_des_reply_uses_current_epoch_after_commit() {
        use crate::v3::encode::{DesResponseSalt, encode_v3_message, encode_v3_response};
        use crate::v3::{AuthProtocol, DesSaltState, PrivProtocol, PrivacyError, UsmConfig};

        let source = "127.0.0.1:9999".parse().unwrap();
        let engine_id = Bytes::from_static(b"set-des-rollover-engine");
        let username = Bytes::from_static(b"setuser");
        let auth = AuthProtocol::Sha256;
        let auth_password = b"long-auth-password";
        let priv_password = b"long-priv-password";
        let security = UsmConfig::new(username.clone())
            .auth_priv(auth, auth_password, PrivProtocol::Des, priv_password)
            .unwrap();
        let keys = security.derive_keys(&engine_id).unwrap();
        let set = Pdu::set_request(
            91,
            vec![VarBind::new(
                oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0),
                Value::Integer(7),
            )],
        );
        let capacity = crate::UDP_RECEIVE_LIMITS.advertised();
        let request = encode_v3_message(
            &set,
            1,
            &engine_id,
            1,
            MAX_ENGINE_TIME,
            &security,
            Some(&keys),
            None,
            Some(&DesSaltState::with_last_salt_for_test(1, 0)),
            Some(1),
            true,
            capacity,
        )
        .unwrap();

        for rotated in [false, true] {
            let engine = crate::AuthoritativeEngine::install(engine_id.clone(), |_| {
                Ok::<_, std::convert::Infallible>(())
            })
            .unwrap();
            let local = crate::LocalEngine::new(engine.clone()).unwrap();
            local
                .set_des_salt_state(Some(DesSaltState::with_last_salt_for_test(1, 0)))
                .unwrap();
            engine.set_elapsed_for_test(u64::from(MAX_ENGINE_TIME));
            let handler = Arc::new(RolloverWriter {
                engine,
                value: 0.into(),
                cleaned_up: false.into(),
                des_state: rotated
                    .then(|| (local.clone(), DesSaltState::with_last_salt_for_test(2, 0))),
            });
            let user = crate::UsmUser::new(username.clone())
                .auth_priv(auth, auth_password, PrivProtocol::Des, priv_password)
                .unwrap()
                .localize(engine_id.clone())
                .unwrap();
            let processor = crate::CommandProcessor::builder()
                .local_engine(local.clone())
                .security_context(
                    crate::UsmSecurityContext::new([crate::UsmUserEntry::for_engine(
                        engine_id.clone(),
                        user,
                    )
                    .unwrap()])
                    .unwrap(),
                )
                .set_handler(handler.clone())
                .allow_all_access()
                .build()
                .unwrap();
            let endpoint =
                processor.endpoint(crate::EndpointId::new(), crate::ProcessingLimits::UDP);
            let result = endpoint
                .process(socketless_udp_input(
                    &endpoint,
                    Bytes::copy_from_slice(&request),
                    source,
                ))
                .await;
            assert_eq!(local.current_boots_time().unwrap(), (2, 0));
            assert_eq!(handler.value.load(Ordering::Relaxed), 7);
            assert!(handler.cleaned_up.load(Ordering::Relaxed));

            if rotated {
                let expected = encode_v3_response(
                    set.to_response(Version::V3).unwrap(),
                    1,
                    capacity,
                    SecurityLevel::AuthPriv,
                    UsmSecurityParams::new(engine_id.clone(), 2, 0, username.clone()).unwrap(),
                    engine_id.clone(),
                    Bytes::new(),
                    Some(&keys),
                    None,
                    Some(DesResponseSalt::State(
                        &DesSaltState::with_last_salt_for_test(2, 0),
                    )),
                    source,
                )
                .unwrap();
                let response = result.unwrap().unwrap();
                assert!(matches!(
                    response.set_outcome(),
                    Some(SetOutcome::Committed)
                ));
                assert_eq!(response.bytes, expected);
            } else {
                let error = result.unwrap_err();
                let Error::SetReply(reply) = error.as_ref() else {
                    panic!("{error:?}")
                };
                assert!(matches!(reply.outcome(), SetOutcome::Committed));
                assert!(matches!(
                    reply.cause(),
                    Error::Privacy(PrivacyError::DesEngineBootsMismatch {
                        state_engine_boots: 1,
                        generating_engine_boots: 2,
                    })
                ));
            }
        }
    }

    #[tokio::test]
    async fn test_v3_empty_context_engine_id_reports_unknown_pdu_handler() {
        let engine_id = b"\x80\x00\x00\x00\x01agenteng".to_vec();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(engine_id.clone())
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("noauthuser")))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let msg = build_noauth_msg(&engine_id, b"noauthuser", b"");
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();

        let report = agent
            .processor()
            .handle_v3(msg, source)
            .await
            .unwrap()
            .expect("a reportable request with an empty contextEngineID produces a Report");
        assert_eq!(agent.snmp_unknown_contexts(), 0);
        assert_eq!(agent.snmp_unknown_pdu_handlers(), 1);

        let decoded = V3Message::decode(report, crate::DecodeConfig::default())
            .unwrap()
            .value;
        let scoped = decoded.scoped_pdu().unwrap();
        assert_eq!(scoped.context_engine_id, engine_id);
        assert!(scoped.context_name.is_empty());
        assert_eq!(scoped.pdu.pdu_type(), PduType::Report);
        assert_eq!(scoped.pdu.request_id, 77);
        assert_eq!(
            scoped.pdu.varbinds[0].oid,
            oid!(1, 3, 6, 1, 6, 3, 11, 2, 1, 3, 0)
        );
    }

    /// RFC 3414 Section 3.2 orders Step 5 before Step 7: even when engine boots
    /// is latched at maximum (the Section 2.3 rejection that otherwise returns
    /// usmStatsNotInTimeWindows), an authNoPriv request for a user configured
    /// without an auth key is still reported as usmStatsUnsupportedSecLevels.
    /// Pins the auth-key-missing half of Step 5 ahead of the latched-boots gate.
    #[tokio::test]
    async fn test_v3_authnopriv_for_noauth_user_reported_before_latched_boots() {
        let engine_id = b"\x80\x00\x00\x00\x01agenteng".to_vec();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(engine_id.clone())
            .usm_user(crate::UsmUserEntry::new(crate::UsmUser::new("noauthuser")))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let cycle = u64::from(MAX_ENGINE_TIME) + 1;
        agent
            .inner
            .state
            .set_authoritative_elapsed_for_test(cycle * u64::from(MAX_ENGINE_TIME));

        let msg = build_authnopriv_msg(&engine_id, b"noauthuser");
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();

        let report = agent
            .processor()
            .handle_v3(msg, source)
            .await
            .unwrap()
            .expect("a reportable request must produce a Report");
        assert_eq!(agent.usm_unsupported_sec_levels(), 1);
        assert_eq!(agent.usm_not_in_time_windows(), 0);
        assert_eq!(agent.usm_wrong_digests(), 0);

        let decoded = V3Message::decode(report, crate::DecodeConfig::default())
            .unwrap()
            .value;
        let vb = &decoded.pdu().unwrap().varbinds[0];
        assert_eq!(vb.oid, crate::v3::report_oids::unsupported_sec_levels());
    }

    /// RFC 3414 Section 3.2 Step 5 precedes Step 6: an authPriv request for a
    /// user configured without privacy increments usmStatsUnsupportedSecLevels
    /// even when its HMAC is invalid, not usmStatsWrongDigests.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[tokio::test]
    async fn test_v3_authpriv_for_auth_only_user_counts_unsupported_sec_level() {
        use crate::v3::AuthProtocol;

        let engine_id = b"\x80\x00\x00\x00\x01agenteng".to_vec();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(engine_id.clone())
            .usm_user(crate::UsmUserEntry::localized(
                "trapuser",
                crate::UsmConfig::new("trapuser")
                    .auth(AuthProtocol::Sha1, b"authpass12345678")
                    .unwrap()
                    .provision_localized_keys(engine_id.clone())
                    .unwrap(),
            ))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        let msg = build_authpriv_bad_hmac(&engine_id, b"trapuser", b"wrong-password-1234");
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();

        let result = agent.processor().handle_v3(msg, source).await.unwrap();
        let report = result.expect("a reportable authPriv request must produce a Report");
        assert_eq!(agent.usm_unsupported_sec_levels(), 1);
        assert_eq!(agent.usm_wrong_digests(), 0);

        // Pin the emitted report varbind to usmStatsUnsupportedSecLevels and
        // Counter32(1): the counter increment and the report OID are separate
        // arguments, so the counter assertions above would still pass if the
        // OID were swapped for a sibling (e.g. wrongDigests).
        let decoded = V3Message::decode(report, crate::DecodeConfig::default())
            .unwrap()
            .value;
        let pdu = decoded.pdu().expect("report carries a PDU");
        assert_eq!(pdu.pdu_type(), PduType::Report);
        let vb = &pdu.varbinds[0];
        assert_eq!(vb.oid, crate::v3::report_oids::unsupported_sec_levels());
        assert_eq!(vb.value, Value::Counter32(1));
    }

    /// RFC 3414 Section 3.2 orders Step 5 before Step 7: even when engine boots
    /// is latched at maximum (the Section 2.3 rejection that otherwise returns
    /// usmStatsNotInTimeWindows), an authPriv request for a user without a
    /// privacy key is still reported as usmStatsUnsupportedSecLevels. Pins the
    /// Step-5-before-latched-boots ordering, which the boots-normal test above
    /// does not exercise.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[tokio::test]
    async fn test_v3_authpriv_for_auth_only_user_reported_before_latched_boots() {
        use crate::v3::AuthProtocol;

        let engine_id = b"\x80\x00\x00\x00\x01agenteng".to_vec();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .engine_id(engine_id.clone())
            .usm_user(crate::UsmUserEntry::localized(
                "trapuser",
                crate::UsmConfig::new("trapuser")
                    .auth(AuthProtocol::Sha1, b"authpass12345678")
                    .unwrap()
                    .provision_localized_keys(engine_id.clone())
                    .unwrap(),
            ))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        // Latch engine boots so the Section 2.3 notInTimeWindows rejection
        // would fire first if Step 5 did not precede it.
        let cycle = u64::from(MAX_ENGINE_TIME) + 1;
        agent
            .inner
            .state
            .set_authoritative_elapsed_for_test(cycle * u64::from(MAX_ENGINE_TIME));

        let msg = build_authpriv_bad_hmac(&engine_id, b"trapuser", b"wrong-password-1234");
        let source: SocketAddr = "127.0.0.1:9999".parse().unwrap();

        let report = agent
            .processor()
            .handle_v3(msg, source)
            .await
            .unwrap()
            .expect("a reportable request must produce a Report");
        assert_eq!(agent.usm_unsupported_sec_levels(), 1);
        assert_eq!(agent.usm_not_in_time_windows(), 0);

        let decoded = V3Message::decode(report, crate::DecodeConfig::default())
            .unwrap()
            .value;
        let vb = &decoded.pdu().unwrap().varbinds[0];
        assert_eq!(vb.oid, crate::v3::report_oids::unsupported_sec_levels());
    }
}
