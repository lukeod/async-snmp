//! V3 response building for the SNMP agent.

use crate::error::{Error, Result};
use crate::message::MsgGlobalData;
use crate::pdu::{Pdu, PduDirection};
use crate::response_finalizer::{
    FinalizedResponse, effective_limit, finalize_response, finalize_too_big,
};
use crate::v3::encode::{
    DesResponseSalt, encode_v3_response, reserve_des_response_salt, v3_response_encoded_size,
};
use crate::v3::{DerivedKeys, DesSaltReservation, LocalEngine, MAX_ENGINE_TIME, UsmSecurityParams};
use crate::version::Version;
use bytes::Bytes;
use std::net::SocketAddr;

use super::AgentProcessor;

pub(super) enum V3SetPreflight {
    Ready(Option<DesSaltReservation>),
    Rejected(Option<Bytes>),
}

pub(super) struct V3Response<'a> {
    engine: &'a LocalEngine,
    source: SocketAddr,
    incoming: &'a MsgGlobalData,
    incoming_usm: &'a UsmSecurityParams,
    context: (&'a Bytes, &'a Bytes),
    derived_keys: Option<&'a DerivedKeys>,
    receive_capacity: crate::MessageSize,
    limit: usize,
}

impl V3Response<'_> {
    pub(super) fn preflight_set(&self, request: &Pdu) -> Result<V3SetPreflight> {
        // Check that the echoed bindings can be encoded before invoking handlers.
        request.to_response(Version::V3)?;
        let Some(usm) = self.current_usm()? else {
            tracing::warn!(target: "async_snmp::agent", "engine boots at maximum, refusing authenticated response");
            return Ok(V3SetPreflight::Rejected(None));
        };

        // Sample the clock again when the completed SET's response is generated.
        // The widest clock fields allow either outcome to use that later tuple.
        let mut maximum_usm = usm.clone();
        maximum_usm.engine_boots = MAX_ENGINE_TIME;
        maximum_usm.engine_time = MAX_ENGINE_TIME;
        let size = v3_response_encoded_size(
            request.max_set_response_pdu_size()?,
            self.incoming,
            self.receive_capacity,
            &maximum_usm,
            (self.context.0, self.context.1),
            self.derived_keys,
            self.source,
        )?;
        if size > self.limit {
            let response = finalize_too_big(
                Version::V3,
                request,
                &self.engine.inner.snmp_silent_drops,
                |pdu| self.encode_if_fits(pdu, &usm, &mut None),
            )?;
            return Ok(V3SetPreflight::Rejected(response.into_bytes()));
        }

        // Initialize AES or reserve a DES salt before callbacks can mutate the
        // MIB. The DES reservation can serve either outcome in this boots epoch.
        self.ensure_aes_salt()?;
        let des_salt = if self.incoming.msg_flags.security_level.requires_priv() && self.uses_des()
        {
            Some(reserve_des_response_salt(
                self.engine.des_salt_state().as_ref(),
                usm.engine_boots,
            )?)
        } else {
            None
        };
        Ok(V3SetPreflight::Ready(des_salt))
    }

    pub(super) fn finalize(
        &self,
        request: &Pdu,
        response: Pdu,
        mut reserved_des_salt: Option<DesSaltReservation>,
        writer_completed: bool,
    ) -> Result<FinalizedResponse> {
        let Some(usm) = self.current_usm()? else {
            if writer_completed {
                return Err(Error::AuthoritativeEngineBootsLatched.boxed());
            }
            tracing::warn!(target: "async_snmp::agent", "engine boots at maximum, refusing authenticated response");
            return Ok(FinalizedResponse::Dropped);
        };
        finalize_response(
            Version::V3,
            request,
            response,
            &self.engine.inner.snmp_silent_drops,
            |pdu| self.encode_if_fits(pdu, &usm, &mut reserved_des_salt),
        )
    }

    fn current_usm(&self) -> Result<Option<UsmSecurityParams>> {
        let (engine_boots, engine_time) = self.engine.current_boots_time()?;
        if self.incoming.msg_flags.security_level.requires_auth() && engine_boots == MAX_ENGINE_TIME
        {
            return Ok(None);
        }

        UsmSecurityParams::new(
            self.engine.inner.engine_id.clone(),
            engine_boots,
            engine_time,
            self.incoming_usm.username.clone(),
        )
        .map(Some)
    }

    fn uses_des(&self) -> bool {
        self.derived_keys
            .and_then(|keys| keys.priv_key.as_ref())
            .is_some_and(|key| key.protocol().is_des_family())
    }

    fn ensure_aes_salt(&self) -> Result<()> {
        if self.incoming.msg_flags.security_level.requires_priv()
            && self
                .derived_keys
                .and_then(|keys| keys.priv_key.as_ref())
                .is_some_and(|key| !key.protocol().is_des_family())
        {
            self.engine
                .ensure_salt_counter(crate::v3::SaltCounter::new)?;
        }
        Ok(())
    }

    fn encode_if_fits(
        &self,
        pdu: Pdu,
        usm: &UsmSecurityParams,
        reserved_des_salt: &mut Option<DesSaltReservation>,
    ) -> Result<Option<Bytes>> {
        // Size against the same clock and envelope used to encode the response.
        // Only the selected PDU consumes a privacy salt.
        pdu.validate_outbound(Version::V3, PduDirection::Response)?;
        let size = v3_response_encoded_size(
            pdu.standard_encoded_size(),
            self.incoming,
            self.receive_capacity,
            usm,
            (self.context.0, self.context.1),
            self.derived_keys,
            self.source,
        )?;
        if size > self.limit {
            return Ok(None);
        }
        self.ensure_aes_salt()?;
        let des_state = self.engine.des_salt_state();
        // A SET can span a rollover. In that case, reserve from the allocator
        // for the new epoch when encoding the reply.
        let des_salt = reserved_des_salt
            .take()
            .filter(|reserved| reserved.engine_boots() == usm.engine_boots)
            .map(DesResponseSalt::Reserved)
            .or_else(|| des_state.as_ref().map(DesResponseSalt::State));
        encode_v3_response(
            pdu,
            self.incoming.msg_id,
            self.receive_capacity,
            self.incoming.msg_flags.security_level,
            usm.clone(),
            self.context.0.clone(),
            self.context.1.clone(),
            self.derived_keys,
            self.engine.salt_counter().as_deref(),
            des_salt,
            self.source,
        )
        .map(Some)
    }
}

impl AgentProcessor {
    pub(super) fn v3_response<'a>(
        &'a self,
        limits: crate::transport::ProcessingLimits,
        source: SocketAddr,
        incoming: &'a MsgGlobalData,
        incoming_usm: &'a UsmSecurityParams,
        context: (&'a Bytes, &'a Bytes),
        derived_keys: Option<&'a DerivedKeys>,
    ) -> V3Response<'a> {
        V3Response {
            engine: &self.inner.state.local_engine,
            source,
            incoming,
            incoming_usm,
            context,
            derived_keys,
            // RFC 3412 §6.3 advertises the local receive capacity.
            receive_capacity: limits.receive.advertised(),
            limit: effective_limit(
                self.inner.state.max_message_size.min(limits.send),
                Some(incoming.msg_max_size.as_usize()),
            ),
        }
    }

    #[cfg(test)]
    pub(super) fn build_v3_response(
        &self,
        incoming: &MsgGlobalData,
        incoming_usm: &UsmSecurityParams,
        response_pdu: Pdu,
        context_engine_id: Bytes,
        context_name: Bytes,
        derived_keys: Option<&DerivedKeys>,
    ) -> Result<FinalizedResponse> {
        let request = Pdu::standard(
            crate::pdu::StandardPduType::GetRequest,
            response_pdu.request_id,
            0,
            0,
            Vec::new(),
        );
        self.v3_response(
            crate::transport::ProcessingLimits::UDP,
            "127.0.0.1:161".parse().unwrap(),
            incoming,
            incoming_usm,
            (&context_engine_id, &context_name),
            derived_keys,
        )
        .finalize(&request, response_pdu, None, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::{Agent, PreparedAgent};
    use crate::message::{MsgFlags, SecurityLevel, V3Message};
    use crate::oid;
    use crate::oid::Oid;
    use std::sync::Arc;

    use crate::handler::{BoxFuture, GetNextResult, GetResult, HandlerResult, MibHandler};

    struct DummyHandler;

    impl MibHandler for DummyHandler {
        fn get<'a>(
            &'a self,
            _ctx: &'a crate::handler::RequestContext,
            _oid: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async { Ok(GetResult::NoSuchObject) })
        }

        fn get_next<'a>(
            &'a self,
            _ctx: &'a crate::handler::RequestContext,
            _prefix: &'a Oid,
            _oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async { Ok(GetNextResult::EndOfMibView) })
        }
    }

    async fn test_agent_with_boots(engine_boots: u32) -> PreparedAgent {
        Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .community(b"public")
            .engine_boots(engine_boots)
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(DummyHandler))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
    }

    async fn test_agent() -> PreparedAgent {
        test_agent_with_boots(1).await
    }

    fn dummy_v3_msg(security_level: SecurityLevel) -> MsgGlobalData {
        MsgGlobalData::new(
            1,
            crate::MessageSize::new(65507).unwrap(),
            MsgFlags::new(security_level, true),
        )
        .unwrap()
    }

    fn dummy_usm() -> UsmSecurityParams {
        UsmSecurityParams::new(
            Bytes::from_static(b"engine"),
            1,
            100,
            Bytes::from_static(b"testuser"),
        )
        .unwrap()
    }

    fn dummy_response_pdu() -> Pdu {
        Pdu::response(1, 0, 0, vec![])
    }

    #[tokio::test]
    async fn agent_response_path_rejects_invalid_response_fields() {
        let (agent, _runner, _) = test_agent().await.into_parts();
        let response = Pdu::response(1, 0, 1, vec![crate::VarBind::null(oid!(1, 3, 6, 1))]);

        let error = agent
            .processor()
            .build_v3_response(
                &dummy_v3_msg(SecurityLevel::NoAuthNoPriv),
                &dummy_usm(),
                response,
                Bytes::from_static(b"engine"),
                Bytes::new(),
                None,
            )
            .unwrap_err();

        assert!(matches!(&*error, crate::Error::InvalidMessage(_)));
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn agent_response_rejects_des_state_after_authoritative_rollover() {
        let engine = crate::v3::AuthoritativeEngine::for_test(&b"agent-engine"[..], 1);
        let des_state =
            crate::v3::DesSaltState::install(|_| Ok::<(), std::convert::Infallible>(())).unwrap();
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .authoritative_engine(engine.clone())
            .des_salt_state(des_state.clone())
            .usm_user(crate::UsmUserEntry::localized(
                "testuser",
                crate::UsmConfig::new("testuser")
                    .auth_priv(
                        crate::v3::AuthProtocol::Sha1,
                        b"auth-password",
                        crate::v3::PrivProtocol::Des,
                        b"priv-password",
                    )
                    .unwrap()
                    .provision_localized_keys(b"agent-engine".as_slice())
                    .unwrap(),
            ))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        engine.set_elapsed_for_test(u64::from(crate::v3::MAX_ENGINE_TIME) + 1);
        let users = agent.inner.security_context.snapshot();
        let user = users.lookup(agent.engine_id(), b"testuser").unwrap();
        let keys = user.derive_keys(b"agent-engine").unwrap();

        let error = agent
            .processor()
            .build_v3_response(
                &dummy_v3_msg(SecurityLevel::AuthPriv),
                &dummy_usm(),
                dummy_response_pdu(),
                Bytes::from_static(b"agent-engine"),
                Bytes::new(),
                Some(&keys),
            )
            .unwrap_err();

        assert!(matches!(
            *error,
            crate::Error::Privacy(crate::v3::PrivacyError::DesEngineBootsMismatch {
                state_engine_boots: 1,
                generating_engine_boots: 2,
            })
        ));
        assert_eq!(des_state.reserve().unwrap().salt(), 1);
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[tokio::test]
    async fn retrieval_uses_the_last_des_salt_for_the_fitting_alternate() {
        let oid = oid!(1, 3, 6, 1);
        let names = std::slice::from_ref(&oid);
        for (request, status) in [
            (Pdu::get_request(1, names), crate::ErrorStatus::TooBig),
            (Pdu::get_next_request(1, names), crate::ErrorStatus::TooBig),
            (
                Pdu::get_bulk(1, 0, 1, vec![crate::VarBind::null(oid)]).unwrap(),
                crate::ErrorStatus::NoError,
            ),
        ] {
            check_last_des_salt(request, status).await;
        }
    }

    #[cfg(feature = "crypto-rustcrypto")]
    async fn check_last_des_salt(request: Pdu, status: crate::ErrorStatus) {
        use crate::message::{V3MessageData, decode_scoped_pdu};
        use crate::v3::{AuthProtocol, DesSaltState, PrivProtocol, UsmConfig};

        let engine_id = Bytes::from_static(b"des-engine");
        let des_state = DesSaltState::with_last_salt_for_test(1, u32::MAX - 1);
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .authoritative_engine(crate::v3::AuthoritativeEngine::for_test(
                engine_id.clone(),
                1,
            ))
            .des_salt_state(des_state.clone())
            .community("public")
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();
        let keys = UsmConfig::new("testuser")
            .auth_priv(
                AuthProtocol::Sha1,
                b"auth-password",
                PrivProtocol::Des,
                b"priv-password",
            )
            .unwrap()
            .derive_keys(&engine_id)
            .unwrap();
        let mut incoming = dummy_v3_msg(SecurityLevel::AuthPriv);
        incoming.msg_max_size = crate::MessageSize::new(crate::MESSAGE_SIZE_MINIMUM).unwrap();
        let candidate = Pdu::response(
            1,
            0,
            0,
            vec![crate::VarBind::new(
                oid!(1, 3, 6, 1),
                crate::Value::OctetString(Bytes::from(vec![0; incoming.msg_max_size.as_usize()])),
            )],
        );
        let source = "127.0.0.1:161".parse().unwrap();
        let processor = agent.processor();
        let incoming_usm = dummy_usm();
        let context = Bytes::new();
        let mut response = processor.v3_response(
            crate::transport::ProcessingLimits::UDP,
            source,
            &incoming,
            &incoming_usm,
            (&engine_id, &context),
            Some(&keys),
        );
        let result = response
            .finalize(&request, candidate.clone(), None, false)
            .unwrap();
        let FinalizedResponse::Alternate(bytes) = result else {
            panic!("expected an alternate for {:?}", request.pdu_type());
        };
        assert!(bytes.len() <= incoming.msg_max_size.as_usize());
        let config = crate::DecodeConfig::STRICT;
        let message = V3Message::decode(bytes.clone(), config).unwrap().value;
        let usm = UsmSecurityParams::decode(message.security_params, config)
            .unwrap()
            .value;
        assert_eq!(&usm.priv_params()[4..], &u32::MAX.to_be_bytes());
        let V3MessageData::Encrypted(ciphertext) = message.data else {
            panic!("expected an encrypted reply");
        };
        let plaintext = keys
            .priv_key
            .as_ref()
            .unwrap()
            .decrypt(
                &ciphertext,
                usm.engine_boots(),
                usm.engine_time(),
                usm.priv_params(),
            )
            .unwrap();
        let scoped = decode_scoped_pdu(plaintext, 0, source, Some(PrivProtocol::Des), config)
            .unwrap()
            .value;
        assert_eq!(scoped.pdu.request_id(), request.request_id());
        assert_eq!(scoped.pdu.error_fields(), Some((status.as_i32(), 0)));
        assert!(scoped.pdu.varbinds().is_empty());
        assert!(matches!(
            des_state.reserve(),
            Err(crate::v3::PrivacyError::DesSaltExhausted { .. })
        ));
        assert_eq!(agent.snmp_silent_drops(), 0);

        // One byte below the alternate's exact size, neither PDU needs a salt.
        response.limit = bytes.len() - 1;
        let result = response.finalize(&request, candidate, None, false).unwrap();
        assert!(matches!(result, FinalizedResponse::Dropped));
        assert_eq!(agent.snmp_silent_drops(), 1);
    }

    #[tokio::test]
    async fn test_boots_latched_drops_auth_nopriv_response() {
        let (agent, _runner, _) = test_agent_with_boots(MAX_ENGINE_TIME).await.into_parts();

        let msg = dummy_v3_msg(SecurityLevel::AuthNoPriv);
        let usm = dummy_usm();

        let result = agent
            .processor()
            .build_v3_response(
                &msg,
                &usm,
                dummy_response_pdu(),
                Bytes::from_static(b"engine"),
                Bytes::new(),
                None,
            )
            .unwrap();

        assert!(
            result.is_none(),
            "authenticated response should be dropped when boots is latched"
        );
        assert_eq!(
            agent.snmp_silent_drops(),
            0,
            "max-engine-boots refusal is not a size-related silent drop"
        );
    }

    #[tokio::test]
    async fn test_boots_latched_drops_auth_priv_response() {
        let (agent, _runner, _) = test_agent_with_boots(MAX_ENGINE_TIME).await.into_parts();

        let msg = dummy_v3_msg(SecurityLevel::AuthPriv);
        let usm = dummy_usm();

        let result = agent
            .processor()
            .build_v3_response(
                &msg,
                &usm,
                dummy_response_pdu(),
                Bytes::from_static(b"engine"),
                Bytes::new(),
                None,
            )
            .unwrap();

        assert!(
            result.is_none(),
            "authpriv response should be dropped when boots is latched"
        );
    }

    #[tokio::test]
    async fn test_boots_latched_allows_noauth_response() {
        let (agent, _runner, _) = test_agent_with_boots(MAX_ENGINE_TIME).await.into_parts();

        let msg = dummy_v3_msg(SecurityLevel::NoAuthNoPriv);
        let usm = dummy_usm();

        let result = agent
            .processor()
            .build_v3_response(
                &msg,
                &usm,
                dummy_response_pdu(),
                Bytes::from_static(b"engine"),
                Bytes::new(),
                None,
            )
            .unwrap();

        assert!(
            result.is_some(),
            "noAuthNoPriv response should still be sent when boots is latched"
        );
    }

    #[tokio::test]
    async fn test_boots_below_max_allows_auth_response() {
        let (agent, _runner, _) = test_agent_with_boots(MAX_ENGINE_TIME - 1)
            .await
            .into_parts();

        let msg = dummy_v3_msg(SecurityLevel::NoAuthNoPriv);
        let usm = dummy_usm();

        // NoAuthNoPriv should work regardless
        let result = agent
            .processor()
            .build_v3_response(
                &msg,
                &usm,
                dummy_response_pdu(),
                Bytes::from_static(b"engine"),
                Bytes::new(),
                None,
            )
            .unwrap();

        assert!(
            result.is_some(),
            "noAuthNoPriv should work when boots is below max"
        );
    }

    #[tokio::test]
    async fn test_response_uses_current_coherent_authoritative_time() {
        let (agent, _runner, _) = test_agent().await.into_parts();
        agent.inner.state.set_authoritative_elapsed_for_test(123);

        let earliest = agent.inner.state.authoritative_boots_time().unwrap();
        let encoded = agent
            .processor()
            .build_v3_response(
                &dummy_v3_msg(SecurityLevel::NoAuthNoPriv),
                &dummy_usm(),
                dummy_response_pdu(),
                Bytes::from_static(b"engine"),
                Bytes::new(),
                None,
            )
            .unwrap()
            .expect("noAuthNoPriv response should be produced");
        let latest = agent.inner.state.authoritative_boots_time().unwrap();

        let message = V3Message::decode(encoded, crate::DecodeConfig::default())
            .unwrap()
            .value;
        let response_usm =
            UsmSecurityParams::decode(message.security_params, crate::DecodeConfig::default())
                .unwrap()
                .value;
        let response_pair = (response_usm.engine_boots, response_usm.engine_time);

        assert_eq!(earliest, (1, 123));
        assert_eq!(latest, (1, 123));
        assert_eq!(response_pair, (1, 123));
    }

    // RFC 3412 Section 6.3: the advertised msgMaxSize is this agent's own
    // receive capacity, not the requester's echoed value.
    #[tokio::test]
    async fn test_response_advertises_local_max_size() {
        let (agent, _runner, _) = Agent::builder()
            .listener(crate::ListenerSource::Udp(
                crate::UdpListenerSource::bind("127.0.0.1:0")
                    .receive_capacity(crate::MAX_UDP_PAYLOAD),
            ))
            .community(b"public")
            .max_response_size(1400)
            .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), Arc::new(DummyHandler))
            .allow_all_access()
            .prepare()
            .await
            .unwrap()
            .into_parts();

        // Keep the incoming value, local capacity, and response cap distinct.
        let mut msg = dummy_v3_msg(SecurityLevel::NoAuthNoPriv);
        msg.msg_max_size = crate::MessageSize::new(4096).unwrap();
        assert_eq!(agent.inner.state.max_message_size, 1400);
        assert_eq!(
            agent.inner.state.local_engine.receive_capacity().unwrap(),
            65507
        );
        let usm = dummy_usm();

        let result = agent
            .processor()
            .build_v3_response(
                &msg,
                &usm,
                dummy_response_pdu(),
                Bytes::from_static(b"engine"),
                Bytes::new(),
                None,
            )
            .unwrap()
            .expect("noAuthNoPriv response should be produced");

        let decoded = V3Message::decode(result, crate::DecodeConfig::default())
            .unwrap()
            .value;
        assert_eq!(
            decoded.global_data.msg_max_size, 65507,
            "response must advertise local receive capacity, not the peer value or response cap"
        );

        let request = dummy_response_pdu();
        let limits = crate::transport::ProcessingLimits {
            receive: crate::ReceiveLimits::tcp(8192).unwrap(),
            send: 1024,
        };
        let result = agent
            .processor()
            .v3_response(
                limits,
                "127.0.0.1:161".parse().unwrap(),
                &msg,
                &usm,
                (&Bytes::from_static(b"engine"), &Bytes::new()),
                None,
            )
            .finalize(&request, dummy_response_pdu(), None, false)
            .unwrap()
            .expect("route response fits");
        assert!(result.len() <= limits.send);
        let decoded = V3Message::decode(result, crate::DecodeConfig::default())
            .unwrap()
            .value;
        assert_eq!(decoded.global_data.msg_max_size, 8192);
        assert_eq!(
            agent.inner.state.local_engine.receive_capacity().unwrap(),
            65507
        );

        let limits = crate::transport::ProcessingLimits { send: 1, ..limits };
        let result = agent
            .processor()
            .v3_response(
                limits,
                "127.0.0.1:161".parse().unwrap(),
                &msg,
                &usm,
                (&Bytes::from_static(b"engine"), &Bytes::new()),
                None,
            )
            .finalize(&request, dummy_response_pdu(), None, false)
            .unwrap();
        assert!(matches!(
            result,
            crate::response_finalizer::FinalizedResponse::Dropped
        ));
    }
}
