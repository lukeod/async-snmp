#![cfg(not(any(feature = "crypto-rustcrypto", feature = "crypto-fips")))]

use async_snmp::{
    Auth, AuthProtocol, CryptoBackend, CryptoError, CryptoResult, PrivProtocol, SecurityLevel,
    UsmConfig, UsmUser,
};
use bytes::Bytes;

#[test]
fn no_crypto_usm_public_signatures_use_nameable_types() {
    let config = UsmConfig::new("readonly");
    let username: &Bytes = config.username();
    let auth_protocol: Option<AuthProtocol> = config.auth_protocol();
    let priv_protocol: Option<PrivProtocol> = config.priv_protocol();
    let security_level: SecurityLevel = config.security_level();
    let backend: Option<CryptoBackend> = config.crypto_backend();
    let backend_selection: CryptoResult<UsmConfig> = config
        .clone()
        .with_crypto_backend(CryptoBackend::RustCrypto);

    assert_eq!(username.as_ref(), b"readonly");
    assert_eq!(auth_protocol, None);
    assert_eq!(priv_protocol, None);
    assert_eq!(security_level, SecurityLevel::NoAuthNoPriv);
    assert_eq!(backend, None);
    assert_eq!(
        backend_selection.unwrap_err(),
        CryptoError::BackendNotCompiled(CryptoBackend::RustCrypto)
    );

    let user = UsmUser::new("readonly");
    let username: &Bytes = user.username();
    let auth_protocol: Option<AuthProtocol> = user.auth_protocol();
    let priv_protocol: Option<PrivProtocol> = user.priv_protocol();
    let security_level: SecurityLevel = user.maximum_security_level();
    let backend: Option<CryptoBackend> = user.crypto_backend();

    assert_eq!(username.as_ref(), b"readonly");
    assert_eq!(auth_protocol, None);
    assert_eq!(priv_protocol, None);
    assert_eq!(security_level, SecurityLevel::NoAuthNoPriv);
    assert_eq!(backend, None);
}

#[test]
fn no_auth_usm_configuration_is_available_without_crypto() {
    let auth = Auth::usm("readonly");
    let Auth::Usm(config) = auth else {
        panic!("expected USM authentication");
    };

    assert_eq!(config.security_level(), SecurityLevel::NoAuthNoPriv);
    assert_eq!(config.username().as_ref(), b"readonly");

    let builder = async_snmp::ClientBuilder::new(config).command_context(
        async_snmp::CommandContext::Explicit(
            async_snmp::ScopedContext::new("engine-b", "tenant/blue").unwrap(),
        ),
    );
    let _target = builder.target("127.0.0.1:161");
}

#[test]
fn password_usm_configuration_is_rejected_without_crypto() {
    let error = UsmConfig::new("readonly")
        .auth(AuthProtocol::Sha256, "authpassword")
        .unwrap_err();

    assert_eq!(error, CryptoError::BackendUnavailable);
    assert!(matches!(
        UsmConfig::new("readonly").auth(AuthProtocol::Sha256, "authpassword"),
        Err(CryptoError::BackendUnavailable)
    ));
    assert!(matches!(
        UsmUser::new("readonly").auth(AuthProtocol::Sha256, "authpassword"),
        Err(CryptoError::BackendUnavailable)
    ));
    assert!(matches!(
        UsmConfig::new("readonly").auth_priv(
            AuthProtocol::Sha256,
            "authpassword",
            PrivProtocol::Aes128,
            "privpassword",
        ),
        Err(CryptoError::BackendUnavailable)
    ));
    assert!(matches!(
        UsmUser::new("readonly").auth_priv(
            AuthProtocol::Sha256,
            "authpassword",
            PrivProtocol::Aes128,
            "privpassword",
        ),
        Err(CryptoError::BackendUnavailable)
    ));
}

#[test]
fn backend_capability_is_absent_without_crypto() {
    assert_eq!(async_snmp::CryptoBackend::default_backend(), None);
    assert!(!async_snmp::CryptoBackend::RustCrypto.is_compiled());
    assert!(!async_snmp::CryptoBackend::AwsLcFips.is_compiled());
    assert_eq!(
        UsmConfig::new("user")
            .with_crypto_backend(async_snmp::CryptoBackend::RustCrypto)
            .unwrap_err(),
        CryptoError::BackendNotCompiled(async_snmp::CryptoBackend::RustCrypto)
    );
}

#[tokio::test]
async fn no_crypto_get_reuses_a_seeded_short_authority() {
    use async_snmp::ber::{Decoder, EncodeBuf};
    use async_snmp::message::{RawMsgData, RawV3Message, ScopedPdu};
    use async_snmp::{
        Client, DecodeConfig, DiscoveredEngine, EngineCache, RemoteEngineIdPolicy, Retry, Value,
        VarBind, oid,
    };
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = socket.local_addr().unwrap();
    let authority = RemoteEngineIdPolicy::AllowShort.admit("abcd").unwrap();
    let cache = std::sync::Arc::new(EngineCache::new());
    cache
        .insert_discovered(
            (async_snmp::TransportKind::Udp, peer),
            DiscoveredEngine::from_engine_id(
                authority,
                async_snmp::UDP_RECEIVE_LIMITS.advertised(),
            ),
        )
        .unwrap();
    let oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let reply_oid = oid.clone();
    let responder = tokio::spawn(async move {
        let mut packet = [0; 1500];
        let (len, source) = socket.recv_from(&mut packet).await.unwrap();
        let raw =
            RawV3Message::decode(Bytes::copy_from_slice(&packet[..len]), DecodeConfig::STRICT)
                .unwrap()
                .value;
        let usm = async_snmp::v3::UsmSecurityParams::decode(
            raw.security_params().clone(),
            DecodeConfig::STRICT,
        )
        .unwrap()
        .value;
        assert_eq!(usm.engine_id().as_ref(), b"abcd");
        assert_eq!(usm.username().as_ref(), b"readonly");
        let RawMsgData::Plaintext { data, .. } = raw.msg_data() else {
            panic!("expected plaintext GET")
        };
        let scoped = ScopedPdu::decode(&mut Decoder::new(data.clone())).unwrap();
        assert_eq!(scoped.context_engine_id.as_ref(), b"abcd");
        assert_eq!(scoped.pdu.pdu_type(), async_snmp::PduType::GetRequest);
        let response = ScopedPdu::new(
            scoped.context_engine_id,
            scoped.context_name,
            async_snmp::ResponsePdu::success(
                async_snmp::Version::V3,
                scoped.pdu.request_id(),
                vec![VarBind::new(reply_oid, Value::Integer(42))],
            )
            .unwrap(),
        );
        let mut wire = EncodeBuf::new();
        wire.push_sequence(|buf| {
            response.encode(buf)?;
            buf.push_octet_string(raw.security_params())?;
            let header = async_snmp::message::MsgGlobalData::new(
                raw.global_data().msg_id(),
                async_snmp::UDP_RECEIVE_LIMITS.advertised(),
                async_snmp::message::MsgFlags::new(SecurityLevel::NoAuthNoPriv, false),
            )?;
            header.encode(buf)?;
            buf.push_integer(3);
            Ok(())
        })
        .unwrap();
        socket.send_to(&wire.finish(), source).await.unwrap();
    });
    let client = Client::builder(peer, UsmConfig::new("readonly"))
        .engine_cache(cache.clone())
        .remote_engine_id_policy(RemoteEngineIdPolicy::AllowShort)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap();
    assert_eq!(
        client.get(&oid).await.unwrap().varbinds[0].value,
        Value::Integer(42)
    );
    assert!(
        cache
            .get((async_snmp::TransportKind::Udp, peer))
            .unwrap()
            .authenticated_time()
            .is_none()
    );
    responder.await.unwrap();
}
