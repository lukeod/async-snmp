#![cfg(feature = "agent")]

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::time::Duration;

use async_snmp::message::{
    CommunityMessage, MsgFlags, MsgGlobalData, ScopedPdu, V3Message, V3MessageData,
};
use async_snmp::v3::UsmSecurityParams;
use async_snmp::{
    AuthoritativeEngine, BoxFuture, CommandEndpoint, CommandProcessor, CommandProcessorBuilder,
    EndpointId, Error, GetBulkPdu, GetNextResult, GetResult, HandlerResult, LocalEngine,
    MessageSize, MibHandler, NotificationPdu, Oid, Pdu, ProcessingLimits, ReceiveLimits,
    ReceivedMessageInfo, ReceivedPacket, RequestContext, RequestPdu, SecurityLevel, SetHandler,
    SetRequest, SetResult, SetValidationError, UsmSecurityContext, UsmUser, UsmUserEntry, Value,
    VarBind, Version, oid,
};
use bytes::Bytes;
use tokio::sync::Semaphore;

const WAIT: Duration = Duration::from_secs(3);
fn object() -> Oid {
    oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0)
}
fn prefix() -> Oid {
    oid!(1, 3, 6, 1, 4, 1, 99999)
}
fn limits() -> ProcessingLimits {
    ProcessingLimits::new(ReceiveLimits::tcp(8192).unwrap(), 8192).unwrap()
}
fn tcp_endpoint(processor: &CommandProcessor) -> Arc<CommandEndpoint> {
    Arc::new(processor.endpoint(EndpointId::new(), limits()))
}
fn received(bytes: Bytes, endpoint: &CommandEndpoint) -> ReceivedPacket {
    let info = ReceivedMessageInfo::tcp(
        endpoint.endpoint_id(),
        async_snmp::SessionId::new(),
        "127.0.0.1:161".parse().unwrap(),
        "127.0.0.1:40000".parse().unwrap(),
        tokio::time::Instant::now(),
        bytes.len(),
    );
    ReceivedPacket::new(bytes, info)
}
fn community(version: Version, pdu: Pdu, endpoint: &CommandEndpoint) -> ReceivedPacket {
    let version = if version == Version::V1 {
        async_snmp::CommunityVersion::V1
    } else {
        async_snmp::CommunityVersion::V2c
    };
    received(
        CommunityMessage::new(version, "public", pdu)
            .unwrap()
            .encode()
            .unwrap(),
        endpoint,
    )
}
fn get(version: Version) -> Pdu {
    RequestPdu::get(version, 11, &[object()])
        .unwrap()
        .into_raw()
}
fn set(version: Version, value: Value) -> Pdu {
    RequestPdu::set(version, 11, vec![VarBind::new(object(), value)])
        .unwrap()
        .into_raw()
}
fn inform(version: Version) -> Pdu {
    NotificationPdu::inform(
        version,
        12,
        0,
        &async_snmp::notification::oids::cold_start(),
        vec![],
    )
    .unwrap()
    .into_raw()
}
fn decoded(bytes: Bytes) -> Pdu {
    CommunityMessage::decode(bytes, async_snmp::DecodeConfig::DEFAULT)
        .unwrap()
        .value
        .into_pdu()
        .unwrap()
}
fn local_engine() -> LocalEngine {
    LocalEngine::new(
        AuthoritativeEngine::install(
            b"socketless-command".as_slice(),
            |_| Ok::<_, Infallible>(()),
        )
        .unwrap(),
    )
    .unwrap()
}
async fn entered(signal: &Semaphore) {
    tokio::time::timeout(WAIT, signal.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
}

struct State {
    value: AtomicI32,
    gets: AtomicUsize,
    tests: AtomicUsize,
    commits: AtomicUsize,
    finalized: AtomicUsize,
    released: AtomicUsize,
    block_validation: AtomicBool,
    active_commits: AtomicUsize,
    max_commits: AtomicUsize,
    panic_commit: AtomicBool,
    block_commit: AtomicBool,
    block_get: AtomicBool,
    started: Semaphore,
    release: Semaphore,
    metadata: std::sync::Mutex<Option<ReceivedMessageInfo>>,
    payload: Option<Bytes>,
}
impl Default for State {
    fn default() -> Self {
        Self {
            value: AtomicI32::new(42),
            gets: AtomicUsize::new(0),
            tests: AtomicUsize::new(0),
            commits: AtomicUsize::new(0),
            finalized: AtomicUsize::new(0),
            released: AtomicUsize::new(0),
            block_validation: AtomicBool::new(false),
            active_commits: AtomicUsize::new(0),
            max_commits: AtomicUsize::new(0),
            panic_commit: AtomicBool::new(false),
            block_commit: AtomicBool::new(false),
            block_get: AtomicBool::new(false),
            started: Semaphore::new(0),
            release: Semaphore::new(0),
            metadata: std::sync::Mutex::new(None),
            payload: None,
        }
    }
}
struct Handler(Arc<State>);
impl MibHandler for Handler {
    fn get<'a>(
        &'a self,
        ctx: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetResult>> {
        Box::pin(async move {
            self.0.gets.fetch_add(1, Ordering::SeqCst);
            *self.0.metadata.lock().unwrap() = ctx.receive_info().copied();
            if self.0.block_get.load(Ordering::SeqCst) {
                self.0.started.add_permits(1);
                self.0.release.acquire().await.unwrap().forget();
            }
            if oid != &object() {
                return Ok(GetResult::NoSuchObject);
            }
            Ok(GetResult::Value(self.0.payload.as_ref().map_or_else(
                || Value::Integer(self.0.value.load(Ordering::SeqCst)),
                |payload| Value::OctetString(payload.clone()),
            )))
        })
    }
    fn get_next<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        prefix: &'a Oid,
        oid: &'a Oid,
        before: Option<&'a Oid>,
    ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
        Box::pin(async move {
            let object = object();
            if oid < &object
                && object.starts_with(prefix)
                && before.is_none_or(|bound| &object < bound)
            {
                Ok(GetNextResult::Value(VarBind::new(
                    object,
                    Value::Integer(self.0.value.load(Ordering::SeqCst)),
                )))
            } else {
                Ok(GetNextResult::EndOfMibView)
            }
        })
    }
}

impl SetHandler for Handler {
    fn set<'a>(&'a self, request: SetRequest<'a>) -> BoxFuture<'a, SetResult> {
        Box::pin(async move {
            self.0.tests.fetch_add(1, Ordering::SeqCst);
            if self.0.block_validation.load(Ordering::SeqCst) {
                self.0.started.add_permits(1);
                self.0.release.acquire().await.unwrap().forget();
                if request.context().is_cancelled() {
                    self.0.released.fetch_add(1, Ordering::SeqCst);
                    let binding = request.bindings().next().unwrap();
                    return Err(binding.reject(SetValidationError::ResourceUnavailable));
                }
            }

            let mut next = self.0.value.load(Ordering::SeqCst);
            for binding in request.bindings() {
                if binding.oid() != &object() {
                    return Err(binding.reject(SetValidationError::NotWritable));
                }
                let Value::Integer(value) = binding.value() else {
                    return Err(binding.reject(SetValidationError::WrongType));
                };
                next = *value;
            }

            let count = self.0.active_commits.fetch_add(1, Ordering::SeqCst) + 1;
            self.0.max_commits.fetch_max(count, Ordering::SeqCst);
            self.0.started.add_permits(1);
            if self.0.block_commit.load(Ordering::SeqCst) {
                self.0.release.acquire().await.unwrap().forget();
            }
            assert!(
                !self.0.panic_commit.load(Ordering::SeqCst),
                "injected commit panic"
            );
            self.0.value.store(next, Ordering::SeqCst);
            self.0.commits.fetch_add(1, Ordering::SeqCst);
            self.0.active_commits.fetch_sub(1, Ordering::SeqCst);
            self.0.finalized.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

fn builder(state: Arc<State>) -> CommandProcessorBuilder {
    let handler = Arc::new(Handler(state));
    CommandProcessor::builder()
        .community("public")
        .read_handler(prefix(), handler.clone())
        .set_handler(handler)
        .allow_all_access()
        .without_builtin_handlers()
}

#[test]
fn application_build_and_capacity_declaration_require_no_runtime_or_network() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let processor = builder(Arc::new(State::default())).build().unwrap();
    let engine = processor.local_engine();
    assert!(engine.receive_capacity().is_none());
    let endpoint = tcp_endpoint(&processor);
    assert_eq!(engine.receive_capacity().unwrap().as_usize(), 8192);
    drop(endpoint);
    assert!(engine.receive_capacity().is_none());
    assert!(!processor.control().is_shutdown());
    assert!(tokio::runtime::Handle::try_current().is_err());
}

#[tokio::test]
async fn command_endpoint_checks_packet_identity_and_lengths_before_admission() {
    let state = Arc::new(State::default());
    let processor = builder(state.clone()).build().unwrap();
    let endpoint = tcp_endpoint(&processor);
    let other = tcp_endpoint(&processor);
    let packet = community(Version::V2c, get(Version::V2c), &other);
    assert!(matches!(
        *endpoint.process(packet).await.unwrap_err(),
        Error::Config(_)
    ));

    let packet = community(Version::V2c, get(Version::V2c), &endpoint);
    let truncated = ReceivedPacket::new(Bytes::new(), packet.info());
    assert!(matches!(
        *endpoint.process(truncated).await.unwrap_err(),
        Error::InvalidMessage(_)
    ));

    let maximum = limits().receive().accepted();
    let size = maximum + 1;
    let oversized = received(Bytes::from(vec![0; size]), &endpoint);
    assert!(matches!(
        *endpoint.process(oversized).await.unwrap_err(),
        Error::Decode(ref error)
            if error.kind == async_snmp::DecodeErrorKind::MessageTooLarge { size, maximum }
    ));
    assert_eq!(state.gets.load(Ordering::SeqCst), 0);
    assert_eq!(processor.control().outstanding_requests(), 0);
}

#[tokio::test]
async fn community_operations_share_handlers_and_original_input_metadata() {
    for version in [Version::V1, Version::V2c] {
        let state = Arc::new(State::default());
        let processor = builder(state.clone()).build().unwrap();
        let endpoint = tcp_endpoint(&processor);
        let input = community(version, get(version), &endpoint);
        let info = input.info();
        let reply = endpoint.process(input).await.unwrap().unwrap();
        assert_eq!(reply.receive_info, info);
        assert_eq!(*state.metadata.lock().unwrap(), Some(info));
        assert_eq!(decoded(reply.bytes).varbinds()[0].value, Value::Integer(42));
        let next = RequestPdu::get_next(version, 12, &[prefix()])
            .unwrap()
            .into_raw();
        let response = endpoint
            .process(community(version, next, &endpoint))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            decoded(response.bytes).varbinds()[0].value,
            Value::Integer(42)
        );
        if version == Version::V2c {
            let bulk =
                GetBulkPdu::new(version, 13, 0, 2, vec![VarBind::new(prefix(), Value::Null)])
                    .unwrap()
                    .into_raw();
            let response = endpoint
                .process(community(version, bulk, &endpoint))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                decoded(response.bytes).varbinds()[0].value,
                Value::Integer(42)
            );
        }
        let response = endpoint
            .process(community(
                version,
                set(version, Value::Integer(77)),
                &endpoint,
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decoded(response.bytes).error_fields(), Some((0, 0)));
        assert_eq!(state.value.load(Ordering::SeqCst), 77);
        assert_eq!(state.finalized.load(Ordering::SeqCst), 1);
        processor.control().shutdown(WAIT).await.unwrap();
    }
}

#[tokio::test]
async fn v2c_command_role_ignores_informs_with_read_only_vacm() {
    use async_snmp::handler::SecurityModel;

    let processor = CommandProcessor::builder()
        .community("public")
        .read_handler(prefix(), Arc::new(Handler(Arc::new(State::default()))))
        .vacm(|vacm| {
            vacm.group("public", SecurityModel::V2c, "readers")
                .access(
                    "readers",
                    SecurityModel::V2c,
                    SecurityLevel::NoAuthNoPriv,
                    |access| access.read_view("read"),
                )
                .view("read", |view| view.include(prefix()))
        })
        .build()
        .unwrap();
    let endpoint = tcp_endpoint(&processor);
    let response = endpoint
        .process(community(Version::V2c, get(Version::V2c), &endpoint))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        decoded(response.bytes).varbinds()[0].value,
        Value::Integer(42)
    );
    assert!(
        endpoint
            .process(community(Version::V2c, inform(Version::V2c), &endpoint))
            .await
            .unwrap()
            .is_none()
    );
}

fn v3_input(
    endpoint: &CommandEndpoint,
    local: &LocalEngine,
    username: &str,
    request: Pdu,
) -> ReceivedPacket {
    v3_input_with_scope(
        endpoint,
        local,
        username,
        local.engine_id(),
        Bytes::new(),
        request,
    )
}
fn v3_input_with_scope(
    endpoint: &CommandEndpoint,
    local: &LocalEngine,
    username: &str,
    context_engine: &[u8],
    context_name: Bytes,
    request: Pdu,
) -> ReceivedPacket {
    let usm = UsmSecurityParams::new(
        Bytes::copy_from_slice(local.engine_id()),
        0,
        0,
        Bytes::copy_from_slice(username.as_bytes()),
    )
    .unwrap();
    let wire = V3Message::new(
        MsgGlobalData::new(
            71,
            MessageSize::new(8192).unwrap(),
            MsgFlags::new(SecurityLevel::NoAuthNoPriv, request.is_confirmed()),
        )
        .unwrap(),
        usm.encode().unwrap(),
        ScopedPdu::new(
            Bytes::copy_from_slice(context_engine),
            context_name,
            request,
        ),
    )
    .unwrap()
    .encode()
    .unwrap();
    received(wire, endpoint)
}
fn v3_pdu(bytes: Bytes) -> Pdu {
    let message = V3Message::decode(bytes, async_snmp::DecodeConfig::DEFAULT)
        .unwrap()
        .value;
    let V3MessageData::Plaintext(scoped) = message.data() else {
        panic!("expected plaintext")
    };
    scoped.pdu.clone()
}

#[tokio::test]
async fn community_command_discovery_requires_persisted_authority() {
    for persisted in [false, true] {
        let mut builder = builder(Arc::new(State::default()));
        if persisted {
            builder = builder.local_engine(local_engine());
        }
        let processor = builder.build().unwrap();
        let local = processor.local_engine();
        let endpoint = tcp_endpoint(&processor);
        let discovery = V3Message::discovery_request(9, MessageSize::new(8192).unwrap())
            .unwrap()
            .encode()
            .unwrap();
        let reply = endpoint
            .process(received(discovery, &endpoint))
            .await
            .unwrap();
        assert_eq!(local.usm_stats().unknown_engine_ids, 1);
        assert_eq!(reply.is_some(), persisted);
        if let Some(reply) = reply {
            let message = V3Message::decode(reply.bytes, async_snmp::DecodeConfig::STRICT)
                .unwrap()
                .value;
            let usm = UsmSecurityParams::decode(
                message.security_params().clone(),
                async_snmp::DecodeConfig::STRICT,
            )
            .unwrap()
            .value;
            assert_eq!(usm.engine_id().as_ref(), local.engine_id());
            assert_eq!(
                async_snmp::v3::classify_report(message.pdu().unwrap()).unwrap(),
                async_snmp::v3::ReportStatus::UnknownEngineId { counter: 1 }
            );
        }
        for version in [Version::V1, Version::V2c] {
            let reply = endpoint
                .process(community(version, get(version), &endpoint))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(decoded(reply.bytes).varbinds()[0].value, Value::Integer(42));
        }
    }
}

#[tokio::test]
async fn v3_command_role_reports_unregistered_engine_and_pdu_type_after_usm() {
    let local = local_engine();
    let context = UsmSecurityContext::new([UsmUserEntry::new(UsmUser::new("user"))]).unwrap();
    let processor = CommandProcessor::builder()
        .local_engine(local.clone())
        .security_context(context)
        .allow_all_access()
        .build()
        .unwrap();
    let endpoint = tcp_endpoint(&processor);
    let foreign_engine = b"foreign-context-engine";
    let pdu_handler_oid = oid!(1, 3, 6, 1, 6, 3, 11, 2, 1, 3, 0);
    for (counter, engine, request) in [
        (1, local.engine_id(), inform(Version::V3)),
        (2, foreign_engine.as_slice(), inform(Version::V3)),
        (3, foreign_engine.as_slice(), get(Version::V3)),
    ] {
        let request_id = request.request_id();
        let input = v3_input_with_scope(
            &endpoint,
            &local,
            "user",
            engine,
            Bytes::from_static(b"unregistered"),
            request,
        );
        let response = endpoint.process(input).await.unwrap().unwrap();
        let decoded = V3Message::decode(response.bytes, async_snmp::DecodeConfig::DEFAULT)
            .unwrap()
            .value;
        let scoped = decoded.scoped_pdu().unwrap();
        assert_eq!(scoped.context_engine_id, local.engine_id());
        assert!(scoped.context_name.is_empty());
        assert_eq!(scoped.pdu.request_id(), request_id);
        assert_eq!(decoded.msg_id(), 71);
        assert_eq!(scoped.pdu.varbinds()[0].oid, pdu_handler_oid);
        assert_eq!(
            async_snmp::v3::classify_report(&scoped.pdu).unwrap(),
            async_snmp::v3::ReportStatus::UnknownPduHandler { counter }
        );
    }

    let trap = NotificationPdu::trap_v2(
        Version::V3,
        12,
        0,
        &async_snmp::notification::oids::cold_start(),
        vec![],
    )
    .unwrap()
    .into_raw();
    // Even a reportableFlag set on an unconfirmed PDU cannot elicit a Report.
    assert!(
        endpoint
            .process(v3_input(&endpoint, &local, "user", trap))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(local.snmp_unknown_pdu_handlers(), 4);
    let unknown_user = v3_input_with_scope(
        &endpoint,
        &local,
        "unknown",
        foreign_engine,
        Bytes::new(),
        inform(Version::V3),
    );
    let response = endpoint.process(unknown_user).await.unwrap().unwrap();
    assert_eq!(
        async_snmp::v3::classify_report(&v3_pdu(response.bytes)).unwrap(),
        async_snmp::v3::ReportStatus::UnknownUserName { counter: 1 }
    );
    assert_eq!(local.snmp_unknown_pdu_handlers(), 4);

    let read_counter = RequestPdu::get(Version::V3, 14, &[pdu_handler_oid])
        .unwrap()
        .into_raw();
    let response = endpoint
        .process(v3_input(&endpoint, &local, "user", read_counter))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        v3_pdu(response.bytes).varbinds()[0].value,
        Value::Counter32(4)
    );
}

#[tokio::test]
async fn named_context_existence_precedes_vacm_and_set_preflight() {
    use async_snmp::handler::SecurityModel;

    let state = Arc::new(State::default());
    let local = local_engine();
    let context = UsmSecurityContext::new([
        UsmUserEntry::new(UsmUser::new("user")),
        UsmUserEntry::new(UsmUser::new("unmapped")),
    ])
    .unwrap();
    let processor = CommandProcessor::builder()
        .local_engine(local.clone())
        .security_context(context)
        .command_context("tenants/known")
        .max_response_size(250)
        .read_handler(prefix(), Arc::new(Handler(state.clone())))
        .set_handler(Arc::new(Handler(state.clone())))
        .vacm(|vacm| {
            vacm.group("user", SecurityModel::Usm, "members")
                .access(
                    "members",
                    SecurityModel::Usm,
                    SecurityLevel::NoAuthNoPriv,
                    |a| {
                        a.context_prefix("tenants/")
                            .context_match_prefix()
                            .read_view("objects")
                            .write_view("objects")
                    },
                )
                .view("objects", |view| view.include(prefix()))
        })
        .build()
        .unwrap();

    let endpoint = tcp_endpoint(&processor);
    let input = |user, name: Bytes, request| {
        v3_input_with_scope(&endpoint, &local, user, local.engine_id(), name, request)
    };
    let unknown_oid = oid!(1, 3, 6, 1, 6, 3, 12, 1, 5, 0);
    for (counter, user, request) in [
        (
            1,
            "user",
            set(Version::V3, Value::OctetString(vec![b'x'; 400].into())),
        ),
        (2, "unmapped", get(Version::V3)),
    ] {
        let name = Bytes::from_static(b"tenants/undeclared");
        let reply = endpoint
            .process(input(user, name.clone(), request))
            .await
            .unwrap()
            .unwrap();
        let decoded = V3Message::decode(reply.bytes, async_snmp::DecodeConfig::DEFAULT)
            .unwrap()
            .value;
        let scoped = decoded.scoped_pdu().unwrap();
        assert_eq!(scoped.context_name, name);
        assert_eq!(scoped.pdu.varbinds()[0].oid, unknown_oid);
        assert_eq!(
            async_snmp::v3::classify_report(&scoped.pdu).unwrap(),
            async_snmp::v3::ReportStatus::UnknownContext { counter }
        );
    }
    let name = Bytes::from_static(b"tenants/undeclared");
    let probe = || input("user", name.clone(), get(Version::V3));
    let report = endpoint.process(probe()).await.unwrap().unwrap();
    let decoded = V3Message::decode(report.bytes.clone(), async_snmp::DecodeConfig::DEFAULT)
        .unwrap()
        .value;
    let scoped = decoded.scoped_pdu().unwrap();
    let fallback = async_snmp::ResponsePdu::too_big(Version::V3, scoped.pdu.request_id(), vec![])
        .unwrap()
        .into_raw();
    let fallback = V3Message::new(
        decoded.global_data().clone(),
        decoded.security_params().clone(),
        ScopedPdu::new(
            scoped.context_engine_id.clone(),
            scoped.context_name.clone(),
            fallback,
        ),
    )
    .unwrap()
    .encode()
    .unwrap();
    let limit = fallback.len();
    assert!(report.bytes.len() > limit);
    let capped = processor.endpoint(
        EndpointId::new(),
        ProcessingLimits::new(limits().receive(), limit).unwrap(),
    );
    let packet = v3_input_with_scope(
        &capped,
        &local,
        "user",
        local.engine_id(),
        name.clone(),
        get(Version::V3),
    );
    assert!(capped.process(packet).await.unwrap().is_none());
    assert_eq!(state.tests.load(Ordering::SeqCst), 0);
    assert_eq!(state.gets.load(Ordering::SeqCst), 0);
    let request = get(Version::V3);
    let request_id = request.request_id();
    let empty_engine = v3_input_with_scope(
        &endpoint,
        &local,
        "user",
        b"",
        Bytes::from_static(b"tenants/known"),
        request,
    );
    let report = endpoint.process(empty_engine).await.unwrap().unwrap();
    let report = V3Message::decode(report.bytes, async_snmp::DecodeConfig::DEFAULT)
        .unwrap()
        .value;
    assert_eq!(report.global_data().msg_id(), 71);
    let scoped = report.scoped_pdu().unwrap();
    assert_eq!(scoped.context_engine_id.as_ref(), local.engine_id());
    assert!(scoped.context_name.is_empty());
    assert_eq!(scoped.pdu.request_id(), request_id);
    assert_eq!(
        async_snmp::v3::classify_report(&scoped.pdu).unwrap(),
        async_snmp::v3::ReportStatus::UnknownPduHandler { counter: 1 }
    );
    assert_eq!(state.gets.load(Ordering::SeqCst), 0);
    let reply = endpoint
        .process(input(
            "user",
            Bytes::from_static(b"tenants/known"),
            get(Version::V3),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v3_pdu(reply.bytes).varbinds()[0].value, Value::Integer(42));
    assert_eq!(state.gets.load(Ordering::SeqCst), 1);
    assert_eq!(local.snmp_unknown_pdu_handlers(), 1);
}

#[tokio::test]
async fn v3_commands_and_reports_use_selected_runtime_credentials() {
    let state = Arc::new(State::default());
    let local = local_engine();
    let context = UsmSecurityContext::new([UsmUserEntry::for_engine(
        Bytes::copy_from_slice(local.engine_id()),
        UsmUser::new("first"),
    )
    .unwrap()])
    .unwrap();
    let processor = builder(state.clone())
        .local_engine(local.clone())
        .security_context(context.clone())
        .build()
        .unwrap();
    let endpoint = tcp_endpoint(&processor);
    for request in [
        get(Version::V3),
        RequestPdu::get_next(Version::V3, 12, &[prefix()])
            .unwrap()
            .into_raw(),
        GetBulkPdu::new(
            Version::V3,
            13,
            0,
            2,
            vec![VarBind::new(prefix(), Value::Null)],
        )
        .unwrap()
        .into_raw(),
        set(Version::V3, Value::Integer(77)),
    ] {
        let response = endpoint
            .process(v3_input(&endpoint, &local, "first", request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            v3_pdu(response.bytes).pdu_type(),
            async_snmp::PduType::Response
        );
    }
    context
        .replace_users([UsmUserEntry::for_engine(
            Bytes::copy_from_slice(local.engine_id()),
            UsmUser::new("second"),
        )
        .unwrap()])
        .unwrap();
    let report = endpoint
        .process(v3_input(&endpoint, &local, "first", get(Version::V3)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v3_pdu(report.bytes).pdu_type(), async_snmp::PduType::Report);
    assert_eq!(local.usm_stats().unknown_usernames, 1);
    let response = endpoint
        .process(v3_input(&endpoint, &local, "second", get(Version::V3)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        v3_pdu(response.bytes).varbinds()[0].value,
        Value::Integer(77)
    );
    processor.control().shutdown(WAIT).await.unwrap();
}

#[tokio::test]
async fn stream_sizes_and_set_preflight_use_exact_input_limits() {
    let state = Arc::new(State {
        payload: Some(Bytes::from(vec![b'x'; 65_535])),
        ..State::default()
    });
    let processor = builder(state.clone()).build().unwrap();
    let big = ProcessingLimits::new(ReceiveLimits::tcp(128 * 1024).unwrap(), 128 * 1024).unwrap();
    let endpoint = processor.endpoint(EndpointId::new(), big);
    let response = endpoint
        .process(community(Version::V2c, get(Version::V2c), &endpoint))
        .await
        .unwrap()
        .unwrap();
    assert!(response.bytes.len() > async_snmp::MAX_UDP_PAYLOAD);
    let small_send = ProcessingLimits::new(big.receive(), 64).unwrap();
    let request = set(
        Version::V2c,
        Value::OctetString(Bytes::from(vec![b'y'; 65_535])),
    );
    let capped = processor.endpoint(EndpointId::new(), small_send);
    let response = capped
        .process(community(Version::V2c, request, &capped))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        decoded(response.bytes)
            .error_fields()
            .map(|(status, _)| status),
        Some(1)
    );
    assert_eq!(state.tests.load(Ordering::SeqCst), 0);
    processor.control().shutdown(WAIT).await.unwrap();
}

#[tokio::test]
async fn cancellation_retains_commit_cleanup_and_drain_visibility() {
    let state = Arc::new(State::default());
    state.block_commit.store(true, Ordering::SeqCst);
    let processor = builder(state.clone()).build().unwrap();
    let endpoint = tcp_endpoint(&processor);
    let control = processor.control();
    let writer = endpoint.clone();
    let task = tokio::spawn(async move {
        writer
            .process(community(
                Version::V2c,
                set(Version::V2c, Value::Integer(91)),
                &writer,
            ))
            .await
    });
    entered(&state.started).await;
    assert_eq!(control.outstanding_mutations(), 1);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    control.request_shutdown();
    assert!(
        control
            .drain_mutations(Duration::from_millis(10))
            .await
            .is_err()
    );
    assert_eq!(control.outstanding_requests(), 1);
    state.release.add_permits(1);
    control.drain_requests(WAIT).await.unwrap();
    assert_eq!(state.value.load(Ordering::SeqCst), 91);
    assert_eq!(state.finalized.load(Ordering::SeqCst), 1);
    assert_eq!(control.outstanding_mutations(), 0);
    assert!(
        endpoint
            .process(community(Version::V2c, get(Version::V2c), &endpoint))
            .await
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn request_deadline_returns_while_commit_remains_owned() {
    let state = Arc::new(State::default());
    state.block_commit.store(true, Ordering::SeqCst);
    let processor = builder(state.clone())
        .request_deadline(Some(Duration::from_secs(1)))
        .build()
        .unwrap();
    let endpoint = tcp_endpoint(&processor);
    let control = processor.control();
    let copy = endpoint.clone();
    let task = tokio::spawn(async move {
        copy.process(community(
            Version::V2c,
            set(Version::V2c, Value::Integer(94)),
            &copy,
        ))
        .await
    });
    entered(&state.started).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(
        *task.await.unwrap().unwrap_err(),
        Error::Timeout(_)
    ));
    assert_eq!(control.outstanding_mutations(), 1);
    control.request_shutdown();
    state.release.add_permits(1);
    control.drain_requests(WAIT).await.unwrap();
    assert_eq!(state.finalized.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_sets_share_one_coordinator() {
    let state = Arc::new(State::default());
    state.block_commit.store(true, Ordering::SeqCst);
    let processor = builder(state.clone())
        .max_concurrent_requests(2)
        .build()
        .unwrap();
    let endpoint = tcp_endpoint(&processor);
    let first = endpoint.clone();
    let first = tokio::spawn(async move {
        first
            .process(community(
                Version::V2c,
                set(Version::V2c, Value::Integer(1)),
                &first,
            ))
            .await
    });
    entered(&state.started).await;
    let second = endpoint.clone();
    let second = tokio::spawn(async move {
        second
            .process(community(
                Version::V2c,
                set(Version::V2c, Value::Integer(2)),
                &second,
            ))
            .await
    });
    tokio::time::timeout(WAIT, async {
        while processor.control().outstanding_requests() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.active_commits.load(Ordering::SeqCst), 1);
    state.release.add_permits(1);
    entered(&state.started).await;
    state.release.add_permits(1);
    first.await.unwrap().unwrap();
    second.await.unwrap().unwrap();
    assert_eq!(state.max_commits.load(Ordering::SeqCst), 1);
    assert_eq!(state.finalized.load(Ordering::SeqCst), 2);
    processor.control().shutdown(WAIT).await.unwrap();
}

#[tokio::test]
async fn mutation_drain_wakes_when_registered_request_classifies_as_retrieval() {
    let state = Arc::new(State::default());
    state.block_get.store(true, Ordering::SeqCst);
    let processor = builder(state.clone()).build().unwrap();
    let endpoint = tcp_endpoint(&processor);
    let control = processor.control();
    let mut request =
        Box::pin(endpoint.process(community(Version::V2c, get(Version::V2c), &endpoint)));

    // Register the owned child without yielding to it, so drain sees Unclassified.
    assert!(futures_util::poll!(&mut request).is_pending());
    assert_eq!(control.outstanding_requests(), 1);
    assert_eq!(state.gets.load(Ordering::SeqCst), 0);
    control.request_shutdown();
    let mut mutation_drain = Box::pin(control.drain_mutations(WAIT));
    assert!(futures_util::poll!(&mut mutation_drain).is_pending());

    // Classification must wake the already waiting drain while GET remains blocked.
    entered(&state.started).await;
    assert!(matches!(
        futures_util::poll!(&mut mutation_drain),
        std::task::Poll::Ready(Ok(()))
    ));
    assert_eq!(control.outstanding_requests(), 1);
    assert_eq!(control.outstanding_mutations(), 0);
    let mut full_drain = Box::pin(control.drain_requests(WAIT));
    assert!(futures_util::poll!(&mut full_drain).is_pending());

    drop(request);
    state.release.add_permits(1);
    full_drain.await.unwrap();
    assert_eq!(control.outstanding_requests(), 0);
}

#[tokio::test]
async fn queued_admission_rechecks_closure_even_with_another_matching_endpoint() {
    let state = Arc::new(State::default());
    state.block_get.store(true, Ordering::SeqCst);
    let processor = builder(state.clone())
        .max_concurrent_requests(1)
        .build()
        .unwrap();
    let engine = processor.local_engine();
    let endpoint = tcp_endpoint(&processor);
    let other = tcp_endpoint(&processor);
    let first = endpoint.clone();
    let first = tokio::spawn(async move {
        first
            .process(community(Version::V2c, get(Version::V2c), &first))
            .await
    });
    entered(&state.started).await;
    let queued_input = community(Version::V2c, get(Version::V2c), &endpoint);
    let mut queued = Box::pin(endpoint.process(queued_input));
    assert!(futures_util::poll!(&mut queued).is_pending());
    endpoint.close();
    assert_eq!(engine.receive_capacity().unwrap().as_usize(), 8192);
    state.block_get.store(false, Ordering::SeqCst);
    state.release.add_permits(1);
    first.await.unwrap().unwrap();
    assert!(matches!(*queued.await.unwrap_err(), Error::Config(_)));
    assert_eq!(state.gets.load(Ordering::SeqCst), 1);
    let packet = community(Version::V2c, get(Version::V2c), &other);
    assert!(other.process(packet).await.unwrap().is_some());
    assert_eq!(state.gets.load(Ordering::SeqCst), 2);
    processor.control().shutdown(WAIT).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_mutation_panics_are_reported_by_concurrent_drains() {
    let state = Arc::new(State::default());
    state.panic_commit.store(true, Ordering::SeqCst);
    state.block_commit.store(true, Ordering::SeqCst);
    let processor = builder(state.clone()).build().unwrap();
    let endpoint = tcp_endpoint(&processor);
    let control = processor.control();
    let request = tokio::spawn(async move {
        endpoint
            .process(community(
                Version::V2c,
                set(Version::V2c, Value::Integer(9)),
                &endpoint,
            ))
            .await
    });
    entered(&state.started).await;
    assert_eq!(control.outstanding_mutations(), 1);
    control.request_shutdown();
    let mut mutations = Box::pin(control.drain_mutations(WAIT));
    let mut requests = Box::pin(control.drain_requests(WAIT));
    assert!(futures_util::poll!(&mut mutations).is_pending());
    assert!(futures_util::poll!(&mut requests).is_pending());

    state.release.add_permits(1);
    let (mutations, requests) = tokio::join!(mutations, requests);
    for result in [mutations, requests] {
        assert!(matches!(
            *result.unwrap_err(),
            Error::Config(reason) if &*reason == "retained mutation cleanup failed"
        ));
    }
    assert_eq!(control.outstanding_requests(), 0);
    assert!(request.await.unwrap().is_err());
}

#[tokio::test]
async fn runtime_shutdown_interrupts_retained_mutation_drain() {
    let state = Arc::new(State::default());
    state.block_commit.store(true, Ordering::SeqCst);
    let processor = builder(state.clone()).build().unwrap();
    let endpoint = tcp_endpoint(&processor);
    let control = processor.control();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    runtime.spawn(async move {
        endpoint
            .process(community(
                Version::V2c,
                set(Version::V2c, Value::Integer(9)),
                &endpoint,
            ))
            .await
    });
    entered(&state.started).await;
    assert_eq!(control.outstanding_mutations(), 1);
    control.request_shutdown();
    let mut mutations = Box::pin(control.drain_mutations(WAIT));
    assert!(futures_util::poll!(&mut mutations).is_pending());

    runtime.shutdown_background();

    assert!(matches!(
        *mutations.await.unwrap_err(),
        Error::Config(reason) if &*reason == "retained mutation cleanup failed"
    ));
    assert_eq!(control.outstanding_requests(), 0);
    assert_eq!(state.finalized.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn spawning_on_a_stopped_runtime_leaves_no_retained_request() {
    let state = Arc::new(State::default());
    let processor = builder(state.clone()).build().unwrap();
    let endpoint = tcp_endpoint(&processor);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let stopped = runtime.handle().clone();
    runtime.shutdown_background();

    let mut request =
        Box::pin(endpoint.process(community(Version::V2c, get(Version::V2c), &endpoint)));
    let first_poll = {
        let _enter = stopped.enter();
        futures_util::poll!(&mut request)
    };
    let result = match first_poll {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => request.await,
    };
    assert!(result.is_err());
    assert_eq!(state.gets.load(Ordering::SeqCst), 0);

    let control = processor.control();
    control.request_shutdown();
    control.drain_mutations(Duration::ZERO).await.unwrap();
    control.drain_requests(Duration::ZERO).await.unwrap();
    assert_eq!(control.outstanding_requests(), 0);
}

#[tokio::test]
async fn in_flight_holds_do_not_authorize_departed_endpoint_admission() {
    for keep_larger_endpoint in [false, true] {
        let state = Arc::new(State::default());
        state.block_get.store(true, Ordering::SeqCst);
        let processor = builder(state.clone())
            .max_concurrent_requests(2)
            .build()
            .unwrap();
        let engine = processor.local_engine();
        let endpoint = tcp_endpoint(&processor);
        let _larger = keep_larger_endpoint
            .then(|| engine.register_receive_capacity(MessageSize::new(32768).unwrap()));
        let first = endpoint.clone();
        let task = tokio::spawn(async move {
            first
                .process(community(Version::V2c, get(Version::V2c), &first))
                .await
        });
        entered(&state.started).await;
        endpoint.close();
        state.block_get.store(false, Ordering::SeqCst);
        assert_eq!(engine.receive_capacity().unwrap().as_usize(), 8192);
        assert!(
            endpoint
                .process(community(Version::V2c, get(Version::V2c), &endpoint))
                .await
                .is_err()
        );
        assert_eq!(processor.control().outstanding_requests(), 1);
        assert_eq!(state.gets.load(Ordering::SeqCst), 1);
        state.release.add_permits(1);
        task.await.unwrap().unwrap();
        assert_eq!(
            engine.receive_capacity().map(MessageSize::as_usize),
            keep_larger_endpoint.then_some(32768)
        );
        processor.control().shutdown(WAIT).await.unwrap();
    }
}

#[tokio::test]
async fn cancelled_writer_retains_validation_cleanup() {
    let state = Arc::new(State::default());
    state.block_validation.store(true, Ordering::SeqCst);
    let processor = builder(state.clone()).build().unwrap();
    let endpoint = tcp_endpoint(&processor);
    let control = processor.control();
    let copy = endpoint.clone();
    let task = tokio::spawn(async move {
        copy.process(community(
            Version::V2c,
            set(Version::V2c, Value::Integer(9)),
            &copy,
        ))
        .await
    });
    entered(&state.started).await;
    task.abort();
    task.await.unwrap_err();
    drop(endpoint);
    let engine = processor.local_engine();
    assert_eq!(
        engine.receive_capacity(),
        Some(limits().receive().advertised())
    );
    control.request_shutdown();
    assert_eq!(control.outstanding_mutations(), 1);
    state.release.add_permits(1);
    control.drain_mutations(WAIT).await.unwrap();
    assert!(engine.receive_capacity().is_none());
    assert_eq!(state.released.load(Ordering::SeqCst), 1);
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.finalized.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn engine_mib_reports_minimum_while_v3_advertises_receiving_endpoint_capacity() {
    let engine = local_engine();
    let processor = CommandProcessor::builder()
        .local_engine(engine.clone())
        .security_context(
            UsmSecurityContext::new([UsmUserEntry::new(UsmUser::new("user"))]).unwrap(),
        )
        .allow_all_access()
        .build()
        .unwrap();
    assert!(engine.receive_capacity().is_none());
    let big = ProcessingLimits::new(ReceiveLimits::tcp(32768).unwrap(), 32768).unwrap();
    let larger = processor.endpoint(EndpointId::new(), big);
    let smaller = tcp_endpoint(&processor);
    let query = RequestPdu::get(Version::V3, 13, &[oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 4, 0)])
        .unwrap()
        .into_raw();
    for expected in [8192, 32768] {
        let packet = v3_input(&larger, &engine, "user", query.clone());
        let response = larger.process(packet).await.unwrap().unwrap();
        let decoded = V3Message::decode(response.bytes, async_snmp::DecodeConfig::DEFAULT)
            .unwrap()
            .value;
        assert_eq!(
            decoded.global_data().msg_max_size(),
            big.receive().advertised()
        );
        assert_eq!(
            decoded.scoped_pdu().unwrap().pdu.varbinds()[0].value,
            Value::Integer(expected)
        );
        smaller.close();
    }
    drop(larger);
    assert!(engine.receive_capacity().is_none());
    processor.control().shutdown(WAIT).await.unwrap();
}

#[test]
fn explicit_usm_context_cannot_bypass_engine_or_access_prerequisites() {
    assert!(
        CommandProcessor::builder()
            .security_context(UsmSecurityContext::default())
            .allow_all_access()
            .build()
            .is_err()
    );
    assert!(
        CommandProcessor::builder()
            .local_engine(local_engine())
            .security_context(UsmSecurityContext::default())
            .build()
            .is_err()
    );
    assert!(
        CommandProcessor::builder()
            .community("public")
            .build()
            .is_err()
    );
    assert!(
        CommandProcessor::builder()
            .community("public")
            .allow_all_access()
            .vacm(|builder| builder)
            .build()
            .is_err()
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransactionMode {
    Commit,
    RolledBack,
    DeferredConstraint,
    IncompleteRollback,
    UnattributedIncompleteRollback,
    InvalidUndoIndex,
    LostCommitAcknowledgement,
}

#[derive(Debug, thiserror::Error)]
#[error("private backend detail")]
struct BackendFailure(TransactionMode);

struct TransactionHandler {
    values: std::sync::Mutex<[i32; 2]>,
    mode: TransactionMode,
    calls: AtomicUsize,
    reads: AtomicUsize,
    rollback_gate: Option<(Semaphore, Semaphore)>,
}

impl TransactionHandler {
    fn new(mode: TransactionMode) -> Self {
        Self {
            values: std::sync::Mutex::new([10, 20]),
            mode,
            calls: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            rollback_gate: None,
        }
    }
}

fn object_two() -> Oid {
    oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0)
}

fn assignment_slot(oid: &Oid) -> Option<usize> {
    if oid == &object() {
        Some(0)
    } else if oid == &object_two() {
        Some(1)
    } else {
        None
    }
}

impl MibHandler for TransactionHandler {
    fn get<'a>(
        &'a self,
        _: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetResult>> {
        Box::pin(async move {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(
                assignment_slot(oid).map_or(GetResult::NoSuchObject, |slot| {
                    GetResult::Value(Value::Integer(self.values.lock().unwrap()[slot]))
                }),
            )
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

impl SetHandler for TransactionHandler {
    fn set<'a>(&'a self, request: SetRequest<'a>) -> BoxFuture<'a, SetResult> {
        use async_snmp::SetFailure;

        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut assignments = Vec::new();
            for binding in request.bindings() {
                let Some(slot) = assignment_slot(binding.oid()) else {
                    return Err(binding.reject(SetValidationError::NotWritable));
                };
                let Value::Integer(value) = binding.value() else {
                    return Err(binding.reject(SetValidationError::WrongType));
                };
                assignments.push((slot, *value, binding.index()));
            }
            let original = *self.values.lock().unwrap();
            let cause = || Box::new(BackendFailure(self.mode));
            for &(slot, value, index) in &assignments {
                if slot == 1
                    && matches!(
                        self.mode,
                        TransactionMode::RolledBack
                            | TransactionMode::IncompleteRollback
                            | TransactionMode::UnattributedIncompleteRollback
                            | TransactionMode::InvalidUndoIndex
                    )
                {
                    if let Some((started, released)) = &self.rollback_gate {
                        started.add_permits(1);
                        released.acquire().await.unwrap().forget();
                    }
                    if self.mode != TransactionMode::RolledBack {
                        let undo_index = match self.mode {
                            TransactionMode::IncompleteRollback => Some(assignments[0].2),
                            TransactionMode::InvalidUndoIndex => {
                                Some(async_snmp::ErrorIndex::new(7, 7).unwrap())
                            }
                            _ => None,
                        };
                        return Err(SetFailure::IncompleteRollback {
                            index: undo_index,
                            cause: cause(),
                        });
                    }
                    *self.values.lock().unwrap() = original;
                    return Err(SetFailure::RolledBack {
                        index: Some(index),
                        cause: cause(),
                    });
                }
                self.values.lock().unwrap()[slot] = value;
            }
            match self.mode {
                TransactionMode::DeferredConstraint => {
                    *self.values.lock().unwrap() = original;
                    Err(SetFailure::RolledBack {
                        index: None,
                        cause: cause(),
                    })
                }
                TransactionMode::LostCommitAcknowledgement => {
                    Err(SetFailure::CommitOutcomeUnknown { cause: cause() })
                }
                _ => Ok(()),
            }
        })
    }
}

fn transaction_bindings() -> Vec<VarBind> {
    vec![
        VarBind::new(object(), Value::Integer(30)),
        VarBind::new(object_two(), Value::Integer(40)),
    ]
}

fn transaction_processor(handler: Arc<TransactionHandler>) -> CommandProcessor {
    CommandProcessor::builder()
        .local_engine(local_engine())
        .security_context(
            UsmSecurityContext::new([UsmUserEntry::new(UsmUser::new("user"))]).unwrap(),
        )
        .community("public")
        .read_handler(prefix(), handler.clone())
        .set_handler(handler)
        .allow_all_access()
        .build()
        .unwrap()
}

fn transaction_input(
    endpoint: &CommandEndpoint,
    processor: &CommandProcessor,
    version: Version,
    pdu: Pdu,
) -> ReceivedPacket {
    if version == Version::V3 {
        let local = processor.local_engine();
        v3_input(endpoint, &local, "user", pdu)
    } else {
        community(version, pdu, endpoint)
    }
}

#[tokio::test]
async fn overdeclared_second_set_value_rejects_the_entire_transaction() {
    use async_snmp::{DecodeConfig, DecodeErrorKind, SetOutcome};

    struct Writer(AtomicUsize);
    impl SetHandler for Writer {
        fn set<'a>(&'a self, _: SetRequest<'a>) -> BoxFuture<'a, SetResult> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
    }

    for config in [DecodeConfig::DEFAULT, DecodeConfig::STRICT] {
        let writer = Arc::new(Writer(AtomicUsize::new(0)));
        let processor = CommandProcessor::builder()
            .local_engine(local_engine())
            .security_context(
                UsmSecurityContext::new([UsmUserEntry::new(UsmUser::new("user"))]).unwrap(),
            )
            .community("public")
            .decode_config(config)
            .set_handler(writer.clone())
            .allow_all_access()
            .build()
            .unwrap();
        let endpoint = tcp_endpoint(&processor);
        for version in [Version::V1, Version::V2c, Version::V3] {
            let bytes = Bytes::from_static(b"ab");
            for value in [Value::OctetString(bytes.clone()), Value::Opaque(bytes)] {
                let mut bindings = transaction_bindings();
                bindings[1].value = value;
                let request = RequestPdu::set(version, 12, bindings).unwrap().into_raw();
                let valid = transaction_input(&endpoint, &processor, version, request);
                let mut malformed = valid.bytes().to_vec();
                assert!(malformed.ends_with(&[2, b'a', b'b']));
                let length = malformed.len() - 3;
                malformed[length] = 3;

                let result = endpoint
                    .process(received(malformed.into(), &endpoint))
                    .await;
                assert_eq!(writer.0.load(Ordering::SeqCst), 0);
                assert!(matches!(
                    *result.unwrap_err(),
                    Error::Decode(ref error)
                        if error.kind == DecodeErrorKind::InsufficientData { needed: 3, available: 2 }
                ));

                let reply = endpoint.process(valid).await.unwrap().unwrap();
                assert!(matches!(reply.set_outcome(), Some(SetOutcome::Committed)));
                assert_eq!(writer.0.swap(0, Ordering::SeqCst), 1);
            }
        }
    }
}

#[tokio::test]
async fn socketless_set_outcomes_keep_backend_cause_and_version_mapping() {
    use async_snmp::{ErrorStatus, SetFailure, SetOutcome};

    for version in [Version::V1, Version::V2c, Version::V3] {
        for (mode, status, index, values) in [
            (
                TransactionMode::RolledBack,
                ErrorStatus::CommitFailed,
                2,
                [10, 20],
            ),
            (
                TransactionMode::DeferredConstraint,
                ErrorStatus::CommitFailed,
                0,
                [10, 20],
            ),
            (
                TransactionMode::IncompleteRollback,
                ErrorStatus::UndoFailed,
                0,
                [30, 20],
            ),
            (
                TransactionMode::UnattributedIncompleteRollback,
                ErrorStatus::UndoFailed,
                0,
                [30, 20],
            ),
        ] {
            let handler = Arc::new(TransactionHandler::new(mode));
            let processor = transaction_processor(handler.clone());
            let endpoint = tcp_endpoint(&processor);
            let request = RequestPdu::set(version, 12, transaction_bindings())
                .unwrap()
                .into_raw();
            let response = endpoint
                .process(transaction_input(
                    &endpoint,
                    &processor,
                    version,
                    request.clone(),
                ))
                .await
                .unwrap()
                .unwrap();
            let Some(SetOutcome::Failed(failure)) = response.set_outcome() else {
                panic!("expected a structured transaction failure");
            };
            let backend = std::error::Error::source(failure)
                .and_then(|cause| cause.downcast_ref::<BackendFailure>())
                .unwrap();
            assert_eq!(backend.0, mode);
            match (mode, failure) {
                (
                    TransactionMode::RolledBack,
                    SetFailure::RolledBack {
                        index: Some(index), ..
                    },
                ) => assert_eq!(index.get(), 2),
                (
                    TransactionMode::DeferredConstraint,
                    SetFailure::RolledBack { index: None, .. },
                ) => {}
                (
                    TransactionMode::IncompleteRollback,
                    SetFailure::IncompleteRollback {
                        index: Some(index), ..
                    },
                ) => assert_eq!(index.get(), 1),
                (
                    TransactionMode::UnattributedIncompleteRollback,
                    SetFailure::IncompleteRollback { index: None, .. },
                ) => {}
                _ => panic!("unexpected local result {failure:?}"),
            }
            assert!(!format!("{response:?} {failure}").contains("private backend detail"));
            let pdu = if version == Version::V3 {
                v3_pdu(response.bytes)
            } else {
                decoded(response.bytes)
            };
            let fields = if version == Version::V1 {
                let index = if matches!(mode, TransactionMode::IncompleteRollback) {
                    1
                } else {
                    index
                };
                (ErrorStatus::GenErr.as_i32(), index)
            } else {
                (status.as_i32(), index)
            };
            assert_eq!(pdu.error_fields(), Some(fields));
            assert_eq!(pdu.request_id(), request.request_id());
            assert_eq!(pdu.varbinds(), request.varbinds());
            assert_eq!(*handler.values.lock().unwrap(), values);
        }

        let handler = Arc::new(TransactionHandler::new(
            TransactionMode::LostCommitAcknowledgement,
        ));
        let processor = transaction_processor(handler.clone());
        let endpoint = tcp_endpoint(&processor);
        let request = RequestPdu::set(version, 14, transaction_bindings())
            .unwrap()
            .into_raw();
        let error = endpoint
            .process(transaction_input(&endpoint, &processor, version, request))
            .await
            .unwrap_err();
        assert!(matches!(&*error, Error::SetFailed {
            failure: SetFailure::CommitOutcomeUnknown { cause },
            request_id: 14, ..
        } if cause.is::<BackendFailure>()));
        assert!(!format!("{error:?} {error}").contains("private backend detail"));
        assert_eq!(*handler.values.lock().unwrap(), [30, 40]);
    }
}

#[tokio::test]
async fn two_binding_set_commits_via_both_builders_and_retains_duplicate_positions() {
    use async_snmp::{Agent, Auth, Client, ErrorStatus, Retry, SetFailure, SetOutcome};

    let handler = Arc::new(TransactionHandler::new(TransactionMode::Commit));
    let processor = transaction_processor(handler.clone());
    let endpoint = tcp_endpoint(&processor);
    let version = Version::V2c;
    let empty = RequestPdu::set(version, 12, vec![]).unwrap().into_raw();
    let response = endpoint
        .process(transaction_input(&endpoint, &processor, version, empty))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decoded(response.bytes).error_fields(), Some((0, 0)));
    assert_eq!(handler.calls.load(Ordering::SeqCst), 0);

    let request = RequestPdu::set(version, 13, transaction_bindings())
        .unwrap()
        .into_raw();
    let response = endpoint
        .process(transaction_input(&endpoint, &processor, version, request))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        response.set_outcome(),
        Some(SetOutcome::Committed)
    ));
    assert_eq!(*handler.values.lock().unwrap(), [30, 40]);

    let duplicates = vec![
        VarBind::new(object(), Value::Integer(70)),
        VarBind::new(
            object(),
            Value::OctetString(Bytes::from_static(b"wrong type")),
        ),
    ];
    let request = RequestPdu::set(version, 14, duplicates.clone())
        .unwrap()
        .into_raw();
    let response = endpoint
        .process(transaction_input(&endpoint, &processor, version, request))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(response.set_outcome(), Some(SetOutcome::Failed(
        SetFailure::Rejected { index, reason: SetValidationError::WrongType },
    )) if index.get() == 2));
    let pdu = decoded(response.bytes);
    assert_eq!(
        pdu.error_fields(),
        Some((ErrorStatus::WrongType.as_i32(), 2))
    );
    assert_eq!(pdu.varbinds(), duplicates);
    assert_eq!(*handler.values.lock().unwrap(), [30, 40]);

    let managed_handler = Arc::new(TransactionHandler::new(TransactionMode::Commit));
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community("public")
        .allow_all_access()
        .read_handler(prefix(), managed_handler.clone())
        .set_handler(managed_handler.clone())
        .spawn()
        .await
        .unwrap();
    let client = Client::builder(
        agent.bound_addresses()[0].local_addr.to_string(),
        Auth::v2c("public"),
    )
    .request_timeout(WAIT)
    .retry(Retry::none())
    .connect()
    .await
    .unwrap();
    let assignments = [
        (object(), Value::Integer(30)),
        (object_two(), Value::Integer(40)),
    ];
    client.set_many(&assignments).await.unwrap();
    let values = client.get_many(&[object(), object_two()]).await.unwrap();
    assert_eq!(
        values
            .varbinds
            .iter()
            .map(|binding| binding.value.clone())
            .collect::<Vec<_>>(),
        [Value::Integer(30), Value::Integer(40)]
    );
    let duplicate_assignments = [
        (object(), Value::Integer(70)),
        (
            object(),
            Value::OctetString(Bytes::from_static(b"wrong type")),
        ),
    ];
    let error = client.set_many(&duplicate_assignments).await.unwrap_err();
    assert!(matches!(
        error.exchange_source(),
        Error::Snmp {
            status: ErrorStatus::WrongType,
            location: async_snmp::SnmpErrorLocation::Binding { index, oid },
            ..
        } if index.get() == 2 && **oid == object()
    ));
    assert_eq!(*managed_handler.values.lock().unwrap(), [30, 40]);
    assert_eq!(managed_handler.calls.load(Ordering::SeqCst), 2);
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn retrieval_and_cancelled_writer_wait_for_rollback_cleanup() {
    for mode in [
        TransactionMode::RolledBack,
        TransactionMode::IncompleteRollback,
    ] {
        let handler = Arc::new(TransactionHandler {
            rollback_gate: Some((Semaphore::new(0), Semaphore::new(0))),
            ..TransactionHandler::new(mode)
        });
        let processor = transaction_processor(handler.clone());
        let endpoint = tcp_endpoint(&processor);
        let version = Version::V2c;
        let write = || {
            RequestPdu::set(version, 15, transaction_bindings())
                .unwrap()
                .into_raw()
        };

        let active = endpoint.clone();
        let input = transaction_input(&endpoint, &processor, version, write());
        let writer = tokio::spawn(async move { active.process(input).await });
        let (started, released) = handler.rollback_gate.as_ref().unwrap();
        entered(started).await;
        assert_eq!(*handler.values.lock().unwrap(), [30, 20]);

        let pending = endpoint.clone();
        let input = transaction_input(&endpoint, &processor, version, write());
        let queued_writer = tokio::spawn(async move { pending.process(input).await });
        let reader = endpoint.clone();
        let input = transaction_input(&endpoint, &processor, version, get(version));
        let retrieval = tokio::spawn(async move { reader.process(input).await });
        let control = processor.control();
        tokio::time::timeout(WAIT, async {
            while control.outstanding_requests() < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
        assert_eq!(handler.reads.load(Ordering::SeqCst), 0);
        queued_writer.abort();
        queued_writer.await.unwrap_err();
        released.add_permits(1);
        tokio::time::timeout(WAIT, writer)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        let response = tokio::time::timeout(WAIT, retrieval)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap();
        let value = if matches!(mode, TransactionMode::RolledBack) {
            10
        } else {
            30
        };
        assert_eq!(
            decoded(response.bytes).varbinds()[0].value,
            Value::Integer(value)
        );
        control.shutdown(WAIT).await.unwrap();
        assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn manager_times_out_when_commit_acknowledgement_is_unknown() {
    use async_snmp::{Agent, Auth, Client, ErrorKind, Retry};

    let handler = Arc::new(TransactionHandler::new(
        TransactionMode::LostCommitAcknowledgement,
    ));
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community("public")
        .allow_all_access()
        .read_handler(prefix(), handler.clone())
        .set_handler(handler.clone())
        .spawn()
        .await
        .unwrap();
    let client = Client::builder(
        agent.bound_addresses()[0].local_addr.to_string(),
        Auth::v2c("public"),
    )
    .request_timeout(Duration::from_millis(100))
    .retry(Retry::none())
    .connect()
    .await
    .unwrap();
    let error = client
        .set_many(&[
            (object(), Value::Integer(30)),
            (object_two(), Value::Integer(40)),
        ])
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Timeout);
    assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
    let values = client.get_many(&[object(), object_two()]).await.unwrap();
    assert_eq!(values.varbinds[0].value, Value::Integer(30));
    assert_eq!(values.varbinds[1].value, Value::Integer(40));
    agent.shutdown().await.unwrap();
}

#[tokio::test]
async fn vacm_denied_second_binding_never_reaches_writer() {
    use async_snmp::{ErrorStatus, SecurityModel};

    let handler = Arc::new(TransactionHandler::new(TransactionMode::Commit));
    let processor = CommandProcessor::builder()
        .community("public")
        .set_handler(handler.clone())
        .vacm(|vacm| {
            vacm.group("public", SecurityModel::V2c, "operators")
                .access(
                    "operators",
                    SecurityModel::V2c,
                    SecurityLevel::NoAuthNoPriv,
                    |access| access.write_view("first"),
                )
                .view("first", |view| view.include(object()))
        })
        .build()
        .unwrap();
    let endpoint = tcp_endpoint(&processor);
    let request = RequestPdu::set(Version::V2c, 17, transaction_bindings())
        .unwrap()
        .into_raw();
    let response = endpoint
        .process(transaction_input(
            &endpoint,
            &processor,
            Version::V2c,
            request,
        ))
        .await
        .unwrap()
        .unwrap();
    assert!(response.set_outcome().is_none());
    assert_eq!(
        decoded(response.bytes).error_fields(),
        Some((ErrorStatus::NoAccess.as_i32(), 2))
    );
    assert_eq!(handler.calls.load(Ordering::SeqCst), 0);
    assert_eq!(*handler.values.lock().unwrap(), [10, 20]);
}

#[tokio::test]
async fn read_only_set_reports_the_first_bindings_failure() {
    use async_snmp::{ErrorStatus, SecurityModel};

    for (version, model) in [
        (Version::V1, SecurityModel::V1),
        (Version::V2c, SecurityModel::V2c),
    ] {
        let processor = CommandProcessor::builder()
            .community("public")
            .vacm(|vacm| {
                vacm.group("public", model, "operators")
                    .access("operators", model, SecurityLevel::NoAuthNoPriv, |access| {
                        access.write_view("first")
                    })
                    .view("first", |view| view.include(object()))
            })
            .build()
            .unwrap();
        let endpoint = tcp_endpoint(&processor);

        let allowed_first = transaction_bindings();
        let mut denied_first = allowed_first.clone();
        denied_first.reverse();
        for (bindings, status) in [
            (allowed_first, ErrorStatus::NotWritable),
            (denied_first, ErrorStatus::NoAccess),
        ] {
            let request = RequestPdu::set(version, 17, bindings.clone())
                .unwrap()
                .into_raw();
            let response = endpoint
                .process(community(version, request, &endpoint))
                .await
                .unwrap()
                .unwrap();
            assert!(response.set_outcome().is_none());
            let response = decoded(response.bytes);
            let status = if version == Version::V1 {
                status.to_v1()
            } else {
                status
            };
            assert_eq!(response.error_fields(), Some((status.as_i32(), 1)));
            assert_eq!(response.varbinds(), bindings);
        }
    }
}

#[tokio::test]
async fn socketless_rejects_undo_index_outside_request_even_when_wire_uses_zero() {
    use async_snmp::{SetFailure, SetOutcome};

    let handler = Arc::new(TransactionHandler::new(TransactionMode::InvalidUndoIndex));
    let processor = transaction_processor(handler);
    let endpoint = tcp_endpoint(&processor);
    for version in [Version::V2c, Version::V3] {
        let request = RequestPdu::set(version, 23, transaction_bindings())
            .unwrap()
            .into_raw();
        let error = endpoint
            .process(transaction_input(&endpoint, &processor, version, request))
            .await
            .unwrap_err();
        let Error::SetReply(reply) = error.as_ref() else {
            panic!("{error:?}")
        };
        assert!(matches!(
            reply.outcome(),
            SetOutcome::Failed(SetFailure::IncompleteRollback { index: Some(index), cause })
                if index.get() == 7 && cause.is::<BackendFailure>(),
        ));
        assert!(matches!(reply.cause(), Error::InvalidMessage(_)));
    }
}

#[tokio::test]
async fn manager_receives_terminal_failure_for_transaction_wide_rollback() {
    use async_snmp::{Agent, Auth, Client, ErrorStatus, Retry};

    let handler = Arc::new(TransactionHandler::new(TransactionMode::DeferredConstraint));
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .community("public")
        .allow_all_access()
        .read_handler(prefix(), handler.clone())
        .set_handler(handler.clone())
        .spawn()
        .await
        .unwrap();
    for (auth, expected) in [
        (Auth::v1("public"), ErrorStatus::GenErr),
        (Auth::v2c("public"), ErrorStatus::CommitFailed),
    ] {
        let client = Client::builder(agent.bound_addresses()[0].local_addr.to_string(), auth)
            .request_timeout(WAIT)
            .retry(Retry::none())
            .connect()
            .await
            .unwrap();
        let error = client
            .set_many(&[
                (object(), Value::Integer(30)),
                (object_two(), Value::Integer(40)),
            ])
            .await
            .unwrap_err();
        assert!(
            matches!(error.exchange_source(), Error::Snmp { status, location: async_snmp::SnmpErrorLocation::Unindexed, .. } if *status == expected)
        );
        let response = client.get_many(&[object(), object_two()]).await.unwrap();
        assert_eq!(response.varbinds[0].value, Value::Integer(10));
        assert_eq!(response.varbinds[1].value, Value::Integer(20));
    }
    assert_eq!(handler.calls.load(Ordering::SeqCst), 2);
    agent.shutdown().await.unwrap();
}
