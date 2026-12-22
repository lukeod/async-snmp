//! Scalar GET exceptions use registered object names and the canonical read view.

use super::*;
use crate::handler::{BoxFuture, SecurityModel};
use crate::message::CommunityMessage;
use crate::{SecurityLevel, oid};
use std::sync::Mutex;

#[derive(Default)]
struct Reader {
    objects: Vec<Oid>,
    instances: Vec<Oid>,
    reads: Mutex<Vec<Oid>>,
    declarations: AtomicUsize,
}

impl MibHandler for Reader {
    fn scalar_objects(&self, _prefix: &Oid) -> Vec<Oid> {
        self.declarations.fetch_add(1, Ordering::Relaxed);
        self.objects.clone()
    }

    fn get<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetResult>> {
        Box::pin(async move {
            self.reads.lock().unwrap().push(oid.clone());
            Ok(if self.instances.contains(oid) {
                GetResult::Value(Value::Integer(42))
            } else if self.objects.iter().any(|object| oid.starts_with(object)) {
                GetResult::NoSuchInstance
            } else {
                GetResult::NoSuchObject
            })
        })
    }

    fn get_next<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _prefix: &'a Oid,
        _after: &'a Oid,
        _before: Option<&'a Oid>,
    ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
        panic!("GET must not probe for the next visible instance")
    }
}

#[tokio::test]
async fn only_the_canonical_instance_is_visible() {
    let prefix = oid!(1, 3, 6, 1, 4, 1, 99_999);
    let object = prefix.child(1);
    let instance = object.child(0);
    let table = prefix.child(2);
    let row = table.child(0);
    let reader = Arc::new(Reader {
        objects: vec![object.clone()],
        instances: vec![instance.clone(), row.clone()],
        ..Reader::default()
    });
    let (agent, _runner, _) = Agent::builder()
        .listener(crate::ListenerSource::udp("127.0.0.1:0"))
        .community("public")
        .read_handler(prefix, reader.clone())
        .vacm(|mut vacm| {
            for model in [SecurityModel::V1, SecurityModel::V2c] {
                vacm = vacm.group("public", model, "readers").access(
                    "readers",
                    model,
                    SecurityLevel::NoAuthNoPriv,
                    |access| access.read_view("instances"),
                );
            }
            vacm.view("instances", |view| {
                view.include(instance.clone()).include(row.clone())
            })
        })
        .prepare()
        .await
        .unwrap()
        .into_parts();
    let exchange = |message: CommunityMessage| {
        let processor = agent.processor();
        async move {
            let reply = processor
                .handle_request(message.encode().unwrap(), "127.0.0.1:161".parse().unwrap())
                .await
                .unwrap()
                .unwrap();
            CommunityMessage::decode(reply, crate::DecodeConfig::STRICT)
                .unwrap()
                .value
                .into_pdu()
                .unwrap()
        }
    };
    let value = VarBind::new(instance.clone(), Value::Integer(42));
    let missing = VarBind::new(object.clone(), Value::NoSuchInstance);
    for expected in [
        vec![missing.clone()],
        vec![value.clone(), missing.clone()],
        vec![missing, value],
        vec![
            VarBind::new(object.child(1), Value::NoSuchInstance),
            VarBind::new(row.clone(), Value::Integer(42)),
            VarBind::new(table, Value::NoSuchObject),
        ],
    ] {
        let names = expected.iter().map(|vb| vb.oid.clone()).collect::<Vec<_>>();
        let request = CommunityMessage::v2c("public", Pdu::get_request(1, &names)).unwrap();
        assert_eq!(exchange(request).await.varbinds, expected);
    }
    let request = Pdu::get_request(2, &[instance.clone(), object]);
    let reply = exchange(CommunityMessage::v1("public", request.clone()).unwrap()).await;
    assert_eq!(
        reply.error_fields(),
        Some((ErrorStatus::NoSuchName.as_i32(), 2))
    );
    assert_eq!(reply.varbinds, request.varbinds);
    assert_eq!(reader.declarations.load(Ordering::Relaxed), 1);
    assert_eq!(
        *reader.reads.lock().unwrap(),
        [instance.clone(), instance.clone(), row, instance]
    );
}

#[tokio::test]
async fn explicit_instances_shadow_parent_declarations_and_bare_visibility_is_insufficient() {
    let prefix = oid!(1, 3, 6, 1, 4, 1, 99_999);
    let hidden = prefix.child(1);
    let shadowed = prefix.child(2);
    let declared = prefix.child(3);
    let parent = Arc::new(Reader {
        objects: vec![hidden.clone(), shadowed.clone(), declared.clone()],
        ..Reader::default()
    });
    let child = Arc::new(Reader {
        objects: vec![declared.clone()],
        ..Reader::default()
    });
    let processor = CommandProcessor::builder()
        .read_handler(prefix, parent.clone())
        .read_handler(shadowed.child(0), Arc::new(Reader::default()))
        .read_handler(declared.child(0), child.clone())
        .vacm(|vacm| {
            vacm.view("read", |view| {
                view.include(hidden.clone())
                    .exclude(hidden.child(0))
                    .include(shadowed.child(0))
                    .include(declared.child(0))
            })
        })
        .build()
        .unwrap();
    let mut ctx =
        crate::test_support::request_context_for_version(Version::V3, PduType::GetRequest);
    ctx.set_vacm_access("readers".into(), "read".into(), Bytes::new());
    let request = Pdu::get_request(
        7,
        &[
            hidden.clone(),
            hidden.child(0),
            shadowed.clone(),
            declared.clone(),
        ],
    );
    let reply = processor
        .core
        .dispatch_request(&ctx, &request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reply.varbinds,
        [
            VarBind::new(hidden.clone(), Value::NoSuchObject),
            VarBind::new(hidden.child(0), Value::NoSuchObject),
            VarBind::new(shadowed, Value::NoSuchObject),
            VarBind::new(declared, Value::NoSuchInstance),
        ]
    );
    assert_eq!(*parent.reads.lock().unwrap(), [hidden]);
    assert!(child.reads.lock().unwrap().is_empty());
}

#[tokio::test]
async fn scalar_declarations_must_be_wire_valid_owned_and_disjoint() {
    let prefix = oid!(1, 3, 6);
    let full = Oid::new(prefix.arcs().iter().copied().chain(std::iter::repeat_n(
        1,
        crate::oid::MAX_OID_LEN - prefix.len(),
    )));
    for objects in [
        vec![oid!(1, 3, 7)],
        vec![Oid::empty()],
        vec![full],
        vec![prefix.child(1), prefix.child(1).child(2)],
    ] {
        let reader = Arc::new(Reader {
            objects,
            ..Reader::default()
        });
        let standalone = CommandProcessor::builder()
            .read_handler(prefix.clone(), reader.clone())
            .build();
        let managed = Agent::builder()
            .listener(crate::ListenerSource::udp("127.0.0.1:0"))
            .read_handler(prefix.clone(), reader)
            .prepare()
            .await;
        for error in [standalone.err(), managed.err()] {
            assert!(
                matches!(*error.unwrap(), Error::Config(message) if message.contains("scalar"))
            );
        }
    }
}
