//! Run an SNMP agent with writable objects
//!
//! One writer validates the complete request on a copy of the configuration.
//! It publishes that copy after every binding passes validation.
//!
//! The agent exposes a private enterprise subtree with two writable scalars, an
//! octet string and an integer, and one read-only counter.
//!
//! Run `cargo run --example agent_with_set --features agent`.

use async_snmp::agent::Agent;
use async_snmp::handler::{
    BoxFuture, GetNextResult, GetResult, HandlerResult, MibHandler, RequestContext, SetHandler,
    SetRequest, SetResult, SetValidationError,
};
use async_snmp::value::Value;
use async_snmp::varbind::VarBind;
use async_snmp::{ListenerSource, Oid, SecurityLevel, SecurityModel, oid};
use bytes::Bytes;
use std::sync::{Arc, RwLock};

// Private enterprise OID: 1.3.6.1.4.1.99999.
// .1.0 = configName (read-write, OctetString, max 64 bytes)
// .2.0 = configInterval (read-write, Integer, 1..3600)
// .3.0 = configChangeCount (read-only, Counter32)

const OID_CONFIG_NAME: [u32; 9] = [1, 3, 6, 1, 4, 1, 99999, 1, 0];
const OID_CONFIG_INTERVAL: [u32; 9] = [1, 3, 6, 1, 4, 1, 99999, 2, 0];
const OID_CONFIG_CHANGES: [u32; 9] = [1, 3, 6, 1, 4, 1, 99999, 3, 0];

#[derive(Clone)]
struct Config {
    name: Bytes,
    interval: i32,
    change_count: u32,
}

struct ConfigHandler(RwLock<Config>);

impl ConfigHandler {
    fn new() -> Self {
        Self(RwLock::new(Config {
            name: Bytes::from_static(b"default"),
            interval: 60,
            change_count: 0,
        }))
    }

    fn oid_config_name() -> Oid {
        Oid::from(OID_CONFIG_NAME.as_slice())
    }
    fn oid_config_interval() -> Oid {
        Oid::from(OID_CONFIG_INTERVAL.as_slice())
    }
    fn oid_config_changes() -> Oid {
        Oid::from(OID_CONFIG_CHANGES.as_slice())
    }

    /// Return OIDs in lexicographic order for GETNEXT.
    fn all_oids() -> [Oid; 3] {
        [
            Self::oid_config_name(),
            Self::oid_config_interval(),
            Self::oid_config_changes(),
        ]
    }

    fn get_value(&self, oid: &Oid) -> GetResult {
        let config = self.0.read().unwrap();
        if oid.as_ref() == OID_CONFIG_NAME {
            GetResult::Value(Value::OctetString(config.name.clone()))
        } else if oid.as_ref() == OID_CONFIG_INTERVAL {
            GetResult::Value(Value::Integer(config.interval))
        } else if oid.as_ref() == OID_CONFIG_CHANGES {
            GetResult::Value(Value::Counter32(config.change_count))
        } else if oid.as_ref().starts_with(&OID_CONFIG_NAME[..8])
            || oid.as_ref().starts_with(&OID_CONFIG_INTERVAL[..8])
            || oid.as_ref().starts_with(&OID_CONFIG_CHANGES[..8])
        {
            // The scalar object exists, but only its .0 instance is valid.
            GetResult::NoSuchInstance
        } else {
            GetResult::NoSuchObject
        }
    }
}

impl MibHandler for ConfigHandler {
    fn scalar_objects(&self, prefix: &Oid) -> Vec<Oid> {
        // Object names let VACM classify missing instances without reading .0.
        (1..=3).map(|column| prefix.child(column)).collect()
    }

    fn get<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetResult>> {
        Box::pin(async move { Ok(self.get_value(oid)) })
    }

    fn get_next<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        prefix: &'a Oid,
        after: &'a Oid,
        before: Option<&'a Oid>,
    ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
        Box::pin(async move {
            // Each call supplies its own search range. Check ownership before
            // reading a value, even when another registration uses this handler.
            for candidate in Self::all_oids() {
                if &candidate > after
                    && candidate.starts_with(prefix)
                    && before.is_none_or(|bound| &candidate < bound)
                    && let GetResult::Value(v) = self.get_value(&candidate)
                {
                    return Ok(GetNextResult::Value(VarBind::new(candidate, v)));
                }
            }
            Ok(GetNextResult::EndOfMibView)
        })
    }
}

impl SetHandler for ConfigHandler {
    fn set<'a>(&'a self, request: SetRequest<'a>) -> BoxFuture<'a, SetResult> {
        Box::pin(async move {
            let mut config = self.0.write().unwrap();
            let mut updated = config.clone();
            for binding in request.bindings() {
                let oid = binding.oid();
                let result = if oid.as_ref() == OID_CONFIG_NAME {
                    match binding.value() {
                        Value::OctetString(name) if name.len() <= 64 => {
                            updated.name = name.clone();
                            Ok(())
                        }
                        Value::OctetString(_) => Err(SetValidationError::WrongLength),
                        _ => Err(SetValidationError::WrongType),
                    }
                } else if oid.as_ref() == OID_CONFIG_INTERVAL {
                    match binding.value() {
                        Value::Integer(value) if (1..=3600).contains(value) => {
                            updated.interval = *value;
                            Ok(())
                        }
                        Value::Integer(_) => Err(SetValidationError::WrongValue),
                        _ => Err(SetValidationError::WrongType),
                    }
                } else if oid.as_ref() == OID_CONFIG_CHANGES {
                    Err(SetValidationError::NotWritable)
                } else {
                    Err(SetValidationError::NoAccess)
                };
                result.map_err(|reason| binding.reject(reason))?;
                updated.change_count = updated.change_count.wrapping_add(1);
            }

            *config = updated;
            Ok(())
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "async_snmp=info".into()),
        )
        .init();

    let handler = Arc::new(ConfigHandler::new());

    let agent = Agent::builder()
        .listener(ListenerSource::udp("127.0.0.1:10161"))
        .listener(ListenerSource::tcp("127.0.0.1:10161"))
        .community(b"private")
        .read_handler(oid!(1, 3, 6, 1, 4, 1, 99999), handler.clone())
        .set_handler(handler)
        .vacm(|vacm| {
            vacm.group("private", SecurityModel::V2c, "operators")
                .access(
                    "operators",
                    SecurityModel::V2c,
                    SecurityLevel::NoAuthNoPriv,
                    |access| access.read_view("read").write_view("config"),
                )
                .view("read", |view| view.include(oid!(1, 3, 6, 1)))
                .view("config", |view| {
                    view.include(ConfigHandler::oid_config_name())
                        .include(ConfigHandler::oid_config_interval())
                })
        })
        .spawn()
        .await?;

    for listener in agent.bound_addresses() {
        println!(
            "Agent listening on {:?} {}",
            listener.transport, listener.local_addr
        );
    }
    println!();
    println!("Try these commands:");
    println!("  snmpget -v2c -c private 127.0.0.1:10161 1.3.6.1.4.1.99999.1.0");
    println!(
        "  snmpset -v2c -c private 127.0.0.1:10161 1.3.6.1.4.1.99999.1.0 s 'new name' 1.3.6.1.4.1.99999.2.0 i 120"
    );
    println!("  snmpget -v2c -c private 127.0.0.1:10161 1.3.6.1.4.1.99999.3.0");
    println!("  snmpget -v2c -c private tcp:127.0.0.1:10161 1.3.6.1.4.1.99999.1.0");
    println!("  snmpwalk -v2c -c private 127.0.0.1:10161 1.3.6.1.4.1.99999");

    agent.join().await?;
    Ok(())
}
