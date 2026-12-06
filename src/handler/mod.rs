//! Handler types and traits for SNMP MIB operations.
//!
//! Defines the interface for implementing SNMP agent handlers:
//!
//! - [`MibHandler`] - Trait for GET, GETNEXT and GETBULK
//! - [`RequestContext`] - Information about the incoming request
//! - [`SetHandler`], [`SetResult`] - Whole-request SET processing
//! - [`GetResult`], [`GetNextResult`] - Read operation results
//! - [`HandlerError`], [`HandlerResult`] - Processing failures or intentional response suppression
//! - [`OidTable`] - Helper for implementing GETNEXT with sorted OID storage
//!
//! # Overview
//!
//! Register readers by OID prefix. GET uses the selected reader.
//! GETNEXT and GETBULK probe registered readers for the lexicographic successor.
//! Register one [`SetHandler`] to handle all writable objects in a command processor.
//!
//! GET and GETNEXT return [`HandlerResult`], so `?` works on any
//! [`std::error::Error`] inside a handler. `Ok` carries the protocol answer —
//! including the "doesn't exist" exception values — while `Err` means the
//! handler failed to produce one (e.g. its backing store was unreachable) and
//! normally makes the agent answer with `genErr` (RFC 3416 Section 4.2.1).
//! For simulators and test agents, [`HandlerError::drop_request`] instead
//! suppresses the entire retrieval response for every SNMP version.
//!
//! # Basic handler example
//!
//! A minimal handler that provides two scalar values:
//!
//! ```rust
//! use async_snmp::handler::{MibHandler, RequestContext, GetResult, GetNextResult, HandlerResult, BoxFuture};
//! use async_snmp::{Oid, Value, VarBind, oid};
//!
//! struct MyHandler;
//!
//! impl MibHandler for MyHandler {
//!     fn get<'a>(&'a self, _ctx: &'a RequestContext, oid: &'a Oid) -> BoxFuture<'a, HandlerResult<GetResult>> {
//!         Box::pin(async move {
//!             if oid == &oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0) {
//!                 return Ok(GetResult::Value(Value::Integer(42)));
//!             }
//!             Ok(GetResult::NoSuchObject)
//!         })
//!     }
//!
//!     fn get_next<'a>(&'a self, _ctx: &'a RequestContext, oid: &'a Oid) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
//!         Box::pin(async move {
//!             let my_oid = oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0);
//!             if oid < &my_oid {
//!                 return Ok(GetNextResult::Value(VarBind::new(my_oid, Value::Integer(42))));
//!             }
//!             Ok(GetNextResult::EndOfMibView)
//!         })
//!     }
//! }
//! ```
//!
//! Choose `GetResult::NoSuchObject` or `GetResult::NoSuchInstance`, and
//! `GetNextResult::EndOfMibView`, explicitly. `From<Value>` and
//! `From<VarBind>` provide conversions for unambiguous value results.
//!
//! # SET operations
//!
//! The writer validates all bindings and owns atomic application, rollback and
//! cleanup. It receives ordered bindings once per admitted nonempty request.
//! The agent retains the callback through cancellation and encodes a reply
//! after the writer completes. Agent and socketless builders support the same
//! writer interface.
//!
//! # Using `OidTable` for GETNEXT
//!
//! For handlers with static or slowly-changing data, [`OidTable`] simplifies
//! GETNEXT implementation by maintaining OIDs in sorted order:
//!
//! ```rust
//! use async_snmp::handler::{MibHandler, RequestContext, GetResult, GetNextResult, HandlerResult, OidTable, BoxFuture};
//! use async_snmp::{Oid, Value, VarBind, oid};
//!
//! struct StaticHandler {
//!     table: OidTable<Value>,
//! }
//!
//! impl StaticHandler {
//!     fn new() -> Self {
//!         let mut table = OidTable::new();
//!         table.insert(oid!(1, 3, 6, 1, 4, 1, 99999, 1, 0), Value::Integer(100));
//!         table.insert(oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0), Value::OctetString("test".into()));
//!         Self { table }
//!     }
//! }
//!
//! impl MibHandler for StaticHandler {
//!     fn get<'a>(&'a self, _ctx: &'a RequestContext, oid: &'a Oid) -> BoxFuture<'a, HandlerResult<GetResult>> {
//!         Box::pin(async move {
//!             Ok(self.table.get(oid)
//!                 .cloned()
//!                 .map(GetResult::Value)
//!                 .unwrap_or(GetResult::NoSuchObject))
//!         })
//!     }
//!
//!     fn get_next<'a>(&'a self, _ctx: &'a RequestContext, oid: &'a Oid) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
//!         Box::pin(async move {
//!             Ok(self.table.get_next(oid)
//!                 .map(|(o, v)| GetNextResult::Value(VarBind::new(o.clone(), v.clone())))
//!                 .unwrap_or(GetNextResult::EndOfMibView))
//!         })
//!     }
//! }

mod context;
mod oid_table;
mod results;
mod set;
mod traits;

pub use context::{RequestContext, SecurityName};
pub(crate) use context::{RequestLifecycle, RequestTaskPhase};
pub use oid_table::OidTable;
pub use results::{GetNextResult, GetResult, HandlerError, HandlerResult};
pub use set::{
    SetBinding, SetFailure, SetHandler, SetOutcome, SetReplyError, SetRequest, SetResult,
    SetValidationError,
};
pub use traits::{BoxFuture, MibHandler};

/// Concrete security model used to authenticate an SNMP request (RFC 3411).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityModel {
    /// `SNMPv1` community-based security.
    V1 = 1,
    /// `SNMPv2c` community-based security.
    V2c = 2,
    /// `SNMPv3` User-based Security Model.
    Usm = 3,
}

impl From<crate::message::V3SecurityModel> for SecurityModel {
    fn from(model: crate::message::V3SecurityModel) -> Self {
        match model {
            crate::message::V3SecurityModel::Usm => Self::Usm,
        }
    }
}

#[cfg(test)]
mod security_model_tests {
    use super::SecurityModel;
    use crate::message::V3SecurityModel;

    #[test]
    fn v3_wire_model_converts_to_concrete_request_model() {
        assert_eq!(
            SecurityModel::from(V3SecurityModel::Usm),
            SecurityModel::Usm
        );
    }
}
