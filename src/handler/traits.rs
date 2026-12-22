//! `MibHandler` trait and related types.

use std::future::Future;
use std::pin::Pin;

use crate::oid::Oid;

use super::{GetNextResult, GetResult, HandlerResult, RequestContext};

/// Type alias for boxed async return type (dyn-compatible).
///
/// This type is required because async trait methods cannot be object-safe.
/// Retrieval methods return `BoxFuture` to allow handlers to be stored
/// as trait objects in the agent.
///
/// # Example
///
/// ```rust
/// use async_snmp::handler::{BoxFuture, GetResult, HandlerResult};
///
/// fn example_async_fn<'a>(value: &'a i32) -> BoxFuture<'a, HandlerResult<GetResult>> {
///     Box::pin(async move {
///         // Async work here
///         Ok(GetResult::Value(async_snmp::Value::Integer(*value)))
///     })
/// }
/// ```
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Handler for SNMP MIB retrievals.
///
/// Implement this trait to provide values for a subtree of OIDs.
/// Register handlers with [`AgentBuilder::read_handler()`](crate::agent::AgentBuilder::read_handler)
/// or [`CommandProcessorBuilder::read_handler()`](crate::agent::CommandProcessorBuilder::read_handler)
/// using a prefix OID. When subtrees overlap, the longest matching prefix owns
/// the OID for every retrieval. The more specific handler's empty results
/// still shadow the parent handler's values.
///
/// # Required methods
///
/// - [`get`](MibHandler::get): Handle GET requests for specific OIDs
/// - [`get_next`](MibHandler::get_next): Handle GETNEXT/GETBULK requests
///
/// # GET implementation
///
/// The [`get`](MibHandler::get) method should return:
/// - `Ok(`[`GetResult::Value`]`)` if the OID exists and has a value
/// - `Ok(`[`GetResult::NoSuchObject`]`)` if the object type is not implemented
/// - `Ok(`[`GetResult::NoSuchInstance`]`)` if the object exists but this instance doesn't
/// - `Err(`[`HandlerError`](super::HandlerError)`)` if the handler failed to
///   determine an answer (backing store unreachable, hardware fault, ...)
///
/// # GETNEXT and lexicographic ordering
///
/// The [`get_next`](MibHandler::get_next) method must return the lexicographically
/// next OID after the requested one. OIDs are compared arc-by-arc as unsigned integers.
/// For example: `1.3.6.1.2` < `1.3.6.1.2.1` < `1.3.6.1.3`.
///
/// Key considerations:
/// - The returned OID must start with the registered prefix and be strictly
///   greater than the exclusive cursor and below any exclusive upper bound
/// - The agent sets the bounds to exclude nested registrations and handles VACM filtering
/// - GETBULK uses GETNEXT repeatedly, so efficient implementation matters
/// - Calls can overlap, including for multiple registrations of the same handler.
///   The agent may stop once it knows the successor. Call count, order and
///   which other registrations it consults are unspecified.
/// - Use [`OidTable`](super::OidTable) to simplify sorted OID management
///
/// Make `get_next` futures safe to drop before completion. A sibling probe
/// can fail while this one is pending, ending the search without signalling
/// [`RequestContext::cancelled`]. This can happen during ordinary traversal
/// even with [`AgentShutdownPolicy::Drain`](crate::agent::AgentShutdownPolicy::Drain).
///
/// A callback that waits for another command on the same processor can
/// deadlock. With a registered [`SetHandler`](super::SetHandler), a queued SET
/// waits for the entire GET, GETNEXT, or GETBULK request to finish and blocks
/// any nested retrieval from starting. Even a read-only processor can run out
/// of request slots if callbacks wait for nested commands.
///
/// # Error handling
///
/// Return a concrete, encodable value for a located variable. A NULL,
/// exception, or unencodable value selected for the response produces
/// `genErr` at the original request binding. Use [`GetResult::NoSuchObject`],
/// [`GetResult::NoSuchInstance`], or [`GetNextResult::EndOfMibView`] for
/// missing variables and exhausted ranges. SNMPv1 treats Counter64 instances
/// as inaccessible.
///
/// Both methods return [`HandlerResult`], so `?` works on any error type
/// implementing [`std::error::Error`]. Return ordinary errors only for *processing
/// failures* — "I could not find out" — never for "the object does not
/// exist", which is expressed by the `Ok` variants above. On an ordinary error, the
/// agent responds to the whole request with `genErr` and the error-index of
/// the failing variable binding (RFC 3416 Section 4.2.1) and logs the failure
/// category. The application message is never sent to the manager.
///
/// To simulate packet loss, return
/// [`HandlerError::drop_request`](super::HandlerError::drop_request) from the
/// handler serving the simulated failure. A walk may skip unrelated subtrees
/// or consult a handler before checking access to its candidate. If another
/// handler returns an ordinary error during the same successor search, the
/// agent may reply with `genErr`. Error precedence is unspecified.
///
/// See [`SetHandler`](super::SetHandler) for whole-request writes.
///
/// # Example: read-only handler
///
/// ```rust
/// use async_snmp::handler::{
///     MibHandler, RequestContext, GetResult, GetNextResult, HandlerResult, BoxFuture,
/// };
/// use async_snmp::{Oid, Value, VarBind, oid};
///
/// struct SystemInfoHandler {
///     sys_descr: String,
///     sys_uptime: u32,
/// }
///
/// impl MibHandler for SystemInfoHandler {
///     fn get<'a>(
///         &'a self,
///         _ctx: &'a RequestContext,
///         oid: &'a Oid,
///     ) -> BoxFuture<'a, HandlerResult<GetResult>> {
///         Box::pin(async move {
///             // sysDescr.0
///             if oid == &oid!(1, 3, 6, 1, 2, 1, 1, 1, 0) {
///                 return Ok(GetResult::Value(Value::OctetString(self.sys_descr.clone().into())));
///             }
///             // sysUpTime.0
///             if oid == &oid!(1, 3, 6, 1, 2, 1, 1, 3, 0) {
///                 return Ok(GetResult::Value(Value::TimeTicks(self.sys_uptime)));
///             }
///             Ok(GetResult::NoSuchObject)
///         })
///     }
///
///     fn get_next<'a>(
///         &'a self,
///         _ctx: &'a RequestContext,
///         prefix: &'a Oid,
///         oid: &'a Oid,
///         before: Option<&'a Oid>,
///     ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
///         Box::pin(async move {
///             let sys_descr = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
///             let sys_uptime = oid!(1, 3, 6, 1, 2, 1, 1, 3, 0);
///
///             // Return the next OID in lexicographic order
///             if oid < &sys_descr && sys_descr.starts_with(prefix) && before.is_none_or(|bound| &sys_descr < bound) {
///                 return Ok(GetNextResult::Value(VarBind::new(
///                     sys_descr,
///                     Value::OctetString(self.sys_descr.clone().into())
///                 )));
///             }
///             if oid < &sys_uptime && sys_uptime.starts_with(prefix) && before.is_none_or(|bound| &sys_uptime < bound) {
///                 return Ok(GetNextResult::Value(VarBind::new(
///                     sys_uptime,
///                     Value::TimeTicks(self.sys_uptime)
///                 )));
///             }
///             Ok(GetNextResult::EndOfMibView)
///         })
///     }
/// }
/// ```
///
pub trait MibHandler: Send + Sync + 'static {
    /// Declare scalar object OIDs served in every context of this registration.
    ///
    /// Both builders call this once per registration during preparation. Return
    /// absolute object names without the instance suffix. For a scalar at
    /// `prefix.1.0`, return `vec![prefix.child(1)]`. Leave out table columns and
    /// objects whose availability depends on the request context.
    ///
    /// Each object and its `.0` instance must be wire-valid. The instance must
    /// fall under `prefix`. A more specific registration owning the instance
    /// shadows this declaration. Scalar objects cannot contain other scalars.
    ///
    /// For a missing or denied name under a declared scalar, SNMPv2c/v3 GET
    /// uses the read view of `.0` to distinguish `noSuchInstance` from
    /// `noSuchObject` (RFC 3416 §4.2.1). This requires no additional reads.
    /// By default only the handler's GET results describe its objects, and
    /// VACM-denied names outside known scalars yield `noSuchObject`.
    fn scalar_objects(&self, _prefix: &Oid) -> Vec<Oid> {
        Vec::new()
    }

    /// Handle a GET request for a specific OID.
    ///
    /// Return `Ok(`[`GetResult::Value`]`)` if the OID exists,
    /// `Ok(`[`GetResult::NoSuchObject`]`)` if the object type is not implemented,
    /// or `Ok(`[`GetResult::NoSuchInstance`]`)` if the object type exists but
    /// this specific instance doesn't.
    ///
    /// Return an ordinary `Err(`[`HandlerError`](super::HandlerError)`)` when the
    /// handler failed to determine an answer (e.g. its backing store is
    /// unreachable); the agent then responds to the whole request with
    /// `genErr` per RFC 3416 Section 4.2.1.
    /// For simulator silence, return
    /// [`HandlerError::drop_request`](super::HandlerError::drop_request) instead.
    ///
    /// See [`GetResult`] documentation for details on when to use each variant.
    fn get<'a>(
        &'a self,
        ctx: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetResult>>;

    /// Handle a GETNEXT request.
    ///
    /// Return `Ok(`[`GetNextResult::Value`]`)` with the lexicographically next
    /// OID and value in `prefix` strictly after `after` and strictly before
    /// `before` when supplied. Apply these bounds during lookup, before reading
    /// the value. The agent uses the bounds to skip nested registrations.
    /// Return `Ok(`[`GetNextResult::EndOfMibView`]`)` when the range is exhausted.
    /// The cursor may precede the subtree or advance past a nested registration.
    /// If the cursor precedes `prefix`, returning `prefix` itself is valid.
    /// A result outside the range causes `genErr`.
    ///
    /// Return an ordinary `Err(`[`HandlerError`](super::HandlerError)`)` when the
    /// handler failed to determine an answer. The agent normally responds to
    /// the whole request (including GETBULK) with `genErr` per RFC 3416
    /// Sections 4.2.2 and 4.2.3. To request silence, return
    /// [`HandlerError::drop_request`](super::HandlerError::drop_request).
    /// Suppression discards all bindings collected for the request.
    fn get_next<'a>(
        &'a self,
        ctx: &'a RequestContext,
        prefix: &'a Oid,
        after: &'a Oid,
        before: Option<&'a Oid>,
    ) -> BoxFuture<'a, HandlerResult<GetNextResult>>;
}
