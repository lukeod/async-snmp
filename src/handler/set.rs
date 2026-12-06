//! Application-owned SET transactions.

use crate::{Error, ErrorIndex, ErrorStatus, Oid, Value, VarBind};
use std::error::Error as StdError;
use std::fmt;

use super::{BoxFuture, RequestContext};

/// Handle all writable objects served by one command processor.
///
/// Validate all bindings before mutating state. Apply the writes atomically
/// and finish rollback and resource cleanup before returning. The processor
/// serializes SET callbacks and isolates them from retrieval PDUs. A callback
/// that awaits another command on the same processor can deadlock.
///
/// The processor retains an admitted callback across cancellation and shutdown
/// while the runtime stays alive. Check the request context's cancellation
/// token at safe points. Once a backend transaction is in flight, finish it
/// or establish its outcome before returning. Returning success commits the
/// operation even if response construction or delivery subsequently fails.
pub trait SetHandler: Send + Sync + 'static {
    /// Process one nonempty SET request after reply sizing and authorization.
    fn set<'a>(&'a self, request: SetRequest<'a>) -> BoxFuture<'a, SetResult>;
}

/// An authorized SET request with its original ordered bindings.
pub struct SetRequest<'a> {
    context: &'a RequestContext,
    varbinds: &'a [VarBind],
}

impl<'a> SetRequest<'a> {
    pub(crate) fn new(context: &'a RequestContext, varbinds: &'a [VarBind]) -> crate::Result<Self> {
        if varbinds.len() > i32::MAX as usize {
            return Err(
                Error::InvalidMessage("SET binding count exceeds Integer32".into()).boxed(),
            );
        }
        Ok(Self { context, varbinds })
    }

    /// Request context, including cancellation, deadline and security identity.
    #[must_use]
    pub fn context(&self) -> &'a RequestContext {
        self.context
    }

    /// Iterate in wire order. Duplicate OIDs retain their distinct positions.
    pub fn bindings(&self) -> impl ExactSizeIterator<Item = SetBinding<'a>> + use<'a> {
        let varbinds = self.varbinds;
        varbinds.iter().enumerate().map(|(offset, varbind)| {
            let index = ErrorIndex::new((offset + 1) as u32, varbinds.len())
                .expect("SET request establishes the binding count");
            SetBinding { index, varbind }
        })
    }
}

/// A SET binding and its checked one-based position in the request.
#[derive(Clone, Copy)]
pub struct SetBinding<'a> {
    index: ErrorIndex,
    varbind: &'a VarBind,
}

impl<'a> SetBinding<'a> {
    /// The binding's one-based position.
    #[must_use]
    pub fn index(self) -> ErrorIndex {
        self.index
    }

    /// The object instance being written.
    #[must_use]
    pub fn oid(self) -> &'a Oid {
        &self.varbind.oid
    }

    /// The requested value.
    #[must_use]
    pub fn value(self) -> &'a Value {
        &self.varbind.value
    }

    /// Reject this occurrence before mutating state.
    #[must_use]
    pub fn reject(self, reason: SetValidationError) -> SetFailure {
        SetFailure::Rejected {
            index: self.index,
            reason,
        }
    }
}

/// A validation failure before mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetValidationError {
    /// An unspecified validation or backend processing error.
    GeneralFailure,
    /// Application policy denies access.
    NoAccess,
    /// The object is read-only.
    NotWritable,
    /// The value has the wrong ASN.1 type.
    WrongType,
    /// The value violates a length constraint.
    WrongLength,
    /// The value encoding is invalid.
    WrongEncoding,
    /// The value fails semantic validation.
    WrongValue,
    /// The object or row cannot be created.
    NoCreation,
    /// The value conflicts with state or with another binding.
    InconsistentValue,
    /// A required resource is unavailable.
    ResourceUnavailable,
    /// The row or instance name conflicts with existing data.
    InconsistentName,
}

impl SetValidationError {
    pub(crate) const fn status(self) -> ErrorStatus {
        match self {
            Self::GeneralFailure => ErrorStatus::GenErr,
            Self::NoAccess => ErrorStatus::NoAccess,
            Self::NotWritable => ErrorStatus::NotWritable,
            Self::WrongType => ErrorStatus::WrongType,
            Self::WrongLength => ErrorStatus::WrongLength,
            Self::WrongEncoding => ErrorStatus::WrongEncoding,
            Self::WrongValue => ErrorStatus::WrongValue,
            Self::NoCreation => ErrorStatus::NoCreation,
            Self::InconsistentValue => ErrorStatus::InconsistentValue,
            Self::ResourceUnavailable => ErrorStatus::ResourceUnavailable,
            Self::InconsistentName => ErrorStatus::InconsistentName,
        }
    }
}

/// The writer's result. Success means all writes are committed and cleanup is complete.
pub type SetResult = std::result::Result<(), SetFailure>;

/// The writer's failure, including the original backend error when applicable.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum SetFailure {
    /// Validation failed before any writes.
    #[error("SET validation failed at binding {}: {reason:?}", index.get())]
    Rejected {
        /// The rejected binding's position.
        index: ErrorIndex,
        /// The validation reason.
        reason: SetValidationError,
    },
    /// The write failed and rollback is confirmed.
    #[error("SET failed and rolled back")]
    RolledBack {
        /// The failed assignment, if it can be attributed to one binding.
        index: Option<ErrorIndex>,
        /// Backend failure, available for programmatic inspection.
        #[source]
        cause: Box<dyn StdError + Send + Sync>,
    },
    /// Rollback was attempted and some changes may remain.
    #[error("SET rollback failed{}", index.map(|index| format!(" at binding {}", index.get())).unwrap_or_default())]
    IncompleteRollback {
        /// The binding whose rollback failed, if the backend can identify it.
        index: Option<ErrorIndex>,
        /// Backend failure, available for programmatic inspection.
        #[source]
        cause: Box<dyn StdError + Send + Sync>,
    },
    /// The backend might have committed, but the outcome is unknown.
    ///
    /// This suppresses a wire response. A manager timeout leaves the
    /// assignment uncertain and an automatic retry can submit it again.
    #[error("SET commit outcome is unknown")]
    CommitOutcomeUnknown {
        /// Backend failure, available for programmatic inspection.
        #[source]
        cause: Box<dyn StdError + Send + Sync>,
    },
}

impl fmt::Debug for SetFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The known application outcome carried with SET reply construction and delivery.
#[derive(Debug)]
#[non_exhaustive]
pub enum SetOutcome {
    /// The application committed the write.
    Committed,
    /// The application reported a failure.
    Failed(SetFailure),
}

impl fmt::Display for SetOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Committed => f.write_str("SET committed"),
            Self::Failed(failure) => fmt::Display::fmt(failure, f),
        }
    }
}

/// Reply construction failed after the SET result was known.
pub struct SetReplyError {
    pub(crate) outcome: SetOutcome,
    pub(crate) cause: Box<Error>,
    pub(crate) request_id: i32,
    pub(crate) message_id: Option<i32>,
}

impl SetReplyError {
    /// Outcome of the SET before reply construction.
    #[must_use]
    pub fn outcome(&self) -> &SetOutcome {
        &self.outcome
    }

    /// Original failure that prevented reply construction.
    #[must_use]
    pub fn cause(&self) -> &Error {
        &self.cause
    }

    /// The original request identifier.
    #[must_use]
    pub fn request_id(&self) -> i32 {
        self.request_id
    }

    /// The original message identifier for SNMPv3.
    #[must_use]
    pub fn message_id(&self) -> Option<i32> {
        self.message_id
    }
}

impl fmt::Display for SetReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SET reply construction failed ({}, {})",
            self.outcome,
            self.cause.kind()
        )
    }
}

impl fmt::Debug for SetReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl StdError for SetReplyError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.cause.as_ref())
    }
}
