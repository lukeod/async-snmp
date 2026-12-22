//! SNMPv3 context selection for commands and notifications.

use bytes::Bytes;

use super::{LOCAL_ENGINE_ID, LocalEngine, validate_engine_id};
use crate::Result;

/// The engine and name identifying a management context in a scoped PDU.
///
/// A proxy command can select a downstream context. An Inform identifies
/// the originating context while the receiver is authoritative for USM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedContext {
    engine_id: Bytes,
    context_name: Bytes,
}

impl ScopedContext {
    /// Select a scoped engine ID and the name within it.
    ///
    /// An empty name selects the default context. The engine ID must pass
    /// [`validate_engine_id`] unless it is the RFC 5343 [`LOCAL_ENGINE_ID`]
    /// selector with an empty name.
    pub fn new(engine_id: impl Into<Bytes>, context_name: impl Into<Bytes>) -> Result<Self> {
        let engine_id = engine_id.into();
        let context_name = context_name.into();
        if engine_id != LOCAL_ENGINE_ID || !context_name.is_empty() {
            validate_engine_id(&engine_id)?;
        }
        Ok(Self {
            engine_id,
            context_name,
        })
    }

    pub(crate) fn local(engine: &LocalEngine, context_name: Bytes) -> Self {
        Self {
            engine_id: engine.inner.engine_id.clone(),
            context_name,
        }
    }

    /// Engine ID of the scoped management information.
    pub fn engine_id(&self) -> &Bytes {
        &self.engine_id
    }

    /// Name of the context within its engine.
    pub fn context_name(&self) -> &Bytes {
        &self.context_name
    }
}

/// Context selected by GET, GETNEXT, GETBULK and SET operations.
///
/// Defaults to the empty context name on the authoritative engine. An explicit
/// context lets a proxy address a downstream engine using the proxy's USM state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandContext {
    /// Use the authoritative engine discovered or configured for the target.
    Authoritative {
        /// Name within the authoritative engine.
        name: Bytes,
    },
    /// Send the specified context engine ID and name in the scoped PDU.
    Explicit(ScopedContext),
}

impl CommandContext {
    /// Select a named context on the authoritative engine.
    pub fn authoritative(name: impl Into<Bytes>) -> Self {
        Self::Authoritative { name: name.into() }
    }

    pub(crate) fn resolve(&self, authoritative_engine_id: &Bytes) -> ScopedContext {
        match self {
            Self::Authoritative { name } => ScopedContext {
                engine_id: authoritative_engine_id.clone(),
                context_name: name.clone(),
            },
            Self::Explicit(context) => context.clone(),
        }
    }
}

impl Default for CommandContext {
    fn default() -> Self {
        Self::authoritative(Bytes::new())
    }
}
