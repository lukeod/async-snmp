//! Error types for async-snmp.
//!
//! The module provides:
//!
//! - [`Error`] - The main error type covering all failure modes
//! - [`DecodeError`] - Structured packet-decoding diagnostics
//! - [`ConstructionStage`] - The phase active at a construction deadline
//! - [`AuthoritativeEnginePersistenceError`](crate::AuthoritativeEnginePersistenceError) -
//!   Authoritative-engine durable storage failures
//! - [`ErrorStatus`] - SNMP protocol errors returned by agents (RFC 3416)
//! - [`WalkAbortReason`] - Reasons a walk operation was aborted
//!
//! # Error handling
//!
//! Errors are boxed so `Result<T>` stays compact and async state machines that
//! retain an error across a suspension point do not embed the full [`Error`]
//! enum. This trades one heap allocation on error construction for smaller
//! success values and futures. The `error_representation` benchmark measures
//! that trade-off.
//!
//! ```rust
//! use async_snmp::{Error, Result};
//!
//! fn handle_error(result: Result<()>) {
//!     match result {
//!         Ok(()) => println!("Success"),
//!         Err(e) => match e.exchange_source() {
//!             Error::Timeout(timeout) => {
//!                 println!("{timeout}");
//!             }
//!             Error::Auth { target } => {
//!                 println!("Authentication failed for {}", target);
//!             }
//!             _ => println!("Error: {}", e),
//!         }
//!     }
//! }
//! ```

pub(crate) mod internal;
mod timeout;

pub use timeout::{Rejection, RejectionReason, RejectionStage, RejectionSummary, Timeout};

use std::net::SocketAddr;
use std::time::Duration;

use crate::oid::Oid;
use crate::pdu::ErrorIndex;
use crate::v3::ReportStatus;

/// Result type alias using the library's boxed Error type.
pub type Result<T> = std::result::Result<T, Box<Error>>;

/// Coordinate system used by a [`DecodeError`] offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodeErrorOrigin {
    /// Offset from the beginning of the received or standalone encoded message.
    Packet,
    /// Offset from the beginning of a decrypted SNMPv3 scoped-PDU plaintext.
    DecryptedScopedPdu,
}

impl std::fmt::Display for DecodeErrorOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Packet => f.write_str("packet"),
            Self::DecryptedScopedPdu => f.write_str("decrypted scoped-PDU plaintext"),
        }
    }
}

/// The specific reason packet decoding failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodeErrorKind {
    /// A TLV used a tag other than the required tag.
    UnexpectedTag {
        /// Required single-octet tag.
        expected: u8,
        /// Received single-octet tag.
        actual: u8,
    },
    /// Input ended before the next required byte.
    TruncatedData,
    /// A BER length field is structurally invalid.
    InvalidLength,
    /// Indefinite-length BER is unsupported by SNMP.
    IndefiniteLength,
    /// An encoded integer or length cannot fit its BER intermediate representation.
    IntegerOverflow,
    /// An integer violates an ASN.1 field constraint.
    IntegerOutOfRange {
        /// Decoded integer.
        value: i64,
        /// Inclusive lower bound.
        minimum: i32,
        /// Inclusive upper bound.
        maximum: i32,
    },
    /// An unsigned integer violates an ASN.1 field constraint.
    UnsignedIntegerOutOfRange {
        /// Complete decoded unsigned value.
        value: u64,
        /// Inclusive lower bound.
        minimum: u32,
        /// Inclusive upper bound.
        maximum: u32,
    },
    /// An INTEGER-like value has no content octets.
    ZeroLengthInteger,
    /// The SNMP version number is unknown or invalid in this envelope.
    UnknownVersion(i32),
    /// The context-specific PDU tag is unknown or invalid for the version.
    UnknownPduType(u8),
    /// Constructed OCTET STRING encoding is unsupported.
    ConstructedOctetString,
    /// A required PDU or notification field is absent.
    MissingPdu,
    /// SNMPv3 message flags are internally inconsistent.
    InvalidMsgFlags,
    /// The SNMPv3 msgFlags OCTET STRING does not contain exactly one octet.
    InvalidMsgFlagsLength {
        /// Received content length.
        length: usize,
    },
    /// The SNMPv3 security model is unsupported.
    UnknownSecurityModel(i32),
    /// A USM user name exceeds its ASN.1 size constraint.
    InvalidUserNameLength {
        /// Received name length in octets.
        length: usize,
    },
    /// A NULL value has content octets.
    InvalidNull,
    /// An IpAddress value does not contain four octets.
    InvalidIpAddressLength {
        /// Received content length.
        length: usize,
    },
    /// An SNMPv2c or SNMPv3 OCTET STRING varbind exceeds 65,535 octets.
    VarBindOctetStringTooLong {
        /// Declared content length.
        length: usize,
    },
    /// A Counter64 encoding uses too many content octets.
    Integer64TooLong {
        /// Received content length.
        length: usize,
    },
    /// A declared TLV extends beyond its enclosing bytes.
    TlvOverflow,
    /// A fixed-size read exceeds its enclosing bytes.
    InsufficientData {
        /// Requested byte count.
        needed: usize,
        /// Remaining byte count.
        available: usize,
    },
    /// An OBJECT IDENTIFIER is structurally invalid.
    InvalidOid,
    /// An OID subidentifier begins with a redundant base-128 zero group.
    LeadingZeroOidGroup,
    /// A BER INTEGER contains redundant sign-extension octets.
    RedundantIntegerSignOctets,
    /// An unsigned BER syntax would decode as a negative signed INTEGER.
    MissingUnsignedSignOctet,
    /// An OBJECT IDENTIFIER exceeds the supported arc count.
    OidTooLong {
        /// Decoded arc count.
        count: usize,
        /// Maximum supported arc count.
        max: usize,
    },
    /// A signed INTEGER encoding uses too many content octets.
    IntegerTooLong {
        /// Received content length.
        length: usize,
    },
    /// An Unsigned32 encoding uses too many content octets.
    Unsigned32TooLong {
        /// Received content length.
        length: usize,
    },
    /// A nine-octet Counter64 lacks its required zero prefix.
    Integer64MissingLeadingZero,
    /// A nine-octet generic Unsigned32 input lacks its required zero prefix.
    ///
    /// The compatible generic-value decoder accepts the net-snmp unsigned
    /// intermediate width of eight value octets plus one sign-protection
    /// octet before applying the public `u32` representation.
    Unsigned32MissingLeadingZero,
    /// A tag selects BER's unsupported high-tag-number form.
    UnsupportedMultiOctetTag {
        /// First tag octet, whose low five bits are all set.
        first_octet: u8,
    },
    /// Bytes remain inside an envelope that must be completely consumed.
    TrailingData {
        /// Number of unconsumed octets.
        remaining: usize,
    },
    /// A received encoded message exceeds the configured receive limit.
    MessageTooLarge {
        /// Received encoded size.
        size: usize,
        /// Configured maximum encoded size.
        maximum: usize,
    },
    /// An encoded value violates a protocol-level invariant.
    InvalidValue,
    /// The encoding form is recognized but unsupported.
    UnsupportedEncoding,
}

impl std::fmt::Display for DecodeErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnexpectedTag { .. } => f.write_str("unexpected BER tag"),
            Self::TruncatedData => f.write_str("unexpected end of data"),
            Self::InvalidLength => f.write_str("invalid length encoding"),
            Self::IndefiniteLength => f.write_str("indefinite length encoding not supported"),
            Self::IntegerOverflow => f.write_str("integer overflow"),
            Self::IntegerOutOfRange {
                minimum, maximum, ..
            } => write!(f, "integer outside constrained range {minimum}..{maximum}"),
            Self::UnsignedIntegerOutOfRange {
                minimum, maximum, ..
            } => write!(
                f,
                "unsigned integer outside constrained range {minimum}..{maximum}"
            ),
            Self::ZeroLengthInteger => f.write_str("zero-length integer"),
            Self::UnknownVersion(_) => f.write_str("unknown SNMP version"),
            Self::UnknownPduType(_) => f.write_str("unknown PDU type"),
            Self::ConstructedOctetString => {
                f.write_str("constructed OCTET STRING is not supported")
            }
            Self::MissingPdu => f.write_str("missing PDU in message"),
            Self::InvalidMsgFlags => f.write_str("invalid msgFlags"),
            Self::InvalidMsgFlagsLength { length } => {
                write!(f, "msgFlags must contain exactly one octet, got {length}")
            }
            Self::UnknownSecurityModel(_) => f.write_str("unknown security model"),
            Self::InvalidUserNameLength { length } => {
                write!(f, "msgUserName length {length} exceeds maximum 32")
            }
            Self::InvalidNull => f.write_str("NULL with non-zero length"),
            Self::InvalidIpAddressLength { length } => {
                write!(f, "IP address must be 4 bytes, got {length}")
            }
            Self::VarBindOctetStringTooLong { length } => {
                write!(
                    f,
                    "OCTET STRING varbind length {length} exceeds the SMIv2 limit of 65535"
                )
            }
            Self::Integer64TooLong { length } => write!(f, "integer64 too long: {length} bytes"),
            Self::TlvOverflow => f.write_str("TLV extends past end of data"),
            Self::InsufficientData { needed, available } => {
                write!(f, "need {needed} bytes but only {available} remaining")
            }
            Self::InvalidOid => f.write_str("invalid object identifier"),
            Self::LeadingZeroOidGroup => f.write_str("leading zero group in object identifier"),
            Self::RedundantIntegerSignOctets => f.write_str("redundant integer sign octets"),
            Self::MissingUnsignedSignOctet => {
                f.write_str("unsigned integer is missing its zero sign octet")
            }
            Self::OidTooLong { count, max } => {
                write!(f, "OID has {count} arcs, exceeds maximum {max}")
            }
            Self::IntegerTooLong { length } => {
                write!(f, "integer encoding too long: {length} bytes (max 8)")
            }
            Self::Unsigned32TooLong { length } => {
                write!(f, "unsigned32 encoding too long: {length} bytes (max 9)")
            }
            Self::Integer64MissingLeadingZero => {
                f.write_str("9-octet integer64 missing required leading zero byte")
            }
            Self::Unsigned32MissingLeadingZero => {
                f.write_str("9-octet unsigned32 input missing required leading zero byte")
            }
            Self::UnsupportedMultiOctetTag { .. } => f.write_str("unsupported multi-octet BER tag"),
            Self::TrailingData { remaining } => write!(f, "{remaining} unconsumed bytes"),
            Self::MessageTooLarge { size, maximum } => {
                write!(f, "message size {size} exceeds receive limit {maximum}")
            }
            Self::InvalidValue => f.write_str("invalid encoded value"),
            Self::UnsupportedEncoding => f.write_str("unsupported encoding"),
        }
    }
}

/// A decoding failure with an explicit offset coordinate system.
#[derive(Clone, PartialEq, Eq)]
pub struct DecodeError {
    /// Coordinate system in which `offset` is measured.
    pub origin: DecodeErrorOrigin,
    /// Zero-based offset in `origin`.
    pub offset: usize,
    /// Structured failure reason.
    pub kind: DecodeErrorKind,
    /// Sending peer when decoding occurred at a network boundary.
    pub peer: Option<SocketAddr>,
}

impl DecodeError {
    fn fmt_detail(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} offset {}: {}", self.origin, self.offset, self.kind)
    }

    /// Construct a standalone decode error without peer context.
    #[must_use]
    pub const fn new(offset: usize, kind: DecodeErrorKind) -> Self {
        Self {
            origin: DecodeErrorOrigin::Packet,
            offset,
            kind,
            peer: None,
        }
    }

    /// Construct a decode error in an explicit coordinate system.
    #[must_use]
    pub const fn with_origin(
        origin: DecodeErrorOrigin,
        offset: usize,
        kind: DecodeErrorKind,
    ) -> Self {
        Self {
            origin,
            offset,
            kind,
            peer: None,
        }
    }

    /// Attach the sending peer at a network boundary.
    #[must_use]
    pub const fn with_peer(mut self, peer: SocketAddr) -> Self {
        self.peer = Some(peer);
        self
    }
}

impl std::error::Error for DecodeError {}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("decode error at ")?;
        self.fmt_detail(f)?;
        if let Some(peer) = self.peer {
            write!(f, " from {peer}")?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Reason a walk operation was aborted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WalkAbortReason {
    /// Agent returned an OID that is not greater than the previous OID.
    NonIncreasing,
    /// Agent returned an OID that was already seen (cycle detected).
    Cycle,
    /// A positive-repetition GETBULK request returned zero bindings.
    NoProgress,
    /// A one-candidate look-ahead found more in-subtree data after the limit.
    ResultLimitExceeded {
        /// Configured maximum number of yielded bindings.
        limit: usize,
    },
}

impl std::fmt::Display for WalkAbortReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonIncreasing => write!(f, "non-increasing OID"),
            Self::Cycle => write!(f, "cycle detected"),
            Self::NoProgress => write!(f, "GETBULK response contained no variable bindings"),
            Self::ResultLimitExceeded { limit } => {
                write!(f, "result limit of {limit} exceeded")
            }
        }
    }
}

impl std::error::Error for WalkAbortReason {}

/// How a successful Inform acknowledgement differs from the transmitted bindings.
///
/// A count mismatch takes precedence. For equal counts, indexes identify the
/// first differing binding, starting at zero and including the generated
/// sysUpTime.0 and snmpTrapOID.0 bindings at indexes 0 and 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InformEchoMismatch {
    /// The acknowledgement contains a different number of bindings.
    #[error("expected {expected} bindings, received {actual}")]
    Count {
        /// Number of bindings in the transmitted Inform.
        expected: usize,
        /// Number of bindings in the acknowledgement.
        actual: usize,
    },
    /// The binding's OID differs from the transmitted OID at this position.
    #[error("binding name differs at index {index}")]
    Name {
        /// Zero-based binding index.
        index: usize,
    },
    /// The binding has the transmitted OID and a different typed value.
    #[error("binding value differs at index {index}")]
    Value {
        /// Zero-based binding index.
        index: usize,
    },
}

/// A response-shape violation in a GETBULK walk.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BulkResponseShapeAnomaly {
    /// The response exceeded the binding count permitted by the request.
    #[error("received {actual} bindings with a maximum of {maximum}")]
    Excess {
        /// Maximum permitted binding count.
        maximum: u32,
        /// Received binding count.
        actual: usize,
    },
    /// A successful GETBULK walk returned a placeholder as an instance value.
    #[error("invalid {kind} instance value at binding {}", response_index.saturating_add(1))]
    InvalidInstanceValue {
        /// Zero-based index into the response.
        response_index: usize,
        kind: crate::ValueKind,
    },
    /// The response used a GET-only exception.
    #[error("unexpected {exception:?} exception at binding {}", response_index.saturating_add(1))]
    UnexpectedException {
        /// Zero-based index into the response.
        response_index: usize,
        exception: crate::ExceptionKind,
    },
    /// EndOfMibView did not echo the last successor or the request cursor.
    #[error("unexpected endOfMibView OID at binding {}", response_index.saturating_add(1))]
    EndOfMibNameMismatch {
        /// Zero-based index into the response.
        response_index: usize,
        /// Last successor in the batch, or the cursor if there was none.
        expected: Oid,
        /// OID returned with the exception.
        actual: Oid,
    },
    /// An ordinary binding followed an endOfMibView marker for the repeater.
    #[error("successor after endOfMibView at binding {}", response_index.saturating_add(1))]
    SuccessorAfterEndOfMib {
        /// Zero-based index into the response.
        response_index: usize,
    },
}

/// Phase active when bounded client construction timed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConstructionStage {
    /// Resolving the original target into socket addresses.
    Resolve,
    /// Binding a local UDP socket.
    Bind,
    /// Establishing a TCP connection.
    Connect,
    /// Preparing local protocol state after socket and destination setup.
    Prepare,
}

/// Payload-free classification of a top-level [`Error`].
///
/// This does not define retryability or severity. Exchange metadata and shared
/// operation wrappers report the underlying failure's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Target lookup failed or returned no addresses.
    Resolution,
    /// Network I/O failure.
    Network,
    /// Request, send or acknowledgement timeout.
    Timeout,
    /// Client or agent construction timed out.
    ConstructionTimeout,
    /// Closed transport or acknowledgement capability.
    Closed,
    /// Duplicate live request identifier.
    RequestIdInUse,
    /// Locally encoded message exceeds the effective outbound limit.
    OutboundMessageTooLarge,
    /// SNMP protocol error status.
    Snmp,
    /// Authentication or authorization failure.
    Auth,
    /// Terminal SNMPv3 Report.
    Report,
    /// Packet decoding failure.
    Decode,
    /// A decoded response violates operation semantics.
    MalformedResponse,
    /// Fixed-cardinality or GETBULK walk response-shape violation.
    ResponseShape,
    /// Walk abort.
    WalkAborted,
    /// Invalid configuration.
    Config,
    /// Authoritative-engine state could not be persisted.
    AuthoritativeEnginePersistence,
    /// Privacy sender-state allocation or encryption failure.
    Privacy,
    /// Operating-system random source failure.
    RandomSource,
    /// Invalid outbound SNMP message.
    InvalidMessage,
    /// Invalid OID.
    InvalidOid,
    /// Application SET failure without a wire response.
    #[cfg(feature = "agent")]
    SetFailed,
    /// Reply construction failed after the application produced a SET outcome.
    #[cfg(feature = "agent")]
    SetReply,
    /// An authenticated reply cannot use an authoritative engine with latched boots.
    #[cfg(feature = "agent")]
    AuthoritativeEngineBootsLatched,
}

impl ErrorKind {
    /// Returns the stable snake_case name for this error kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resolution => "resolution",
            Self::Network => "network",
            Self::Timeout => "timeout",
            Self::ConstructionTimeout => "construction_timeout",
            Self::Closed => "transport_closed",
            Self::RequestIdInUse => "request_id_in_use",
            Self::OutboundMessageTooLarge => "outbound_message_too_large",
            Self::Snmp => "snmp",
            Self::Auth => "authentication",
            Self::Report => "v3_report",
            Self::Decode => "decode",
            Self::MalformedResponse => "malformed_response",
            Self::ResponseShape => "response_shape",
            Self::WalkAborted => "walk_aborted",
            Self::Config => "configuration",
            Self::AuthoritativeEnginePersistence => "authoritative_engine_persistence",
            Self::Privacy => "privacy",
            Self::RandomSource => "random_source",
            Self::InvalidMessage => "invalid_message",
            Self::InvalidOid => "invalid_oid",
            #[cfg(feature = "agent")]
            Self::SetFailed => "set_failed",
            #[cfg(feature = "agent")]
            Self::SetReply => "set_reply",
            #[cfg(feature = "agent")]
            Self::AuthoritativeEngineBootsLatched => "authoritative_engine_boots_latched",
        }
    }
}

impl std::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the error-index of an [`Error::Snmp`] relates to the transmitted request.
///
/// For batched requests, the index is local to the individual request PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmpErrorLocation {
    /// The peer sent index zero, identifying no individual binding.
    Unindexed,
    /// The peer identified a binding in the transmitted request.
    Binding {
        /// One-based position in that request.
        index: ErrorIndex,
        /// Name of the binding at that position.
        oid: Box<Oid>,
    },
    /// The peer sent a negative index or one beyond the transmitted request.
    Invalid {
        /// Signed index received from the peer.
        raw: i32,
        /// Number of variable bindings in the transmitted request PDU.
        request_len: usize,
    },
}

impl SnmpErrorLocation {
    /// Return the peer's signed error-index exactly as received.
    #[must_use]
    pub const fn raw_index(&self) -> i32 {
        match self {
            Self::Unindexed => 0,
            Self::Binding { index, .. } => index.get() as i32,
            Self::Invalid { raw, .. } => *raw,
        }
    }
}

/// The main error type for all async-snmp operations.
///
/// Covers network, protocol, authentication, and configuration failures.
///
/// Errors are boxed (via [`Result`]) to keep the size small on the stack.
///
/// # Common patterns
///
/// ## Checking error type
///
/// Use pattern matching to handle specific error conditions:
///
/// ```
/// use async_snmp::{Error, ErrorKind, ErrorStatus};
///
/// fn is_retriable(error: &Error) -> bool {
///     matches!(error.kind(),
///         ErrorKind::Timeout |
///         ErrorKind::Network
///     )
/// }
///
/// fn is_access_error(error: &Error) -> bool {
///     matches!(error.exchange_source(),
///         Error::Snmp { status: ErrorStatus::NoAccess | ErrorStatus::AuthorizationError, .. } |
///         Error::Auth { .. }
///     )
/// }
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Fatal failure of an identified service listener.
    #[error("{transport:?} listener {endpoint_id:?} at {local_addr} failed: {source}")]
    Listener {
        endpoint_id: crate::EndpointId,
        transport: crate::TransportKind,
        local_addr: SocketAddr,
        source: Box<Error>,
    },

    /// Terminal failure of one exact TCP session.
    #[error("TCP session {session_id:?} ({local_addr} -> {peer_addr}) failed: {source}")]
    Session {
        endpoint_id: crate::EndpointId,
        session_id: crate::SessionId,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        source: Box<Error>,
    },

    /// A failure shared by concurrent participants in one internal operation.
    #[error("{source}")]
    SharedOperation {
        /// Original structured failure shared without lossy reconstruction.
        #[source]
        source: std::sync::Arc<Error>,
    },

    /// An exchange consumed one or more accepted responses before ending in an
    /// error that has no response metadata of its own.
    ///
    /// [`Error::kind`] reports the wrapped error's kind, and the wrapped error
    /// remains available through both `source` and [`Error::exchange_source`].
    /// SNMP protocol errors, terminal Reports, and response-shape errors retain
    /// metadata in their existing structured fields instead of using this
    /// wrapper.
    #[error("{source}")]
    Exchange {
        /// Underlying local, transport, authentication, or semantic failure.
        #[source]
        source: Box<Error>,
        /// Accepted deviations in exchange order before the failure.
        metadata: Box<crate::client::ResponseMetadata>,
    },

    /// The resolver failed or returned no addresses for the target.
    #[error("could not resolve address '{target}': {source}")]
    Resolution {
        /// Original target including its port.
        target: crate::client::Target,
        #[source]
        source: std::io::Error,
    },

    /// Network failure (connection refused, unreachable, etc.)
    #[error("network error communicating with {target}: {source}")]
    Network {
        target: SocketAddr,
        #[source]
        source: std::io::Error,
    },

    /// Request, send or acknowledgement exceeded its operation deadline.
    #[error("{0}")]
    Timeout(Timeout),

    /// Client construction exceeded its single total deadline.
    #[error("construction timed out during {stage:?} after {elapsed:?} for {target}")]
    ConstructionTimeout {
        /// Original builder target, retained even when it is unresolved.
        target: crate::client::Target,
        /// Phase active when the absolute construction deadline expired.
        stage: ConstructionStage,
        /// Last address whose TCP connect future was polled, including a
        /// pending or late attempt. Between attempts this retains the previous
        /// address. During resolution, UDP bind or before the first poll it is
        /// `None`. A poll does not establish that a packet reached the network
        /// or the peer.
        attempted_peer: Option<SocketAddr>,
        /// Total time elapsed since bounded construction began.
        elapsed: Duration,
    },

    /// Agent construction exceeded its single total deadline.
    #[cfg(feature = "agent")]
    #[error("agent preparation timed out after {elapsed:?}")]
    AgentConstructionTimeout {
        /// Total elapsed time since environmental construction began.
        elapsed: Duration,
    },

    /// The transport or acknowledgement capability closed before completion.
    /// A closed transport or capability cannot be reused.
    #[error("operation closed for {target}")]
    Closed { target: SocketAddr },

    /// A UDP request or alias ID is already reserved by another live exchange.
    #[error("request ID {request_id} is already in use")]
    RequestIdInUse { request_id: i32 },

    /// An exactly encoded message exceeds the effective local outbound limit.
    ///
    /// For SNMPv1/v2c and unconfirmed notifications, `limit` is the transport's
    /// configured send capacity. For an SNMPv3 request after discovery, it is
    /// the smaller of that capacity and the remote engine's advertised
    /// `msgMaxSize`.
    #[error("encoded outbound message size {size} exceeds limit {limit}")]
    OutboundMessageTooLarge {
        /// Exact encoded message size in octets.
        size: usize,
        /// Effective outbound limit in octets.
        limit: usize,
    },

    /// SNMP protocol error from agent.
    #[error("SNMP error from {target}: {status} at index {}", location.raw_index())]
    Snmp {
        target: SocketAddr,
        status: ErrorStatus,
        /// Attribution of the peer's error-index to the transmitted request.
        location: SnmpErrorLocation,
        /// Accepted deviations in all messages consumed by the exchange before
        /// this response-derived protocol error.
        metadata: Box<crate::client::ResponseMetadata>,
    },

    /// Authentication/authorization failed.
    #[error("authentication failed for {target}")]
    Auth { target: SocketAddr },

    /// A structurally valid SNMPv3 Report terminated the operation.
    #[error("SNMPv3 Report from {target}: {status}")]
    Report {
        target: SocketAddr,
        status: Box<ReportStatus>,
        /// Accepted deviations in all messages consumed by the exchange,
        /// including this terminal Report.
        metadata: Box<crate::client::ResponseMetadata>,
    },

    /// A packet could not be decoded.
    #[error("{0}")]
    Decode(
        #[from]
        #[source]
        DecodeError,
    ),

    /// A decoded response violates operation-specific semantics.
    #[error("malformed response from {target}")]
    MalformedResponse { target: SocketAddr },

    /// A noError Inform acknowledgement failed to echo the transmitted bindings.
    #[error("Inform acknowledgement from {target} has an echo mismatch: {reason}")]
    InformEchoMismatch {
        target: SocketAddr,
        reason: InformEchoMismatch,
        /// Metadata for the acknowledgement and preceding exchange messages.
        metadata: Box<crate::client::ResponseMetadata>,
    },

    /// A fixed-cardinality response violated the operation's shape requirements.
    ///
    /// The response retains every decoded binding and all structured anomaly
    /// diagnostics so the rejected response remains observable.
    #[error("response shape anomaly from {target}: {}", response.shape_summary())]
    ResponseShape {
        target: SocketAddr,
        response: Box<crate::client::FixedCardinalityResponse>,
    },

    /// A GETBULK response violated the walk's shape requirements.
    #[error("GETBULK response shape anomaly from {target}: {anomaly}")]
    BulkResponseShape {
        target: SocketAddr,
        anomaly: Box<BulkResponseShapeAnomaly>,
        metadata: Box<crate::client::ResponseMetadata>,
    },

    /// Walk aborted before observed natural completion.
    #[error("walk aborted for {target}: {reason}")]
    WalkAborted {
        target: SocketAddr,
        reason: WalkAbortReason,
    },

    /// Invalid configuration.
    #[error("configuration error: {0}")]
    Config(Box<str>),

    /// An authoritative-engine state transition could not be persisted.
    #[error(transparent)]
    AuthoritativeEnginePersistence(#[from] crate::v3::AuthoritativeEnginePersistenceError),

    /// Privacy sender-state allocation or encryption failed.
    #[error(transparent)]
    Privacy(#[from] crate::v3::PrivacyError),

    /// The operating system could not provide random bytes.
    #[error("OS random source unavailable: {source}")]
    RandomSource {
        #[source]
        source: getrandom::Error,
    },

    /// Message cannot be represented by the selected SNMP version.
    #[error("invalid SNMP message: {0}")]
    InvalidMessage(Box<str>),

    /// Invalid OID format.
    #[error("invalid OID: {0}")]
    InvalidOid(Box<str>),

    /// The application could not establish the outcome of a SET.
    #[cfg(feature = "agent")]
    #[error("{failure}")]
    SetFailed {
        /// The local SET failure and its backend cause.
        #[source]
        failure: crate::SetFailure,
        /// The original request identifier.
        request_id: i32,
        /// The original SNMPv3 message identifier, when applicable.
        message_id: Option<i32>,
    },

    /// The agent could not construct a reply after the SET completed.
    #[cfg(feature = "agent")]
    #[error(transparent)]
    SetReply(Box<crate::SetReplyError>),

    /// The authoritative engine reached maximum boots before an authenticated SET reply.
    #[cfg(feature = "agent")]
    #[error("authoritative engine boots latched before the authenticated reply")]
    AuthoritativeEngineBootsLatched,
}

/// A concise tracing cause that omits externally supplied error text.
pub(crate) struct SafeError<'a>(pub(crate) &'a Error);

impl std::fmt::Display for SafeError<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0.exchange_source() {
            Error::Timeout(timeout) => std::fmt::Display::fmt(timeout, f),
            Error::Decode(error) => error.fmt_detail(f),
            Error::InformEchoMismatch { reason, .. } => std::fmt::Display::fmt(reason, f),
            Error::ResponseShape { response, .. } => {
                std::fmt::Display::fmt(&response.shape_summary(), f)
            }
            Error::BulkResponseShape { anomaly, .. } => std::fmt::Display::fmt(anomaly, f),
            error => std::fmt::Display::fmt(&error.kind(), f),
        }
    }
}

impl Error {
    /// Returns the payload-free kind of this error.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Listener { source, .. } | Self::Session { source, .. } => source.kind(),
            Self::SharedOperation { source } => source.kind(),
            Self::Exchange { source, .. } => source.kind(),
            Self::Resolution { .. } => ErrorKind::Resolution,
            Self::Network { .. } => ErrorKind::Network,
            Self::Timeout(_) => ErrorKind::Timeout,
            Self::ConstructionTimeout { .. } => ErrorKind::ConstructionTimeout,
            #[cfg(feature = "agent")]
            Self::AgentConstructionTimeout { .. } => ErrorKind::ConstructionTimeout,
            Self::Closed { .. } => ErrorKind::Closed,
            Self::RequestIdInUse { .. } => ErrorKind::RequestIdInUse,
            Self::OutboundMessageTooLarge { .. } => ErrorKind::OutboundMessageTooLarge,
            Self::Snmp { .. } => ErrorKind::Snmp,
            Self::Auth { .. } => ErrorKind::Auth,
            Self::Report { .. } => ErrorKind::Report,
            Self::Decode(_) => ErrorKind::Decode,
            Self::MalformedResponse { .. } | Self::InformEchoMismatch { .. } => {
                ErrorKind::MalformedResponse
            }
            Self::ResponseShape { .. } | Self::BulkResponseShape { .. } => ErrorKind::ResponseShape,
            Self::WalkAborted { .. } => ErrorKind::WalkAborted,
            Self::Config(_) => ErrorKind::Config,
            Self::AuthoritativeEnginePersistence(_) => ErrorKind::AuthoritativeEnginePersistence,
            Self::Privacy(_) => ErrorKind::Privacy,
            Self::RandomSource { .. } => ErrorKind::RandomSource,
            Self::InvalidMessage(_) => ErrorKind::InvalidMessage,
            Self::InvalidOid(_) => ErrorKind::InvalidOid,
            #[cfg(feature = "agent")]
            Self::SetFailed { .. } => ErrorKind::SetFailed,
            #[cfg(feature = "agent")]
            Self::SetReply(_) => ErrorKind::SetReply,
            #[cfg(feature = "agent")]
            Self::AuthoritativeEngineBootsLatched => ErrorKind::AuthoritativeEngineBootsLatched,
        }
    }

    /// Return metadata retained from accepted responses in this operation.
    ///
    /// Call this on the original error to include metadata from exchange wrappers.
    /// Protocol errors and response-shape failures expose their native
    /// metadata through the same accessor. Errors that occurred before any
    /// response was accepted return `None`.
    #[must_use]
    pub fn response_metadata(&self) -> Option<&crate::client::ResponseMetadata> {
        match self {
            Self::SharedOperation { source } => source.response_metadata(),
            Self::Listener { source, .. } | Self::Session { source, .. } => {
                source.response_metadata()
            }
            Self::Exchange { metadata, .. }
            | Self::BulkResponseShape { metadata, .. }
            | Self::InformEchoMismatch { metadata, .. }
            | Self::Snmp { metadata, .. }
            | Self::Report { metadata, .. } => Some(metadata.as_ref()),
            Self::ResponseShape { response, .. } => Some(&response.metadata),
            _ => None,
        }
    }

    /// Return the underlying failure carried by an exchange metadata or shared
    /// operation wrapper.
    ///
    /// For unwrapped errors, this returns `self`. Use this accessor or
    /// [`Self::kind`] to match the failure. Match `Error::SetReply` to inspect
    /// the SET outcome and the separate cause of its reply failure. Read
    /// response metadata from the original error with [`Self::response_metadata`].
    #[must_use]
    pub fn exchange_source(&self) -> &Error {
        match self {
            Self::Listener { source, .. } | Self::Session { source, .. } => {
                source.exchange_source()
            }
            Self::SharedOperation { source } => source.exchange_source(),
            Self::Exchange { source, .. } => source.exchange_source(),
            _ => self,
        }
    }

    /// Return the authoritative-engine persistence failure, if this is one.
    ///
    /// Traverses exchange metadata and shared operation wrappers, as well as the
    /// cause of a SET reply failure.
    #[must_use]
    pub fn authoritative_engine_persistence(
        &self,
    ) -> Option<&crate::v3::AuthoritativeEnginePersistenceError> {
        match self.exchange_source() {
            Self::AuthoritativeEnginePersistence(error) => Some(error),
            #[cfg(feature = "agent")]
            Self::SetReply(reply) => reply.cause().authoritative_engine_persistence(),
            _ => None,
        }
    }

    pub(crate) fn with_prior_response_metadata(
        mut self: Box<Self>,
        prior: &crate::client::ResponseMetadata,
    ) -> Box<Self> {
        if prior.received_messages.is_empty() {
            return self;
        }

        match self.as_mut() {
            Self::Exchange { metadata, .. }
            | Self::BulkResponseShape { metadata, .. }
            | Self::InformEchoMismatch { metadata, .. }
            | Self::Snmp { metadata, .. }
            | Self::Report { metadata, .. } => {
                let mut combined = prior.clone();
                combined.append(std::mem::take(metadata.as_mut()));
                **metadata = combined;
                self
            }
            Self::ResponseShape { response, .. } => {
                let mut combined = prior.clone();
                combined.append(std::mem::take(&mut response.metadata));
                response.metadata = combined;
                self
            }
            _ => {
                let mut combined = prior.clone();
                if let Some(metadata) = self.response_metadata() {
                    combined
                        .received_messages
                        .extend_from_slice(&metadata.received_messages);
                }
                Box::new(Self::Exchange {
                    source: self,
                    metadata: Box::new(combined),
                })
            }
        }
    }

    /// Box this error (convenience for constructing boxed errors).
    #[must_use]
    pub fn boxed(self) -> Box<Self> {
        Box::new(self)
    }
}

/// SNMP protocol error status codes (RFC 3416).
///
/// These codes are returned by SNMP agents to indicate the result of an operation.
/// The error status is included in the [`Error::Snmp`] variant along with an error
/// index indicating which varbind caused the error.
///
/// # Error categories
///
/// ## SNMPv1 errors (0-5)
///
/// - `NoError` - Operation succeeded
/// - `TooBig` - Response too large for transport
/// - `NoSuchName` - OID not found (v1 only; v2c+ uses exceptions)
/// - `BadValue` - Invalid value in SET
/// - `ReadOnly` - Attempted write to read-only object
/// - `GenErr` - Unspecified error
///
/// ## SNMPv2c/v3 errors (6-18)
///
/// These provide more specific error information for SET operations:
///
/// - `NoAccess` - Object not accessible (access control)
/// - `WrongType` - Value has wrong ASN.1 type
/// - `WrongLength` - Value has wrong length
/// - `WrongValue` - Value out of range or invalid
/// - `NotWritable` - Object does not support SET
/// - `AuthorizationError` - Access denied by VACM
///
/// # Example
///
/// ```
/// use async_snmp::ErrorStatus;
///
/// let status = ErrorStatus::from_i32(2);
/// assert_eq!(status, ErrorStatus::NoSuchName);
/// assert_eq!(status.as_i32(), 2);
/// println!("Error: {}", status); // prints "noSuchName"
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorStatus {
    /// Operation completed successfully (status = 0).
    NoError,
    /// Response message would be too large for transport (status = 1).
    TooBig,
    /// Requested OID not found (status = 2). `SNMPv1` only; v2c+ uses exception values.
    NoSuchName,
    /// Invalid value provided in SET request (status = 3).
    BadValue,
    /// Attempted to SET a read-only object (status = 4).
    ReadOnly,
    /// Unspecified error occurred (status = 5).
    GenErr,
    /// Object exists but access is denied (status = 6).
    NoAccess,
    /// SET value has wrong ASN.1 type (status = 7).
    WrongType,
    /// SET value has incorrect length (status = 8).
    WrongLength,
    /// SET value uses wrong encoding (status = 9).
    WrongEncoding,
    /// SET value is out of range or otherwise invalid (status = 10).
    WrongValue,
    /// Object does not support row creation (status = 11).
    NoCreation,
    /// Value is inconsistent with other managed objects (status = 12).
    InconsistentValue,
    /// Resource required for SET is unavailable (status = 13).
    ResourceUnavailable,
    /// SET commit phase failed (status = 14).
    CommitFailed,
    /// SET undo phase failed (status = 15).
    UndoFailed,
    /// Access denied by VACM (status = 16).
    AuthorizationError,
    /// Object does not support modification (status = 17).
    NotWritable,
    /// Named object cannot be created (status = 18).
    InconsistentName,
    /// Unknown or future error status code.
    Unknown(i32),
}

impl ErrorStatus {
    /// Create from a raw status code without logging or other side effects.
    ///
    /// Unknown and future values are preserved in [`Self::Unknown`] for the
    /// protocol caller to classify or report at the appropriate boundary.
    #[must_use]
    pub const fn from_i32(value: i32) -> Self {
        match value {
            0 => Self::NoError,
            1 => Self::TooBig,
            2 => Self::NoSuchName,
            3 => Self::BadValue,
            4 => Self::ReadOnly,
            5 => Self::GenErr,
            6 => Self::NoAccess,
            7 => Self::WrongType,
            8 => Self::WrongLength,
            9 => Self::WrongEncoding,
            10 => Self::WrongValue,
            11 => Self::NoCreation,
            12 => Self::InconsistentValue,
            13 => Self::ResourceUnavailable,
            14 => Self::CommitFailed,
            15 => Self::UndoFailed,
            16 => Self::AuthorizationError,
            17 => Self::NotWritable,
            18 => Self::InconsistentName,
            other => Self::Unknown(other),
        }
    }

    /// Convert to raw status code.
    #[must_use]
    pub fn as_i32(&self) -> i32 {
        match self {
            Self::NoError => 0,
            Self::TooBig => 1,
            Self::NoSuchName => 2,
            Self::BadValue => 3,
            Self::ReadOnly => 4,
            Self::GenErr => 5,
            Self::NoAccess => 6,
            Self::WrongType => 7,
            Self::WrongLength => 8,
            Self::WrongEncoding => 9,
            Self::WrongValue => 10,
            Self::NoCreation => 11,
            Self::InconsistentValue => 12,
            Self::ResourceUnavailable => 13,
            Self::CommitFailed => 14,
            Self::UndoFailed => 15,
            Self::AuthorizationError => 16,
            Self::NotWritable => 17,
            Self::InconsistentName => 18,
            Self::Unknown(code) => *code,
        }
    }

    /// Map a v2c+ error status to its v1 equivalent per RFC 2576 Section 4.3.
    ///
    /// V1-native statuses (0-5) pass through unchanged.
    #[must_use]
    pub fn to_v1(&self) -> Self {
        match self {
            // V1-native statuses
            Self::NoError
            | Self::TooBig
            | Self::NoSuchName
            | Self::BadValue
            | Self::ReadOnly
            | Self::GenErr => *self,

            // Value errors -> BadValue
            Self::WrongType
            | Self::WrongLength
            | Self::WrongEncoding
            | Self::WrongValue
            | Self::InconsistentValue => Self::BadValue,

            // Access/creation errors -> NoSuchName
            Self::NoAccess
            | Self::NotWritable
            | Self::NoCreation
            | Self::InconsistentName
            | Self::AuthorizationError => Self::NoSuchName,

            // Resource/commit errors -> GenErr
            Self::ResourceUnavailable | Self::CommitFailed | Self::UndoFailed => Self::GenErr,

            Self::Unknown(_) => Self::GenErr,
        }
    }

    /// Return the canonical SMI name for this status code.
    ///
    /// Returns `None` for `Unknown` variants. Format the numeric code directly
    /// in that case.
    #[must_use]
    pub fn as_str(&self) -> Option<&'static str> {
        match self {
            Self::NoError => Some("noError"),
            Self::TooBig => Some("tooBig"),
            Self::NoSuchName => Some("noSuchName"),
            Self::BadValue => Some("badValue"),
            Self::ReadOnly => Some("readOnly"),
            Self::GenErr => Some("genErr"),
            Self::NoAccess => Some("noAccess"),
            Self::WrongType => Some("wrongType"),
            Self::WrongLength => Some("wrongLength"),
            Self::WrongEncoding => Some("wrongEncoding"),
            Self::WrongValue => Some("wrongValue"),
            Self::NoCreation => Some("noCreation"),
            Self::InconsistentValue => Some("inconsistentValue"),
            Self::ResourceUnavailable => Some("resourceUnavailable"),
            Self::CommitFailed => Some("commitFailed"),
            Self::UndoFailed => Some("undoFailed"),
            Self::AuthorizationError => Some("authorizationError"),
            Self::NotWritable => Some("notWritable"),
            Self::InconsistentName => Some("inconsistentName"),
            Self::Unknown(_) => None,
        }
    }
}

impl std::fmt::Display for ErrorStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.as_str() {
            Some(name) => f.write_str(name),
            None => write!(f, "unknown({})", self.as_i32()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_metadata_wrapper_preserves_kind_source_and_metadata() {
        let target = "127.0.0.1:161".parse().unwrap();
        let metadata = crate::client::ResponseMetadata::default();
        let error = Error::Exchange {
            source: Error::Closed { target }.boxed(),
            metadata: Box::new(metadata.clone()),
        }
        .boxed();

        assert_eq!(error.kind(), ErrorKind::Closed);
        assert!(matches!(error.exchange_source(), Error::Closed { .. }));
        assert_eq!(error.response_metadata(), Some(&metadata));
        let source = std::error::Error::source(error.as_ref())
            .expect("wrapper must preserve the standard error source chain");
        assert_eq!(source.to_string(), Error::Closed { target }.to_string());
    }

    #[test]
    fn error_kind_exhaustively_maps_non_agent_variants() {
        let target = "127.0.0.1:161".parse().unwrap();
        let cases = vec![
            (
                Error::Resolution {
                    target: "router.example:161".parse().unwrap(),
                    source: std::io::Error::other("lookup"),
                },
                ErrorKind::Resolution,
            ),
            (
                Error::Network {
                    target,
                    source: std::io::Error::other("network"),
                },
                ErrorKind::Network,
            ),
            (
                Error::Timeout(crate::Timeout::new(target, Duration::from_secs(1), 2)),
                ErrorKind::Timeout,
            ),
            (
                Error::ConstructionTimeout {
                    target: "unresolved.example:161".parse().unwrap(),
                    stage: ConstructionStage::Connect,
                    attempted_peer: Some(target),
                    elapsed: Duration::from_secs(2),
                },
                ErrorKind::ConstructionTimeout,
            ),
            (Error::Closed { target }, ErrorKind::Closed),
            (
                Error::RequestIdInUse { request_id: 7 },
                ErrorKind::RequestIdInUse,
            ),
            (
                Error::OutboundMessageTooLarge {
                    size: 1500,
                    limit: 1472,
                },
                ErrorKind::OutboundMessageTooLarge,
            ),
            (
                Error::Snmp {
                    target,
                    status: ErrorStatus::GenErr,
                    location: SnmpErrorLocation::Binding {
                        index: ErrorIndex::new(1, 1).unwrap(),
                        oid: Box::new(Oid::from_slice(&[1, 3, 6, 1])),
                    },
                    metadata: Box::new(crate::client::ResponseMetadata::default()),
                },
                ErrorKind::Snmp,
            ),
            (Error::Auth { target }, ErrorKind::Auth),
            (
                Error::Report {
                    target,
                    status: Box::new(crate::v3::ReportStatus::UnknownEngineId { counter: 1 }),
                    metadata: Box::new(crate::client::ResponseMetadata::default()),
                },
                ErrorKind::Report,
            ),
            (
                Error::MalformedResponse { target },
                ErrorKind::MalformedResponse,
            ),
            (
                Error::InformEchoMismatch {
                    target,
                    reason: InformEchoMismatch::Name { index: 0 },
                    metadata: Box::default(),
                },
                ErrorKind::MalformedResponse,
            ),
            (
                Error::Decode(DecodeError::new(3, DecodeErrorKind::TruncatedData)),
                ErrorKind::Decode,
            ),
            (
                Error::ResponseShape {
                    target,
                    response: Box::new(crate::client::FixedCardinalityResponse {
                        operation: crate::client::FixedCardinalityOperation::Get,
                        varbinds: Vec::new(),
                        anomalies: Vec::new(),
                        metadata: crate::client::ResponseMetadata::default(),
                    }),
                },
                ErrorKind::ResponseShape,
            ),
            (
                Error::WalkAborted {
                    target,
                    reason: WalkAbortReason::Cycle,
                },
                ErrorKind::WalkAborted,
            ),
            (Error::Config("config".into()), ErrorKind::Config),
            (
                *crate::v3::AuthoritativeEngine::install(b"error-kind-engine".to_vec(), |_| {
                    Err(std::io::Error::other("persistence"))
                })
                .unwrap_err(),
                ErrorKind::AuthoritativeEnginePersistence,
            ),
            (
                Error::RandomSource {
                    source: getrandom::Error::UNEXPECTED,
                },
                ErrorKind::RandomSource,
            ),
            (
                Error::InvalidMessage("message".into()),
                ErrorKind::InvalidMessage,
            ),
            (Error::InvalidOid("oid".into()), ErrorKind::InvalidOid),
        ];

        for (error, expected) in cases {
            assert_eq!(error.kind(), expected);
        }
    }

    #[test]
    fn error_kind_canonical_names_and_display_are_total() {
        let cases = [
            (ErrorKind::Resolution, "resolution"),
            (ErrorKind::Network, "network"),
            (ErrorKind::Timeout, "timeout"),
            (ErrorKind::ConstructionTimeout, "construction_timeout"),
            (ErrorKind::Closed, "transport_closed"),
            (ErrorKind::RequestIdInUse, "request_id_in_use"),
            (
                ErrorKind::OutboundMessageTooLarge,
                "outbound_message_too_large",
            ),
            (ErrorKind::Snmp, "snmp"),
            (ErrorKind::Auth, "authentication"),
            (ErrorKind::Report, "v3_report"),
            (ErrorKind::Decode, "decode"),
            (ErrorKind::MalformedResponse, "malformed_response"),
            (ErrorKind::ResponseShape, "response_shape"),
            (ErrorKind::WalkAborted, "walk_aborted"),
            (ErrorKind::Config, "configuration"),
            (
                ErrorKind::AuthoritativeEnginePersistence,
                "authoritative_engine_persistence",
            ),
            (ErrorKind::RandomSource, "random_source"),
            (ErrorKind::InvalidMessage, "invalid_message"),
            (ErrorKind::InvalidOid, "invalid_oid"),
        ];

        for (kind, expected) in cases {
            assert_eq!(kind.as_str(), expected);
            assert_eq!(kind.to_string(), expected);
        }
    }

    #[test]
    fn error_kind_names_are_const() {
        const NAME: &str = ErrorKind::ConstructionTimeout.as_str();
        assert_eq!(NAME, "construction_timeout");
    }

    #[test]
    fn walk_abort_reason_is_error() {
        let reason = WalkAbortReason::NonIncreasing;
        let err: &dyn std::error::Error = &reason;
        assert_eq!(err.to_string(), "non-increasing OID");
    }

    #[test]
    fn error_status_conversion_is_const_and_preserves_unknown_values() {
        const KNOWN: ErrorStatus = ErrorStatus::from_i32(2);
        const FUTURE: ErrorStatus = ErrorStatus::from_i32(99);
        const NEGATIVE: ErrorStatus = ErrorStatus::from_i32(-1);

        assert_eq!(KNOWN, ErrorStatus::NoSuchName);
        assert_eq!(FUTURE, ErrorStatus::Unknown(99));
        assert_eq!(NEGATIVE, ErrorStatus::Unknown(-1));
    }

    #[test]
    fn error_status_to_v1_mapping() {
        // RFC 2576 Section 4.3 mappings
        // V1 statuses (0-5) pass through unchanged
        assert_eq!(ErrorStatus::NoError.to_v1(), ErrorStatus::NoError);
        assert_eq!(ErrorStatus::TooBig.to_v1(), ErrorStatus::TooBig);
        assert_eq!(ErrorStatus::NoSuchName.to_v1(), ErrorStatus::NoSuchName);
        assert_eq!(ErrorStatus::BadValue.to_v1(), ErrorStatus::BadValue);
        assert_eq!(ErrorStatus::ReadOnly.to_v1(), ErrorStatus::ReadOnly);
        assert_eq!(ErrorStatus::GenErr.to_v1(), ErrorStatus::GenErr);

        // WrongValue/WrongType/WrongLength/WrongEncoding/InconsistentValue -> BadValue
        assert_eq!(ErrorStatus::WrongValue.to_v1(), ErrorStatus::BadValue);
        assert_eq!(ErrorStatus::WrongType.to_v1(), ErrorStatus::BadValue);
        assert_eq!(ErrorStatus::WrongLength.to_v1(), ErrorStatus::BadValue);
        assert_eq!(ErrorStatus::WrongEncoding.to_v1(), ErrorStatus::BadValue);
        assert_eq!(
            ErrorStatus::InconsistentValue.to_v1(),
            ErrorStatus::BadValue
        );

        // NoAccess/NotWritable/NoCreation/InconsistentName/AuthorizationError -> NoSuchName
        assert_eq!(ErrorStatus::NoAccess.to_v1(), ErrorStatus::NoSuchName);
        assert_eq!(ErrorStatus::NotWritable.to_v1(), ErrorStatus::NoSuchName);
        assert_eq!(ErrorStatus::NoCreation.to_v1(), ErrorStatus::NoSuchName);
        assert_eq!(
            ErrorStatus::InconsistentName.to_v1(),
            ErrorStatus::NoSuchName
        );
        assert_eq!(
            ErrorStatus::AuthorizationError.to_v1(),
            ErrorStatus::NoSuchName
        );

        // ResourceUnavailable/CommitFailed/UndoFailed -> GenErr
        assert_eq!(
            ErrorStatus::ResourceUnavailable.to_v1(),
            ErrorStatus::GenErr
        );
        assert_eq!(ErrorStatus::CommitFailed.to_v1(), ErrorStatus::GenErr);
        assert_eq!(ErrorStatus::UndoFailed.to_v1(), ErrorStatus::GenErr);
    }

    #[test]
    fn error_size_budget() {
        // Error size should stay bounded to avoid bloating Result types.
        assert!(
            std::mem::size_of::<Error>() <= 128,
            "Error size {} exceeds 128-byte budget",
            std::mem::size_of::<Error>()
        );

        // Result<(), Box<Error>> should be pointer-sized (8 bytes on 64-bit).
        assert_eq!(
            std::mem::size_of::<Result<()>>(),
            std::mem::size_of::<*const ()>(),
            "Result<()> should be pointer-sized"
        );
    }
}
