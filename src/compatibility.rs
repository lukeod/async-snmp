//! Explicit controls for accepting known malformed SNMP encodings.
//!
//! These controls are carried by each decoder invocation. They do not modify
//! process-global state, and each interoperability deviation can be enabled
//! independently. Structured outbound encoders always require canonical data.

/// An SNMP exception syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExceptionKind {
    /// `noSuchObject`.
    NoSuchObject,
    /// `noSuchInstance`.
    NoSuchInstance,
    /// `endOfMibView`.
    EndOfMibView,
}

/// An OCTET STRING-like syntax whose declared length was clamped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BoundedStringKind {
    /// Universal OCTET STRING.
    OctetString,
    /// SNMP application Opaque.
    Opaque,
}

/// A GETBULK field normalized from a negative wire value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GetBulkField {
    /// The non-repeaters field.
    NonRepeaters,
    /// The max-repetitions field.
    MaxRepetitions,
}

/// Observable non-canonical input accepted by compatibility decoding.
///
/// Collections preserve deterministic decode-observation order. Variants contain the original and
/// canonical lengths or values needed to describe the normalization.
/// They deliberately do not contain offsets: packet-relative positions cannot
/// describe anomalies found in decrypted scoped-PDU plaintext without a second
/// coordinate system.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodeAnomaly {
    /// Redundant sign-extension octets were removed from a BER INTEGER.
    RedundantIntegerSignOctets {
        /// Wire content length.
        original_length: usize,
        /// Content length after removing redundant sign octets.
        canonical_length: usize,
    },
    /// An unsigned syntax omitted the zero octet that preserves its positive sign.
    MissingUnsignedSignOctet {
        /// Wire content length.
        encoded_length: usize,
        /// Full unsigned magnitude of the content.
        value: u64,
    },
    /// Leading zero base-128 groups were removed from OID subidentifiers.
    LeadingZeroOidGroups {
        /// Wire content length.
        original_length: usize,
        /// Canonical content length.
        canonical_length: usize,
    },
    /// A zero-length Counter64 was normalized to zero.
    EmptyCounter64 {
        /// Wire content length.
        original_length: usize,
        /// Canonical numeric value.
        canonical: u64,
    },
    /// A zero-length OBJECT IDENTIFIER was normalized to an empty OID.
    EmptyObjectIdentifier {
        /// Wire content length.
        original_length: usize,
        /// Number of arcs in the normalized OID.
        canonical_arc_count: usize,
    },
    /// An over-declared bounded string was clamped to its enclosing varbind.
    BoundedStringClamp {
        /// String syntax.
        kind: BoundedStringKind,
        /// Declared wire length.
        declared_length: usize,
        /// Retained content length.
        canonical_length: usize,
    },
    /// A v2c/v3 command carried a negative, ignored error-index.
    NegativeCommandErrorIndex {
        /// Signed wire value retained in the decoded PDU.
        original: i32,
    },
    /// A v2c/v3 Trap or Inform carried a negative, ignored error-index.
    NegativeNotificationErrorIndex {
        /// Signed wire value retained in the decoded PDU.
        original: i32,
    },
    /// A negative GETBULK field was normalized to zero.
    NegativeGetBulkField {
        /// Affected field.
        field: GetBulkField,
        /// Signed wire value.
        original: i32,
        /// Canonical field value.
        canonical: u32,
    },
    /// A non-empty exception payload was discarded.
    MalformedExceptionPayload {
        /// Exception syntax.
        kind: ExceptionKind,
        /// Wire payload length.
        original_length: usize,
        /// Canonical payload length.
        canonical_length: usize,
    },
    /// Bytes after the declared top-level message were discarded.
    TrailingBytes {
        /// Packet suffix length.
        original_length: usize,
        /// Canonical suffix length.
        canonical_length: usize,
    },
    /// Nonstandard padding after a decrypted scoped PDU was discarded.
    ScopedPduNonstandardPadding {
        /// Privacy protocol used to decrypt the scoped PDU.
        protocol: crate::v3::PrivProtocol,
        /// Length of the discarded padding in octets.
        padding_length: usize,
    },
}

/// Shared dispatch retains header anomalies until the receiving role selects its policy.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderWarnings {
    Emit,
    Defer,
}

impl DecodeAnomaly {
    /// The outer SNMPv3 envelope and USM fields can encounter these two deviations.
    pub(crate) fn warn_header(&self, peer: Option<std::net::SocketAddr>) {
        match self {
            Self::RedundantIntegerSignOctets {
                original_length,
                canonical_length,
            } => {
                tracing::warn!(target: "async_snmp::ber", anomaly = "redundant_integer_sign_octets", original_length, canonical_length, "accepted redundant integer sign octets");
            }
            Self::TrailingBytes {
                original_length, ..
            } => {
                tracing::warn!(target: "async_snmp::message", anomaly = "trailing_bytes", trailing_bytes = original_length, ?peer, "accepted trailing bytes after SNMP message");
            }
            _ => {}
        }
    }
}

/// Configuration for bounded, unambiguous receive compatibility.
///
/// [`Default`] accepts value-preserving numeric BER deviations. Numeric
/// overflow is always rejected. Exception values with non-empty payloads are
/// rejected by default.
/// Accepted deviations emit a tracing event with a stable `anomaly` field.
/// Nonstandard scoped-PDU padding is logged at DEBUG, other deviations at WARN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DecodeConfig {
    /// Accept bytes after one fully consumed top-level SNMP message TLV.
    /// Default: enabled.
    pub trailing_bytes: bool,
    /// After a fully consumed AES-CFB scoped PDU, accept 1–7 padding octets
    /// to reach the next 8-octet boundary or 1–15 to reach the next 16-octet boundary.
    /// For DES and 3DES, accept eight padding octets after an 8-octet-aligned scoped PDU.
    /// Padding octets may have any value.
    /// Ordinary DES and 3DES alignment padding is accepted in both profiles.
    /// Default: enabled.
    pub scoped_pdu_nonstandard_padding: bool,
    /// Accept redundant BER INTEGER sign-extension octets. Default: enabled.
    pub redundant_integer_sign_octets: bool,
    /// Read unsigned syntax with an omitted sign octet as an unsigned
    /// magnitude. Range checks still apply. Default: enabled.
    pub missing_unsigned_sign_octet: bool,
    /// Accept leading zero base-128 groups in OID subidentifiers. Default: enabled.
    pub leading_zero_oid_groups: bool,
    /// Interpret a zero-length Counter64 as zero. SET requests always reject
    /// zero-length Counter64 values. Default: enabled.
    pub empty_counter64_as_zero: bool,
    /// Accept a zero-length OBJECT IDENTIFIER as [`crate::Oid::empty`].
    /// Default: enabled for receive compatibility.
    pub empty_object_identifier: bool,
    /// Clamp an over-declared OCTET STRING or Opaque length to the enclosing
    /// varbind boundary. SET requests always reject over-declared lengths.
    /// SNMPv2c and SNMPv3 reject OCTET STRING varbinds with a declared length
    /// above 65,535 octets before clamping. Default: enabled.
    pub clamp_bounded_strings: bool,
    /// Accept a negative error-index on v2c/v3 GET, GETNEXT and SET commands.
    /// Response indexes are preserved independently. Default: enabled.
    pub negative_command_error_index: bool,
    /// Accept a negative error-index on v2c/v3 Traps and Informs.
    /// Inform response sizing uses the received index. Default: enabled.
    pub negative_notification_error_index: bool,
    /// Normalize negative GETBULK non-repeaters/max-repetitions fields to zero
    /// while decoding. Default: enabled.
    pub normalize_negative_get_bulk_fields: bool,
    /// Accept and discard non-empty payloads on SNMP exception values.
    /// Default: disabled; canonical exception values have zero-length content.
    pub malformed_exception_payloads: bool,
}

impl DecodeConfig {
    /// Disable every receive compatibility behavior.
    pub const STRICT: Self = Self {
        trailing_bytes: false,
        scoped_pdu_nonstandard_padding: false,
        redundant_integer_sign_octets: false,
        missing_unsigned_sign_octet: false,
        leading_zero_oid_groups: false,
        empty_counter64_as_zero: false,
        empty_object_identifier: false,
        clamp_bounded_strings: false,
        negative_command_error_index: false,
        negative_notification_error_index: false,
        normalize_negative_get_bulk_fields: false,
        malformed_exception_payloads: false,
    };

    /// Compatible receive defaults with numeric overflow and malformed
    /// exception payloads rejected.
    pub const DEFAULT: Self = Self {
        trailing_bytes: true,
        scoped_pdu_nonstandard_padding: true,
        redundant_integer_sign_octets: true,
        missing_unsigned_sign_octet: true,
        leading_zero_oid_groups: true,
        empty_counter64_as_zero: true,
        empty_object_identifier: true,
        clamp_bounded_strings: true,
        negative_command_error_index: true,
        negative_notification_error_index: true,
        normalize_negative_get_bulk_fields: true,
        malformed_exception_payloads: false,
    };
}

impl Default for DecodeConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_config_defaults_are_explicit() {
        let config = DecodeConfig::default();
        assert!(config.trailing_bytes);
        assert!(config.scoped_pdu_nonstandard_padding);
        assert!(config.redundant_integer_sign_octets);
        assert!(config.missing_unsigned_sign_octet);
        assert!(config.leading_zero_oid_groups);
        assert!(config.empty_counter64_as_zero);
        assert!(config.empty_object_identifier);
        assert!(config.clamp_bounded_strings);
        assert!(config.negative_command_error_index);
        assert!(config.negative_notification_error_index);
        assert!(config.normalize_negative_get_bulk_fields);
        assert!(!config.malformed_exception_payloads);
    }
}
