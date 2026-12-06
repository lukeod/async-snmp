//! BER decoding.
//!
//! Zero-copy decoding using `Bytes` to avoid allocations.

use std::cell::RefCell;
use std::net::SocketAddr;

use super::length::decode_length_with_origin;
use super::tag;
use crate::compatibility::{DecodeAnomaly, DecodeConfig, HeaderWarnings};
use crate::error::internal::{DecodeErrorKind, DecodeErrorOrigin};
use crate::error::{DecodeError, Error, Result};
use crate::oid::Oid;
use bytes::Bytes;

/// BER decoder that reads from a byte buffer.
pub struct Decoder<'a> {
    data: Bytes,
    offset: usize,
    base_offset: usize,
    origin: DecodeErrorOrigin,
    peer: Option<SocketAddr>,
    config: DecodeConfig,
    header_warnings: HeaderWarnings,
    anomalies: Option<&'a RefCell<Vec<DecodeAnomaly>>>,
}

impl Decoder<'static> {
    /// Create a decoder from bytes.
    pub fn new(data: Bytes) -> Self {
        Self {
            data,
            offset: 0,
            base_offset: 0,
            origin: DecodeErrorOrigin::Packet,
            peer: None,
            config: DecodeConfig::default(),
            header_warnings: HeaderWarnings::Emit,
            anomalies: None,
        }
    }

    /// Create a decoder from bytes with a target address for error context.
    pub fn with_target(data: Bytes, target: SocketAddr) -> Self {
        Self::with_optional_peer(data, Some(target))
    }

    pub(crate) fn with_optional_peer(data: Bytes, peer: Option<SocketAddr>) -> Self {
        Self::with_context(data, 0, peer)
    }

    pub(crate) fn with_context(data: Bytes, base_offset: usize, peer: Option<SocketAddr>) -> Self {
        Self::with_origin_context(data, base_offset, DecodeErrorOrigin::Packet, peer)
    }

    pub(crate) fn with_origin_context(
        data: Bytes,
        base_offset: usize,
        origin: DecodeErrorOrigin,
        peer: Option<SocketAddr>,
    ) -> Self {
        Self {
            data,
            offset: 0,
            base_offset,
            origin,
            peer,
            config: DecodeConfig::default(),
            header_warnings: HeaderWarnings::Emit,
            anomalies: None,
        }
    }

    /// Create a decoder from a byte slice (copies the data).
    #[must_use]
    pub fn from_slice(data: &[u8]) -> Self {
        Self::new(Bytes::copy_from_slice(data))
    }
}

impl<'a> Decoder<'a> {
    pub(crate) fn with_anomaly_sink<'b>(
        self,
        anomalies: &'b RefCell<Vec<DecodeAnomaly>>,
    ) -> Decoder<'b> {
        Decoder {
            data: self.data,
            offset: self.offset,
            base_offset: self.base_offset,
            origin: self.origin,
            peer: self.peer,
            config: self.config,
            header_warnings: self.header_warnings,
            anomalies: Some(anomalies),
        }
    }

    pub(crate) fn with_header_warnings(mut self, warnings: HeaderWarnings) -> Self {
        self.header_warnings = warnings;
        self
    }

    pub(crate) fn record_header_anomaly(&self, anomaly: DecodeAnomaly) {
        if self.header_warnings == HeaderWarnings::Emit {
            anomaly.warn_header(self.peer);
        }
        self.record_anomaly(anomaly);
    }

    pub(crate) fn record_anomaly(&self, anomaly: DecodeAnomaly) {
        if let Some(anomalies) = self.anomalies {
            anomalies.borrow_mut().push(anomaly);
        }
    }

    pub(crate) fn decoder_for(
        &self,
        data: Bytes,
        base_offset: usize,
        origin: DecodeErrorOrigin,
    ) -> Decoder<'a> {
        Decoder {
            data,
            offset: 0,
            base_offset,
            origin,
            peer: self.peer,
            config: self.config,
            header_warnings: self.header_warnings,
            anomalies: self.anomalies,
        }
    }

    pub(crate) fn decoder_for_same_origin(&self, data: Bytes, base_offset: usize) -> Decoder<'a> {
        self.decoder_for(data, base_offset, self.origin)
    }

    /// Apply an explicit decode configuration.
    #[must_use]
    pub fn with_decode_config(mut self, config: DecodeConfig) -> Self {
        self.config = config;
        self
    }

    /// Return the decode configuration for this decoder.
    #[must_use]
    pub fn decode_config(&self) -> DecodeConfig {
        self.config
    }

    /// Returns the peer address when decoding at a network boundary.
    #[must_use]
    pub fn peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// Construct a decode error at the current packet-relative offset.
    pub(crate) fn malformed(&self, kind: DecodeErrorKind) -> Box<Error> {
        self.malformed_at(self.offset, kind)
    }

    pub(crate) fn malformed_at(&self, offset: usize, kind: DecodeErrorKind) -> Box<Error> {
        let mut error =
            DecodeError::with_origin(self.origin, self.base_offset.saturating_add(offset), kind);
        error.peer = self.peer;
        Error::Decode(error).boxed()
    }

    /// Returns the current packet-relative offset.
    pub fn offset(&self) -> usize {
        self.base_offset.saturating_add(self.offset)
    }

    pub(crate) fn local_offset(&self) -> usize {
        self.offset
    }

    /// Returns the number of remaining bytes.
    pub fn remaining(&self) -> usize {
        self.data.len() - self.offset
    }

    /// Check if we've reached the end.
    pub fn is_empty(&self) -> bool {
        self.offset >= self.data.len()
    }

    /// Peek at the next byte without consuming it.
    pub fn peek_byte(&self) -> Option<u8> {
        if self.offset < self.data.len() {
            Some(self.data[self.offset])
        } else {
            None
        }
    }

    /// Peek at the next tag without consuming it.
    ///
    /// Returns `None` if the buffer is empty or if the next byte signals a
    /// multi-byte tag (low five bits all set, i.e. `byte & 0x1F == 0x1F`).
    /// Valid SNMP uses only single-byte tags (all defined tags are below 31).
    pub fn peek_tag(&self) -> Option<u8> {
        let byte = self.peek_byte()?;
        if byte & 0x1F == 0x1F {
            return None;
        }
        Some(byte)
    }

    /// Read a single byte.
    pub fn read_byte(&mut self) -> Result<u8> {
        if self.offset >= self.data.len() {
            tracing::trace!(target: "async_snmp::ber", { snmp.offset = %self.offset, kind = %DecodeErrorKind::TruncatedData }, "truncated data: unexpected end of input");
            return Err(self.malformed(DecodeErrorKind::TruncatedData));
        }
        let byte = self.data[self.offset];
        self.offset += 1;
        Ok(byte)
    }

    /// Read a tag byte.
    ///
    /// Returns an error if the tag byte signals a multi-byte tag
    /// (low five bits all set, i.e. `byte & 0x1F == 0x1F`).
    /// Valid SNMP uses only single-byte tags (all defined tags are below 31).
    pub fn read_tag(&mut self) -> Result<u8> {
        let tag = self.read_byte()?;
        if tag & 0x1F == 0x1F {
            tracing::trace!(target: "async_snmp::ber", { snmp.offset = %self.offset - 1, kind = %DecodeErrorKind::UnsupportedMultiOctetTag { first_octet: tag } }, "multi-byte tag not supported");
            return Err(self.malformed_at(
                self.offset - 1,
                DecodeErrorKind::UnsupportedMultiOctetTag { first_octet: tag },
            ));
        }
        Ok(tag)
    }

    /// Read a length and return (length, bytes consumed).
    pub fn read_length(&mut self) -> Result<usize> {
        let (len, consumed) = decode_length_with_origin(
            &self.data[self.offset..],
            self.base_offset.saturating_add(self.offset),
            self.origin,
            self.peer,
        )?;
        self.offset += consumed;
        Ok(len)
    }

    /// Read raw bytes without copying.
    pub fn read_bytes(&mut self, len: usize) -> Result<Bytes> {
        // Use saturating_add to prevent overflow from bypassing bounds check
        if self.offset.saturating_add(len) > self.data.len() {
            tracing::trace!(target: "async_snmp::ber", { snmp.offset = %self.offset, kind = %DecodeErrorKind::InsufficientData { needed: len, available: self.remaining() } }, "insufficient data");
            return Err(self.malformed(DecodeErrorKind::InsufficientData {
                needed: len,
                available: self.remaining(),
            }));
        }
        let bytes = self.data.slice(self.offset..self.offset + len);
        self.offset += len;
        Ok(bytes)
    }

    fn read_slice(&mut self, len: usize) -> Result<&[u8]> {
        if self.offset.saturating_add(len) > self.data.len() {
            tracing::trace!(target: "async_snmp::ber", { snmp.offset = %self.offset, kind = %DecodeErrorKind::InsufficientData { needed: len, available: self.remaining() } }, "insufficient data");
            return Err(self.malformed(DecodeErrorKind::InsufficientData {
                needed: len,
                available: self.remaining(),
            }));
        }
        let start = self.offset;
        self.offset += len;
        Ok(&self.data[start..self.offset])
    }

    /// Read and expect a specific tag, returning the content length.
    pub fn expect_tag(&mut self, expected: u8) -> Result<usize> {
        let tag = self.read_tag()?;
        if tag != expected {
            tracing::trace!(target: "async_snmp::ber", { snmp.offset = %self.offset - 1, kind = %DecodeErrorKind::UnexpectedTag { expected, actual: tag } }, "unexpected tag");
            return Err(self.malformed_at(
                self.offset - 1,
                DecodeErrorKind::UnexpectedTag {
                    expected,
                    actual: tag,
                },
            ));
        }
        self.read_length()
    }

    /// Read a BER integer (signed).
    pub fn read_integer(&mut self) -> Result<i32> {
        let len = self.expect_tag(tag::universal::INTEGER)?;
        self.read_integer_value(len)
    }

    /// Read a BER integer whose ASN.1 type constrains it to an `i32` range.
    pub(crate) fn read_bounded_integer(&mut self, minimum: i32, maximum: i32) -> Result<i32> {
        let len = self.expect_tag(tag::universal::INTEGER)?;
        self.read_integer_in_range(len, minimum, maximum, true)
    }

    /// Inspect a bounded INTEGER without publishing provisional diagnostics.
    pub(crate) fn inspect_bounded_integer(&mut self, minimum: i32, maximum: i32) -> Result<i32> {
        let len = self.expect_tag(tag::universal::INTEGER)?;
        self.read_integer_in_range(len, minimum, maximum, false)
    }

    /// Read integer value given the length.
    pub fn read_integer_value(&mut self, len: usize) -> Result<i32> {
        self.read_integer_in_range(len, i32::MIN, i32::MAX, true)
    }

    fn read_integer_in_range(
        &mut self,
        len: usize,
        minimum: i32,
        maximum: i32,
        observe: bool,
    ) -> Result<i32> {
        debug_assert!(minimum <= maximum);
        if len == 0 {
            return Err(self.malformed(DecodeErrorKind::ZeroLengthInteger));
        }
        let bytes = self.read_slice(len)?;
        let bytes = super::trim_integer_sign_octets(bytes);
        let width = bytes.len();
        if width > 8 {
            return Err(self.malformed_at(
                self.offset - len,
                DecodeErrorKind::IntegerTooLong { length: len },
            ));
        }
        let initial = if bytes[0] & 0x80 == 0 { 0 } else { -1 };
        let value = bytes
            .iter()
            .fold(initial, |value, &byte| (value << 8) | i64::from(byte));
        self.check_integer_padding(len, width, observe)?;
        if value < i64::from(minimum) || value > i64::from(maximum) {
            tracing::trace!(target: "async_snmp::ber", { snmp.offset = %self.offset, minimum, maximum }, "integer outside constrained range");
            return Err(self.malformed(DecodeErrorKind::IntegerOutOfRange {
                value,
                minimum,
                maximum,
            }));
        }
        Ok(value as i32)
    }

    fn check_integer_padding(
        &self,
        len: usize,
        canonical_length: usize,
        observe: bool,
    ) -> Result<()> {
        if len == canonical_length {
            return Ok(());
        }
        if !self.config.redundant_integer_sign_octets {
            return Err(self.malformed_at(
                self.offset - len,
                DecodeErrorKind::RedundantIntegerSignOctets,
            ));
        }
        if observe {
            self.record_header_anomaly(DecodeAnomaly::RedundantIntegerSignOctets {
                original_length: len,
                canonical_length,
            });
        }
        Ok(())
    }

    /// Read a 64-bit unsigned integer (Counter64).
    pub fn read_integer64(&mut self, expected_tag: u8) -> Result<u64> {
        let len = self.expect_tag(expected_tag)?;
        self.read_integer64_value(len)
    }

    /// Read 64-bit unsigned integer value given the length.
    pub fn read_integer64_value(&mut self, len: usize) -> Result<u64> {
        if len == 0 {
            if !self.config.empty_counter64_as_zero {
                return Err(self.malformed(DecodeErrorKind::ZeroLengthInteger));
            }
            tracing::warn!(target: "async_snmp::ber", anomaly = "empty_counter64", snmp.offset = self.offset, normalized = 0_u64, "accepted zero-length Counter64");
            self.record_anomaly(DecodeAnomaly::EmptyCounter64 {
                original_length: 0,
                canonical: 0,
            });
            return Ok(0);
        }
        self.read_unsigned_integer_value(len, true)
    }

    /// Read an unsigned 32-bit integer with specific tag.
    pub fn read_unsigned32(&mut self, expected_tag: u8) -> Result<u32> {
        let len = self.expect_tag(expected_tag)?;
        self.read_unsigned32_value(len)
    }

    /// Read unsigned 32-bit integer value given length.
    pub fn read_unsigned32_value(&mut self, len: usize) -> Result<u32> {
        let value = self.read_unsigned_integer_value(len, false)?;
        if value > u64::from(u32::MAX) {
            return Err(self.malformed(DecodeErrorKind::UnsignedIntegerOutOfRange {
                value,
                minimum: 0,
                maximum: u32::MAX,
            }));
        }
        Ok(value as u32)
    }

    fn read_unsigned_integer_value(&mut self, len: usize, counter64: bool) -> Result<u64> {
        if len == 0 {
            return Err(self.malformed(DecodeErrorKind::ZeroLengthInteger));
        }
        let bytes = self.read_slice(len)?;
        let missing_sign = bytes[0] & 0x80 != 0;
        // A noncanonical unsigned magnitude may start with multiple 0xff
        // octets. They are value bits, never redundant negative sign octets.
        let bytes = if missing_sign {
            bytes
        } else {
            super::trim_integer_sign_octets(bytes)
        };
        let width = bytes.len();
        let magnitude = bytes.strip_prefix(&[0]).unwrap_or(bytes);
        if magnitude.len() > 8 {
            let kind = match (counter64, len) {
                (true, 9) => DecodeErrorKind::Integer64MissingLeadingZero,
                (false, 9) => DecodeErrorKind::Unsigned32MissingLeadingZero,
                (true, _) => DecodeErrorKind::Integer64TooLong { length: len },
                (false, _) => DecodeErrorKind::Unsigned32TooLong { length: len },
            };
            return Err(self.malformed_at(self.offset - len, kind));
        }
        let value = magnitude
            .iter()
            .fold(0, |value, &byte| (value << 8) | u64::from(byte));
        self.check_integer_padding(len, width, true)?;
        if missing_sign {
            if !self.config.missing_unsigned_sign_octet {
                return Err(
                    self.malformed_at(self.offset - len, DecodeErrorKind::MissingUnsignedSignOctet)
                );
            }
            tracing::warn!(target: "async_snmp::ber", anomaly = "missing_unsigned_sign_octet", encoded_length = len, "unsigned magnitude omits its zero sign octet");
            self.record_anomaly(DecodeAnomaly::MissingUnsignedSignOctet {
                encoded_length: len,
                value,
            });
        }
        Ok(value)
    }

    /// Read an OCTET STRING.
    pub fn read_octet_string(&mut self) -> Result<Bytes> {
        let len = self.expect_tag(tag::universal::OCTET_STRING)?;
        self.read_bytes(len)
    }

    /// Read a NULL.
    pub fn read_null(&mut self) -> Result<()> {
        let len = self.expect_tag(tag::universal::NULL)?;
        if len != 0 {
            tracing::trace!(target: "async_snmp::ber", { snmp.offset = %self.offset, kind = %DecodeErrorKind::InvalidNull }, "NULL with non-zero length");
            return Err(self.malformed(DecodeErrorKind::InvalidNull));
        }
        Ok(())
    }

    /// Read an OBJECT IDENTIFIER.
    pub fn read_oid(&mut self) -> Result<Oid> {
        let len = self.expect_tag(tag::universal::OBJECT_IDENTIFIER)?;
        self.read_oid_value(len)
    }

    /// Read an OID given a pre-read length.
    pub fn read_oid_value(&mut self, len: usize) -> Result<Oid> {
        if len == 0 {
            if !self.config.empty_object_identifier {
                return Err(self.malformed(DecodeErrorKind::InvalidOid));
            }
            tracing::warn!(target: "async_snmp::ber", anomaly = "empty_object_identifier", snmp.offset = self.offset, encoded_length = 0, "accepted zero-length OBJECT IDENTIFIER");
            self.record_anomaly(DecodeAnomaly::EmptyObjectIdentifier {
                original_length: 0,
                canonical_arc_count: 0,
            });
        }
        let bytes = self.read_bytes(len)?;
        let (oid, padding) =
            Oid::decode_ber(&bytes, self.config.leading_zero_oid_groups).map_err(|error| {
                match *error {
                    Error::Decode(mut error) => {
                        error.offset = self
                            .base_offset
                            .saturating_add(self.offset.saturating_sub(len))
                            .saturating_add(error.offset);
                        error.origin = self.origin;
                        error.peer = self.peer;
                        Error::Decode(error).boxed()
                    }
                    other => Box::new(other),
                }
            })?;
        if padding != 0 {
            let canonical_length = len - padding;
            tracing::warn!(target: "async_snmp::ber", anomaly = "leading_zero_oid_groups", original_length = len, canonical_length, "accepted redundant OID subidentifier groups");
            self.record_anomaly(DecodeAnomaly::LeadingZeroOidGroups {
                original_length: len,
                canonical_length,
            });
        }
        Ok(oid)
    }

    /// Read a SEQUENCE, returning a decoder for its contents.
    pub fn read_sequence(&mut self) -> Result<Decoder<'a>> {
        self.read_constructed(tag::universal::SEQUENCE)
    }

    /// Read a constructed type with a specific tag, returning a decoder for its contents.
    pub fn read_constructed(&mut self, expected_tag: u8) -> Result<Decoder<'a>> {
        let len = self.expect_tag(expected_tag)?;
        let content_offset = self.base_offset.saturating_add(self.offset);
        let content = self.read_bytes(len)?;
        Ok(self.decoder_for_same_origin(content, content_offset))
    }

    /// Read an IP address.
    pub fn read_ip_address(&mut self) -> Result<[u8; 4]> {
        let len = self.expect_tag(tag::application::IP_ADDRESS)?;
        if len != 4 {
            tracing::trace!(target: "async_snmp::ber", { snmp.offset = %self.offset, kind = %DecodeErrorKind::InvalidIpAddressLength { length: len } }, "IP address must be 4 bytes");
            return Err(self.malformed(DecodeErrorKind::InvalidIpAddressLength { length: len }));
        }
        let bytes = self.read_bytes(4)?;
        Ok([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    /// Skip a TLV (tag-length-value) without parsing.
    pub fn skip_tlv(&mut self) -> Result<()> {
        let _tag = self.read_tag()?;
        let len = self.read_length()?;
        // Use saturating_add and check BEFORE modifying offset to prevent overflow
        let new_offset = self.offset.saturating_add(len);
        if new_offset > self.data.len() {
            tracing::trace!(target: "async_snmp::ber", { snmp.offset = %self.offset, kind = %DecodeErrorKind::TlvOverflow }, "TLV extends past end of data");
            return Err(self.malformed(DecodeErrorKind::TlvOverflow));
        }
        self.offset = new_offset;
        Ok(())
    }

    /// Create a sub-decoder for a portion of the remaining data.
    pub fn sub_decoder(&mut self, len: usize) -> Result<Decoder<'a>> {
        let content_offset = self.base_offset.saturating_add(self.offset);
        let content = self.read_bytes(len)?;
        Ok(self.decoder_for_same_origin(content, content_offset))
    }

    /// Returns the underlying bytes for the entire buffer.
    pub fn as_bytes(&self) -> &Bytes {
        &self.data
    }

    /// Returns the remaining data as a slice.
    pub fn remaining_slice(&self) -> &[u8] {
        &self.data[self.offset..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_integer() {
        let mut dec = Decoder::from_slice(&[0x02, 0x01, 0x00]);
        assert_eq!(dec.read_integer().unwrap(), 0);

        let mut dec = Decoder::from_slice(&[0x02, 0x01, 0x7F]);
        assert_eq!(dec.read_integer().unwrap(), 127);

        let mut dec = Decoder::from_slice(&[0x02, 0x02, 0x00, 0x80]);
        assert_eq!(dec.read_integer().unwrap(), 128);

        let mut dec = Decoder::from_slice(&[0x02, 0x01, 0xFF]);
        assert_eq!(dec.read_integer().unwrap(), -1);

        let mut dec = Decoder::from_slice(&[0x02, 0x01, 0x80]);
        assert_eq!(dec.read_integer().unwrap(), -128);
    }

    #[test]
    fn test_decode_null() {
        let mut dec = Decoder::from_slice(&[0x05, 0x00]);
        dec.read_null().unwrap();
    }

    #[test]
    fn test_decode_octet_string() {
        let mut dec = Decoder::from_slice(&[0x04, 0x05, b'h', b'e', b'l', b'l', b'o']);
        let s = dec.read_octet_string().unwrap();
        assert_eq!(&s[..], b"hello");
    }

    #[test]
    fn test_decode_oid() {
        // 1.3.6.1 = [0x2B, 0x06, 0x01]
        let mut dec = Decoder::from_slice(&[0x06, 0x03, 0x2B, 0x06, 0x01]);
        let oid = dec.read_oid().unwrap();
        assert_eq!(oid.arcs(), &[1, 3, 6, 1]);
    }

    #[test]
    fn malformed_oid_errors_retain_decoder_target() {
        let peer = "192.0.2.44:161".parse().unwrap();

        let mut tagged = Decoder::with_target(Bytes::from_static(&[0x06, 0x01, 0x80]), peer);
        let error = tagged.read_oid().unwrap_err();
        assert!(matches!(&*error, Error::Decode(error) if error.peer == Some(peer)));

        let mut value = Decoder::with_target(Bytes::from_static(&[0x80]), peer);
        let error = value.read_oid_value(1).unwrap_err();
        assert!(matches!(&*error, Error::Decode(error) if error.peer == Some(peer)));
    }

    #[test]
    fn test_decode_sequence() {
        // SEQUENCE { INTEGER 1, INTEGER 2 }
        let mut dec = Decoder::from_slice(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
        let mut seq = dec.read_sequence().unwrap();
        assert_eq!(seq.read_integer().unwrap(), 1);
        assert_eq!(seq.read_integer().unwrap(), 2);
    }

    #[test]
    fn test_accept_non_minimal_integer() {
        // Compatibility mode accepts value-preserving sign extension.
        let mut dec = Decoder::from_slice(&[0x02, 0x02, 0x00, 0x01]);
        assert_eq!(dec.read_integer().unwrap(), 1);

        // 02 02 00 7F should decode as 127 (non-minimal: could be 02 01 7F)
        let mut dec = Decoder::from_slice(&[0x02, 0x02, 0x00, 0x7F]);
        assert_eq!(dec.read_integer().unwrap(), 127);

        // 02 03 00 00 80 should decode as 128 (non-minimal: could be 02 02 00 80)
        let mut dec = Decoder::from_slice(&[0x02, 0x03, 0x00, 0x00, 0x80]);
        assert_eq!(dec.read_integer().unwrap(), 128);

        // 02 02 FF FF should decode as -1 (non-minimal: could be 02 01 FF)
        let mut dec = Decoder::from_slice(&[0x02, 0x02, 0xFF, 0xFF]);
        assert_eq!(dec.read_integer().unwrap(), -1);
    }

    #[test]
    fn oversized_integer_errors_point_to_the_first_content_octet() {
        for (tag, kind) in [
            (
                tag::universal::INTEGER,
                DecodeErrorKind::IntegerTooLong { length: 10 },
            ),
            (
                tag::application::COUNTER32,
                DecodeErrorKind::Unsigned32TooLong { length: 10 },
            ),
            (
                tag::application::COUNTER64,
                DecodeErrorKind::Integer64TooLong { length: 10 },
            ),
        ] {
            let encoded = [0x30, 12, tag, 10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let mut sequence = Decoder::from_slice(&encoded).read_sequence().unwrap();
            let error = crate::Value::decode(&mut sequence).unwrap_err();
            let Error::Decode(error) = *error else {
                panic!("expected a BER decode error");
            };
            assert_eq!(error.kind, kind);
            assert_eq!(error.offset, 4);
        }
    }

    #[test]
    fn signed_padding_preserves_boundaries_before_the_width_check() {
        let anomalies = RefCell::new(Vec::new());
        let upper = [0, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff];
        let lower = [0xff, 0xff, 0xff, 0xff, 0xff, 0x80, 0, 0, 0];
        for (contents, expected) in [(upper, i32::MAX), (lower, i32::MIN)] {
            let mut decoder = Decoder::from_slice(&contents).with_anomaly_sink(&anomalies);
            assert_eq!(
                decoder.read_integer_value(contents.len()).unwrap(),
                expected
            );
            let mut strict =
                Decoder::from_slice(&contents).with_decode_config(DecodeConfig::STRICT);
            let error = strict.read_integer_value(contents.len()).unwrap_err();
            assert!(matches!(
                *error,
                Error::Decode(DecodeError {
                    kind: DecodeErrorKind::RedundantIntegerSignOctets,
                    ..
                })
            ));
        }
        assert_eq!(
            anomalies.into_inner(),
            vec![
                DecodeAnomaly::RedundantIntegerSignOctets {
                    original_length: 9,
                    canonical_length: 4,
                };
                2
            ]
        );
    }

    #[test]
    fn unsigned_magnitude_keeps_every_value_bit_and_canonical_boundaries() {
        let anomalies = RefCell::new(Vec::new());
        for tag in [0x41, 0x42, 0x43] {
            let encoded = [tag, 2, 0xff, 0xff];
            let mut compatible = Decoder::from_slice(&encoded).with_anomaly_sink(&anomalies);
            assert_eq!(compatible.read_unsigned32(tag).unwrap(), 65_535);
            let mut strict = Decoder::from_slice(&encoded).with_decode_config(DecodeConfig::STRICT);
            assert!(matches!(
                *strict.read_unsigned32(tag).unwrap_err(),
                Error::Decode(DecodeError {
                    kind: DecodeErrorKind::MissingUnsignedSignOctet,
                    ..
                })
            ));
            let mut maximum = Decoder::from_slice(&[tag, 5, 0, 0xff, 0xff, 0xff, 0xff])
                .with_decode_config(DecodeConfig::STRICT);
            assert_eq!(maximum.read_unsigned32(tag).unwrap(), u32::MAX);
        }
        assert_eq!(
            anomalies.into_inner(),
            vec![
                DecodeAnomaly::MissingUnsignedSignOctet {
                    encoded_length: 2,
                    value: 65_535,
                };
                3
            ]
        );

        let encoded = [0x46, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let anomalies = RefCell::new(Vec::new());
        let mut compatible = Decoder::from_slice(&encoded).with_anomaly_sink(&anomalies);
        assert_eq!(compatible.read_integer64(0x46).unwrap(), u64::MAX);
        assert_eq!(
            anomalies.into_inner(),
            vec![DecodeAnomaly::MissingUnsignedSignOctet {
                encoded_length: 8,
                value: u64::MAX,
            }]
        );
        let mut strict = Decoder::from_slice(&encoded).with_decode_config(DecodeConfig::STRICT);
        assert!(strict.read_integer64(0x46).is_err());
        let mut maximum =
            Decoder::from_slice(&[0x46, 9, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
                .with_decode_config(DecodeConfig::STRICT);
        assert_eq!(maximum.read_integer64(0x46).unwrap(), u64::MAX);
    }

    #[test]
    fn signed_integer_overflow_preserves_value_and_bounds_under_both_profiles() {
        let (log, _guard) = crate::util::capture_traces();
        let values: &[(&[u8], i64)] = &[
            (&[0x02, 5, 0, 0x80, 0, 0, 0], i64::from(i32::MAX) + 1),
            (
                &[0x02, 5, 0xff, 0x7f, 0xff, 0xff, 0xff],
                i64::from(i32::MIN) - 1,
            ),
            (&[0x02, 5, 1, 0, 0, 0, 0], 4_294_967_296),
            (&[0x02, 5, 0xff, 0, 0, 0, 0], -4_294_967_296),
            (&[0x02, 8, 1, 2, 3, 4, 5, 6, 7, 8], 0x0102_0304_0506_0708),
        ];
        for config in [DecodeConfig::DEFAULT, DecodeConfig::STRICT] {
            for &(encoded, value) in values {
                let mut generic = Decoder::from_slice(encoded).with_decode_config(config);
                let mut bounded = Decoder::from_slice(encoded).with_decode_config(config);
                for (error, minimum) in [
                    (generic.read_integer().unwrap_err(), i32::MIN),
                    (bounded.read_bounded_integer(0, i32::MAX).unwrap_err(), 0),
                ] {
                    let Error::Decode(decode) = error.as_ref() else {
                        panic!("expected decode error, got {error}");
                    };
                    assert_eq!(
                        decode.kind,
                        DecodeErrorKind::IntegerOutOfRange {
                            value,
                            minimum,
                            maximum: i32::MAX
                        }
                    );
                    assert!(!error.to_string().contains("4294967296"));
                    assert!(!format!("{error:?}").contains("4294967296"));
                    assert!(!decode.to_string().contains("4294967296"));
                }
            }

            let encoded = [0x02, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9];
            let mut too_wide = Decoder::from_slice(&encoded).with_decode_config(config);
            assert!(matches!(
                *too_wide.read_integer().unwrap_err(),
                Error::Decode(DecodeError {
                    kind: DecodeErrorKind::IntegerTooLong { length: 9 },
                    ..
                })
            ));

            let mut lower_bound = Decoder::from_slice(&[0x02, 1, 0]).with_decode_config(config);
            let mut upper_bound =
                Decoder::from_slice(&[0x02, 4, 0x7f, 0xff, 0xff, 0xff]).with_decode_config(config);
            assert_eq!(lower_bound.read_bounded_integer(0, i32::MAX).unwrap(), 0);
            assert_eq!(
                upper_bound.read_bounded_integer(0, i32::MAX).unwrap(),
                i32::MAX
            );
        }
        let output = std::fs::read_to_string(log.path()).unwrap();
        assert!(output.lines().any(
            |line| line.contains("TRACE") && line.contains("integer outside constrained range")
        ));
        assert!(!output.contains("4294967296"));
    }

    #[test]
    fn unsigned32_overflow_preserves_magnitude_and_bounds_under_both_profiles() {
        let (log, _guard) = crate::util::capture_traces();
        let values: &[(&[u8], u64)] = &[
            (&[1, 0, 0, 0, 0], 4_294_967_296),
            (&[1, 2, 3, 4, 5, 6], 0x0102_0304_0506),
            (
                &[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                u64::MAX,
            ),
        ];
        for config in [DecodeConfig::DEFAULT, DecodeConfig::STRICT] {
            for &(content, value) in values {
                for tag in [
                    tag::application::COUNTER32,
                    tag::application::GAUGE32,
                    tag::application::TIMETICKS,
                    tag::application::UINTEGER32,
                ] {
                    let mut encoded = vec![tag, u8::try_from(content.len()).unwrap()];
                    encoded.extend_from_slice(content);
                    let mut decoder = Decoder::from_slice(&encoded).with_decode_config(config);
                    let error = crate::Value::decode(&mut decoder).unwrap_err();
                    let Error::Decode(decode) = error.as_ref() else {
                        panic!("expected decode error, got {error}");
                    };
                    assert_eq!(
                        decode.kind,
                        DecodeErrorKind::UnsignedIntegerOutOfRange {
                            value,
                            minimum: 0,
                            maximum: u32::MAX
                        }
                    );
                    let magnitude = value.to_string();
                    assert!(!error.to_string().contains(&magnitude));
                    assert!(!format!("{error:?}").contains(&magnitude));
                }
            }
        }

        let mut compatible = Decoder::from_slice(&[0xff; 8]);
        assert!(matches!(
            *compatible.read_unsigned32_value(8).unwrap_err(),
            Error::Decode(DecodeError {
                kind: DecodeErrorKind::UnsignedIntegerOutOfRange {
                    value: u64::MAX,
                    ..
                },
                ..
            })
        ));
        let output = std::fs::read_to_string(log.path()).unwrap();
        assert!(output.contains("missing_unsigned_sign_octet"));
        for &(_, value) in values {
            assert!(!output.contains(&value.to_string()));
        }
    }

    #[test]
    fn compatibility_policy_controls_zero_length_counter64() {
        let targeted = DecodeConfig {
            empty_counter64_as_zero: true,
            ..DecodeConfig::STRICT
        };
        for config in [DecodeConfig::DEFAULT, targeted] {
            let anomalies = RefCell::new(Vec::new());
            let mut compatible = Decoder::from_slice(&[0x46, 0x00])
                .with_decode_config(config)
                .with_anomaly_sink(&anomalies);
            assert_eq!(compatible.read_integer64(0x46).unwrap(), 0);
            assert_eq!(
                anomalies.into_inner(),
                vec![DecodeAnomaly::EmptyCounter64 {
                    original_length: 0,
                    canonical: 0
                }]
            );
        }

        let mut strict =
            Decoder::from_slice(&[0x46, 0x00]).with_decode_config(DecodeConfig::STRICT);
        assert!(matches!(
            *strict.read_integer64(0x46).unwrap_err(),
            Error::Decode(DecodeError {
                kind: DecodeErrorKind::ZeroLengthInteger,
                ..
            })
        ));
    }

    #[test]
    fn test_counter64_nine_bytes_requires_leading_zero() {
        // 9-byte Counter64 with a non-zero first byte must be rejected (BER requires 0x00)
        // Tag 0x46 = Counter64
        let mut dec = Decoder::from_slice(&[
            0x46, 0x09, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
        ]);
        let result = dec.read_integer64(0x46);
        assert!(
            result.is_err(),
            "expected error for 9-byte Counter64 without leading zero"
        );

        // 9-byte Counter64 with 0x00 first byte must be accepted
        let mut dec = Decoder::from_slice(&[
            0x46, 0x09, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ]);
        let result = dec.read_integer64(0x46);
        assert!(
            result.is_ok(),
            "expected success for 9-byte Counter64 with leading zero"
        );
        assert_eq!(result.unwrap(), u64::MAX);
    }

    #[test]
    fn test_unsigned32_nine_bytes_requires_leading_zero() {
        // 9-byte unsigned32 without a leading zero is rejected (matches net-snmp).
        let mut dec = Decoder::from_slice(&[
            0x42, 0x09, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
        ]);
        assert!(
            dec.read_unsigned32(0x42).is_err(),
            "9-byte unsigned32 without leading zero must be rejected"
        );

        // Redundant zero sign octets are accepted when the magnitude fits u32.
        let mut dec = Decoder::from_slice(&[
            0x42, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
        ]);
        assert_eq!(dec.read_unsigned32(0x42).unwrap(), u32::MAX);

        // A canonical positive 2^32 is out of range for Unsigned32.
        let mut dec = Decoder::from_slice(&[0x42, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]);
        assert!(dec.read_unsigned32(0x42).is_err());
    }

    #[test]
    fn test_read_bytes_rejects_oversized_length() {
        // When length exceeds remaining data, return a structured decode error.
        let mut dec = Decoder::from_slice(&[0x01, 0x02, 0x03]);
        // Try to read more bytes than available
        let result = dec.read_bytes(100);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(*err, crate::error::Error::Decode(_)),
            "expected Decode error, got {err:?}"
        );
    }

    #[test]
    fn test_skip_tlv_rejects_oversized_length() {
        // TLV with length claiming more bytes than available
        // Tag 0x04 (OCTET STRING), Length 0x82 0x01 0x00 (256 bytes), but only 3 content bytes
        let mut dec = Decoder::from_slice(&[0x04, 0x82, 0x01, 0x00, 0xAA, 0xBB, 0xCC]);
        let result = dec.skip_tlv();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(*err, crate::error::Error::Decode(_)),
            "expected Decode error, got {err:?}"
        );
    }

    #[test]
    fn test_read_tag_rejects_multi_byte_tag() {
        // A tag byte with all 5 lower bits set (0x1F) signals a multi-byte tag in BER.
        // Valid SNMP uses single-byte tags only, so this must be rejected.
        let mut dec = Decoder::from_slice(&[0x1F, 0x02, 0x00]);
        let result = dec.read_tag();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(
            err.as_ref(),
            Error::Decode(DecodeError {
                offset: 0,
                kind: DecodeErrorKind::UnsupportedMultiOctetTag { first_octet: 0x1f },
                ..
            })
        ));

        // 0x3F: constructed form with tag bits all set - also multi-byte
        let mut dec = Decoder::from_slice(&[0x3F, 0x02, 0x00]);
        let result = dec.read_tag();
        assert!(result.is_err());

        // 0x9F: context-specific, primitive, multi-byte
        let mut dec = Decoder::from_slice(&[0x9F, 0x02, 0x00]);
        let result = dec.read_tag();
        assert!(result.is_err());

        // Normal single-byte tags must still be accepted
        let mut dec = Decoder::from_slice(&[0x02, 0x01, 0x00]);
        let result = dec.read_tag();
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 0x02);
    }

    #[test]
    fn test_peek_tag_rejects_multi_byte_tag() {
        // peek_tag must also reject multi-byte tags
        let dec = Decoder::from_slice(&[0x1F, 0x02, 0x00]);
        let result = dec.peek_tag();
        assert!(
            result.is_none(),
            "peek_tag should return None for multi-byte tag"
        );

        // Normal tag should peek as Some
        let dec = Decoder::from_slice(&[0x30, 0x00]);
        let result = dec.peek_tag();
        assert_eq!(result, Some(0x30));
    }
}
