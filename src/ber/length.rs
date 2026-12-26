//! BER length encoding and decoding.
//!
//! Length encoding follows X.690 Section 8.1.3:
//! - Short form: Single byte, bit 8=0, value 0-127
//! - Long form: Initial byte (bit 8=1, bits 7-1=count), followed by length bytes
//! - Indefinite form (0x80) and reserved lead octet (0xff): Rejected

use std::net::SocketAddr;

use crate::error::internal::{DecodeErrorKind, DecodeErrorOrigin};
use crate::error::{DecodeError, Error, Result};

/// Returns the number of bytes needed to encode a length value in BER.
///
/// Uses short form (1 byte) for lengths <= 127, long form otherwise.
#[inline]
pub(crate) const fn length_encoded_len(len: usize) -> usize {
    if len <= 127 {
        1
    } else if len <= 0xFF {
        2
    } else if len <= 0xFFFF {
        3
    } else if len <= 0xFF_FFFF {
        4
    } else {
        5
    }
}

/// Encoded size of a single-octet-tag value with the given content length.
pub(crate) const fn tlv_encoded_len(content_len: usize) -> usize {
    1 + length_encoded_len(content_len) + content_len
}

/// Returns the number of bytes needed for base-128 variable-length encoding.
///
/// Used for OID subidentifier encoding (X.690 Section 8.19.2).
#[inline]
pub(crate) const fn base128_len(value: u32) -> usize {
    if value == 0 {
        return 1;
    }
    // Count 7-bit groups needed: ceil(log2(value+1) / 7)
    // For u32, this is at most 5 bytes
    if value < 0x80 {
        1
    } else if value < 0x4000 {
        2
    } else if value < 0x20_0000 {
        3
    } else if value < 0x1000_0000 {
        4
    } else {
        5
    }
}

/// Returns the number of content bytes needed to encode a signed i32 in BER.
#[inline]
pub(crate) fn integer_content_len(value: i32) -> usize {
    super::encode::encode_integer_stack(value).1
}

/// Returns the number of content bytes needed to encode an unsigned u32 in BER.
#[inline]
pub(crate) const fn unsigned32_content_len(value: u32) -> usize {
    if value == 0 {
        return 1;
    }

    let bytes = value.to_be_bytes();

    // Skip leading zeros, but add a 0x00 prefix if MSB is set
    if bytes[0] != 0 {
        if bytes[0] & 0x80 != 0 { 5 } else { 4 }
    } else if bytes[1] != 0 {
        if bytes[1] & 0x80 != 0 { 4 } else { 3 }
    } else if bytes[2] != 0 {
        if bytes[2] & 0x80 != 0 { 3 } else { 2 }
    } else if bytes[3] & 0x80 != 0 {
        2
    } else {
        1
    }
}

/// Returns the number of content bytes needed to encode an unsigned u64 in BER.
#[inline]
pub(crate) const fn unsigned64_content_len(value: u64) -> usize {
    if value == 0 {
        return 1;
    }

    let bytes = value.to_be_bytes();

    // Find first non-zero byte and check if padding needed
    if bytes[0] != 0 {
        if bytes[0] & 0x80 != 0 { 9 } else { 8 }
    } else if bytes[1] != 0 {
        if bytes[1] & 0x80 != 0 { 8 } else { 7 }
    } else if bytes[2] != 0 {
        if bytes[2] & 0x80 != 0 { 7 } else { 6 }
    } else if bytes[3] != 0 {
        if bytes[3] & 0x80 != 0 { 6 } else { 5 }
    } else if bytes[4] != 0 {
        if bytes[4] & 0x80 != 0 { 5 } else { 4 }
    } else if bytes[5] != 0 {
        if bytes[5] & 0x80 != 0 { 4 } else { 3 }
    } else if bytes[6] != 0 {
        if bytes[6] & 0x80 != 0 { 3 } else { 2 }
    } else if bytes[7] & 0x80 != 0 {
        2
    } else {
        1
    }
}

/// Encode a length value into the buffer (returns bytes in reverse order for prepending).
///
/// Uses short form for lengths <= 127, long form otherwise. SNMP's supported
/// BER length domain is capped at `u32::MAX`; larger host `usize` values are
/// rejected rather than truncated into the four-octet long form.
pub fn encode_length(len: usize) -> Result<([u8; 5], usize)> {
    if len > u32::MAX as usize {
        return Err(Error::InvalidMessage("BER length exceeds u32::MAX".into()).boxed());
    }

    let mut buf = [0u8; 5];

    if len <= 127 {
        // Short form
        buf[0] = len as u8;
        Ok((buf, 1))
    } else if len <= 0xFF {
        // Long form, 1 byte
        buf[0] = len as u8;
        buf[1] = 0x81;
        Ok((buf, 2))
    } else if len <= 0xFFFF {
        // Long form, 2 bytes
        buf[0] = len as u8;
        buf[1] = (len >> 8) as u8;
        buf[2] = 0x82;
        Ok((buf, 3))
    } else if len <= 0xFF_FFFF {
        // Long form, 3 bytes
        buf[0] = len as u8;
        buf[1] = (len >> 8) as u8;
        buf[2] = (len >> 16) as u8;
        buf[3] = 0x83;
        Ok((buf, 4))
    } else {
        // Long form, 4 bytes
        buf[0] = len as u8;
        buf[1] = (len >> 8) as u8;
        buf[2] = (len >> 16) as u8;
        buf[3] = (len >> 24) as u8;
        buf[4] = 0x84;
        Ok((buf, 5))
    }
}

/// Largest number of subsequent octets in a definite-long BER length.
pub(crate) const MAX_BER_LENGTH_OCTETS: usize = 126;

/// Return the number of length octets following the lead octet.
#[cfg_attr(all(test, async_snmp_no_panic), inline(always))]
pub(crate) fn length_octet_count(first: u8) -> std::result::Result<usize, DecodeErrorKind> {
    match first {
        0x00..=0x7f => Ok(0),
        0x80 => Err(DecodeErrorKind::IndefiniteLength),
        0xff => Err(DecodeErrorKind::InvalidLength),
        _ => Ok(usize::from(first & 0x7f)),
    }
}

/// Decode the length field alone. Errors carry an offset into the field.
#[cfg_attr(all(test, async_snmp_no_panic), inline(always))]
fn decode_length_field(
    data: &[u8],
) -> std::result::Result<(usize, usize), (usize, DecodeErrorKind)> {
    let (&first, remaining) = data
        .split_first()
        .ok_or((0, DecodeErrorKind::TruncatedData))?;
    let octets = length_octet_count(first).map_err(|kind| (0, kind))?;
    if octets == 0 {
        return Ok((usize::from(first), 1));
    }

    let consumed = 1 + octets;
    let (length, _) = remaining.split_at_checked(octets).ok_or((
        0,
        DecodeErrorKind::InsufficientData {
            needed: consumed,
            available: data.len(),
        },
    ))?;
    let mut len: usize = 0;
    for (index, &octet) in length.iter().enumerate() {
        len = len
            .checked_mul(256)
            .and_then(|value| value.checked_add(usize::from(octet)))
            .ok_or((index + 1, DecodeErrorKind::IntegerOverflow))?;
    }

    Ok((len, consumed))
}

/// Parse a BER length from a complete enclosing input.
///
/// Returns `Some((length, bytes_consumed))` if both the length field and its
/// declared content fit the enclosing bytes.
#[cfg_attr(all(test, async_snmp_no_panic), inline(always))]
pub(crate) fn parse_ber_length(data: &[u8]) -> Option<(usize, usize)> {
    let (len, consumed) = decode_length_field(data).ok()?;
    (len <= data.get(consumed..)?.len()).then_some((len, consumed))
}

/// Decode a length from bytes, returning (length, `bytes_consumed`)
///
/// The `base_offset` parameter is used to report error offsets correctly
/// when this is called from within a decoder. The `target` parameter provides
/// the target address for error context.
pub fn decode_length(
    data: &[u8],
    base_offset: usize,
    target: Option<SocketAddr>,
) -> Result<(usize, usize)> {
    decode_length_with_origin(data, base_offset, DecodeErrorOrigin::Packet, target)
}

pub(crate) fn decode_length_with_origin(
    data: &[u8],
    base_offset: usize,
    origin: DecodeErrorOrigin,
    target: Option<SocketAddr>,
) -> Result<(usize, usize)> {
    decode_length_field(data).map_err(|(relative_offset, kind)| {
        let offset = base_offset.saturating_add(relative_offset);
        tracing::trace!(target: "async_snmp::ber", { snmp.offset = %offset, %kind }, "invalid BER length");
        let mut error = DecodeError::with_origin(origin, offset, kind);
        error.peer = target;
        Error::Decode(error).boxed()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn test_short_form() {
        assert_eq!(decode_length(&[0], 0, None).unwrap(), (0, 1));
        assert_eq!(decode_length(&[127], 0, None).unwrap(), (127, 1));
        assert_eq!(decode_length(&[1], 0, None).unwrap(), (1, 1));
    }

    #[test]
    fn test_long_form_1_byte() {
        assert_eq!(decode_length(&[0x81, 128], 0, None).unwrap(), (128, 2));
        assert_eq!(decode_length(&[0x81, 255], 0, None).unwrap(), (255, 2));
    }

    #[test]
    fn test_long_form_2_bytes() {
        assert_eq!(
            decode_length(&[0x82, 0x01, 0x00], 0, None).unwrap(),
            (256, 3)
        );
        assert_eq!(
            decode_length(&[0x82, 0xFF, 0xFF], 0, None).unwrap(),
            (65535, 3)
        );
    }

    #[test]
    fn test_indefinite_rejected() {
        assert!(decode_length(&[0x80], 0, None).is_err());
    }

    #[test]
    fn test_encode_short() {
        let (buf, len) = encode_length(0).unwrap();
        assert_eq!(&buf[..len], &[0]);

        let (buf, len) = encode_length(127).unwrap();
        assert_eq!(&buf[..len], &[127]);
    }

    #[test]
    fn test_encode_long() {
        let (buf, len) = encode_length(128).unwrap();
        assert_eq!(&buf[..len], &[128, 0x81]);

        let (buf, len) = encode_length(256).unwrap();
        assert_eq!(&buf[..len], &[0, 1, 0x82]);
    }

    #[test]
    fn test_accept_oversized_length_encoding() {
        // Non-minimal length encodings are valid per X.690 Section 8.1.3.5 Note 2
        // 0x82 0x00 0x05 = length 5 using 2 bytes (minimal would be 0x05)
        let result = decode_length(&[0x82, 0x00, 0x05], 0, None);
        assert_eq!(result.unwrap(), (5, 3));

        // 0x81 0x01 = length 1 using long form (non-minimal, minimal would be 0x01)
        let result = decode_length(&[0x81, 0x01], 0, None);
        assert_eq!(result.unwrap(), (1, 2));

        // 0x82 0x00 0x7F = length 127 using 2 bytes (non-minimal, minimal would be 0x7F)
        let result = decode_length(&[0x82, 0x00, 0x7F], 0, None);
        assert_eq!(result.unwrap(), (127, 3));

        // 0x83 0x00 0x00 0x80 = length 128 using 3 bytes (non-minimal, minimal would be 0x81 0x80)
        let result = decode_length(&[0x83, 0x00, 0x00, 0x80], 0, None);
        assert_eq!(result.unwrap(), (128, 4));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn encode_rejects_unrepresentable_length_without_truncation() {
        let (buf, len) = encode_length(u32::MAX as usize).unwrap();
        assert_eq!(&buf[..len], &[0xff, 0xff, 0xff, 0xff, 0x84]);

        let error = encode_length(u32::MAX as usize + 1).unwrap_err();
        assert_matches!(*error, Error::InvalidMessage(message) if message.contains("u32::MAX"));
    }

    #[test]
    fn test_length_encoded_len() {
        assert_eq!(length_encoded_len(0), 1);
        assert_eq!(length_encoded_len(127), 1);
        assert_eq!(length_encoded_len(128), 2);
        assert_eq!(length_encoded_len(255), 2);
        assert_eq!(length_encoded_len(256), 3);
        assert_eq!(length_encoded_len(65535), 3);
        assert_eq!(length_encoded_len(65536), 4);
    }

    #[test]
    fn test_base128_len() {
        assert_eq!(base128_len(0), 1);
        assert_eq!(base128_len(127), 1);
        assert_eq!(base128_len(128), 2);
        assert_eq!(base128_len(16_383), 2);
        assert_eq!(base128_len(16_384), 3);
        assert_eq!(base128_len(2_097_151), 3);
        assert_eq!(base128_len(2_097_152), 4);
        assert_eq!(base128_len(268_435_455), 4);
        assert_eq!(base128_len(268_435_456), 5);
        assert_eq!(base128_len(u32::MAX), 5);
    }

    #[test]
    fn test_integer_content_len() {
        // Zero
        assert_eq!(integer_content_len(0), 1);
        // Small positive
        assert_eq!(integer_content_len(1), 1);
        assert_eq!(integer_content_len(127), 1);
        // Needs padding byte
        assert_eq!(integer_content_len(128), 2);
        assert_eq!(integer_content_len(255), 2);
        // Larger values
        assert_eq!(integer_content_len(256), 2);
        assert_eq!(integer_content_len(32767), 2);
        assert_eq!(integer_content_len(32768), 3);
        // Negative
        assert_eq!(integer_content_len(-1), 1);
        assert_eq!(integer_content_len(-128), 1);
        assert_eq!(integer_content_len(-129), 2);
        // Extremes
        assert_eq!(integer_content_len(i32::MAX), 4);
        assert_eq!(integer_content_len(i32::MIN), 4);
    }

    #[test]
    fn test_unsigned32_content_len() {
        assert_eq!(unsigned32_content_len(0), 1);
        assert_eq!(unsigned32_content_len(127), 1);
        assert_eq!(unsigned32_content_len(128), 2); // needs padding
        assert_eq!(unsigned32_content_len(255), 2); // needs padding
        assert_eq!(unsigned32_content_len(256), 2);
        assert_eq!(unsigned32_content_len(u32::MAX), 5); // needs padding
    }

    #[test]
    fn test_unsigned64_content_len() {
        assert_eq!(unsigned64_content_len(0), 1);
        assert_eq!(unsigned64_content_len(127), 1);
        assert_eq!(unsigned64_content_len(128), 2); // needs padding
        assert_eq!(unsigned64_content_len(u64::MAX), 9); // needs padding
    }

    #[test]
    fn decode_length_accepts_zero_padded_long_forms_through_126_octets() {
        for octets in [5, 8, 9, MAX_BER_LENGTH_OCTETS] {
            let mut field = vec![0; octets + 1];
            field[0] = 0x80 | octets as u8;
            field[octets] = 1;
            assert_eq!(decode_length(&field, 0, None).unwrap(), (1, octets + 1));
            assert_eq!(parse_ber_length(&field), None);
            field.push(0x42);
            assert_eq!(parse_ber_length(&field), Some((1, octets + 1)));

            let mut value = vec![crate::ber::tag::universal::OCTET_STRING];
            value.extend_from_slice(&field);
            let mut decoder = crate::ber::Decoder::from_slice(&value)
                .with_decode_config(crate::DecodeConfig::STRICT);
            assert_eq!(decoder.read_octet_string().unwrap().as_ref(), &[0x42]);
            assert!(decoder.is_empty());
        }
    }

    #[test]
    fn length_errors_preserve_bounds_and_offsets() {
        let mut overflowing = vec![0; MAX_BER_LENGTH_OCTETS + 1];
        overflowing[0] = 0xfe;
        let significant_octets = size_of::<usize>() + 1;
        overflowing[MAX_BER_LENGTH_OCTETS + 1 - significant_octets] = 1;
        let peer = "127.0.0.1:161".parse().unwrap();
        for (field, expected_offset, expected_kind) in [
            (&[0x80][..], 11, DecodeErrorKind::IndefiniteLength),
            (&[0xff][..], 11, DecodeErrorKind::InvalidLength),
            (
                &[0xfe, 0][..],
                11,
                DecodeErrorKind::InsufficientData {
                    needed: 127,
                    available: 2,
                },
            ),
            (
                &overflowing,
                11 + MAX_BER_LENGTH_OCTETS,
                DecodeErrorKind::IntegerOverflow,
            ),
        ] {
            assert_eq!(parse_ber_length(field), None);
            let error = decode_length(field, 11, Some(peer)).unwrap_err();
            assert_matches!(
                *error,
                Error::Decode(error)
                    if error.offset == expected_offset
                        && error.kind == expected_kind
                        && error.peer == Some(peer),
                "expected {expected_kind} at offset {expected_offset} from {peer}"
            );
        }
    }

    #[test]
    fn test_parse_ber_length_rejects_oversized() {
        // Long-form length of usize::MAX (0x88 + eight 0xFF octets) must be
        // rejected rather than returned, which would overflow `pos + len`
        // arithmetic in callers.
        let huge = [0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(parse_ber_length(&huge), None);

        // Declared lengths exceeding the remaining buffer are rejected in
        // both forms.
        assert_eq!(parse_ber_length(&[0x05, 0x00, 0x00]), None);
        assert_eq!(parse_ber_length(&[0x81, 0x05, 0x00, 0x00]), None);
        assert_eq!(parse_ber_length(&[0x02, 0x00, 0x00]), Some((2, 1)));

        // Long-form length that exactly matches the remaining buffer is
        // accepted. 0x81 0x80 = 128 content bytes.
        let mut ok = vec![0x81, 0x80];
        ok.extend(std::iter::repeat_n(0u8, 128));
        assert_eq!(parse_ber_length(&ok), Some((128, 2)));
    }

    #[test]
    fn lengths_above_previous_two_mib_policy_are_structurally_accepted() {
        let length = 3 * 1024 * 1024;
        let encoded = [
            0x84,
            ((length >> 24) & 0xff) as u8,
            ((length >> 16) & 0xff) as u8,
            ((length >> 8) & 0xff) as u8,
            (length & 0xff) as u8,
        ];
        assert_eq!(decode_length(&encoded, 0, None).unwrap(), (length, 5));
    }

    mod proptests {
        use super::*;
        use crate::ber::EncodeBuf;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn integer_content_len_matches_encoder(value: i32) {
                // Encode the integer: tag (1 byte) + length (1 byte for i32) + content
                let mut buf = EncodeBuf::new();
                buf.push_integer(value);
                let encoded_len = buf.len();
                // For i32, content is at most 4 bytes, so length encoding is always 1 byte
                // Total = 1 (tag) + 1 (length) + content_len
                let actual_content_len = encoded_len - 2;
                prop_assert_eq!(
                    integer_content_len(value),
                    actual_content_len,
                    "Mismatch for value {}: computed={}, actual={}",
                    value,
                    integer_content_len(value),
                    actual_content_len
                );
            }

            #[test]
            fn unsigned32_content_len_matches_encoder(value: u32) {
                let mut buf = EncodeBuf::new();
                buf.push_unsigned32(crate::ber::tag::application::COUNTER32, value);
                let encoded_len = buf.len();
                // For u32, content is at most 5 bytes, so length encoding is always 1 byte
                let actual_content_len = encoded_len - 2;
                prop_assert_eq!(
                    unsigned32_content_len(value),
                    actual_content_len,
                    "Mismatch for value {}", value
                );
            }

            #[test]
            fn unsigned64_content_len_matches_encoder(value: u64) {
                let mut buf = EncodeBuf::new();
                buf.push_integer64(value);
                let encoded_len = buf.len();
                // For u64, content is at most 9 bytes, so length encoding is always 1 byte
                let actual_content_len = encoded_len - 2;
                prop_assert_eq!(
                    unsigned64_content_len(value),
                    actual_content_len,
                    "Mismatch for value {}", value
                );
            }
        }
    }
}
