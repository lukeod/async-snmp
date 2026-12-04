//! BER (Basic Encoding Rules) codec for SNMP.
//!
//! Encodes and decodes the Basic Encoding Rules (BER) used by SNMP.
//! The implementation follows X.690 with permissive parsing aligned with net-snmp behavior.

mod decode;
mod encode;
pub(crate) mod length;
pub mod tag;

pub use decode::*;
pub use encode::*;
pub use length::*;
pub use tag::*;

/// Remove only sign-extension octets that preserve the signed integer value.
#[cfg_attr(all(test, async_snmp_no_panic), inline(always))]
pub(crate) fn trim_integer_sign_octets(mut bytes: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = bytes {
        let Some(second) = rest.first() else {
            break;
        };
        if !matches!((*first, *second & 0x80), (0x00, 0x00) | (0xff, 0x80)) {
            break;
        }
        bytes = rest;
    }
    bytes
}
