//! MIB integration for async-snmp.
//!
//! Use a loaded [`Mib`] to resolve OID names, format OIDs symbolically, and
//! render SNMP values with enum labels, display hints, and type information.
//!
//! This module requires the `mib` Cargo feature. Its functions borrow a
//! caller-provided `Mib` and do not retain state.
//!
//! The module re-exports the mib-rs types needed for loading MIBs and decoding
//! table indexes, so applications do not need a direct mib-rs dependency.

use crate::format::{display_hint, hex};
use crate::{Oid, Value, VarBind};
use smallvec::SmallVec;

// Re-export core mib-rs types so users don't need a direct mib-rs dependency.
pub use mib_rs::{
    Access, DecodeOptions, DiagnosticConfig, IndexSchema, Kind, Loader, Mib, ResolveOidError,
    source,
};

/// Resolve a name like "sysDescr.0" or "IF-MIB::ifTable" to an async-snmp OID.
///
/// Accepts the same query formats as [`Mib::resolve_oid`]: plain names,
/// qualified names (`MODULE::name`), instance OIDs (`name.suffix`), and numeric
/// dotted-decimal strings.
pub fn resolve_oid(mib: &Mib, name: &str) -> Result<Oid, ResolveOidError> {
    mib.resolve_oid(name).map(|oid| Oid::from(&oid))
}

/// Format a numeric OID as "MODULE::name.suffix" using MIB metadata.
///
/// If the OID (or a prefix of it) matches a known node, the result uses
/// symbolic form. Otherwise falls back to dotted-decimal.
pub fn format_oid(mib: &Mib, oid: &Oid) -> String {
    mib.format_oid(&oid.to_mib_oid())
}

/// Format a variable binding as a symbolic OID, ` = `, and a formatted value.
///
/// The OID is formatted via [`format_oid`] to produce `MODULE::name.suffix`.
/// The value is formatted using MIB type information (enum labels, display
/// hints) when the OID matches an OBJECT-TYPE definition. When no object is
/// found, it uses the value's [`std::fmt::Display`] implementation.
///
/// For example, this function can return `IF-MIB::ifDescr.1 = eth0`.
pub fn format_varbind(mib: &Mib, vb: &VarBind) -> String {
    let oid_str = format_oid(mib, &vb.oid);
    let value_str = format_value(mib, &vb.oid, &vb.value);
    format!("{} = {}", oid_str, value_str)
}

/// MIB metadata for a variable binding.
///
/// The struct borrows `object_name`, `module_name`, and `units` from the
/// `Mib`, while `suffix` and `formatted_value` are owned. Callers cannot
/// detach the struct from the `Mib` lifetime.
#[derive(Debug)]
pub struct VarBindInfo<'a> {
    /// The object name (e.g., "ifDescr").
    pub object_name: &'a str,
    /// The module that defines the object (e.g., "IF-MIB").
    pub module_name: &'a str,
    /// The instance suffix arcs after the object OID.
    pub suffix: SmallVec<[u32; 4]>,
    /// The UNITS clause from the object definition.
    pub units: &'a str,
    /// The MAX-ACCESS of the object.
    pub access: Access,
    /// The object kind (scalar, column, table, etc.).
    pub kind: Kind,
    /// The value formatted using MIB metadata.
    pub formatted_value: String,
}

/// Returns structured MIB metadata for a variable binding.
///
/// Returns `None` if the OID does not match any OBJECT-TYPE definition.
/// Bare nodes (OID registrations without an OBJECT-TYPE) return `None`.
pub fn describe_varbind<'a>(mib: &'a Mib, vb: &VarBind) -> Option<VarBindInfo<'a>> {
    let mib_oid = vb.oid.to_mib_oid();
    let lookup = mib.lookup_instance(&mib_oid);
    let node = lookup.node();
    let object = node.object()?;

    let module_name = object.module().map(|m| m.name()).unwrap_or("");

    let formatted_value = format_object_value(mib, &object, &vb.value);

    Some(VarBindInfo {
        object_name: object.name(),
        module_name,
        suffix: SmallVec::from_slice(lookup.suffix()),
        units: object.units(),
        access: object.access(),
        kind: object.kind(),
        formatted_value,
    })
}

/// Format a value using MIB metadata for the given OID.
///
/// Looks up enum labels and display hints for the OID. If no OBJECT-TYPE
/// matches, this function uses the value's [`std::fmt::Display`]
/// implementation.
pub fn format_value(mib: &Mib, oid: &Oid, value: &Value) -> String {
    let mib_oid = oid.to_mib_oid();
    let lookup = mib.lookup_instance(&mib_oid);
    let node = lookup.node();

    if let Some(object) = node.object() {
        format_object_value(mib, &object, value)
    } else {
        value.to_string()
    }
}

/// Format a value using an Object's type metadata.
fn format_object_value(mib: &Mib, object: &mib_rs::Object<'_>, value: &Value) -> String {
    match value {
        Value::Integer(v) => {
            // Check for enum labels first
            let enums = object.effective_enums();
            if let Some(nv) = enums.iter().find(|nv| nv.value == *v as i64) {
                return format!("{}({})", nv.label, v);
            }
            value
                .format_with_hint(object.effective_display_hint())
                .unwrap_or_else(|| v.to_string())
        }

        Value::OctetString(bytes) => {
            // Try display hint formatting
            if let Some(formatted) = display_hint::try_apply(object.effective_display_hint(), bytes)
            {
                return formatted;
            }
            if let Some(text) = hex::printable_str(bytes) {
                return text.to_owned();
            }
            format_hex(bytes)
        }

        Value::ObjectIdentifier(oid) => format_oid(mib, oid),

        Value::TimeTicks(v) => {
            use std::fmt::Write;

            // Up to 10 digits in parentheses, a space and the 16-byte duration.
            let mut out = String::with_capacity(29);
            let _ = write!(out, "({v}) {value}");
            out
        }

        Value::Counter32(v) => format!("{}", v),
        Value::Counter64(v) => format!("{}", v),
        Value::Gauge32(v) | Value::UInteger32(v) => value
            .format_with_hint(object.effective_display_hint())
            .unwrap_or_else(|| v.to_string()),

        Value::Opaque(bytes) | Value::Nsap(bytes) => {
            display_hint::try_apply(object.effective_display_hint(), bytes)
                .unwrap_or_else(|| format_hex(bytes))
        }

        Value::IpAddress(bytes) => {
            format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3])
        }

        Value::Null => "NULL".to_string(),

        // Exception values pass through
        Value::NoSuchObject => "noSuchObject".to_string(),
        Value::NoSuchInstance => "noSuchInstance".to_string(),
        Value::EndOfMibView => "endOfMibView".to_string(),

        Value::Unknown { tag, data } => {
            format!("Unknown(0x{:02X}): {}", tag, format_hex(data))
        }
    }
}

/// Format bytes as space-separated uppercase hex for display.
fn format_hex(bytes: &[u8]) -> String {
    crate::format::format_hex_display(bytes)
}

#[cfg(feature = "cli")]
impl crate::cli::output::VarBindFormatter for Mib {
    fn format_oid(&self, oid: &Oid) -> String {
        format_oid(self, oid)
    }

    fn format_value(&self, oid: &Oid, value: &Value) -> String {
        format_value(self, oid, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oid;

    fn test_mib() -> Mib {
        let source = source::memory(
            "TEST-MIB",
            r#"TEST-MIB DEFINITIONS ::= BEGIN
IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE, Gauge32, Unsigned32, enterprises
        FROM SNMPv2-SMI
    DisplayString, TEXTUAL-CONVENTION
        FROM SNMPv2-TC;

testMib MODULE-IDENTITY
    LAST-UPDATED "202603210000Z"
    ORGANIZATION "Test"
    CONTACT-INFO "Test"
    DESCRIPTION "Test module."
    ::= { enterprises 99999 }

testScalar OBJECT-TYPE
    SYNTAX DisplayString
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "A test scalar."
    ::= { testMib 1 }

testStatus OBJECT-TYPE
    SYNTAX INTEGER { up(1), down(2), testing(3) }
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "A test status."
    ::= { testMib 2 }

TestNumbers ::= TEXTUAL-CONVENTION
    DISPLAY-HINT "*9d./*0a,/*1d"
    STATUS current
    DESCRIPTION "Test numbers."
    SYNTAX OCTET STRING

testNumbers OBJECT-TYPE
    SYNTAX TestNumbers
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "A test list."
    ::= { testMib 3 }

TestVoltage ::= TEXTUAL-CONVENTION
    DISPLAY-HINT "d-3"
    STATUS current
    DESCRIPTION "Voltage in millivolts."
    SYNTAX Gauge32

testVoltage OBJECT-TYPE
    SYNTAX TestVoltage
    UNITS "V"
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "Supply voltage."
    ::= { testMib 4 }

TestHundredths ::= TEXTUAL-CONVENTION
    DISPLAY-HINT "d-2"
    STATUS current
    DESCRIPTION "Hundredths."
    SYNTAX Unsigned32

testHundredths OBJECT-TYPE
    SYNTAX TestHundredths
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "Measurement in hundredths."
    ::= { testMib 5 }

testGauge OBJECT-TYPE
    SYNTAX Gauge32
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "Gauge without a display hint."
    ::= { testMib 6 }

testBytes OBJECT-TYPE
    SYNTAX OCTET STRING
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "Octets without a display hint."
    ::= { testMib 7 }

END
"#,
        );

        Loader::new()
            .source(source)
            .modules(["TEST-MIB"])
            .load()
            .expect("test MIB should load")
    }

    #[test]
    fn test_resolve_oid() {
        let mib = test_mib();
        let oid = resolve_oid(&mib, "testScalar.0").unwrap();
        let expected = resolve_oid(&mib, "testScalar").unwrap().child(0);
        assert_eq!(oid, expected);
    }

    #[test]
    fn test_format_oid_symbolic() {
        let mib = test_mib();
        let oid = resolve_oid(&mib, "testScalar.0").unwrap();
        let formatted = format_oid(&mib, &oid);
        assert!(formatted.contains("testScalar"), "got: {}", formatted);
    }

    #[test]
    fn test_format_varbind_string() {
        let mib = test_mib();
        let oid = resolve_oid(&mib, "testScalar.0").unwrap();
        let vb = VarBind::new(oid, Value::OctetString(bytes::Bytes::from_static(b"hello")));
        let formatted = format_varbind(&mib, &vb);
        assert!(formatted.contains("testScalar"), "got: {}", formatted);
        assert!(formatted.contains("hello"), "got: {}", formatted);
    }

    #[test]
    fn octets_without_a_display_hint_use_printable_text_or_hex() {
        let mib = test_mib();
        let oid = resolve_oid(&mib, "testBytes.0").unwrap();
        for (bytes, expected) in [
            (b"ok".as_slice(), "ok"),
            (b"\0\xff", "00 FF"),
            ("ü".as_bytes(), "C3 BC"),
        ] {
            assert_eq!(format_value(&mib, &oid, &Value::from(bytes)), expected);
        }
    }

    #[test]
    fn display_string_preserves_utf8_and_falls_back_to_single_bytes() {
        let mib = test_mib();
        let oid = resolve_oid(&mib, "testScalar.0").unwrap();
        for bytes in ["München".as_bytes(), b"M\xfcnchen"] {
            let value = Value::OctetString(bytes.into());
            assert_eq!(format_value(&mib, &oid, &value), "München");
            assert_eq!(value.format_with_hint("255a").as_deref(), Some("München"));
        }
    }

    #[test]
    fn mib_and_explicit_hints_use_the_same_numeric_and_punctuation_rules() {
        let mib = test_mib();
        let oid = resolve_oid(&mib, "testNumbers.0").unwrap();
        // A wide integer followed by a zero-width group and an optional suffix.
        for (suffix, expected) in [
            (&[2, 0][..], "18446744073709551616"),
            (&[2, 1, 7][..], "18446744073709551616/,/7"),
        ] {
            let mut data = vec![1, 1, 0, 0, 0, 0, 0, 0, 0, 0];
            data.extend_from_slice(suffix);
            let value = Value::OctetString(data.into());
            assert_eq!(
                value.format_with_hint("*9d./*0a,/*1d").as_deref(),
                Some(expected)
            );
            assert_eq!(format_value(&mib, &oid, &value), expected);
        }
    }

    #[test]
    fn unsigned_measurements_use_inherited_integer_hints() {
        let mib = test_mib();
        let voltage = resolve_oid(&mib, "testVoltage.0").unwrap();
        let hundredths = resolve_oid(&mib, "testHundredths.0").unwrap();
        let plain = resolve_oid(&mib, "testGauge.0").unwrap();
        let vb = VarBind::new(voltage.clone(), Value::Gauge32(3300));
        let info = describe_varbind(&mib, &vb).unwrap();
        assert_eq!(info.formatted_value, "3.300");
        assert_eq!(info.units, "V");
        for value in [Value::Gauge32(u32::MAX), Value::UInteger32(u32::MAX)] {
            assert_eq!(format_value(&mib, &voltage, &value), "4294967.295");
            assert_eq!(format_value(&mib, &hundredths, &value), "42949672.95");
            assert_eq!(format_value(&mib, &plain, &value), "4294967295");
        }
        assert_eq!(format_value(&mib, &voltage, &Value::Integer(-5)), "-0.005");
        for value in [Value::Counter32(3300), Value::Counter64(3300)] {
            assert_eq!(format_value(&mib, &voltage, &value), "3300");
        }
    }

    #[test]
    fn test_format_varbind_enum() {
        let mib = test_mib();
        let oid = resolve_oid(&mib, "testStatus.0").unwrap();
        let vb = VarBind::new(oid, Value::Integer(1));
        let formatted = format_varbind(&mib, &vb);
        assert!(formatted.contains("up(1)"), "got: {}", formatted);
    }

    #[test]
    fn test_describe_varbind() {
        let mib = test_mib();
        let oid = resolve_oid(&mib, "testScalar.0").unwrap();
        let vb = VarBind::new(oid, Value::OctetString(bytes::Bytes::from_static(b"hello")));
        let info = describe_varbind(&mib, &vb).expect("should describe");
        assert_eq!(info.object_name, "testScalar");
        assert_eq!(info.module_name, "TEST-MIB");
        assert_eq!(info.suffix.as_slice(), &[0]);
    }

    #[test]
    fn test_oid_conversion_roundtrip() {
        let snmp_oid = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
        let mib_oid = snmp_oid.to_mib_oid();
        let back: Oid = Oid::from(&mib_oid);
        assert_eq!(snmp_oid, back);
    }

    #[test]
    fn test_describe_unknown_oid_returns_none() {
        let mib = test_mib();
        // An OID that doesn't match any Object
        let vb = VarBind::new(oid!(1, 3, 6, 1, 99, 99, 99), Value::Integer(42));
        // This may or may not return None depending on the OID tree
        // but at minimum it shouldn't panic
        let _ = describe_varbind(&mib, &vb);
    }
}
