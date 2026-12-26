//! Output formatting for CLI tools.
//!
//! Supports human-readable, JSON, and raw output formats.

use crate::cli::args::{OutputArgs, OutputFormat};
use crate::cli::hints;
use crate::client::Auth;
use crate::format::{hex, write_hex_display, write_timeticks};
use crate::{Oid, Value, ValueKind, VarBind, Version};
use serde::Serialize;
use std::fmt::Write as _;
use std::io::{self, BufWriter, Write};
use std::time::Duration;

/// Operation type for verbose output.
#[derive(Debug, Clone, Copy)]
pub enum OperationType {
    Get,
    GetNext,
    GetBulk {
        non_repeaters: u32,
        max_repetitions: u32,
    },
    Set,
    Walk,
    BulkWalk {
        max_repetitions: u32,
    },
}

impl std::fmt::Display for OperationType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Get => write!(f, "GET"),
            Self::GetNext => write!(f, "GETNEXT"),
            Self::GetBulk { .. } => write!(f, "GETBULK"),
            Self::Set => write!(f, "SET"),
            Self::Walk => write!(f, "WALK (GETNEXT)"),
            Self::BulkWalk { .. } => write!(f, "WALK (GETBULK)"),
        }
    }
}

/// Security info for verbose output.
#[derive(Debug, Clone)]
pub enum SecurityInfo {
    Community,
    V3 {
        username: bytes::Bytes,
        auth_protocol: Option<String>,
        priv_protocol: Option<String>,
    },
}

/// Request metadata for verbose output.
#[derive(Debug)]
pub struct RequestInfo<'a> {
    pub target: &'a str,
    pub version: Version,
    pub security: SecurityInfo,
    pub operation: OperationType,
    pub oids: Vec<Oid>,
}

/// Write verbose request header to stderr.
pub fn write_verbose_request(info: &RequestInfo) {
    let mut stderr = std::io::stderr().lock();
    write_verbose_request_to(&mut stderr, info);
}

fn write_verbose_request_to(mut output: impl Write, info: &RequestInfo) {
    let _ = writeln!(output, "--- Request ---");
    let _ = writeln!(output, "Target:    {}", info.target);
    let _ = writeln!(output, "Version:   {:?}", info.version);

    match &info.security {
        SecurityInfo::Community => {
            let _ = writeln!(output, "Community: [REDACTED]");
        }
        SecurityInfo::V3 {
            username,
            auth_protocol,
            priv_protocol,
        } => {
            let _ = writeln!(output, "Username:  {username:?}");
            if let Some(auth) = auth_protocol {
                let _ = writeln!(output, "Auth:      {}", auth);
            }
            if let Some(priv_p) = priv_protocol {
                let _ = writeln!(output, "Privacy:   {}", priv_p);
            }
        }
    }

    let _ = writeln!(output, "Operation: {}", info.operation);

    if let OperationType::GetBulk {
        non_repeaters,
        max_repetitions,
    } = info.operation
    {
        let _ = writeln!(output, "  Non-repeaters:    {}", non_repeaters);
        let _ = writeln!(output, "  Max-repetitions:  {}", max_repetitions);
    } else if let OperationType::BulkWalk { max_repetitions } = info.operation {
        let _ = writeln!(output, "  Max-repetitions:  {}", max_repetitions);
    }

    let _ = writeln!(output, "OIDs:      {} total", info.oids.len());
    for oid in &info.oids {
        let hint = hints::lookup(oid);
        if let Some(h) = hint {
            let _ = writeln!(output, "  {} ({})", oid, h);
        } else {
            let _ = writeln!(output, "  {}", oid);
        }
    }
    let _ = writeln!(output);
}

/// Write verbose response summary to stderr.
pub fn write_verbose_response(
    varbinds: &[VarBind],
    elapsed: Duration,
    show_hints: bool,
    force_hex: bool,
) {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "--- Response ---");
    let _ = writeln!(stderr, "Results:   {} varbind(s)", varbinds.len());
    let _ = writeln!(stderr, "Time:      {:.2}ms", elapsed.as_secs_f64() * 1000.0);
    let _ = writeln!(stderr);

    for vb in varbinds {
        write_verbose_varbind(&mut stderr, vb, show_hints, force_hex);
    }

    if !varbinds.is_empty() {
        let _ = writeln!(stderr);
    }
}

fn fixed_type_name(kind: ValueKind) -> &'static str {
    match kind {
        ValueKind::Integer => "INTEGER",
        ValueKind::OctetString => "STRING",
        ValueKind::Null => "NULL",
        ValueKind::ObjectIdentifier => "OID",
        ValueKind::IpAddress => "IpAddress",
        ValueKind::Counter32 => "Counter32",
        ValueKind::Gauge32 => "Gauge32",
        ValueKind::UInteger32 => "UInteger32",
        ValueKind::TimeTicks => "TimeTicks",
        ValueKind::Opaque => "Opaque",
        ValueKind::Nsap => "Nsap",
        ValueKind::Counter64 => "Counter64",
        ValueKind::NoSuchObject => "NoSuchObject",
        ValueKind::NoSuchInstance => "NoSuchInstance",
        ValueKind::EndOfMibView => "EndOfMibView",
        ValueKind::Unknown => "Unknown",
    }
}

/// Classify an OCTET STRING once for both its type label and its value.
struct CliValue<'a> {
    value: &'a Value,
    text: Option<&'a str>,
}

impl<'a> CliValue<'a> {
    fn new(value: &'a Value, force_hex: bool) -> Self {
        let text = match value {
            Value::OctetString(bytes) if !force_hex => hex::printable_str(bytes),
            _ => None,
        };
        Self { value, text }
    }

    fn write_type(&self, out: &mut String) {
        match self.value {
            Value::OctetString(_) if self.text.is_none() => out.push_str("Hex-STRING"),
            Value::Unknown { tag, .. } => {
                let _ = write!(out, "Unknown(0x{tag:02X})");
            }
            value => out.push_str(fixed_type_name(value.kind())),
        }
    }

    fn bytes(&self) -> Option<&[u8]> {
        match self.value {
            Value::Unknown { data, .. } => Some(data),
            value => value.as_bytes(),
        }
    }

    fn write_raw(&self, out: &mut String) {
        if let Some(text) = self.text {
            out.push_str(text);
        } else if let Some(bytes) = self.bytes() {
            hex::write_to(out, bytes);
        } else if let Value::TimeTicks(ticks) = self.value {
            let _ = write!(out, "{ticks}");
        } else if !matches!(self.value, Value::Null) && !self.value.is_exception() {
            let _ = write!(out, "{}", self.value);
        }
    }

    fn write_human(&self, out: &mut String) {
        match self.value {
            Value::OctetString(bytes)
            | Value::Opaque(bytes)
            | Value::Nsap(bytes)
            | Value::Unknown { data: bytes, .. } => {
                if let Some(text) = self.text {
                    let _ = write!(out, r#""{text}""#);
                } else {
                    write_hex_display(out, bytes);
                }
            }
            Value::ObjectIdentifier(_) | Value::IpAddress(_) => {
                let _ = write!(out, r#""{}""#, self.value);
            }
            Value::Integer(_)
            | Value::Counter32(_)
            | Value::Gauge32(_)
            | Value::UInteger32(_)
            | Value::Counter64(_) => {
                let _ = write!(out, "{}", self.value);
            }
            Value::TimeTicks(ticks) => {
                let _ = write!(out, "({ticks}) ");
                let _ = write_timeticks(out, *ticks);
            }
            Value::Null => {}
            Value::NoSuchObject => out.push_str("No Such Object available"),
            Value::NoSuchInstance => out.push_str("No Such Instance currently exists"),
            Value::EndOfMibView => out.push_str("No more variables left in this MIB View"),
        }
    }

    fn json_value(&self, raw_hex: Option<&str>) -> serde_json::Value {
        match self.value {
            Value::Integer(v) => (*v).into(),
            Value::Counter32(v)
            | Value::Gauge32(v)
            | Value::UInteger32(v)
            | Value::TimeTicks(v) => (*v).into(),
            Value::Counter64(v) => (*v).into(),
            Value::ObjectIdentifier(_) | Value::IpAddress(_) => self.value.to_string().into(),
            Value::OctetString(_) | Value::Opaque(_) | Value::Nsap(_) | Value::Unknown { .. } => {
                self.text.or(raw_hex).into()
            }
            Value::Null | Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView => {
                serde_json::Value::Null
            }
        }
    }

    fn formatted(&self) -> Option<String> {
        if self.text.is_none()
            && let Some(bytes) = self.bytes()
        {
            return Some(crate::format::format_hex_display(bytes));
        }
        if self.value.is_exception() || matches!(self.value, Value::TimeTicks(_)) {
            let mut out = String::new();
            self.write_human(&mut out);
            Some(out)
        } else {
            None
        }
    }
}

/// Write detailed varbind information for verbose output.
fn write_verbose_varbind<W: Write>(w: &mut W, vb: &VarBind, show_hints: bool, force_hex: bool) {
    // OID with optional hint
    let hint = if show_hints {
        hints::lookup(&vb.oid)
    } else {
        None
    };
    if let Some(h) = hint {
        let _ = writeln!(w, "  {} ({})", vb.oid, h);
    } else {
        let _ = writeln!(w, "  {}", vb.oid);
    }

    let value = CliValue::new(&vb.value, force_hex);
    let mut display = String::new();
    value.write_type(&mut display);
    let _ = writeln!(w, "    Type:    {display}");
    display.clear();
    match &vb.value {
        Value::Null => display.push_str("(null)"),
        Value::ObjectIdentifier(oid) => {
            let _ = write!(display, "{oid}");
            if let Some(hint) = hints::lookup(oid) {
                let _ = write!(display, " ({hint})");
            }
        }
        Value::IpAddress(_) => value.write_raw(&mut display),
        _ => value.write_human(&mut display),
    }
    let _ = writeln!(w, "    Value:   {display}");

    if let Some(bytes) = value.bytes() {
        display.clear();
        hex::write_to(&mut display, bytes);
        let _ = writeln!(w, "    Raw:     {display}");
        let _ = writeln!(w, "    Size:    {} bytes", bytes.len());
    }
}

/// Result of a GET/WALK operation, ready for output.
#[derive(Debug, Serialize)]
pub struct OperationResult {
    pub target: String,
    pub version: String,
    pub results: Vec<VarBindResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timing_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retries: Option<u32>,
}

impl OperationResult {
    fn write_json(&self, w: impl Write) -> io::Result<()> {
        let mut writer = BufWriter::new(w);
        serde_json::to_writer_pretty(&mut writer, self)?;
        writeln!(writer)?;
        writer.flush()
    }
}

/// A single varbind result.
#[derive(Debug, Serialize)]
pub struct VarBindResult {
    pub oid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(rename = "type")]
    pub value_type: String,
    pub value: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
}

/// Trait for formatting OIDs and values using external metadata.
///
/// Implementors provide symbolic OID formatting and type-aware value rendering.
/// Used by [`OutputContext`] to produce richer output when available.
pub trait VarBindFormatter {
    /// Format a numeric OID symbolically (e.g., "IF-MIB::ifDescr.1").
    fn format_oid(&self, oid: &Oid) -> String;
    /// Format a value using type metadata for the given OID.
    fn format_value(&self, oid: &Oid, value: &Value) -> String;
}

/// Output context for formatting.
pub struct OutputContext<'a> {
    pub format: OutputFormat,
    pub show_hints: bool,
    /// Render OCTET STRINGs as hex even with a formatter. Symbolic OIDs are preserved.
    pub force_hex: bool,
    pub show_timing: bool,
    /// Optional formatter for symbolic OID names and type-aware values.
    pub formatter: Option<&'a dyn VarBindFormatter>,
}

impl<'a> OutputContext<'a> {
    /// Create an output context with the default settings.
    pub fn new(format: OutputFormat) -> Self {
        Self {
            format,
            show_hints: true,
            force_hex: false,
            show_timing: false,
            formatter: None,
        }
    }

    /// Create an output context from CLI output arguments.
    pub fn from_args(output: &OutputArgs) -> Self {
        Self {
            format: output.format,
            show_hints: !output.no_hints,
            force_hex: output.hex,
            show_timing: output.timing,
            formatter: None,
        }
    }

    /// Write operation results to stdout.
    ///
    /// With a custom formatter, human and raw output lock stdout one row at
    /// a time so formatter callbacks can wait for other threads using stdout.
    pub fn write_results(
        &self,
        target: &str,
        version: Version,
        varbinds: &[VarBind],
        elapsed: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        let timing_ms = elapsed.map(|d| d.as_secs_f64() * 1000.0);
        let stdout = io::stdout();
        match self.format {
            OutputFormat::Json => {
                let result = self.json_result(target, version, varbinds, timing_ms, retries);
                result.write_json(stdout.lock())
            }
            _ if self.formatter.is_some() => self.write_text(stdout, varbinds, timing_ms, retries),
            _ => self.write_text(stdout.lock(), varbinds, timing_ms, retries),
        }
    }

    fn json_result(
        &self,
        target: &str,
        version: Version,
        varbinds: &[VarBind],
        timing_ms: Option<f64>,
        retries: Option<u32>,
    ) -> OperationResult {
        OperationResult {
            target: target.to_string(),
            version: format!("{version:?}"),
            results: varbinds.iter().map(|vb| self.format_varbind(vb)).collect(),
            timing_ms,
            retries,
        }
    }

    fn write_text(
        &self,
        mut w: impl Write,
        varbinds: &[VarBind],
        timing_ms: Option<f64>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        let raw = matches!(self.format, OutputFormat::Raw);
        let mut line = String::with_capacity(128);
        for vb in varbinds {
            line.clear();
            if let Some(fmt) = self.formatter {
                line.push_str(&fmt.format_oid(&vb.oid));
            } else {
                let _ = write!(line, "{}", vb.oid);
                if !raw
                    && self.show_hints
                    && let Some(hint) = hints::lookup(&vb.oid)
                {
                    let _ = write!(line, " ({hint})");
                }
            }

            let value = CliValue::new(&vb.value, self.force_hex);
            if raw {
                line.push('\t');
                value.write_raw(&mut line);
            } else {
                line.push_str(" = ");
                value.write_type(&mut line);
                line.push_str(": ");
                if let Some(formatted) = self.custom_value(vb) {
                    line.push_str(&formatted);
                } else {
                    value.write_human(&mut line);
                }
            }
            line.push('\n');
            w.write_all(line.as_bytes())?;
        }

        if !raw
            && self.show_timing
            && let Some(ms) = timing_ms
        {
            if let Some(retries) = retries {
                writeln!(w, "\nTiming: {ms:.1}ms ({retries} retries)")?;
            } else {
                writeln!(w, "\nTiming: {ms:.1}ms")?;
            }
        }
        Ok(())
    }

    fn custom_value(&self, vb: &VarBind) -> Option<String> {
        if self.force_hex && matches!(vb.value, Value::OctetString(_)) {
            return None;
        }
        self.formatter
            .map(|fmt| fmt.format_value(&vb.oid, &vb.value))
    }

    fn format_varbind(&self, vb: &VarBind) -> VarBindResult {
        let value = CliValue::new(&vb.value, self.force_hex);
        let mut value_type = String::new();
        value.write_type(&mut value_type);
        let raw_hex = value.bytes().map(hex::encode);
        let (oid, hint) = if let Some(fmt) = self.formatter {
            (fmt.format_oid(&vb.oid), None)
        } else {
            let hint = if self.show_hints {
                hints::lookup(&vb.oid).map(String::from)
            } else {
                None
            };
            (vb.oid.to_string(), hint)
        };
        VarBindResult {
            oid,
            hint,
            value_type,
            value: value.json_value(raw_hex.as_deref()),
            formatted: self.custom_value(vb).or_else(|| value.formatted()),
            raw_hex,
        }
    }
}

/// Build display security data from a constructed authentication configuration.
pub fn build_security_info(auth: &Auth) -> SecurityInfo {
    match auth {
        Auth::Community { .. } => SecurityInfo::Community,
        Auth::Usm(config) => SecurityInfo::V3 {
            username: config.username().clone(),
            auth_protocol: config.auth_protocol().map(|protocol| protocol.to_string()),
            priv_protocol: config.priv_protocol().map(|protocol| protocol.to_string()),
        },
    }
}

/// Write an error message to stderr.
pub fn write_error(err: &crate::Error) {
    eprintln!("Error: {}", err);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_kinds_drive_fixed_cli_type_names() {
        let cases = [
            (ValueKind::Integer, "INTEGER"),
            (ValueKind::OctetString, "STRING"),
            (ValueKind::Null, "NULL"),
            (ValueKind::ObjectIdentifier, "OID"),
            (ValueKind::IpAddress, "IpAddress"),
            (ValueKind::Counter32, "Counter32"),
            (ValueKind::Gauge32, "Gauge32"),
            (ValueKind::UInteger32, "UInteger32"),
            (ValueKind::TimeTicks, "TimeTicks"),
            (ValueKind::Opaque, "Opaque"),
            (ValueKind::Nsap, "Nsap"),
            (ValueKind::Counter64, "Counter64"),
            (ValueKind::NoSuchObject, "NoSuchObject"),
            (ValueKind::NoSuchInstance, "NoSuchInstance"),
            (ValueKind::EndOfMibView, "EndOfMibView"),
            (ValueKind::Unknown, "Unknown"),
        ];

        for (kind, expected) in cases {
            assert_eq!(fixed_type_name(kind), expected);
        }
    }

    fn render_text(ctx: &OutputContext, rows: &[VarBind]) -> String {
        let mut out = Vec::new();
        ctx.write_text(&mut out, rows, Some(12.0), Some(2)).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn human_and_raw_render_each_value_kind() {
        let oid = crate::oid!(1, 3, 6, 1);
        let cases = [
            (Value::Integer(-1), "INTEGER: -1", "-1"),
            (Value::from("ok"), r#"STRING: "ok""#, "ok"),
            (Value::from(&[0, 0x1a][..]), "Hex-STRING: 00 1A", "001a"),
            (Value::Null, "NULL: ", ""),
            (
                Value::ObjectIdentifier(oid.clone()),
                r#"OID: "1.3.6.1""#,
                "1.3.6.1",
            ),
            (
                Value::IpAddress([1, 2, 3, 4]),
                r#"IpAddress: "1.2.3.4""#,
                "1.2.3.4",
            ),
            (Value::Counter32(1), "Counter32: 1", "1"),
            (Value::Gauge32(2), "Gauge32: 2", "2"),
            (Value::UInteger32(3), "UInteger32: 3", "3"),
            (
                Value::TimeTicks(12345678),
                "TimeTicks: (12345678) 1d 10:17:36.78",
                "12345678",
            ),
            (
                Value::Opaque(b"hi".as_slice().into()),
                "Opaque: 68 69",
                "6869",
            ),
            (Value::Nsap(b"hi".as_slice().into()), "Nsap: 68 69", "6869"),
            (
                Value::Counter64(u64::MAX),
                "Counter64: 18446744073709551615",
                "18446744073709551615",
            ),
            (
                Value::NoSuchObject,
                "NoSuchObject: No Such Object available",
                "",
            ),
            (
                Value::NoSuchInstance,
                "NoSuchInstance: No Such Instance currently exists",
                "",
            ),
            (
                Value::EndOfMibView,
                "EndOfMibView: No more variables left in this MIB View",
                "",
            ),
            (
                Value::Unknown {
                    tag: 0x1e,
                    data: vec![0xff].into(),
                },
                "Unknown(0x1E): FF",
                "ff",
            ),
        ];
        let mut human = String::new();
        let mut raw = String::new();
        let mut rows = Vec::new();
        for (value, display, plain) in cases {
            rows.push(VarBind::new(oid.clone(), value));
            writeln!(human, "{oid} = {display}").unwrap();
            writeln!(raw, "{oid}\t{plain}").unwrap();
        }
        assert_eq!(
            render_text(&OutputContext::new(OutputFormat::Human), &rows),
            human
        );
        assert_eq!(
            render_text(&OutputContext::new(OutputFormat::Raw), &rows),
            raw
        );
    }

    #[test]
    fn formatters_can_wait_for_another_thread_to_use_stdout() {
        // Exercise the real stdout lock without mixing rows into the test runner's output.
        const CHILD: &str = "ASYNC_SNMP_FORMATTER_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cli::output::tests::formatters_can_wait_for_another_thread_to_use_stdout",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(stdout.contains("1.3.6.1 = INTEGER: 1"));
            assert!(stdout.contains("1.3.6.1\t1"));
            assert!(stdout.contains(r#""formatted": "1""#));
            return;
        }

        struct Formatter;

        fn check_stdout() {
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                tx.send(()).unwrap();
                io::stdout().flush().unwrap();
                let _ = tx.send(());
            });
            rx.recv().unwrap();
            // On failure, unwind out of write_results before waiting for the worker.
            rx.recv_timeout(Duration::from_secs(5))
                .expect("formatter called with stdout locked");
            worker.join().unwrap();
        }

        impl VarBindFormatter for Formatter {
            fn format_oid(&self, oid: &Oid) -> String {
                check_stdout();
                oid.to_string()
            }

            fn format_value(&self, _: &Oid, value: &Value) -> String {
                check_stdout();
                value.to_string()
            }
        }

        let rows = [VarBind::new(crate::oid!(1, 3, 6, 1), Value::Integer(1))];
        for format in [OutputFormat::Human, OutputFormat::Raw, OutputFormat::Json] {
            let mut ctx = OutputContext::new(format);
            ctx.formatter = Some(&Formatter);
            ctx.write_results("host", Version::V2c, &rows, None, None)
                .unwrap();
        }
    }

    struct Symbolic;
    impl VarBindFormatter for Symbolic {
        fn format_oid(&self, _: &Oid) -> String {
            "MIB::name.0".into()
        }
        fn format_value(&self, _: &Oid, _: &Value) -> String {
            "custom".into()
        }
    }

    #[test]
    fn raw_keeps_symbolic_names_but_omits_hints_timing_and_formatted_values() {
        let rows = [VarBind::new(
            crate::oid!(1, 3, 6, 1, 2, 1, 1, 1, 0),
            Value::from("ok"),
        )];
        let mut ctx = OutputContext::new(OutputFormat::Human);
        ctx.show_timing = true;
        ctx.force_hex = true;
        assert_eq!(
            render_text(&ctx, &rows),
            "1.3.6.1.2.1.1.1.0 (sysDescr.0) = Hex-STRING: 6F 6B\n\nTiming: 12.0ms (2 retries)\n"
        );
        ctx.formatter = Some(&Symbolic);
        ctx.force_hex = false;
        assert_eq!(
            render_text(&ctx, &rows),
            "MIB::name.0 = STRING: custom\n\nTiming: 12.0ms (2 retries)\n"
        );
        ctx.format = OutputFormat::Raw;
        ctx.force_hex = true;
        assert_eq!(render_text(&ctx, &rows), "MIB::name.0\t6f6b\n");
    }

    #[test]
    fn force_hex_overrides_only_octet_string_value_formatting() {
        let mut ctx = OutputContext::new(OutputFormat::Human);
        ctx.formatter = Some(&Symbolic);
        ctx.force_hex = true;
        let oid = crate::oid!(1, 3, 6, 1);
        let rows = [
            VarBind::new(oid.clone(), Value::from("ok")),
            VarBind::new(oid.clone(), Value::from(&[0x00, 0xff][..])),
            VarBind::new(oid, Value::Integer(7)),
        ];
        assert_eq!(
            render_text(&ctx, &rows),
            "MIB::name.0 = Hex-STRING: 6F 6B\nMIB::name.0 = Hex-STRING: 00 FF\nMIB::name.0 = INTEGER: custom\n"
        );
        let json = ctx.json_result("host", Version::V2c, &rows, None, None);
        assert_eq!(
            serde_json::to_value(json.results).unwrap(),
            serde_json::json!([
                {"oid":"MIB::name.0", "type":"Hex-STRING", "value":"6f6b", "formatted":"6F 6B", "raw_hex":"6f6b"},
                {"oid":"MIB::name.0", "type":"Hex-STRING", "value":"00ff", "formatted":"00 FF", "raw_hex":"00ff"},
                {"oid":"MIB::name.0", "type":"INTEGER", "value":7, "formatted":"custom"}
            ])
        );
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn security_info_is_derived_from_constructed_auth() {
        let community = Auth::v1("private");
        assert_eq!(community.version(), Version::V1);
        assert!(matches!(
            build_security_info(&community),
            SecurityInfo::Community
        ));

        let usm = crate::Auth::from(
            crate::UsmConfig::new("operator")
                .auth(crate::AuthProtocol::Sha256, "authpassword")
                .unwrap(),
        );
        assert_eq!(usm.version(), Version::V3);
        assert!(matches!(
            build_security_info(&usm),
            SecurityInfo::V3 {
                username,
                auth_protocol: Some(protocol),
                priv_protocol: None,
            } if username.as_ref() == b"operator" && protocol == "SHA-256"
        ));
    }

    #[test]
    fn security_info_formats_non_utf8_username_without_replacement() {
        let auth = Auth::usm(bytes::Bytes::from_static(b"operator\xff"));
        let info = RequestInfo {
            target: "127.0.0.1:161",
            version: auth.version(),
            security: build_security_info(&auth),
            operation: OperationType::Get,
            oids: vec![Oid::from_slice(&[1, 3, 6, 1])],
        };
        let mut output = Vec::new();

        write_verbose_request_to(&mut output, &info);
        let verbose = String::from_utf8(output).unwrap();
        assert!(verbose.contains(r#"Username:  b"operator\xff""#));
        assert!(!verbose.contains('\u{fffd}'));
    }

    #[test]
    fn community_is_redacted_from_verbose_and_debug_output() {
        let secret = "private-community";
        let auth = Auth::v2c(secret);
        let info = RequestInfo {
            target: "127.0.0.1:161",
            version: auth.version(),
            security: build_security_info(&auth),
            operation: OperationType::Get,
            oids: vec![Oid::from_slice(&[1, 3, 6, 1])],
        };
        let mut output = Vec::new();

        write_verbose_request_to(&mut output, &info);
        let verbose = String::from_utf8(output).unwrap();
        let debug = format!("{info:?}");

        assert!(verbose.contains("Community: [REDACTED]"));
        assert!(!verbose.contains(secret));
        assert!(!debug.contains(secret));
    }

    #[test]
    fn verbose_varbind_honors_force_hex() {
        let vb = VarBind::new(
            Oid::from_slice(&[1, 3, 6, 1]),
            Value::OctetString(bytes::Bytes::from_static(b"text")),
        );
        let mut output = Vec::new();

        write_verbose_varbind(&mut output, &vb, false, true);

        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("Type:    Hex-STRING"));
        assert!(output.contains("Value:   74 65 78 74"));
    }

    #[test]
    fn pretty_json_keeps_octet_string_fields_and_trailing_newline() {
        let oid = crate::oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
        let rows = [
            VarBind::new(oid.clone(), Value::from("ok")),
            VarBind::new(oid, Value::from(&[0x00, 0x1A, 0x2B][..])),
        ];
        let mut out = Vec::new();
        OutputContext::new(OutputFormat::Json)
            .json_result("host", Version::V2c, &rows, Some(12.0), Some(2))
            .write_json(&mut out)
            .unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(output.starts_with("{\n  \"target\": "));
        assert!(output.ends_with("}\n"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&output).unwrap(),
            serde_json::json!({
                "target": "host", "version": "V2c", "timing_ms": 12.0, "retries": 2,
                "results": [
                    {"oid":"1.3.6.1.2.1.1.1.0", "hint":"sysDescr.0", "type":"STRING", "value":"ok", "raw_hex":"6f6b"},
                    {"oid":"1.3.6.1.2.1.1.1.0", "hint":"sysDescr.0", "type":"Hex-STRING", "value":"001a2b", "formatted":"00 1A 2B", "raw_hex":"001a2b"}
                ]
            })
        );
    }

    #[test]
    fn json_preserves_write_and_flush_errors() {
        struct FailingWriter {
            fail_on_flush: bool,
        }

        impl Write for FailingWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.fail_on_flush {
                    Ok(buf.len())
                } else {
                    Err(io::Error::from_raw_os_error(28))
                }
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::from_raw_os_error(28))
            }
        }

        let context = OutputContext::new(OutputFormat::Json);
        // Force a write during serialization, then exercise the final flush separately.
        for (len, fail_on_flush) in [(32_768, false), (0, true)] {
            let writer = FailingWriter { fail_on_flush };
            let target = "x".repeat(len);
            let error = context
                .json_result(&target, Version::V2c, &[], None, None)
                .write_json(writer)
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(28));
        }
    }
}
