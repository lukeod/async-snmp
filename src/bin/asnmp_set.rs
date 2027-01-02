//! asnmp-set: Set SNMP OID values.
//!
//! Part of the async-snmp CLI utilities.

mod common;

use async_snmp::cli::args::ValueType;
use async_snmp::cli::output::OperationType;
use async_snmp::client::DEFAULT_MAX_OIDS_PER_REQUEST;
use async_snmp::{Oid, Value};
use clap::Parser;
use std::process::ExitCode;
use std::time::Instant;

/// Set one or more SNMP OID values. Use -r 0 to disable timeout retries.
///
/// Each transmission sends the entire list in one SET. The default three
/// retries can repeat an applied write if a reply is lost. A timeout leaves
/// the outcome unknown. An undoFailed response means some changes could
/// not be rolled back.
///
/// Type specifiers:
///   i = INTEGER
///   u = Unsigned32 (Gauge32)
///   s = STRING (OctetString)
///   x = Hex-STRING (OctetString from hex)
///   o = OBJECT IDENTIFIER
///   a = IpAddress
///   t = TimeTicks
///   c = Counter32
///   C = Counter64
#[derive(Debug, Parser)]
#[command(name = "asnmp-set", version, verbatim_doc_comment)]
struct Args {
    #[command(flatten)]
    command: common::CommandArgs,

    /// OID TYPE VALUE triplets (e.g., sysContact.0 s "admin@example.com").
    /// Up to 10 triplets can be sent together.
    #[arg(
        required = true,
        value_name = "OID TYPE VALUE",
        num_args = 3..,
        allow_negative_numbers = true
    )]
    varbinds: Vec<String>,
}

fn parse_varbinds(
    args: &[String],
    resolve_oid: impl Fn(&str) -> Result<Oid, String>,
) -> Result<Vec<(Oid, Value)>, String> {
    let (triplets, remainder) = args.as_chunks::<3>();
    if !remainder.is_empty() {
        return Err("arguments must be OID TYPE VALUE triplets".into());
    }

    let count = triplets.len();
    if count > DEFAULT_MAX_OIDS_PER_REQUEST {
        return Err(format!(
            "SET accepts at most {DEFAULT_MAX_OIDS_PER_REQUEST} varbinds (got {count})"
        ));
    }

    let mut varbinds = Vec::with_capacity(count);
    for [name, kind, value] in triplets {
        let oid = resolve_oid(name)?;
        let value_type: ValueType = kind.parse().map_err(|_| {
            format!("invalid type specifier '{kind}'; use i, u, s, x, o, a, t, c, or C")
        })?;
        varbinds.push((oid, value_type.parse_value(value)?));
    }
    Ok(varbinds)
}

#[cfg_attr(feature = "rt-multi-thread", tokio::main)]
#[cfg_attr(
    not(feature = "rt-multi-thread"),
    tokio::main(flavor = "current_thread")
)]
async fn main() -> ExitCode {
    run(Args::parse())
        .await
        .unwrap_or_else(common::argument_error)
}

async fn run(args: Args) -> Result<ExitCode, String> {
    let (auth, command) = args.command.prepare().await?;
    let varbinds = parse_varbinds(&args.varbinds, |s| command.resolve_oid(s))?;
    command.write_request(
        &auth,
        OperationType::Set,
        varbinds.iter().map(|(oid, _)| oid),
    );

    let start = Instant::now();
    let result = async {
        let client = command.client_builder(auth)?.connect().await?;
        client.set_many(&varbinds).await
    }
    .await;
    let elapsed = start.elapsed();
    let result = result.map(|response| {
        for anomaly in &response.anomalies {
            eprintln!("Response shape anomaly: {anomaly:?}");
        }
        response.varbinds
    });
    Ok(command.finish(result, elapsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[String]) -> Result<Vec<(Oid, Value)>, String> {
        parse_varbinds(args, |value| {
            value.parse::<Oid>().map_err(|e| e.to_string())
        })
    }

    #[test]
    fn cli_accepts_negative_integers_and_trailing_options() {
        let args = Args::try_parse_from([
            "asnmp-set",
            "localhost",
            "1.3.6.1",
            "i",
            "-1",
            "1.3.6.2",
            "i",
            "-2147483648",
            "--hex",
        ])
        .unwrap();
        let bindings = parse(&args.varbinds).unwrap();
        assert_eq!(bindings[0].1, Value::Integer(-1));
        assert_eq!(bindings[1].1, Value::Integer(i32::MIN));

        let args =
            Args::try_parse_from(["asnmp-set", "localhost", "1.3.6.1", "i", "--", "-1"]).unwrap();
        assert_eq!(parse(&args.varbinds).unwrap()[0].1, Value::Integer(-1));
    }

    #[test]
    fn cli_preserves_numeric_bounds_and_rejects_unknown_options() {
        for (kind, value) in [("i", "-2147483649"), ("u", "-1")] {
            let args =
                Args::try_parse_from(["asnmp-set", "localhost", "1.3.6.1", kind, value]).unwrap();
            assert!(parse(&args.varbinds).is_err());
        }
        let error =
            Args::try_parse_from(["asnmp-set", "localhost", "1.3.6.1", "i", "--typo"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn parse_accepts_ten_complete_triplets() {
        let mut args = Vec::new();
        for _ in 0..DEFAULT_MAX_OIDS_PER_REQUEST {
            args.extend(["1.3.6.1".to_owned(), "i".to_owned(), "1".to_owned()]);
        }

        assert_eq!(parse(&args).unwrap().len(), DEFAULT_MAX_OIDS_PER_REQUEST);
    }

    #[test]
    fn parse_rejects_more_than_request_limit() {
        let mut args = Vec::new();
        for _ in 0..=DEFAULT_MAX_OIDS_PER_REQUEST {
            args.extend(["1.3.6.1".to_owned(), "i".to_owned(), "1".to_owned()]);
        }

        let error = parse_varbinds(&args, |_| panic!("unexpected OID resolution")).unwrap_err();
        assert!(error.contains("at most 10 varbinds"));
    }

    #[test]
    fn parse_rejects_incomplete_and_malformed_triplets() {
        let incomplete = [
            "1.3.6.1".to_owned(),
            "i".to_owned(),
            "1".to_owned(),
            "1.3.6.2".to_owned(),
        ];
        assert!(
            parse_varbinds(&incomplete, |_| panic!("unexpected OID resolution"))
                .unwrap_err()
                .contains("OID TYPE VALUE triplets")
        );

        let malformed = ["1.3.6.1".to_owned(), "invalid".to_owned(), "1".to_owned()];
        assert!(
            parse(&malformed)
                .unwrap_err()
                .contains("invalid type specifier")
        );
    }
}
