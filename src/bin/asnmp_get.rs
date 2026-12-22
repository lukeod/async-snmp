//! asnmp-get: Retrieve SNMP OID values.
//!
//! Part of the async-snmp CLI utilities.

mod common;

use async_snmp::Oid;
use async_snmp::cli::output::OperationType;
use clap::Parser;
use std::process::ExitCode;
use std::time::Instant;

/// Retrieve one or more SNMP OID values.
#[derive(Debug, Parser)]
#[command(name = "asnmp-get", version, about)]
struct Args {
    #[command(flatten)]
    command: common::CommandArgs,

    /// OIDs to retrieve (dotted notation or well-known names).
    #[arg(required = true, value_name = "OID")]
    oids: Vec<String>,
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
    let oids = args
        .oids
        .iter()
        .map(|s| command.resolve_oid(s))
        .collect::<Result<Vec<Oid>, _>>()?;
    command.write_request(&auth, OperationType::Get, oids.iter());

    let start = Instant::now();
    let result = async {
        let client = command.client_builder(auth)?.connect().await?;
        client.get_many(&oids).await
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
