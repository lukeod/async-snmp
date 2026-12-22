//! asnmp-walk: Walk SNMP subtrees.
//!
//! Part of the async-snmp CLI utilities.

mod common;

use async_snmp::cli::args::WalkArgs;
use async_snmp::cli::output::OperationType;
use async_snmp::{Version, WalkMethod, WalkOptions};
use clap::Parser;
use std::process::ExitCode;
use std::time::Instant;

/// Walk an SNMP subtree using GETNEXT or GETBULK.
#[derive(Debug, Parser)]
#[command(name = "asnmp-walk", version, about)]
struct Args {
    #[command(flatten)]
    command: common::CommandArgs,

    #[command(flatten)]
    walk: WalkArgs,

    /// OID subtree to walk (dotted notation or well-known name).
    #[arg(value_name = "OID")]
    oid: String,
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
    let oid = command.resolve_oid(&args.oid)?;
    let operation = if args.walk.getnext || auth.version() == Version::V1 {
        OperationType::Walk
    } else {
        OperationType::BulkWalk {
            max_repetitions: args.walk.max_repetitions,
        }
    };
    command.write_request(&auth, operation, std::iter::once(&oid));

    let start = Instant::now();
    let result = async {
        let client = command
            .client_builder(auth)?
            .walk_options(WalkOptions {
                method: if args.walk.getnext {
                    WalkMethod::GetNext
                } else {
                    WalkMethod::Auto
                },
                max_repetitions: args.walk.max_repetitions,
                ..WalkOptions::default()
            })
            .connect()
            .await?;
        client.walk(oid)?.collect().await
    }
    .await;
    let elapsed = start.elapsed();
    Ok(command.finish(result, elapsed))
}
