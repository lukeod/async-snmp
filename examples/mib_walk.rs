//! Walk an SNMP table with MIB-aware output.
//!
//! This example loads MIB modules from the system search paths, resolves
//! `ifTable`, walks the table, and formats each result with a symbolic OID,
//! enumeration labels, and display hints.
//!
//! Install IF-MIB and its imports in a system MIB directory, or set
//! `MIBDIRS` to the directory containing the modules. With an SNMPv2c agent
//! accepting the `public` community on localhost, run
//! `cargo run --example mib_walk --features mib -- 127.0.0.1:11161`.

use async_snmp::mib_support::{self, Loader};
use async_snmp::{Auth, Client};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1".to_string());

    // Load MIB modules from the system search paths.
    let mib =
        tokio::task::spawn_blocking(|| Loader::new().system_paths().modules(["IF-MIB"]).load())
            .await??;

    // Resolve ifTable by name.
    let if_table = mib_support::resolve_oid(&mib, "ifTable")?;
    println!(
        "Walking {} ({})",
        mib_support::format_oid(&mib, &if_table),
        if_table
    );

    // Connect to the agent and walk the table.
    let client = Client::builder(target, Auth::v2c("public"))
        .connect()
        .await?;

    let mut walk = client.walk(if_table)?;
    let mut count = 0;
    while let Some(binding) = walk.next().await {
        println!("{}", mib_support::format_varbind(&mib, &binding?));
        count += 1;
    }
    println!("\n{count} variable bindings returned");
    Ok(())
}
