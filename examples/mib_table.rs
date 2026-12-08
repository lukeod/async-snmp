//! Walk a table and decode results using MIB metadata.
//!
//! This example uses `describe_varbind` to group columns by row and compiles an
//! `IndexSchema` to decode each row's INDEX components. It demonstrates
//! programmatic MIB metadata access beyond string formatting.
//!
//! Install IF-MIB and its imports in a system MIB directory, or set
//! `MIBDIRS` to the directory containing the modules. With an SNMPv2c agent
//! accepting the `public` community on localhost, run
//! `cargo run --example mib_table --features mib -- 127.0.0.1:11161`.

use async_snmp::mib_support::{self, DecodeOptions, IndexSchema, Kind, Loader};
use async_snmp::{Auth, Client};
use std::collections::BTreeMap;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1".to_string());

    // Load MIB modules from the system search paths.
    let mib =
        tokio::task::spawn_blocking(|| Loader::new().system_paths().modules(["IF-MIB"]).load())
            .await??;

    // All ifEntry columns share the row's INDEX definition.
    let row = mib.object("ifEntry").ok_or("missing IF-MIB::ifEntry")?;
    let schema = IndexSchema::compile(row)?;
    let if_table = mib_support::resolve_oid(&mib, "ifTable")?;

    let client = Client::builder(target, Auth::v2c("public"))
        .connect()
        .await?;

    let mut rows: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut walk = client.walk(if_table)?;
    let mut count = 0;
    while let Some(binding) = walk.next().await {
        let vb = binding?;
        count += 1;
        if let Some(info) = mib_support::describe_varbind(&mib, &vb)
            && info.kind == Kind::Column
        {
            rows.entry(info.suffix.clone()).or_default().push(info);
        }
    }

    for (suffix, columns) in &rows {
        let decoded = schema
            .decode_exact(suffix, DecodeOptions::new(suffix.len()))
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let indexes: Vec<_> = decoded
            .components()
            .map(|part| format!("{}={}", part.name(), part.value()))
            .collect();
        println!("--- Row index: {} ---", indexes.join(", "));
        for info in columns {
            println!(
                "  {}::{}  =  {}",
                info.module_name, info.object_name, info.formatted_value
            );

            if !info.units.is_empty() {
                println!("    units: {}", info.units);
            }
        }
        println!();
    }

    println!("{} rows, {} total variable bindings", rows.len(), count);
    Ok(())
}
