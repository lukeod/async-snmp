//! GET named OIDs with MIB-aware output.
//!
//! Resolve system objects by name and print each successful GET batch as it
//! arrives. If a later batch fails, report which names were in that request.
//!
//! Install SNMPv2-MIB and its imports in a system MIB directory, or set
//! `MIBDIRS` to the directory containing the modules. With an SNMPv2c agent
//! accepting the `public` community on localhost, run
//! `cargo run --example mib_get --features mib -- 127.0.0.1:11161`.

use async_snmp::mib_support::{self, Loader};
use async_snmp::{Auth, Client};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1".to_string());

    // Load MIB modules from the system search paths.
    let mib =
        tokio::task::spawn_blocking(|| Loader::new().system_paths().modules(["SNMPv2-MIB"]).load())
            .await??;

    // Resolve the object names and instance suffixes.
    let names = ["sysDescr.0", "sysUpTime.0", "sysContact.0", "sysName.0"];
    let mut oids = Vec::new();
    for name in names {
        let oid = mib_support::resolve_oid(&mib, name)?;
        println!("Resolved {name} -> {oid}");
        oids.push(oid);
    }

    // Limit each request to two OIDs so the four names span multiple requests.
    let client = Client::builder(target, Auth::v2c("public"))
        .max_oids_per_request(2)
        .connect()
        .await?;

    let mut chunks = client.get_many_chunks(&oids)?;
    while let Some(result) = chunks.next().await {
        let chunk = result.inspect_err(|error| {
            eprintln!(
                "Failed to retrieve {:?} after completing {} OIDs",
                &names[error.failed_request_range.clone()],
                error.completed_request_count
            );
        })?;
        for anomaly in &chunk.response.anomalies {
            eprintln!("Response shape anomaly: {anomaly:?}");
        }
        for vb in &chunk.response.varbinds {
            println!("{}", mib_support::format_varbind(&mib, vb));
        }
    }

    Ok(())
}
