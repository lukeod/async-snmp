//! Walk SNMP subtrees
//!
//! The client provides these walk methods:
//!
//! - `walk` selects GETNEXT for SNMPv1 and GETBULK for SNMPv2c and SNMPv3.
//! - `walk_getnext` selects GETNEXT for every supported SNMP version.
//! - `bulk_walk` selects GETBULK for SNMPv2c and SNMPv3.
//!
//! The example also uses `TryStreamExt` for stream processing. All consumers
//! observe the same GETNEXT or GETBULK sequence. Use `Client::get` to retrieve a
//! scalar instance.
//!
//! Start the net-snmp fixture shown in `examples/basic_client.rs` on
//! `127.0.0.1:11161`, then run `cargo run --example walk_subtree`.

use async_snmp::format::hints;
use async_snmp::{
    Auth, Client, OidOrdering, RequestTransport, WalkMethod, WalkOptions, WalkStream, oid,
};
use futures::TryStreamExt;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("async_snmp=info".parse()?),
        )
        .init();

    let target = ("127.0.0.1", 11161);

    // =========================================================================
    // Example 1: Basic walk with collect()
    // =========================================================================
    println!("--- Walk system subtree (collect all) ---\n");

    let client = Client::builder(target, Auth::v2c("public"))
        .request_timeout(Duration::from_secs(5))
        .connect()
        .await?;

    // walk() validates the selected method and options before returning a stream.
    let walk = client.walk(oid!(1, 3, 6, 1, 2, 1, 1))?;

    // Use the inherent collect() method to gather the same items that next()
    // or StreamExt consumers would observe.
    let results = walk.collect().await?;

    println!("Found {} OIDs in system subtree:", results.len());
    for vb in &results {
        println!("  {}: {:?}", vb.oid, vb.value);
    }

    // =========================================================================
    // Example 2: Stream processing with next()
    // =========================================================================
    println!("\n--- Walk interfaces table (stream processing) ---\n");

    // Keep partial results if a later response fails. The terminal metadata
    // also accounts for accepted responses that yielded no binding.
    let mut walk = client.walk_with_metadata(oid!(1, 3, 6, 1, 2, 1, 2, 2))?;
    let mut count = 0;
    while let Some(result) = walk.next().await {
        let item = result.inspect_err(|error| {
            eprintln!(
                "ifTable stopped after {count} bindings and {} accepted messages",
                error.metadata.received_messages.len()
            );
        })?;
        for anomaly in item.metadata.decode_anomalies() {
            eprintln!("Walk decode anomaly: {anomaly:?}");
        }
        count += 1;
        println!("  [{count}] {}: {:?}", item.varbind.oid, item.varbind.value);
    }
    println!(
        "Received {count} bindings in {} accepted messages",
        walk.metadata().received_messages.len()
    );

    // =========================================================================
    // Example 3: Using StreamExt for functional processing
    // =========================================================================
    println!("\n--- Walk with TryStreamExt (print string values) ---\n");

    // Walk the system subtree and retain only string values.
    let walk = client.walk(oid!(1, 3, 6, 1, 2, 1, 1))?;

    // Use TryStreamExt methods for functional-style processing while preserving
    // walk errors. These consume the same sequence as next() and collect().
    walk.try_for_each(|vb| async move {
        if let Some(value) = vb.value.as_str() {
            println!("  {}: {value}", vb.oid);
        }
        Ok(())
    })
    .await?;

    // =========================================================================
    // Example 4: GETBULK walk with custom max_repetitions
    // =========================================================================
    println!("\n--- BULKWALK with max_repetitions=50 ---\n");

    // Set max-repetitions to 50 for each GETBULK request.
    let walk = client.bulk_walk(oid!(1, 3, 6, 1, 2, 1, 2, 2), 50)?;

    println!("BULKWALK found {} OIDs", count_bindings(walk).await?);

    // =========================================================================
    // Example 5: Force GETNEXT mode (SNMPv1 compatible)
    // =========================================================================
    println!("\n--- Force GETNEXT mode ---\n");

    // Use GETNEXT for compatibility with agents that do not handle GETBULK.
    let walk = client.walk_getnext(oid!(1, 3, 6, 1, 2, 1, 1))?;

    println!("GETNEXT walk found {} OIDs", count_bindings(walk).await?);

    // =========================================================================
    // Example 6: Configure walk behavior via builder
    // =========================================================================
    println!("\n--- Configured walk behavior ---\n");

    let configured_client = Client::builder(target, Auth::v2c("public"))
        .request_timeout(Duration::from_secs(5))
        .walk_options(WalkOptions {
            method: WalkMethod::GetBulk,
            max_repetitions: 25,
            ordering: OidOrdering::AllowNonIncreasing,
            result_limit: Some(100),
        })
        .connect()
        .await?;

    let walk = configured_client.walk(oid!(1, 3, 6, 1, 2, 1, 1))?;
    println!(
        "Configured walk found {} OIDs (max 100)",
        count_bindings(walk).await?
    );

    // =========================================================================
    // Example 7: Walking multiple subtrees concurrently
    // =========================================================================
    println!("\n--- Concurrent walks ---\n");

    // Define the subtrees to walk.
    let subtrees = [
        oid!(1, 3, 6, 1, 2, 1, 1),  // system
        oid!(1, 3, 6, 1, 2, 1, 2),  // interfaces
        oid!(1, 3, 6, 1, 2, 1, 25), // host resources
    ];

    let walks = subtrees.iter().map(async |root| {
        let walk = client.walk(root.clone())?;
        let count = count_bindings(walk).await?;
        println!("  {root} - {count} OIDs");
        async_snmp::Result::Ok(())
    });
    futures::future::try_join_all(walks).await?;

    // =========================================================================
    // Example 8: Table walking pattern
    // =========================================================================
    println!("\n--- Table walking pattern (ifTable) ---\n");

    // An ifTable column has OIDs in the form ifEntry.{column}.{row}, or
    // 1.3.6.1.2.1.2.2.1.{column}.{row}.

    let if_entry = oid!(1, 3, 6, 1, 2, 1, 2, 2, 1);

    let mut walk = client.walk(if_entry.clone())?;

    // Group variable bindings by column after removing the ifEntry prefix.
    let mut columns: std::collections::HashMap<u32, Vec<_>> = std::collections::HashMap::new();

    while let Some(binding) = walk.next().await {
        let vb = binding?;
        // The suffix contains [column, row] for ifEntry OIDs.
        if let Some(suffix) = vb.oid.strip_prefix(&if_entry)
            && let Some(&column) = suffix.arcs().first()
        {
            columns.entry(column).or_default().push(vb);
        }
    }

    // Name selected standard ifTable columns.
    let column_names = [
        (1, "ifIndex"),
        (2, "ifDescr"),
        (3, "ifType"),
        (5, "ifSpeed"),
        (6, "ifPhysAddress"),
        (7, "ifAdminStatus"),
        (8, "ifOperStatus"),
    ];

    for (col_id, col_name) in column_names {
        if let Some(entries) = columns.get(&col_id) {
            println!("  {} ({} entries)", col_name, entries.len());
        }
    }

    // =========================================================================
    // Example 9: Formatting values with DISPLAY-HINT
    // =========================================================================
    println!("\n--- Formatting with DISPLAY-HINT ---\n");

    // The format module implements RFC 2579 DISPLAY-HINT formatting.

    // ifPhysAddress (column 6) contains MAC addresses as raw bytes.
    if let Some(mac_entries) = columns.get(&6) {
        println!("MAC addresses (formatted with hints::MAC_ADDRESS):");
        for vb in mac_entries.iter().take(5) {
            // hints::MAC_ADDRESS is "1x:": one byte in hexadecimal followed by
            // a colon separator.
            if let Some(formatted) = vb.value.format_with_hint(hints::MAC_ADDRESS) {
                println!("  {}: {}", vb.oid, formatted);
            } else {
                println!("  {}: {:?} (raw)", vb.oid, vb.value);
            }
        }
    }
    {
        // Use the format module directly to select individual operations.
        use async_snmp::format::{display_hint, hex};

        println!("\nDirect format module usage:");

        // Format bytes as a MAC address.
        let mac_bytes = [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e];
        println!("  MAC (1x:): {}", display_hint::apply("1x:", &mac_bytes));

        // Format bytes as an IPv4 address.
        let ip_bytes = [192, 168, 1, 1];
        println!("  IPv4 (1d.): {}", display_hint::apply("1d.", &ip_bytes));

        // Encode binary data such as an engine ID in hexadecimal.
        let engine_id = [0x80, 0x00, 0x1f, 0x88, 0x04];
        println!("  Engine ID (hex): {}", hex::encode(&engine_id));

        // Defer hexadecimal formatting until the value is displayed.
        println!("  Lazy hex: {}", hex::Bytes(&engine_id));

        println!("\nExample complete!");
    }
    Ok(())
}

async fn count_bindings(
    walk: WalkStream<impl RequestTransport + 'static>,
) -> async_snmp::Result<usize> {
    walk.try_fold(0, |count, _| async move { Ok(count + 1) })
        .await
}
