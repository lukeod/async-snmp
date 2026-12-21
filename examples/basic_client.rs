//! Use an SNMPv2c client
//!
//! The client performs these SNMPv2c operations:
//!
//! - GET retrieves one OID.
//! - `get_many` retrieves multiple OIDs in batches.
//! - GETNEXT retrieves the next OID in lexicographic order.
//! - SET modifies a writable object.
//!
//! Run `cargo run --example basic_client`.
//!
//! To use the project's net-snmp test image, run:
//!
//! ```text
//! docker build -t async-snmp-test:latest tests/containers/snmpd/
//! docker run --rm -p 127.0.0.1:11161:161/udp async-snmp-test:latest
//! ```

use async_snmp::{
    Auth, Client, Error, ErrorStatus, FixedCardinalityResponse, ResponseShapePolicy, Retry,
    SnmpErrorLocation, Value, oid,
};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing for optional diagnostic output.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "async_snmp=info".into()),
        )
        .init();

    // Change the target to match your SNMP agent.
    let target = ("127.0.0.1", 11161);

    // Create an SNMPv2c client with the "public" community string.
    let client = Client::builder(target, Auth::v2c("public"))
        .request_timeout(Duration::from_secs(5))
        .retry(Retry::fixed(3, Duration::ZERO).expect("valid retry count"))
        .connect()
        .await?;

    println!("UDP client configured for {}", client.peer_addr());

    // =========================================================================
    // GET: Retrieve a single OID
    // =========================================================================
    println!("\n--- GET sysDescr.0 ---");

    let sys_descr = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let response = client
        .get(&sys_descr)
        .await
        .inspect_err(|e| handle_error("GET", e))?;
    print_response(&response);

    // Extract a value only from an unambiguous singleton response.
    if let Some(varbind) = response.single()
        && let Some(s) = varbind.value.as_str()
    {
        println!("As string: {s}");
    }

    // =========================================================================
    // GET_MANY: Retrieve multiple OIDs in batches
    // =========================================================================
    println!("\n--- GET_MANY (system MIB) ---");

    // Define the OIDs to retrieve.
    let oids = [
        oid!(1, 3, 6, 1, 2, 1, 1, 1, 0), // sysDescr
        oid!(1, 3, 6, 1, 2, 1, 1, 3, 0), // sysUpTime
        oid!(1, 3, 6, 1, 2, 1, 1, 5, 0), // sysName
        oid!(1, 3, 6, 1, 2, 1, 1, 6, 0), // sysLocation
    ];

    let response = client
        .get_many(&oids)
        .await
        .inspect_err(|e| handle_error("GET_MANY", e))?;
    print_response(&response);

    // =========================================================================
    // GETNEXT: Get the lexicographically next OID
    // =========================================================================
    println!("\n--- GETNEXT from system ---");

    // Start at the system subtree (1.3.6.1.2.1.1).
    let system_oid = oid!(1, 3, 6, 1, 2, 1, 1);

    let response = client
        .get_next(&system_oid)
        .await
        .inspect_err(|e| handle_error("GETNEXT", e))?;
    print_response(&response);

    // =========================================================================
    // SET: Modify a writable value
    // =========================================================================
    println!("\n--- SET sysContact.0 ---");

    // Create a client with the "private" community to write sysContact.0.
    // A lost reply can leave a write applied. Disable timeout retries and
    // check device state before repeating a SET after an uncertain outcome.
    let write_client = Client::builder(target, Auth::v2c("private"))
        .retry(Retry::none())
        .response_shape_policy(ResponseShapePolicy::Strict)
        .request_timeout(Duration::from_secs(5))
        .connect()
        .await?;

    let sys_contact = oid!(1, 3, 6, 1, 2, 1, 1, 4, 0);
    let new_value = Value::from("admin@example.com");

    // Strict response checking requires the agent to echo the SET bindings.
    write_client
        .set(&sys_contact, new_value.clone())
        .await
        .inspect_err(|e| handle_error("SET", e))?;

    // Read the value back with the read-only community after the SET completes.
    let readback = client
        .get(&sys_contact)
        .await
        .inspect_err(|e| handle_error("GET (verify)", e))?;
    let actual = readback
        .single()
        .ok_or_else(|| format!("Ambiguous sysContact.0 readback: {readback:?}"))?;
    if actual.value != new_value {
        return Err(format!(
            "sysContact.0 readback differs: expected {new_value:?}, received {:?}",
            actual.value
        )
        .into());
    }
    println!("Verified sysContact.0: {}", actual.value);

    println!("\nExample complete!");
    Ok(())
}

fn print_response(response: &FixedCardinalityResponse) {
    for anomaly in &response.anomalies {
        eprintln!("Response shape anomaly: {anomaly:?}");
    }
    for varbind in &response.varbinds {
        print_varbind(varbind);
    }
}

/// Prints a variable binding and distinguishes SNMPv2 exception values from data.
fn print_varbind(varbind: &async_snmp::VarBind) {
    match &varbind.value {
        Value::NoSuchObject => {
            println!("  {}: object identity is not available", varbind.oid);
        }
        Value::NoSuchInstance => {
            println!("  {}: object instance does not exist", varbind.oid);
        }
        Value::EndOfMibView => {
            println!("  {}: end of MIB view", varbind.oid);
        }
        value => println!("  {}: {value:?}", varbind.oid),
    }
}

/// Reports an SNMP operation error with relevant diagnostic details.
fn handle_error(operation: &str, error: &Error) {
    match error.exchange_source() {
        // Report an SNMP error-status returned by the agent.
        Error::Snmp {
            status, location, ..
        } => {
            eprintln!("{operation} failed: SNMP error {status:?}");
            match location {
                SnmpErrorLocation::Binding { index, oid } => {
                    eprintln!("  Request binding {}: {oid}", index.get());
                }
                SnmpErrorLocation::Invalid { raw, request_len } => {
                    eprintln!("  Invalid error-index {raw} for {request_len} request bindings");
                }
                SnmpErrorLocation::Unindexed => {}
            }

            // Provide guidance for selected error-status values.
            match status {
                ErrorStatus::NoSuchName => {
                    eprintln!("  -> OID does not exist on this SNMPv1 agent");
                }
                ErrorStatus::NotWritable => {
                    eprintln!("  -> OID is read-only");
                }
                ErrorStatus::AuthorizationError => {
                    eprintln!("  -> Access denied (check community string)");
                }
                _ => {}
            }
        }

        // Report timeouts separately from other network errors.
        Error::Timeout(timeout) => {
            eprintln!(
                "{operation} timed out after {:?} waiting for {} ({} retries)",
                timeout.elapsed(),
                timeout.target(),
                timeout.retries()
            );
            // Only client validation failures contribute to this summary.
            if let Some(rejections) = timeout.rejections() {
                eprintln!(
                    "  {} rejected candidates, representative failure: {}",
                    rejections.count(),
                    rejections.representative()
                );
            }
        }

        // Report other network errors and their target.
        Error::Network { target, source, .. } => {
            eprintln!("{operation} failed: Network error - {source}");
            eprintln!("  -> Target: {target}");
        }

        // Use the error's display representation for all other variants.
        _ => {
            eprintln!("{operation} failed: {error}");
        }
    }
}
