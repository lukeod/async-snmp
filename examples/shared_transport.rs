//! Poll several targets through one UDP endpoint.
//!
//! The first two polls use one SNMPv2c client concurrently. Two independent
//! SNMPv3 clients then share discovery and authenticated engine time. The
//! fleet poll limits concurrency and retries silent peers once. All clients
//! share an attempt tracker so timeout retries can be counted separately.
//!
//! Run `cargo run --example shared_transport` with the project's Net-SNMP fixture:
//!
//! ```text
//! docker build -t async-snmp-test:latest tests/containers/snmpd/
//! docker run --rm -p 127.0.0.1:11161:161/udp async-snmp-test:latest
//! ```

use async_snmp::{
    AttemptTracker, Auth, AuthProtocol, Client, EngineCache, ErrorKind, FixedCardinalityResponse,
    MasterKeys, Oid, PrivProtocol, ResponseShapePolicy, Retry, UdpEndpoint, UsmConfig, oid,
};
use futures::{StreamExt, stream};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 11161));
    let endpoint = UdpEndpoint::spawn("127.0.0.1:0").await?;
    let attempts = AttemptTracker::default();
    let sys_descr = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let sys_uptime = oid!(1, 3, 6, 1, 2, 1, 1, 3, 0);

    println!("Polling {target} from {}", endpoint.local_addr());
    let client = Client::builder(target, Auth::v2c("public"))
        .track_attempts(attempts.clone())
        .strict_source(true)
        .response_shape_policy(ResponseShapePolicy::Strict)
        .build_with(&endpoint)
        .await?;
    let (descr, uptime) = tokio::try_join!(client.get(&sys_descr), client.get(&sys_uptime))?;
    for response in [descr, uptime] {
        println!(
            "SNMPv2c: {}",
            response.single().expect("strict singleton GET")
        );
    }

    // Derive the master keys once for the fixture's SNMPv3 user. The shared
    // cache lets both clients use one discovery exchange for the same peer.
    let master_keys = MasterKeys::new(AuthProtocol::Sha256, b"authpass123")?
        .with_privacy(PrivProtocol::Aes192Blumenthal, b"privpass123")?;
    let credentials = UsmConfig::new("privaes192_user").with_master_keys(master_keys)?;
    let builder = Client::builder(target, credentials)
        .track_attempts(attempts.clone())
        .engine_cache(Arc::new(EngineCache::new()))
        .strict_source(true)
        .response_shape_policy(ResponseShapePolicy::Strict);
    let first = builder.clone().build_with(&endpoint).await?;
    let second = builder.build_with(&endpoint).await?;
    let (descr, uptime) = tokio::try_join!(first.get(&sys_descr), second.get(&sys_uptime))?;
    for response in [descr, uptime] {
        println!(
            "SNMPv3: {}",
            response.single().expect("strict singleton GET")
        );
    }

    // Reserve two local UDP ports without running responders, so the demo has
    // two predictable timeouts. A poller takes its target list from inventory.
    let silent_a = UdpSocket::bind("127.0.0.1:0").await?;
    let silent_b = UdpSocket::bind("127.0.0.1:0").await?;
    let targets = [target, silent_a.local_addr()?, silent_b.local_addr()?];
    poll_fleet(&targets, &endpoint, &sys_descr, &attempts).await;
    // Initial requests, discovery and protocol corrections count together.
    // A timed-out attempt counts as completed even if no response arrived.
    let totals = attempts.snapshot();
    println!(
        "Requests including discovery and corrections: {:?}",
        totals.requests
    );
    println!("Timeout retries: {:?}", totals.timeout_retries);
    println!("Endpoint counters: {:?}", endpoint.stats());
    endpoint.shutdown().await?;
    Ok(())
}

async fn poll_fleet(
    targets: &[SocketAddr],
    endpoint: &UdpEndpoint,
    oid: &Oid,
    attempts: &AttemptTracker,
) {
    let mut polls = stream::iter(targets.iter().copied())
        .map(|target| {
            let poll = poll_target(target, endpoint, oid, attempts);
            async move { (target, poll.await) }
        })
        .buffer_unordered(2);

    let mut succeeded = 0;
    let mut timed_out = 0;
    let mut failed = 0;
    while let Some((target, result)) = polls.next().await {
        match result {
            Ok(response) => {
                succeeded += 1;
                println!(
                    "{target}: {}",
                    response.single().expect("strict singleton GET")
                );
            }
            Err(error) if error.kind() == ErrorKind::Timeout => {
                timed_out += 1;
                eprintln!("{target}: {error}");
            }
            Err(error) => {
                failed += 1;
                eprintln!("{target}: {error}");
            }
        }
    }
    println!("Results: {succeeded} succeeded, {timed_out} timed out, {failed} other failures");
}

async fn poll_target(
    target: SocketAddr,
    endpoint: &UdpEndpoint,
    oid: &Oid,
    attempts: &AttemptTracker,
) -> async_snmp::Result<FixedCardinalityResponse> {
    let client = Client::builder(target, Auth::v2c("public"))
        .track_attempts(attempts.clone())
        .strict_source(true)
        .response_shape_policy(ResponseShapePolicy::Strict)
        .request_timeout(Duration::from_millis(500))
        .retry(Retry::fixed(1, Duration::ZERO).expect("valid retry count"))
        .build_with(endpoint)
        .await?;
    client.get(oid).await
}
