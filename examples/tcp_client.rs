//! Use SNMP over TCP
//!
//! TCP transport can support large messages and networks that do not pass UDP.
//! It also avoids application-level retransmission after a response timeout.
//!
//! Compared with UDP, TCP transport:
//!
//! - frames messages with their BER-encoded lengths;
//! - does not retransmit requests after a response timeout;
//! - can still perform independent SNMPv3 protocol correction;
//! - uses one connection per target; and
//! - permits bounded concurrent exchanges with serialized complete-message writes.
//!
//! Run `cargo run --example tcp_client`.
//!
//! To start the async-snmp test container with UDP and TCP listeners, run:
//!
//! ```text
//! docker build -t async-snmp-test:latest tests/containers/snmpd/
//! docker run --rm -p 127.0.0.1:11161:161/udp -p 127.0.0.1:11161:161/tcp async-snmp-test:latest
//! ```

use async_snmp::{
    Auth, AuthProtocol, Client, ClientBuilder, PrivProtocol, RequestTransport, ResponseShapePolicy,
    Retry, TcpTransport, UsmConfig, oid,
};
use std::net::SocketAddr;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("async_snmp=info".parse()?),
        )
        .init();

    let target: SocketAddr = "127.0.0.1:11161".parse()?;
    let sys_descr = oid!(1, 3, 6, 1, 2, 1, 1, 1, 0);
    let sys_name = oid!(1, 3, 6, 1, 2, 1, 1, 5, 0);
    let sys_uptime = oid!(1, 3, 6, 1, 2, 1, 1, 3, 0);

    // Open a TCP connection with the target-based builder.
    let client = Client::builder(target, Auth::v2c("public"))
        .response_shape_policy(ResponseShapePolicy::Strict)
        .request_timeout(Duration::from_secs(10))
        .connect_tcp()
        .await?;
    let descr = client.get(&sys_descr).await?;
    println!(
        "TCP {}: {}",
        client.peer_addr(),
        descr.single().expect("strict singleton GET")
    );

    // Own the TCP service explicitly when the caller controls its shutdown.
    let running = TcpTransport::builder().target(target).spawn().await?;
    let transport = running.transport();
    println!(
        "Local: {}, remote: {}, reliable: {}",
        transport.local_addr(),
        transport.peer_addr(),
        transport.is_reliable()
    );

    let client = ClientBuilder::new(Auth::v2c("public"))
        .request_timeout(Duration::from_secs(10))
        .response_shape_policy(ResponseShapePolicy::Strict)
        .build_with_transport(transport)?;
    let name = client.get(&sys_name).await;
    running.shutdown().await?;
    println!(
        "Managed TCP: {}",
        name?.single().expect("strict singleton GET")
    );

    // Bound connection setup independently of each request in the walk.
    let transport = TcpTransport::connect_timeout(target, Duration::from_secs(5)).await?;
    let client = ClientBuilder::new(Auth::v2c("public"))
        .request_timeout(Duration::from_secs(10))
        .build_with_transport(transport)?;
    let results = client.walk(oid!(1, 3, 6, 1, 2, 1, 1))?.collect().await?;
    println!("Walk found {} OIDs", results.len());
    for vb in results {
        println!("  {vb}");
    }

    // The bundled fixture supplies this SNMPv3 authPriv user.
    let auth = UsmConfig::new("privaes128_user").auth_priv(
        AuthProtocol::Sha1,
        "authpass123",
        PrivProtocol::Aes128,
        "privpass123",
    )?;
    let client = Client::builder(target, auth)
        .response_shape_policy(ResponseShapePolicy::Strict)
        .request_timeout(Duration::from_secs(15))
        .connect_tcp()
        .await?;
    let descr = client.get(&sys_descr).await?;
    println!(
        "SNMPv3 over TCP: {}",
        descr.single().expect("strict singleton GET")
    );

    // The same policy retries UDP requests on timeout. TCP transmits each
    // request once unless SNMPv3 protocol correction calls for another exchange.
    let builder = Client::builder(target, Auth::v2c("public"))
        .response_shape_policy(ResponseShapePolicy::Strict)
        .request_timeout(Duration::from_secs(2))
        .retry(Retry::fixed(3, Duration::ZERO)?);
    let udp_client = builder.clone().connect().await?;
    let tcp_client = builder.connect_tcp().await?;
    let udp = udp_client.get(&sys_uptime).await?;
    let tcp = tcp_client.get(&sys_uptime).await?;
    println!("UDP: {}", udp.single().expect("strict singleton GET"));
    println!("TCP: {}", tcp.single().expect("strict singleton GET"));
    Ok(())
}
