//! Observe one GET against an SNMPv2c agent accepting the community `public`.
//! Run `cargo run --example transport_observation -- 127.0.0.1:161`.
//! The target may be an address or hostname and the port defaults to 161.

use async_snmp::{
    Auth, ClientBuilder, DEFAULT_OBSERVATION_CAPACITY, ResponseShapePolicy, Retry,
    TransportObserver, UdpEndpoint, oid,
};
use std::net::Ipv6Addr;
use std::time::Duration;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:161".into());
    let address = if let Ok(ipv6) = target.parse::<Ipv6Addr>() {
        format!("[{ipv6}]:161")
    } else if !target.contains(':') || target.ends_with(']') {
        format!("{target}:161")
    } else {
        target
    };
    let peer = tokio::net::lookup_host(address)
        .await?
        .min_by_key(|addr| addr.ip().to_canonical().is_ipv6())
        .ok_or("target resolved to no addresses")?;
    let bind = if peer.ip().to_canonical().is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };

    let (observer, mut events) = TransportObserver::channel(DEFAULT_OBSERVATION_CAPACITY)?;
    let endpoint = UdpEndpoint::builder()
        .bind(bind)
        .observer(observer.clone())
        .spawn()
        .await?;
    let client = ClientBuilder::new(Auth::v2c("public"))
        .request_timeout(Duration::from_secs(1))
        .retry(Retry::none())
        .response_shape_policy(ResponseShapePolicy::Strict)
        .build_with_transport(endpoint.handle(peer)?)?;

    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await;
    let shutdown = endpoint.shutdown().await;
    while let Ok(event) = events.try_recv() {
        println!("{event:?}");
    }
    println!("Counters: {:?}", observer.stats());
    shutdown?;
    println!("{}", result?.single().expect("strict singleton GET"));
    Ok(())
}
