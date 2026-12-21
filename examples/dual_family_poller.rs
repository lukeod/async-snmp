//! Share one supervised polling socket per address family across resolved targets.
//! Run `cargo run --example dual_family_poller -- 127.0.0.1:11161` against the README
//! fixture. Append an IPv6 target such as `[::1]:161` if available.

use async_snmp::{Auth, Client, ResponseShapePolicy, UdpEndpoint, oid};
use std::net::SocketAddr;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let targets = std::env::args()
        .skip(1)
        .map(|s| s.parse::<SocketAddr>())
        .collect::<Result<Vec<_>, _>>()?;
    if targets.is_empty() {
        return Err("usage: dual_family_poller <ip:port> [ip:port ...]".into());
    }
    let (v4, v6) = tokio::try_join!(
        UdpEndpoint::builder().bind("0.0.0.0:0").prepare(),
        UdpEndpoint::builder().bind("[::]:0").prepare()
    )?;
    let (v4, reader4) = v4.into_parts();
    let (v6, reader6) = v6.into_parts();
    let mut clients = Vec::new();
    for target in targets {
        let endpoint = if target.ip().to_canonical().is_ipv4() {
            &v4
        } else {
            &v6
        };
        clients.push(
            Client::builder(target, Auth::v2c("public"))
                .response_shape_policy(ResponseShapePolicy::Strict)
                .build_with(endpoint)
                .await?,
        );
    }
    let readers = tokio::spawn(async move { tokio::try_join!(reader4.run(), reader6.run()) });
    let mut polls = tokio::task::JoinSet::new();
    for client in clients {
        polls.spawn(async move {
            let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 3, 0)).await;
            (client.peer_addr(), result)
        });
    }
    while let Some(poll) = polls.join_next().await {
        let (target, result) = poll?;
        match result {
            Ok(response) => println!(
                "{target}: {}",
                response.single().expect("strict singleton GET")
            ),
            Err(error) => eprintln!("{target}: {error}"),
        }
    }
    v4.control().request_shutdown();
    v6.control().request_shutdown();
    readers.await??;
    Ok(())
}
