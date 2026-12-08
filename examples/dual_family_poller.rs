//! Share one supervised polling socket per address family across resolved targets.
use async_snmp::{Auth, Client, UdpEndpoint, oid};
use std::net::SocketAddr;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let targets = std::env::args()
        .skip(1)
        .map(|s| s.parse::<SocketAddr>())
        .collect::<Result<Vec<_>, _>>()?;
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
        println!("{target} {result:?}");
    }
    v4.control().request_shutdown();
    v6.control().request_shutdown();
    readers.await??;
    Ok(())
}
