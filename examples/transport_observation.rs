//! Observe one GET against an SNMPv2c agent accepting the community `public`.
//! Run `cargo run --example transport_observation -- 127.0.0.1:161`.
//! The target may be an address or hostname and the port defaults to 161.
//! For link-local IPv6, include the interface, e.g. `fe80::1%eth0` or `[fe80::1%eth0]:1161`.

use async_snmp::{
    Auth, Client, DEFAULT_OBSERVATION_CAPACITY, MessageDisposition, ObservationEvent,
    ResponseShapePolicy, Retry, TransportObserver, UdpEndpoint, oid,
};
use std::time::Duration;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:161".into());
    let (observer, mut events) = TransportObserver::channel(DEFAULT_OBSERVATION_CAPACITY)?;
    let builder = Client::builder(target, Auth::v2c("public"))
        .request_timeout(Duration::from_secs(1))
        .retry(Retry::none())
        .response_shape_policy(ResponseShapePolicy::Strict);
    let connect = async |bind: &str| -> async_snmp::Result<_> {
        let endpoint = UdpEndpoint::builder()
            .bind(bind)
            .observer(observer.clone())
            .spawn()
            .await?;
        let client = builder.clone().build_with(&endpoint).await?;
        Ok((client, endpoint))
    };
    // Prefer IPv4 when a hostname resolves to both families.
    let (client, endpoint) = match connect("0.0.0.0:0").await {
        Ok(pair) => pair,
        Err(v4) => connect("[::]:0")
            .await
            .map_err(|v6| format!("IPv4 setup failed ({v4}), IPv6 setup failed ({v6})"))?,
    };

    let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0)).await;
    let shutdown = endpoint.shutdown().await;
    while let Ok(event) = events.try_recv() {
        match event {
            ObservationEvent::Disposition { info, disposition } => {
                // A shared listener can report several stages for one reception.
                let id = info.reception_id();
                match disposition {
                    MessageDisposition::CorrelationRejected(reason) => {
                        // This happens before client validation and is absent
                        // from Timeout::rejections().
                        println!(
                            "{id} rejected during correlation from {} ({reason:?})",
                            info.peer_addr()
                        );
                    }
                    other => println!("{id} {other:?}"),
                }
            }
            other => println!("{other:?}"),
        }
    }
    println!("Counters: {:?}", observer.stats());
    shutdown?;
    // Join accepted messages to the events above, including any tooBig
    // Responses retained when a batched request was split and retried.
    let history = match &result {
        Ok(response) => Some(&response.metadata),
        Err(error) => error.response_metadata(),
    };
    if let Some(history) = history {
        for record in &history.received_messages {
            println!(
                "{} accepted {:?}, error status: {:?}",
                record.info.reception_id(),
                record.pdu_type,
                record.error_status
            );
        }
    }
    println!("{}", result?.single().expect("strict singleton GET"));
    Ok(())
}
