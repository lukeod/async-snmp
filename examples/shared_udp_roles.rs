//! Poll an agent while it originates an Inform from the same UDP port.
//! Run with `cargo run --example shared_udp_roles --features agent`.
use async_snmp::{
    Agent, Auth, Client, ListenerSource, NotificationCredentials, NotificationReceiver,
    NotificationRequest, NotificationSender, NotificationSinkId, SharedPort, oid,
};

#[tokio::main]
async fn main() -> async_snmp::Result<()> {
    let mut collector = NotificationReceiver::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .role(async_snmp::NotificationRoleConfig::new().community("public"))
        .spawn()
        .await?;
    let device = Agent::builder()
        .listener(ListenerSource::udp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(SharedPort::Manager)
        .spawn()
        .await?;
    let bound = device.bound_addresses()[0];
    let socket = device.udp_endpoint(bound.endpoint_id).unwrap();
    let destination = collector.bound_addresses()[0].local_addr;
    let sender = NotificationSender::builder(device.local_engine()).build(
        NotificationSinkId::new("collector").unwrap(),
        socket.handle(destination)?,
        NotificationCredentials::v2c("public"),
    )?;
    let poller = Client::builder(bound.local_addr, Auth::v2c("public"))
        .connect()
        .await?;
    let engine_id = oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0);
    let cold_start = oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1);
    let (poll, delivery) = tokio::join!(
        poller.get(&engine_id),
        sender.send_inform(NotificationRequest::new(cold_start, 0, vec![]))
    );
    println!("Engine ID: {:?}", poll?.varbinds);
    assert!(
        matches!(delivery.status, async_snmp::SinkStatus::Succeeded),
        "{delivery:?}"
    );
    let event = collector.recv().await.unwrap();
    assert_eq!(event.receive_info.peer_addr(), bound.local_addr);
    device.shutdown().await?;
    collector.shutdown().await?;
    Ok(())
}
