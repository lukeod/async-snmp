//! Bidirectional commands and notifications on one explicitly shared connection.
//! Run: cargo run --example shared_tcp_roles --features agent
use async_snmp::{
    Agent, Auth, ClientBuilder, ListenerSource, NotificationRequest, NotificationSinkId,
    TcpTransport, oid,
};

#[tokio::main]
async fn main() -> async_snmp::Result<()> {
    let mut collector = Agent::builder()
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::ManagerAndNotifications(
            async_snmp::NotificationRoleConfig::new().community("public"),
        ))
        .spawn()
        .await?;
    let device = Agent::builder()
        .listener(async_snmp::ListenerSource::Session(
            TcpTransport::builder().target(collector.bound_addresses()[0].local_addr),
        ))
        .community(b"public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await?;
    let mut notifications = collector.take_notifications().unwrap();
    let originator = device.notification_sender().build(
        NotificationSinkId::new("collector").unwrap(),
        device.tcp_sessions()[0].clone(),
        async_snmp::NotificationCredentials::v2c("public"),
    )?;
    let outcome = originator
        .send_inform(NotificationRequest::new(
            oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1),
            0,
            vec![],
        ))
        .await;
    assert!(
        matches!(outcome.status, async_snmp::SinkStatus::Succeeded),
        "{outcome:?}"
    );
    let event = notifications.recv().await.unwrap();
    let session = collector
        .tcp_sessions()
        .into_iter()
        .find(|session| Some(session.session_id()) == event.receive_info.session_id())
        .unwrap();
    // This library peer explicitly supports transactions in both directions.
    let poller = ClientBuilder::new(Auth::v2c("public")).with_peer(session)?;
    println!(
        "Peer engine: {:?}",
        poller
            .get(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0))
            .await?
            .varbinds
    );
    notifications.close();
    poller.get(&oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0)).await?;
    collector.shutdown().await?;
    device.shutdown().await?;
    Ok(())
}
