//! Serve commands and notifications on one inbound TCP connection.
//! Run with cargo run --example shared_tcp_roles --features agent
use async_snmp::{
    Agent, Auth, ClientBuilder, ListenerSource, NotificationRoleConfig, TcpTransport, oid,
};

#[tokio::main]
async fn main() -> async_snmp::Result<()> {
    let mut service = Agent::builder()
        .listener(ListenerSource::tcp("127.0.0.1:0"))
        .community(b"public")
        .allow_all_access()
        .notifications(NotificationRoleConfig::new().community("public"))
        .spawn()
        .await?;
    let mut notifications = service.take_notifications().unwrap();

    // The initiating peer owns a standalone manager connection.
    let manager = TcpTransport::connect(service.bound_addresses()[0].local_addr).await?;
    let client = ClientBuilder::new(Auth::v2c("public")).with_peer(manager)?;
    let engine_id = oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0);
    let response = client.get(&engine_id).await?;
    println!("Peer engine ID = {:?}", response.varbinds[0].value);
    client
        .send_inform(&oid!(1, 3, 6, 1, 6, 3, 1, 1, 5, 1), 0, vec![])
        .await?;

    let event = notifications.recv().await.unwrap();
    let session = service
        .tcp_sessions()
        .into_iter()
        .find(|session| Some(session.session_id()) == event.receive_info.session_id())
        .unwrap();
    println!("Inform from {}", session.peer_addr());

    // Closing notification admission leaves commands available on this session.
    notifications.close();
    client.get(&engine_id).await?;
    session.shutdown().await;
    service.shutdown().await
}
