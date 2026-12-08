//! Send SNMP notifications
//!
//! Run `cargo run --example notification_sender --features agent`.
//! The example starts a local receiver and sends traps and Informs using both APIs.
//!
//! - Prepare a notification sender on the agent’s command socket, sharing its engine
//!   identity and notify views. A sender can also use independently prepared UDP or TCP peers.
//! - Create a `Client` per destination for standalone senders such as
//!   `snmptrap` and `snmpinform`.

use async_snmp::notification::{NotificationAdmissionDecision, oids};
use async_snmp::{
    Agent, Auth, AuthProtocol, AuthoritativeEngine, Client, LocalEngine, NotificationCredentials,
    NotificationReceiver, NotificationRequest, NotificationSinkId, NotificationUsm, PrivProtocol,
    ScopedContext, SecurityLevel, SinkOutcome, SinkStatus, UsmConfig, UsmUserEntry, Value, VarBind,
    oid,
};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let originator = fresh_engine()?;
    let collector = fresh_engine()?;
    let credentials = UsmConfig::new("v3user").auth_priv(
        AuthProtocol::Sha256,
        "authpass12345678",
        PrivProtocol::Aes128,
        "privpass12345678",
    )?;
    // The originator is authoritative for traps. The collector is authoritative
    // for Informs. Each engine needs its own localized keys for the same user.
    let trap_keys = credentials.provision_localized_keys(originator.engine_id().to_vec())?;
    let inform_keys = credentials.provision_localized_keys(collector.engine_id().to_vec())?;
    let mut receiver = NotificationReceiver::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .local_engine(collector)
        .usm_user(UsmUserEntry::localized("v3user", trap_keys.clone()))
        .usm_user(UsmUserEntry::localized("v3user", inform_keys.clone()))
        .role(
            async_snmp::NotificationRoleConfig::new()
                .community("public")
                .admission_policy(|notification| match notification.security_level {
                    None => NotificationAdmissionDecision::Admit,
                    Some(level) if level >= SecurityLevel::AuthNoPriv => {
                        NotificationAdmissionDecision::Admit
                    }
                    Some(_) => NotificationAdmissionDecision::Reject,
                }),
        )
        .spawn()
        .await?;
    let destination = receiver.bound_addresses()[0].local_addr;
    println!("Receiver listening on {destination}");

    // An agent can send traps and Informs from its command socket.
    let agent = Agent::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:0"))
        .local_engine(originator.clone())
        .community("public")
        .allow_all_access()
        .shared_port(async_snmp::SharedPort::Manager)
        .spawn()
        .await?;

    let sender = agent
        .notification_sender()
        .sink(
            NotificationSinkId::new("local-receiver")?,
            agent
                .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
                .unwrap()
                .handle(destination)?,
            NotificationCredentials::v3(
                Some(NotificationUsm::localized("v3user", trap_keys)),
                Some(NotificationUsm::localized("v3user", inform_keys)),
            ),
        )
        .build()?;
    let outcome = sender
        .send_trap(NotificationRequest::new(oids::cold_start(), 100, vec![]))
        .await;
    for sink in outcome.into_sinks() {
        check_delivery("agent coldStart trap", sink)?;
    }
    let warm_start = NotificationRequest::new(oids::warm_start(), 200, vec![]);
    let mut completions = sender.send_inform_stream(warm_start);
    while let Some(sink) = completions.next().await {
        check_delivery("agent warmStart Inform", sink)?;
    }
    drop(completions);

    // Standalone clients send directly to one destination. The example models
    // the same interface going down and coming back up.
    let client = Client::builder(destination.to_string(), Auth::v2c("public"))
        .connect()
        .await?;
    client
        .send_trap(&oids::link_down(), 300, interface_bindings())
        .await?;
    let scope = ScopedContext::new(originator.engine_id().to_vec(), "security")?;
    let v3_client = Client::builder(destination.to_string(), credentials)
        .local_engine(originator)
        .connect()
        .await?;
    v3_client
        .send_trap(&oids::link_up(), 400, interface_bindings())
        .await?;
    v3_client
        .send_inform_with_scope(&scope, &oids::auth_failure(), 500, vec![])
        .await?;

    // Automatic Inform responses run in the receiver. All five notifications
    // are now available to the application, including both confirmed Informs.
    for _ in 0..5 {
        let received = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await?
            .ok_or("receiver closed before all five notifications arrived")?;
        println!(
            "Received {:?} {} from {} ({} bindings, {:?})",
            received.notification.version(),
            received.notification.trap_oid()?,
            received.receive_info.peer_addr(),
            received.notification.varbinds().len(),
            received.inform_ack,
        );
    }
    agent.shutdown().await?;
    receiver.shutdown().await?;
    Ok(())
}

// Give each demonstration engine a new identity. Long-lived engines persist
// their installed state and use AuthoritativeEngine::restart on later starts.
fn fresh_engine() -> async_snmp::Result<LocalEngine> {
    LocalEngine::new(AuthoritativeEngine::install(
        async_snmp::generate_engine_id()?,
        |_| Ok::<(), std::convert::Infallible>(()),
    )?)
}

fn interface_bindings() -> Vec<VarBind> {
    // IF-MIB specifies ifIndex, ifAdminStatus and ifOperStatus, in that order.
    // Interface 7 is administratively up. linkDown reports its operational state
    // before entering down, and linkUp reports its state after leaving down.
    vec![
        VarBind::new(oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 7), Value::Integer(7)),
        VarBind::new(oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 7), Value::Integer(1)),
        VarBind::new(oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 7), Value::Integer(1)),
    ]
}

fn check_delivery(label: &str, sink: SinkOutcome) -> Result<(), Box<dyn std::error::Error>> {
    match sink.status {
        SinkStatus::Succeeded => {
            println!("{label} sent to {} ({})", sink.sink.id(), sink.sink.dest());
            Ok(())
        }
        SinkStatus::Failed(error) => Err(error),
        SinkStatus::Skipped(reason) => {
            Err(format!("{label} skipped for {}: {reason}", sink.sink.id()).into())
        }
    }
}
