//! Send SNMP notifications
//!
//! Run `cargo run --example notification_sender --features agent`.
//! The example starts a local receiver and sends traps and Informs using both APIs.
//!
//! - Prepare a notification sender on the agent’s command socket, sharing its engine
//!   identity and notify views. For a separate transport, build the sender with
//!   a UDP handle or TCP session for its destination.
//! - Create a `Client` per destination for standalone senders such as
//!   `snmptrap` and `snmpinform`.

use async_snmp::notification::{
    NotificationAdmissionDecision,
    NotificationPduClass::{Inform, Trap},
    oids,
};
use async_snmp::{
    Agent, Auth, AuthProtocol, AuthoritativeEngine, Client, LocalEngine, NotificationCredentials,
    NotificationReceiver, NotificationRequest, NotificationUsm, PrivProtocol, ScopedContext,
    SecurityLevel, SinkOutcome, SinkStatus, UsmConfig, UsmUserEntry, Value, VarBind, Version, oid,
};
use std::collections::HashSet;
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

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
        .udp_manager()
        .spawn()
        .await?;

    let sender = agent.notification_sender().build(
        agent
            .udp_endpoint(agent.bound_addresses()[0].endpoint_id)
            .unwrap()
            .handle(destination)?,
        NotificationCredentials::v3(
            Some(NotificationUsm::localized("v3user", trap_keys)),
            Some(NotificationUsm::localized("v3user", inform_keys)),
        ),
    )?;
    let outcome = sender
        .send_trap(NotificationRequest::new(oids::cold_start(), 100, vec![]))
        .await;
    check_delivery("agent coldStart trap", destination, outcome)?;
    let warm_start = NotificationRequest::new(oids::warm_start(), 200, vec![]);
    check_delivery(
        "agent warmStart Inform",
        destination,
        sender.send_inform(warm_start).await,
    )?;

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

    // A Trap send confirms a local write. The receiver attempts an Inform
    // reply before delivering the event. Wait for each distinct example event
    // under one deadline so a repeated Inform cannot mask a missing Trap.
    let mut expected = HashSet::from([
        (Version::V3, Trap, oids::cold_start()),
        (Version::V3, Inform, oids::warm_start()),
        (Version::V2c, Trap, oids::link_down()),
        (Version::V3, Trap, oids::link_up()),
        (Version::V3, Inform, oids::auth_failure()),
    ]);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !expected.is_empty() {
        let received = timeout_at(deadline, receiver.recv())
            .await
            .map_err(|_| format!("timed out waiting for {expected:?}"))?
            .ok_or("receiver closed before all five notifications arrived")?;
        let version = received.notification.version();
        let class = if received.notification.is_confirmed() {
            Inform
        } else {
            Trap
        };
        let oid = received.notification.trap_oid()?;
        println!(
            "Received {version:?} {class:?} {oid} from {} ({} bindings, {:?})",
            received.receive_info.peer_addr(),
            received.notification.varbinds().len(),
            received.inform_ack,
        );
        expected.remove(&(version, class, oid));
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

fn check_delivery(
    label: &str,
    destination: std::net::SocketAddr,
    outcome: SinkOutcome,
) -> Result<(), Box<dyn std::error::Error>> {
    match outcome.status {
        SinkStatus::Succeeded => {
            println!("{label} sent to {destination}");
            Ok(())
        }
        SinkStatus::Failed(error) => Err(error),
        SinkStatus::Skipped(reason) => {
            Err(format!("{label} skipped for {destination}: {reason}").into())
        }
    }
}
