//! Persist accepted notification content before acknowledging an Inform.
//!
//! Run `cargo run --example notification_durable -- ./notifications.log`.
//! Send an Inform from another shell.
//!
//! ```sh
//! MIBS='' snmpinform -v2c -c public 127.0.0.1:1162 '' .1.3.6.1.6.3.1.1.5.1
//! ```
//!
//! The receiver appends and syncs one notification record, then shuts down.
//! Retransmissions are independent events. Use a platform and filesystem that
//! support opening and syncing the log's parent directory.

#[path = "support/notification_log.rs"]
mod notification_log;

use std::path::PathBuf;

use async_snmp::{
    InformAckOutcome, InformAcknowledgementMode, NotificationAcknowledgement, NotificationReceiver,
    ReceivedNotification,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let log = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "notifications.log".into()),
    );
    let role = async_snmp::NotificationRoleConfig::new()
        .community("public")
        .acknowledgement_mode(InformAcknowledgementMode::ApplicationControlled)
        .max_pending_informs(256)
        .pending_inform_timeout(std::time::Duration::from_secs(30));
    let mut running = NotificationReceiver::builder()
        .listener(async_snmp::ListenerSource::udp("127.0.0.1:1162"))
        .role(role)
        .spawn()
        .await?;
    println!("Waiting for one v1/v2c notification on 127.0.0.1:1162");

    let result = match running.recv().await {
        Some(received) => persist_notification(log, received).await,
        None => Err("receiver stopped before a notification arrived".into()),
    };
    running.shutdown().await?;
    result
}

async fn persist_notification(
    log: PathBuf,
    received: ReceivedNotification,
) -> Result<(), Box<dyn std::error::Error>> {
    let record = format!("{:?} {:?}", received.receive_info, received.notification);
    if let Err(error) = notification_log::append(log, record).await {
        if let NotificationAcknowledgement::Pending(pending) = received.inform_ack {
            pending.reject();
        }
        return Err(error.into());
    }

    let outcome = match received.inform_ack {
        NotificationAcknowledgement::NotRequired => return Ok(()),
        NotificationAcknowledgement::Pending(pending) => pending.acknowledge().await,
        NotificationAcknowledgement::Completed(outcome) => outcome,
    };
    match outcome {
        InformAckOutcome::Sent => {
            println!("Persisted Inform and sent acknowledgement");
            Ok(())
        }
        InformAckOutcome::SentTooBig => Err("persisted Inform and sent tooBig response".into()),
        InformAckOutcome::SuppressedBySize => {
            Err("persisted Inform but its response exceeded the size limit".into())
        }
        InformAckOutcome::Failed(error) => Err(error),
    }
}
