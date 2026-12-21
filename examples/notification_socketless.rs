//! One caller-owned socket, two explicitly selected logical USM contexts.
//!
//! Run `cargo run --example notification_socketless -- ./receiver.state ./received.log`.
//! Once the receiver is listening, send an Inform from a second shell using
//! Net-SNMP. This command uses the loopback source and demo password for tenant A.
//!
//! ```sh
//! (
//!     set -e
//!     snmp_config=$(mktemp -d)
//!     trap 'rm -rf -- "$snmp_config"' EXIT
//!     printf 'clientaddr 127.0.0.2\n' > "$snmp_config/snmp.conf"
//!     SNMPCONFPATH="$snmp_config" MIBS='' snmpinform -v3 -l authNoPriv \
//!         -u collector -a SHA-256 -A tenant-a-password \
//!         127.0.0.1:1162 '' .1.3.6.1.6.3.1.1.5.1
//! )
//! ```
//!
//! The receiver exits after one accepted notification. To try tenant B, restart
//! it with the same two distinct files, then use `127.0.0.3` in `clientaddr`
//! and `tenant-b-password` with `-A`. Both loopback source addresses must be
//! available on the host.
//!
//! Each tenant's processor handles notifications, discovery, and stale Inform
//! engine IDs. Other peers use the shared local engine for discovery. The
//! receiver atomically persists the engine ID and boots counter under a lock.
//! It appends and syncs the log before encoding the deferred Inform response.
//! The platform and filesystem must support opening and syncing the parent
//! directories of the engine state and log files.

#[path = "support/engine.rs"]
mod engine;
#[path = "support/notification_log.rs"]
mod notification_log;

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use async_snmp::{
    AuthProtocol, DecodeConfig, EndpointId, NotificationAdmissionDecision,
    NotificationProcessResult, NotificationProcessor, ProcessedNotification, ProcessingInput,
    ProcessingLimits, ReceivedMessageInfo, ReceivedPacket, SecurityLevel, UsmSecurityContext,
    UsmUser, UsmUserEntry,
};
use bytes::Bytes;
use tokio::net::UdpSocket;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let state = PathBuf::from(args.next().unwrap_or_else(|| "receiver.state".into()));
    let log = PathBuf::from(args.next().unwrap_or_else(|| "received.log".into()));
    if state == log {
        return Err("engine state and notification log must be separate files".into());
    }
    let engine = engine::load(&state)?;
    // The state file now exists, so even a previously dangling symlink to
    // it can be resolved before accepting any notifications.
    if log.try_exists()? && log.canonicalize()? == state.canonicalize()? {
        return Err("engine state and notification log must be separate files".into());
    }
    let make_context = |password: &[u8]| -> Result<UsmSecurityContext, Box<dyn std::error::Error>> {
        let user = UsmUser::new("collector").auth(AuthProtocol::Sha256, password)?;
        Ok(UsmSecurityContext::with_trap_engine_discovery(
            [
                // Exact local binding for Informs; explicit default for remote traps.
                UsmUserEntry::for_engine(
                    engine.engine_id().to_vec(),
                    user.clone().localize(engine.engine_id().to_vec())?,
                )?,
                UsmUserEntry::new(user),
            ],
            8192,
        )?)
    };
    let make_processor = |context| {
        NotificationProcessor::builder()
            .local_engine(engine.clone())
            .security_context(context)
            .admission_policy(|notification| {
                if notification.security_level >= Some(SecurityLevel::AuthNoPriv) {
                    NotificationAdmissionDecision::Admit
                } else {
                    NotificationAdmissionDecision::Reject
                }
            })
            .build()
    };
    let tenant_a = make_processor(make_context(b"tenant-a-password")?)?;
    let tenant_b = make_processor(make_context(b"tenant-b-password")?)?;
    // Construction above starts no readers or tasks. The application owns I/O.
    let socket = UdpSocket::bind("127.0.0.1:1162").await?;
    let local = socket.local_addr()?;
    let endpoint = EndpointId::new();
    // This ordinary socket keeps the OS defaults for its kernel queues.
    let limits = ProcessingLimits::new(async_snmp::ReceiveLimits::udp(1472)?, 1472)?;
    let _capacity = engine.register_receive_capacity(limits.receive().advertised());
    let mut buffer = vec![0; limits.receive().accepted()];
    println!(
        "Engine ID: {:02x?}; listening on {local}",
        engine.engine_id()
    );
    loop {
        let (len, peer) = socket.recv_from(&mut buffer).await?;
        // Original metadata is provenance, not authenticated identity. recv_from
        // provides no destination ancillary data; this socket binds a concrete IP.
        let info = ReceivedMessageInfo::udp(
            endpoint,
            local,
            peer,
            None,
            tokio::time::Instant::now(),
            len,
        );
        let input = ProcessingInput::new(
            ReceivedPacket::new(Bytes::copy_from_slice(&buffer[..len]), info),
            limits,
        )?;
        // Use the source address to select one context. Admission requires USM authentication.
        let selected = match peer.ip() {
            IpAddr::V4(ip) if ip == Ipv4Addr::new(127, 0, 0, 2) => Some(("tenant-a", &tenant_a)),
            IpAddr::V4(ip) if ip == Ipv4Addr::new(127, 0, 0, 3) => Some(("tenant-b", &tenant_b)),
            _ => None,
        };
        let mut accepted_one = false;
        let response = if let Some((tenant, processor)) = selected {
            match processor.process(input) {
                Ok(NotificationProcessResult::Trap(trap)) => {
                    persist(&log, tenant, *trap).await?;
                    accepted_one = true;
                    None
                }
                Ok(NotificationProcessResult::Inform(inform)) => {
                    persist(&log, tenant, inform.event).await?;
                    accepted_one = true;
                    inform.response.encode()?.into_bytes()
                }
                Ok(NotificationProcessResult::InformTooBig { response })
                | Ok(NotificationProcessResult::UnknownPduHandler { report: response }) => {
                    response.map(|reply| reply.bytes)
                }
                Ok(NotificationProcessResult::UsmFailed { failure, report }) => {
                    eprintln!("USM failure: {failure:?}");
                    // Reply IDs refer to the original input, even if a Report encodes zero.
                    report.map(|reply| reply.bytes)
                }
                Ok(_) => None,
                Err(error) => {
                    eprintln!("Invalid input: {error}");
                    None
                }
            }
        } else {
            // With no selected tenant, this endpoint advertises its shared engine.
            match engine.report_unknown_engine(input, DecodeConfig::DEFAULT) {
                Ok(report) => report,
                Err(error) => {
                    eprintln!("Invalid discovery input: {error}");
                    None
                }
            }
        };
        if let Some(response) = response {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                socket.send_to(&response, peer),
            )
            .await??;
        }
        if accepted_one {
            break;
        }
    }
    Ok(())
}

async fn persist(
    log: &std::path::Path,
    tenant: &str,
    event: ProcessedNotification,
) -> std::io::Result<()> {
    // Include the peer and original datagram length alongside its decoded contents.
    notification_log::append(
        log.to_owned(),
        format!(
            "{tenant} {:?} {:?} {:?}",
            event.wire_identity, event.receive_info, event.notification
        ),
    )
    .await
}
