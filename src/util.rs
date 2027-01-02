//! Internal utilities.

use std::hash::{BuildHasher, Hash, RandomState};
use std::io;
use std::net::SocketAddr;
use std::sync::LazyLock;

use crate::Community;
use bytes::Bytes;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use crate::error::{Error, Result};
use crate::v3::{AuthoritativeEngine, DesSaltState, SaltCounter};

/// Mix credential fields before passing anything to a caller's Hasher.
/// One seed keeps ordering and hashing consistent across threads. This is
/// ordinary collection hashing. Always check the full value for equality.
pub(crate) fn credential_hash(value: impl Hash) -> u64 {
    static STATE: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    STATE.hash_one(value)
}

/// Behavior when no community strings are configured for an inbound role.
#[derive(Clone, Copy)]
pub(crate) enum EmptyCommunityPolicy {
    Allow,
    #[cfg(feature = "agent")]
    Deny,
}

/// Compare a community against every configured value without early return.
pub(crate) fn community_matches(
    configured: &[Community],
    community: &[u8],
    empty_policy: EmptyCommunityPolicy,
) -> bool {
    if configured.is_empty() {
        return matches!(empty_policy, EmptyCommunityPolicy::Allow);
    }

    let mut valid = false;
    for candidate in configured {
        if candidate.matches(community) {
            valid = true;
        }
    }
    valid
}

/// Managed agents defer the persisted clock read until the listeners bind.
/// Receivers check the clock while validating their configuration.
#[derive(Clone, Copy)]
pub(crate) enum ListenerRole {
    #[cfg(feature = "agent")]
    Agent,
    Receiver,
}

/// Authoritative state and local privacy requirements checked before binding.
pub(crate) struct ValidatedAuthoritativeEngine {
    local_engine: Option<crate::LocalEngine>,
    authoritative_engine: Option<AuthoritativeEngine>,
    des_salt_state: Option<DesSaltState>,
    engine_boots: Option<u32>,
    uses_aes: bool,
}

impl ValidatedAuthoritativeEngine {
    pub(crate) fn new(
        role: ListenerRole,
        local_engine: Option<crate::LocalEngine>,
        mut authoritative_engine: Option<AuthoritativeEngine>,
        mut des_salt_state: Option<DesSaltState>,
        security_context: &crate::UsmSecurityContext,
        requires_engine: bool,
    ) -> Result<Self> {
        if let Some(engine) = &local_engine {
            if authoritative_engine.is_some() || des_salt_state.is_some() {
                return Err(Error::Config(
                    "local_engine conflicts with authoritative_engine or des_salt_state".into(),
                )
                .boxed());
            }
            authoritative_engine = engine.authoritative_engine().cloned();
            des_salt_state = engine.des_salt_state();
        }

        let (name, purpose) = match role {
            #[cfg(feature = "agent")]
            ListenerRole::Agent => ("agent", "agent roles"),
            ListenerRole::Receiver => ("receiver", "notification receiving"),
        };
        let local_id = authoritative_engine
            .as_ref()
            .map_or(&[][..], |engine| engine.engine_id());
        let mut uses_des = false;
        let mut uses_aes = false;
        for user in security_context.snapshot().local_values(local_id) {
            match user.priv_protocol() {
                Some(protocol) if protocol.is_des_family() => uses_des = true,
                Some(_) => uses_aes = true,
                None => {}
            }
        }
        if uses_des {
            let state = des_salt_state.as_ref().ok_or_else(|| {
                Error::Config(
                    format!("durable DES sender state is required for DES/3DES {purpose}").into(),
                )
                .boxed()
            })?;
            if let Some(engine) = &authoritative_engine
                && engine.engine_boots() != state.engine_boots()
            {
                return Err(Error::Config(
                    format!("DES sender boots must match the {name} authoritative engine boots")
                        .into(),
                )
                .boxed());
            }
        }
        let engine_boots = match (&authoritative_engine, role) {
            (Some(engine), ListenerRole::Receiver) => Some(engine.current_boots_time()?.0),
            (None, _) if requires_engine => {
                return Err(Error::Config(
                    format!("authoritative engine state is required for SNMPv3 {purpose}").into(),
                )
                .boxed());
            }
            _ => None,
        };
        Ok(Self {
            local_engine,
            authoritative_engine,
            des_salt_state,
            engine_boots,
            uses_aes,
        })
    }

    pub(crate) fn prepare(
        self,
        generate_engine_id: impl FnOnce() -> Result<Bytes>,
        create_salt_counter: impl FnOnce() -> Result<SaltCounter>,
    ) -> Result<crate::LocalEngine> {
        // A deferred clock check also applies to a shared authoritative engine.
        let boots = match (&self.authoritative_engine, self.engine_boots) {
            (Some(engine), None) => engine.current_boots_time()?.0,
            (_, Some(boots)) => boots,
            (None, None) => 1,
        };
        let engine = match self.local_engine {
            Some(engine) => engine,
            None => {
                let id = match &self.authoritative_engine {
                    Some(engine) => Bytes::copy_from_slice(engine.engine_id()),
                    None => generate_engine_id()?,
                };
                crate::LocalEngine::from_prepared(
                    self.authoritative_engine,
                    id,
                    boots,
                    None,
                    self.des_salt_state,
                )
            }
        };
        if self.uses_aes {
            engine.ensure_salt_counter(create_salt_counter)?;
        }
        Ok(engine)
    }
}

// OpenBSD permanently separates native IPv4 and IPv6 sockets.
pub(crate) const UDP_IPV6_ONLY: bool = cfg!(target_os = "openbsd");

/// Create and bind a UDP socket with optional buffer sizes.
///
/// IPv6 wildcard binds request dual-stack operation on systems that support it.
/// OpenBSD serves IPv4 and native IPv6 on separate sockets.
///
/// # Arguments
///
/// * `addr` - The socket address to bind to. Should match the target address family.
/// * `recv_buffer_size` - Optional receive buffer size (`SO_RCVBUF`). The kernel may cap
///   this at `net.core.rmem_max`. Larger buffers prevent packet loss during bursts.
/// * `send_buffer_size` - Optional send buffer size (`SO_SNDBUF`). The kernel may cap
///   this at `net.core.wmem_max`.
///
/// # Returns
///
/// A tokio `UdpSocket` bound to the specified address.
pub(crate) async fn bind_udp_socket(
    addr: SocketAddr,
    recv_buffer_size: Option<usize>,
    send_buffer_size: Option<usize>,
) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };

    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    if addr.is_ipv6() && !UDP_IPV6_ONLY {
        socket.set_only_v6(false)?;
    }

    // Set buffer sizes if requested (kernel may cap at rmem_max/wmem_max)
    if let Some(size) = recv_buffer_size {
        let _ = socket.set_recv_buffer_size(size);
    }
    if let Some(size) = send_buffer_size {
        let _ = socket.set_send_buffer_size(size);
    }

    // Set non-blocking before converting to tokio socket
    socket.set_nonblocking(true)?;

    // Leave SO_REUSEADDR off. Linux can otherwise assign the same ephemeral
    // port to two live sockets and deliver replies to the wrong endpoint.
    socket.bind(&addr.into())?;

    UdpSocket::from_std(socket.into())
}

#[cfg(test)]
pub(crate) fn reusable_udp_socket() -> UdpSocket {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    socket.set_reuse_address(true).unwrap();
    socket.set_nonblocking(true).unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    socket.bind(&addr.into()).unwrap();
    UdpSocket::from_std(socket.into()).unwrap()
}

#[cfg(test)]
pub(crate) struct TraceCaptureGuard {
    _default: tracing::subscriber::DefaultGuard,
    _inactive: tracing::Dispatch,
}

#[cfg(test)]
pub(crate) fn capture_traces() -> (tempfile::NamedTempFile, TraceCaptureGuard) {
    // Keep two dispatchers registered so another test reaching a callsite
    // without a subscriber cannot cache disabled interest for this capture.
    let inactive = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_max_level(tracing::level_filters::LevelFilter::OFF)
            .finish(),
    );
    let output = tempfile::NamedTempFile::new().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(output.reopen().unwrap())
        .finish();
    let guard = TraceCaptureGuard {
        _default: tracing::subscriber::set_default(subscriber),
        _inactive: inactive,
    };
    (output, guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_bind_udp_socket_ipv4() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let socket = bind_udp_socket(addr, None, None).await.unwrap();
        let local = socket.local_addr().unwrap();
        assert!(local.is_ipv4());
        assert_ne!(local.port(), 0);
    }

    #[tokio::test]
    async fn test_bind_udp_socket_ipv6() {
        let addr: SocketAddr = "[::1]:0".parse().unwrap();
        let socket = bind_udp_socket(addr, None, None).await.unwrap();
        let local = socket.local_addr().unwrap();
        assert!(local.is_ipv6());
        assert_ne!(local.port(), 0);
    }

    #[tokio::test]
    async fn test_bind_udp_socket_with_buffer_size() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let socket = bind_udp_socket(addr, Some(1024 * 1024), None)
            .await
            .unwrap();
        let local = socket.local_addr().unwrap();
        assert!(local.is_ipv4());
        assert_ne!(local.port(), 0);
    }
}
