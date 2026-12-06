//! Internal utilities.

use std::io;
use std::net::SocketAddr;

use crate::Community;
use bytes::Bytes;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use crate::error::{Error, Result};
use crate::v3::AuthoritativeEngine;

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

/// Prepared authoritative engine state for an inbound role.
pub(crate) struct PreparedAuthoritativeEngine {
    pub(crate) authoritative_engine: Option<AuthoritativeEngine>,
    pub(crate) engine_id: Bytes,
    pub(crate) engine_boots: u32,
}

/// Validated authoritative engine state awaiting an engine ID.
pub(crate) struct ValidatedAuthoritativeEngine {
    authoritative_engine: Option<AuthoritativeEngine>,
    configured_engine: Option<(Bytes, u32)>,
}

impl ValidatedAuthoritativeEngine {
    pub(crate) fn new(
        authoritative_engine: Option<AuthoritativeEngine>,
        requires_engine: bool,
        missing_engine_context: &str,
        defer_engine_time: bool,
    ) -> Result<Self> {
        let configured_engine = match &authoritative_engine {
            Some(engine) if !defer_engine_time => Some(Self::read_engine(engine)?),
            None if requires_engine => {
                return Err(Error::Config(missing_engine_context.into()).boxed());
            }
            _ => None,
        };
        Ok(Self {
            authoritative_engine,
            configured_engine,
        })
    }

    fn read_engine(engine: &AuthoritativeEngine) -> Result<(Bytes, u32)> {
        let (engine_boots, _) = engine.current_boots_time()?;
        Ok((Bytes::copy_from_slice(engine.engine_id()), engine_boots))
    }

    /// Finish preparation, generating an engine ID only when none was configured.
    pub(crate) fn prepare(
        self,
        generate_engine_id: impl FnOnce() -> Result<Bytes>,
    ) -> Result<PreparedAuthoritativeEngine> {
        let (engine_id, engine_boots) = match self.configured_engine {
            Some(configured) => configured,
            None => match &self.authoritative_engine {
                Some(engine) => Self::read_engine(engine)?,
                None => (generate_engine_id()?, 1),
            },
        };

        Ok(PreparedAuthoritativeEngine {
            authoritative_engine: self.authoritative_engine,
            engine_id,
            engine_boots,
        })
    }
}

/// Create and bind a UDP socket with optional buffer sizes.
///
/// For IPv6 addresses, sets `IPV6_V6ONLY = false` to enable dual-stack mode
/// where supported (Linux). On macOS/BSD this flag may be ignored.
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
    reuse_address: bool,
) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };

    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    // For IPv6 sockets, attempt dual-stack mode. This works on Linux but
    // macOS/BSD may ignore it (IPV6_V6ONLY defaults to true on those platforms).
    if addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }

    // SO_REUSEADDR allows another process to bind the same port and steal traffic.
    // Only enable for client sockets (ephemeral ports) where it helps with quick
    // restarts. Agent and notification listener sockets should not set this to
    // prevent port hijacking.
    if reuse_address {
        socket.set_reuse_address(true)?;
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

    socket.bind(&addr.into())?;

    UdpSocket::from_std(socket.into())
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
        let socket = bind_udp_socket(addr, None, None, true).await.unwrap();
        let local = socket.local_addr().unwrap();
        assert!(local.is_ipv4());
        assert_ne!(local.port(), 0);
    }

    #[tokio::test]
    async fn test_bind_udp_socket_ipv6() {
        let addr: SocketAddr = "[::1]:0".parse().unwrap();
        let socket = bind_udp_socket(addr, None, None, true).await.unwrap();
        let local = socket.local_addr().unwrap();
        assert!(local.is_ipv6());
        assert_ne!(local.port(), 0);
    }

    #[tokio::test]
    async fn test_bind_udp_socket_with_buffer_size() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let socket = bind_udp_socket(addr, Some(1024 * 1024), None, true)
            .await
            .unwrap();
        let local = socket.local_addr().unwrap();
        assert!(local.is_ipv4());
        assert_ne!(local.port(), 0);
    }
}
