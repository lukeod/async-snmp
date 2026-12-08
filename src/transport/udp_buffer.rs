//! Reserve OpenBSD kernel queue space for one configured UDP datagram.

use std::{io, mem::size_of, net::SocketAddr};

use socket2::{SockRef, Socket};
use tokio::net::UdpSocket;

use crate::{Error, Result};

// OpenBSD can enable ancillary options before pledge that cannot be queried
// with the inet promise. Budget the fixed control records emitted by
// ip_savecontrol/ip6_savecontrol and udp_sbappend, including alignment.
// IP_RECVIF carries a variable-length sockaddr_dl with an 8-bit sdl_len.
pub(crate) const IPV4_RECEIVE_CONTROL: usize = cmsg_space::<libc::timeval>()
    + cmsg_space::<libc::in_addr>()
    + cmsg_space::<[u8; u8::MAX as usize]>()
    + cmsg_space::<u8>() // TTL
    + cmsg_space::<u32>() // routing table
    + cmsg_space::<u16>() // destination port
    + cmsg_space::<u32>(); // IPsec flow info
pub(crate) const IPV6_RECEIVE_CONTROL: usize = cmsg_space::<libc::timeval>()
    + cmsg_space::<libc::in6_pktinfo>()
    + cmsg_space::<libc::c_int>() // hop limit
    + cmsg_space::<libc::c_int>() // traffic class
    + cmsg_space::<u16>() // destination port
    + cmsg_space::<u32>(); // IPsec flow info

pub(super) fn prepare(
    socket: &UdpSocket,
    local: SocketAddr,
    adopted: bool,
    receive_capacity: usize,
    send_capacity: usize,
    usage: super::udp::UdpUse,
) -> Result<()> {
    // sosend charges the outgoing control message against SO_SNDBUF.
    // sbappendaddr also charges the sender sockaddr against SO_RCVBUF.
    let (address_len, control_len, adopted_control) = if local.is_ipv4() {
        (
            size_of::<libc::sockaddr_in>(),
            cmsg_space::<libc::in_addr>(),
            IPV4_RECEIVE_CONTROL,
        )
    } else {
        (
            size_of::<libc::sockaddr_in6>(),
            cmsg_space::<libc::in6_pktinfo>(),
            IPV6_RECEIVE_CONTROL,
        )
    };
    let reply_control = if matches!(usage, super::udp::UdpUse::Listening) {
        control_len
    } else {
        0
    };
    let receive_control = if adopted {
        adopted_control
    } else {
        reply_control
    };
    // An owned full-size listener also accepts the larger native IPv6 UDP
    // payload (65,535 bytes minus the 8-byte UDP header).
    let receive_payload =
        if !adopted && local.is_ipv6() && receive_capacity == crate::MAX_UDP_PAYLOAD {
            u16::MAX as usize - 8
        } else {
            receive_capacity
        };
    let socket = SockRef::from(socket);
    let ensure = |direction,
                  payload,
                  required,
                  get: fn(&Socket) -> io::Result<usize>,
                  set: fn(&Socket, usize) -> io::Result<()>|
     -> Result<()> {
        let network_error = |source| {
            Error::Network {
                target: local,
                source,
            }
            .boxed()
        };
        let mut effective = get(&socket).map_err(network_error)?;
        if !adopted && effective < required {
            // The earlier burst preference may have exceeded the kernel's
            // maximum. Retry just the minimum and check the effective value.
            if let Err(error) = set(&socket, required) {
                tracing::debug!(target: "async_snmp::udp", %local, direction, %error, "UDP queue reservation failed");
            }
            effective = get(&socket).map_err(network_error)?;
        }
        if effective < required {
            return Err(Error::Config(format!(
                "UDP {direction} capacity {payload} on {local} requires a {direction} queue of at least {required} bytes including socket metadata (effective queue is {effective} bytes)"
            ).into()).boxed());
        }
        Ok(())
    };
    ensure(
        "receive",
        receive_capacity,
        receive_payload + address_len + receive_control,
        Socket::recv_buffer_size,
        Socket::set_recv_buffer_size,
    )?;
    if send_capacity > 0 {
        ensure(
            "send",
            send_capacity,
            send_capacity + reply_control,
            Socket::send_buffer_size,
            Socket::set_send_buffer_size,
        )?;
    }
    Ok(())
}

#[allow(unsafe_code)]
const fn cmsg_space<T>() -> usize {
    // SAFETY: CMSG_SPACE only calculates an aligned length for a fixed-size
    // native ancillary payload.
    unsafe { libc::CMSG_SPACE(size_of::<T>() as _) as usize }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn owned_queues_cover_payload_address_and_control_bytes() {
        for (bind, send_control, receive_overhead) in [
            (
                "0.0.0.0:0",
                cmsg_space::<libc::in_addr>(),
                std::mem::size_of::<libc::sockaddr_in>() + cmsg_space::<libc::in_addr>(),
            ),
            (
                "[::]:0",
                cmsg_space::<libc::in6_pktinfo>(),
                std::mem::size_of::<libc::sockaddr_in6>() + cmsg_space::<libc::in6_pktinfo>(),
            ),
        ] {
            let (endpoint, _runner) = crate::UdpEndpoint::builder()
                .bind(bind)
                .receive_capacity(4096)
                .send_capacity(2048)
                .recv_buffer_size(1)
                .send_buffer_size(1)
                .prepare_socket(super::super::udp::UdpUse::Listening)
                .await
                .unwrap()
                .into_parts();
            endpoint.test_responder().test_socket(|socket| {
                let socket = SockRef::from(socket);
                assert!(socket.recv_buffer_size().unwrap() >= 4096 + receive_overhead);
                assert!(socket.send_buffer_size().unwrap() >= 2048 + send_control);
            });
        }
    }

    #[tokio::test]
    async fn adoption_checks_each_queue_without_modifying_it() {
        let receive = 4096 + std::mem::size_of::<libc::sockaddr_in>() + IPV4_RECEIVE_CONTROL;
        let send = 8192 + cmsg_space::<libc::in_addr>();
        for (rx, tx, failure) in [
            (receive - 1, send, Some("receive capacity 4096")),
            (receive, send - 1, Some("send capacity 8192")),
            (receive, send, None),
        ] {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let options = SockRef::from(&socket);
            options.set_recv_buffer_size(rx).unwrap();
            options.set_send_buffer_size(tx).unwrap();
            let result = crate::UdpEndpoint::builder()
                .from_socket(UdpSocket::from_std(socket.try_clone().unwrap()).unwrap())
                .receive_capacity(4096)
                .send_capacity(8192)
                .prepare_socket(super::super::udp::UdpUse::Listening)
                .await;
            match failure {
                Some(direction) => {
                    let error = result
                        .err()
                        .expect("queue below required capacity")
                        .to_string();
                    assert!(error.contains(direction), "{error}");
                    let actual = if tx < send { tx } else { rx };
                    assert!(
                        error.contains(&format!("effective queue is {actual}")),
                        "{error}"
                    );
                }
                None => {
                    drop(result.unwrap());
                }
            }
            assert_eq!(options.recv_buffer_size().unwrap(), rx);
            assert_eq!(options.send_buffer_size().unwrap(), tx);
        }
    }
}
