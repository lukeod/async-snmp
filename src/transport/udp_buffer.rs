//! Reserve OpenBSD kernel queue space for one configured UDP datagram.

use std::{io, mem::size_of, net::SocketAddr};

use socket2::{SockRef, Socket};
use tokio::net::UdpSocket;

use crate::{Error, Result};

pub(super) fn prepare_owned(
    socket: &UdpSocket,
    local: SocketAddr,
    receive_capacity: usize,
    send_capacity: usize,
    usage: super::udp::UdpUse,
) -> Result<()> {
    // sosend charges the outgoing control message against SO_SNDBUF.
    // sbappendaddr also charges the sender sockaddr against SO_RCVBUF.
    let (address_len, control_len) = if local.is_ipv4() {
        (
            size_of::<libc::sockaddr_in>(),
            cmsg_space::<libc::in_addr>(),
        )
    } else {
        (
            size_of::<libc::sockaddr_in6>(),
            cmsg_space::<libc::in6_pktinfo>(),
        )
    };
    let packet_info = if matches!(usage, super::udp::UdpUse::Listening) {
        control_len
    } else {
        0
    };
    // An owned full-size listener also accepts the larger native IPv6 UDP
    // payload (65,535 bytes minus the 8-byte UDP header).
    let receive_payload = if local.is_ipv6() && receive_capacity == crate::MAX_UDP_PAYLOAD {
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
        if effective < required {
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
        receive_payload + address_len + packet_info,
        Socket::recv_buffer_size,
        Socket::set_recv_buffer_size,
    )?;
    if send_capacity > 0 {
        ensure(
            "send",
            send_capacity,
            send_capacity + packet_info,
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
    async fn adoption_preserves_queues_smaller_than_the_declared_capacities() {
        for usage in [
            super::super::udp::UdpUse::Polling,
            super::super::udp::UdpUse::Listening,
        ] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let options = SockRef::from(&socket);
            options.set_recv_buffer_size(1024).unwrap();
            options.set_send_buffer_size(1024).unwrap();
            let receive_queue = options.recv_buffer_size().unwrap();
            let send_queue = options.send_buffer_size().unwrap();
            assert!(receive_queue < 8192 && send_queue < 4096);

            let (endpoint, _runner) = crate::UdpEndpointBuilder::from_socket(socket, 8192, 4096)
                .prepare_socket(usage)
                .await
                .unwrap()
                .into_parts();
            let peer = endpoint.handle(endpoint.local_addr()).unwrap();
            assert_eq!(peer.receive_limits().advertised().as_usize(), 8192);
            assert_eq!(peer.send_capacity(), 4096);
            endpoint.test_responder().test_socket(|socket| {
                let options = SockRef::from(socket);
                assert_eq!(options.recv_buffer_size().unwrap(), receive_queue);
                assert_eq!(options.send_buffer_size().unwrap(), send_queue);
            });
        }
    }
}
