//! Destination-aware UDP receive and response support.
//!
//! Packet-info ancillary data is used on Linux, Android, Apple platforms,
//! Windows, FreeBSD, NetBSD, OpenBSD, and DragonFly BSD when the socket accepts
//! the relevant option. Other platforms do not provide an implementation here.
//! If metadata setup fails, listeners report it and continue receiving. OpenBSD
//! uses recvmsg even then so message flags can still identify group traffic.

use std::future::poll_fn;
use std::io;
#[cfg(any(windows, all(test, target_os = "openbsd")))]
use std::net::Ipv4Addr;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::task::{Poll, ready};

use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

/// Metadata needed to reply to a received datagram.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReceivedDatagram {
    pub(crate) len: usize,
    pub(crate) source: SocketAddr,
    pub(crate) metadata: ReceiveMetadata,
}

/// Facts supplied by the kernel for one datagram. An adopted socket may have
/// queued an interface or group indication before destination reporting began.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ReceiveMetadata {
    pub(crate) destination: Option<IpAddr>,
    pub(crate) interface_index: u32,
    /// The kernel identified a multicast or broadcast datagram, including a
    /// subnet-directed IPv4 broadcast that cannot be recognized by its address.
    received_as_group: bool,
}

impl ReceiveMetadata {
    #[cfg(any(test, windows))]
    fn new(ip: IpAddr, interface_index: u32) -> Self {
        Self {
            destination: Some(ip),
            interface_index,
            ..Self::default()
        }
    }

    fn reply_source(self, bound: IpAddr) -> io::Result<Option<PacketSource>> {
        let bound = bound.to_canonical();
        if group_address(bound) {
            return Err(no_unicast_source());
        }
        if self.received_as_group || self.destination.is_some_and(group_address) {
            // The kernel can choose an ordinary source on a wildcard bind.
            // A concrete IPv4 bind could itself be the directed broadcast.
            return if bound.is_unspecified() {
                Ok(None)
            } else {
                Err(no_unicast_source())
            };
        }
        if !bound.is_unspecified() {
            // A concrete unicast bind already selects the correct IP and port.
            return Ok(None);
        }
        Ok(self
            .destination
            .filter(|ip| !ip.to_canonical().is_unspecified())
            .map(|ip| {
                let interface_index = match ip {
                    IpAddr::V6(ip) if ip.is_unicast_link_local() => self.interface_index,
                    _ => 0,
                };
                PacketSource {
                    ip,
                    interface_index,
                }
            }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PacketSource {
    ip: IpAddr,
    interface_index: u32,
}

fn no_unicast_source() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "no ordinary local address available for UDP send",
    )
}

fn group_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_multicast() || ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_multicast(),
    }
}

/// Closeable UDP socket with destination-aware datagram receives and replies.
#[derive(Debug)]
pub(crate) struct UdpResponder {
    socket: Mutex<Option<UdpSocket>>,
    writer: tokio::sync::Mutex<()>,
    shutdown: CancellationToken,
    observation: crate::transport::observation::Observation,
    packet_info: bool,
}

impl UdpResponder {
    pub(crate) fn with_observation(
        mut self,
        observation: crate::transport::observation::Observation,
    ) -> Self {
        self.observation = observation;
        self
    }
    pub(crate) fn observation(&self) -> &crate::transport::observation::Observation {
        &self.observation
    }

    pub(crate) fn peer_only(socket: UdpSocket) -> Self {
        Self::with_socket(Some(socket), false)
    }

    pub(crate) fn new(socket: UdpSocket) -> Self {
        let result = platform::enable_packet_info(&socket);
        Self::from_setup_result(socket, result)
    }

    fn from_setup_result(socket: UdpSocket, result: io::Result<()>) -> Self {
        if let Err(error) = &result {
            tracing::warn!(
                target: "async_snmp::udp",
                %error,
                local_addr = ?socket.local_addr().ok(),
                "UDP destination metadata unavailable"
            );
        }
        Self::with_socket(Some(socket), result.is_ok() || cfg!(target_os = "openbsd"))
    }

    fn with_socket(socket: Option<UdpSocket>, packet_info: bool) -> Self {
        Self {
            socket: Mutex::new(socket),
            writer: tokio::sync::Mutex::new(()),
            shutdown: CancellationToken::new(),
            observation: Default::default(),
            packet_info,
        }
    }

    pub(crate) fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }

    pub(crate) fn close(&self) {
        self.shutdown.cancel();
        // Take under the same lock as any pending nonblocking syscall. No
        // endpoint or reply route can keep the socket alive across a poll.
        drop(self.socket.lock().unwrap().take());
    }

    #[cfg(test)]
    pub(crate) fn test_socket<T>(&self, inspect: impl FnOnce(&UdpSocket) -> T) -> T {
        inspect(self.socket.lock().unwrap().as_ref().unwrap())
    }

    /// Receive one datagram and, when available, its destination address.
    pub(crate) async fn recv(&self, buf: &mut [u8]) -> io::Result<ReceivedDatagram> {
        poll_fn(|cx| {
            let socket = self.socket.lock().unwrap();
            let socket = socket.as_ref().ok_or_else(closed_socket)?;
            loop {
                ready!(socket.poll_recv_ready(cx))?;
                let received = if self.packet_info {
                    socket.try_io(tokio::io::Interest::READABLE, || {
                        platform::recv_with_packet_info(socket, buf, &self.observation)
                    })
                } else {
                    socket.try_recv_from(buf).map(|(len, source)| {
                        self.observation.read(len);
                        ReceivedDatagram {
                            len,
                            source,
                            metadata: ReceiveMetadata::default(),
                        }
                    })
                };
                match received {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    result => return Poll::Ready(result),
                }
            }
        })
        .await
    }

    pub(crate) async fn send_to(
        &self,
        data: &[u8],
        local: SocketAddr,
        peer: SocketAddr,
    ) -> crate::Result<()> {
        self.complete_send(peer, async {
            if group_address(local.ip()) {
                return Err(no_unicast_source());
            }
            self.send_plain(data, peer).await
        })
        .await
    }

    pub(crate) async fn reply_to(
        &self,
        data: &[u8],
        local: SocketAddr,
        received: ReceivedDatagram,
    ) -> crate::Result<()> {
        self.complete_send(received.source, async {
            match received.metadata.reply_source(local.ip())? {
                Some(source) => self.send_with_source(data, received.source, source).await,
                None => self.send_plain(data, received.source).await,
            }
        })
        .await
    }

    async fn complete_send(
        &self,
        destination: SocketAddr,
        send: impl std::future::Future<Output = io::Result<()>>,
    ) -> crate::Result<()> {
        let closed = || {
            crate::Error::Closed {
                target: destination,
            }
            .boxed()
        };
        tokio::select! {
            biased;
            () = self.shutdown.cancelled() => Err(closed()),
            result = send => result.map_err(|source| {
                if source.get_ref().is_some_and(|error| error.is::<UdpEndpointClosed>()) {
                    closed()
                } else {
                    crate::Error::Network { target: destination, source }.boxed()
                }
            }),
        }
    }

    async fn send_with_source(
        &self,
        data: &[u8],
        destination: SocketAddr,
        source: PacketSource,
    ) -> io::Result<()> {
        self.write(|socket| {
            socket.try_io(tokio::io::Interest::WRITABLE, || {
                platform::send_with_source(socket, data, destination, source, &self.observation)
            })
        })
        .await
    }

    async fn send_plain(&self, data: &[u8], destination: SocketAddr) -> io::Result<()> {
        self.write(|socket| {
            let written = socket.try_send_to(data, destination)?;
            self.observation.written(written);
            if written != data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "UDP send wrote a partial datagram",
                ));
            }
            Ok(())
        })
        .await
    }

    async fn write(&self, mut send: impl FnMut(&UdpSocket) -> io::Result<()>) -> io::Result<()> {
        // poll_send_ready stores a single waker. Serialize readiness polling
        // across direct sends and replies, without keeping the socket locked
        // when a writer yields.
        let _writer = self.writer.lock().await;
        poll_fn(|cx| {
            let socket = self.socket.lock().unwrap();
            if self.shutdown.is_cancelled() {
                return Poll::Ready(Err(closed_socket()));
            }
            let socket = socket.as_ref().ok_or_else(closed_socket)?;
            loop {
                ready!(socket.poll_send_ready(cx))?;
                match send(socket) {
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    result => return Poll::Ready(result),
                }
            }
        })
        .await
    }
}

#[derive(Debug, thiserror::Error)]
#[error("UDP endpoint is closed")]
struct UdpEndpointClosed;

fn closed_socket() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, UdpEndpointClosed)
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
mod unix_receive;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
    target_os = "freebsd",
))]
mod platform {
    use std::io::IoSlice;
    use std::os::fd::AsRawFd;

    use nix::libc;
    use nix::sys::socket::{
        ControlMessage, MsgFlags, SockaddrStorage, sendmsg, setsockopt, sockopt::Ipv6RecvPacketInfo,
    };

    use super::*;

    pub(super) fn enable_packet_info(socket: &UdpSocket) -> io::Result<()> {
        if socket.local_addr()?.is_ipv4() {
            enable_ipv4_packet_info(socket)
        } else {
            setsockopt(socket, Ipv6RecvPacketInfo, &true).map_err(io::Error::from)
        }
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
    ))]
    fn enable_ipv4_packet_info(socket: &UdpSocket) -> io::Result<()> {
        setsockopt(socket, nix::sys::socket::sockopt::Ipv4PacketInfo, &true)
            .map_err(io::Error::from)
    }

    #[cfg(target_os = "freebsd")]
    fn enable_ipv4_packet_info(socket: &UdpSocket) -> io::Result<()> {
        setsockopt(socket, nix::sys::socket::sockopt::Ipv4RecvDstAddr, &true)
            .map_err(io::Error::from)?;
        setsockopt(socket, nix::sys::socket::sockopt::Ipv4RecvIf, &true).map_err(io::Error::from)
    }

    pub(super) fn recv_with_packet_info(
        socket: &UdpSocket,
        buf: &mut [u8],
        observation: &crate::transport::observation::Observation,
    ) -> io::Result<ReceivedDatagram> {
        use nix::sys::socket::cmsg_space;
        // Reserve room for packet info even when an inherited timestamp precedes it.
        const PACKET_INFO: usize = cmsg_space::<libc::in6_pktinfo>() + cmsg_space::<[i64; 2]>();
        // Linux can emit SCM_TIMESTAMPING (three time64 timespecs) in addition
        // to SCM_TIMESTAMPNS before the IPv4 or IPv6 packet-info record.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const CONTROL: usize = PACKET_INFO + cmsg_space::<[[i64; 2]; 3]>();
        #[cfg(target_os = "freebsd")]
        const CONTROL: usize = PACKET_INFO + cmsg_space::<libc::sockaddr_dl>();
        #[cfg(target_vendor = "apple")]
        const CONTROL: usize = PACKET_INFO;
        super::unix_receive::recv_with_control::<CONTROL>(socket, buf, observation)
    }

    pub(super) fn send_with_source(
        socket: &UdpSocket,
        data: &[u8],
        destination: SocketAddr,
        source: PacketSource,
        observation: &crate::transport::observation::Observation,
    ) -> io::Result<()> {
        let destination = SockaddrStorage::from(destination);
        let iov = [IoSlice::new(data)];
        let sent = match source.ip {
            IpAddr::V4(ip) => send_ipv4(socket, &iov, &destination, ip),
            IpAddr::V6(ip) => {
                let info = libc::in6_pktinfo {
                    ipi6_ifindex: c_interface_index(source.interface_index),
                    ipi6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                };
                sendmsg(
                    socket.as_raw_fd(),
                    &iov,
                    &[ControlMessage::Ipv6PacketInfo(&info)],
                    MsgFlags::empty(),
                    Some(&destination),
                )
            }
        }
        .map_err(io::Error::from)?;
        observation.written(sent);
        if sent != data.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "UDP send wrote a partial datagram",
            ));
        }
        Ok(())
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
    ))]
    fn send_ipv4(
        socket: &UdpSocket,
        iov: &[IoSlice<'_>],
        destination: &SockaddrStorage,
        ip: std::net::Ipv4Addr,
    ) -> nix::Result<usize> {
        let info = libc::in_pktinfo {
            ipi_ifindex: 0,
            ipi_spec_dst: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            ipi_addr: libc::in_addr { s_addr: 0 },
        };
        sendmsg(
            socket.as_raw_fd(),
            iov,
            &[ControlMessage::Ipv4PacketInfo(&info)],
            MsgFlags::empty(),
            Some(destination),
        )
    }

    #[cfg(target_os = "freebsd")]
    fn send_ipv4(
        socket: &UdpSocket,
        iov: &[IoSlice<'_>],
        destination: &SockaddrStorage,
        ip: std::net::Ipv4Addr,
    ) -> nix::Result<usize> {
        let addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        };
        sendmsg(
            socket.as_raw_fd(),
            iov,
            &[ControlMessage::Ipv4SendSrcAddr(&addr)],
            MsgFlags::empty(),
            Some(destination),
        )
    }

    fn c_interface_index<T>(index: u32) -> T
    where
        T: TryFrom<u32> + Default,
    {
        T::try_from(index).unwrap_or_default()
    }
}

#[cfg(any(target_os = "dragonfly", target_os = "netbsd", target_os = "openbsd"))]
// These BSDs expose the required ancillary ABI through libc, while nix's
// `net` feature is not currently portable to all three targets.
mod platform {
    use std::mem;
    use std::os::fd::AsRawFd;
    use std::ptr;

    use super::*;

    const CONTROL_LEN: usize = 128;
    #[cfg(target_os = "openbsd")]
    const RECEIVE_CONTROL_LEN: usize = {
        use crate::transport::udp_buffer::{IPV4_RECEIVE_CONTROL, IPV6_RECEIVE_CONTROL};
        assert!(IPV4_RECEIVE_CONTROL >= IPV6_RECEIVE_CONTROL);
        IPV4_RECEIVE_CONTROL
    };
    #[cfg(not(target_os = "openbsd"))]
    const RECEIVE_CONTROL_LEN: usize = CONTROL_LEN;
    const OPTION_ON: libc::c_int = 1;

    #[cfg(all(test, target_os = "openbsd"))]
    use super::unix_receive::decode_metadata;
    use super::unix_receive::{Aligned, recv_with_control};

    pub(super) fn enable_packet_info(socket: &UdpSocket) -> io::Result<()> {
        if socket.local_addr()?.is_ipv4() {
            enable_ipv4_packet_info(socket)
        } else {
            set_socket_option(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        }
    }

    #[cfg(target_os = "netbsd")]
    fn enable_ipv4_packet_info(socket: &UdpSocket) -> io::Result<()> {
        set_socket_option(socket, libc::IPPROTO_IP, libc::IP_PKTINFO)
    }

    #[cfg(target_os = "openbsd")]
    fn enable_ipv4_packet_info(socket: &UdpSocket) -> io::Result<()> {
        // IP_RECVIF aborts a process pledged to "stdio inet". Adopted sockets
        // can still supply it when the caller enabled it before pledge.
        set_socket_option(socket, libc::IPPROTO_IP, libc::IP_RECVDSTADDR)
    }

    #[cfg(target_os = "dragonfly")]
    fn enable_ipv4_packet_info(socket: &UdpSocket) -> io::Result<()> {
        set_socket_option(socket, libc::IPPROTO_IP, libc::IP_RECVDSTADDR)?;
        set_socket_option(socket, libc::IPPROTO_IP, libc::IP_RECVIF)
    }

    pub(super) fn recv_with_packet_info(
        socket: &UdpSocket,
        buf: &mut [u8],
        observation: &crate::transport::observation::Observation,
    ) -> io::Result<ReceivedDatagram> {
        recv_with_control::<RECEIVE_CONTROL_LEN>(socket, buf, observation)
    }

    #[allow(unsafe_code)]
    pub(super) fn send_with_source(
        socket: &UdpSocket,
        data: &[u8],
        destination: SocketAddr,
        source: PacketSource,
        observation: &crate::transport::observation::Observation,
    ) -> io::Result<()> {
        let destination = socket2::SockAddr::from(destination);
        let mut control = Aligned([0_u8; CONTROL_LEN]);
        let mut iov = libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        // SAFETY: an all-zero `msghdr` is valid before its pointer/length
        // fields are initialized below.
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        message.msg_name = destination.as_ptr().cast_mut().cast();
        message.msg_namelen = destination.len();
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.0.as_mut_ptr().cast();
        message.msg_controllen = CONTROL_LEN as _;

        match source.ip {
            #[cfg(target_os = "netbsd")]
            IpAddr::V4(ip) => encode_control(
                &mut message,
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                libc::in_pktinfo {
                    ipi_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    },
                    ipi_ifindex: 0,
                },
            ),
            #[cfg(any(target_os = "dragonfly", target_os = "openbsd"))]
            IpAddr::V4(ip) => encode_control(
                &mut message,
                libc::IPPROTO_IP,
                libc::IP_SENDSRCADDR,
                libc::in_addr {
                    s_addr: u32::from_ne_bytes(ip.octets()),
                },
            ),
            IpAddr::V6(ip) => encode_control(
                &mut message,
                libc::IPPROTO_IPV6,
                libc::IPV6_PKTINFO,
                libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                    ipi6_ifindex: source.interface_index,
                },
            ),
        }?;

        // SAFETY: the message's address, iovec, and control pointers all refer
        // to live immutable storage with matching lengths during the call.
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &message, 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        observation.written(sent as usize);
        if sent as usize != data.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "UDP send wrote a partial datagram",
            ));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(super) fn set_socket_option(socket: &UdpSocket, level: i32, name: i32) -> io::Result<()> {
        // SAFETY: `OPTION_ON` is live for the call and its pointer and length
        // describe one `c_int`, as required by these socket options.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&OPTION_ON as *const libc::c_int).cast(),
                mem::size_of_val(&OPTION_ON) as libc::socklen_t,
            )
        };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    #[cfg(all(test, target_os = "openbsd"))]
    #[tokio::test]
    async fn queued_ipv6_payload_survives_truncated_control_without_packet_info() {
        // A short control buffer truncates SO_TIMESTAMP like an inherited
        // IPv6 extension header without requiring privileged socket options.
        const CONTROL: usize = size_of::<libc::cmsghdr>();
        let socket = UdpSocket::bind("[::1]:0").await.unwrap();
        set_socket_option(&socket, libc::SOL_SOCKET, libc::SO_TIMESTAMP).unwrap();
        let sender = UdpSocket::bind("[::1]:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        sender.send_to(b"queued", local).await.unwrap();
        sender.send_to(b"longer", local).await.unwrap();
        socket.peek_from(&mut [0; 1]).await.unwrap();
        enable_packet_info(&socket).unwrap();

        let mut payload = [0; 6];
        let observation = Default::default();
        let received = recv_with_control::<CONTROL>(&socket, &mut payload, &observation).unwrap();
        assert_eq!(&payload[..received.len], b"queued");
        assert_eq!(received.source, sender.local_addr().unwrap());
        assert_eq!(received.metadata, ReceiveMetadata::default());

        socket.peek_from(&mut [0; 1]).await.unwrap();
        let error =
            recv_with_control::<CONTROL>(&socket, &mut payload[..1], &observation).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[cfg(all(test, target_os = "openbsd"))]
    #[test]
    #[allow(unsafe_code)]
    fn recvif_decodes_the_index_from_a_short_sockaddr_dl() {
        let group = Ipv4Addr::new(239, 1, 2, 3);
        let mut control = Aligned([0_u8; CONTROL_LEN]);
        // SAFETY: zero is valid for msghdr, and the control storage stays live
        // and aligned through both encodes and the decode.
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        message.msg_control = control.0.as_mut_ptr().cast();
        message.msg_controllen = CONTROL_LEN as _;
        encode_control(
            &mut message,
            libc::IPPROTO_IP,
            libc::IP_RECVDSTADDR,
            group.octets(),
        )
        .unwrap();
        let first_len = message.msg_controllen;
        let rest = &mut control.0[first_len as usize..];
        message.msg_control = rest.as_mut_ptr().cast();
        message.msg_controllen = rest.len() as _;

        // ip_savecontrol ends this form immediately before sdl_data.
        let mut prefix = [0_u8; mem::offset_of!(libc::sockaddr_dl, sdl_data)];
        prefix[0] = prefix.len() as u8;
        prefix[1] = libc::AF_LINK as u8;
        let offset = mem::offset_of!(libc::sockaddr_dl, sdl_index);
        prefix[offset..offset + 2].copy_from_slice(&37_u16.to_ne_bytes());
        encode_control(&mut message, libc::IPPROTO_IP, libc::IP_RECVIF, prefix).unwrap();
        message.msg_control = control.0.as_mut_ptr().cast();
        message.msg_controllen += first_len;

        let metadata = decode_metadata(
            &control.0[..message.msg_controllen as usize],
            message.msg_flags,
        );
        assert_eq!(metadata.destination, Some(IpAddr::V4(group)));
        assert_eq!(metadata.interface_index, 37);
    }

    #[allow(unsafe_code)]
    fn encode_control<T: Copy>(
        message: &mut libc::msghdr,
        level: i32,
        kind: i32,
        value: T,
    ) -> io::Result<()> {
        // This private helper receives only messages backed by the aligned,
        // writable control buffer allocated in `send_with_source`.
        // SAFETY: CMSG_SPACE performs only the platform alignment calculation.
        let required = unsafe { libc::CMSG_SPACE(mem::size_of::<T>() as _) as usize };
        if (message.msg_controllen as usize) < required {
            return Err(io::Error::other("packet-info control buffer is too small"));
        }
        // SAFETY: `message` was initialized with a live aligned control buffer
        // and its capacity was checked above.
        let control = unsafe { libc::CMSG_FIRSTHDR(message) };
        if control.is_null() {
            return Err(io::Error::other("packet-info control buffer is invalid"));
        }
        // SAFETY: `control` is non-null and the capacity check guarantees room
        // for both the header and a `T`; unaligned write handles ABI padding.
        unsafe {
            (*control).cmsg_level = level;
            (*control).cmsg_type = kind;
            (*control).cmsg_len = libc::CMSG_LEN(mem::size_of::<T>() as _) as _;
            ptr::write_unaligned(libc::CMSG_DATA(control).cast::<T>(), value);
        }
        message.msg_controllen = required as _;
        Ok(())
    }
}

#[cfg(windows)]
// Winsock exposes WSARecvMsg only as a provider extension function pointer.
// Keep the required FFI and ancillary-buffer handling confined to this module.
mod platform {
    use std::mem;
    use std::os::windows::io::AsRawSocket;
    use std::ptr;
    use std::sync::LazyLock;

    use windows_sys::Win32::Networking::WinSock;

    use super::*;

    const CONTROL_LEN: usize = 64;
    const OPTION_ON: u32 = 1;

    #[derive(Clone, Copy)]
    #[repr(align(8))]
    struct Aligned<T>(T);

    pub(super) fn enable_packet_info(socket: &UdpSocket) -> io::Result<()> {
        let recv_msg_available = RECV_MSG
            .as_ref()
            .map_err(|error| winsock_error(*error))?
            .is_some();
        if !recv_msg_available {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Winsock provider does not expose WSARecvMsg",
            ));
        }

        if socket.local_addr()?.is_ipv4() {
            set_socket_option(socket, WinSock::IPPROTO_IP, WinSock::IP_PKTINFO)?;
        } else {
            set_socket_option(socket, WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO)?;
            if !socket2::SockRef::from(socket).only_v6()? {
                set_socket_option(socket, WinSock::IPPROTO_IP, WinSock::IP_PKTINFO)?;
            }
        }
        Ok(())
    }

    pub(super) fn recv_with_packet_info(
        socket: &UdpSocket,
        buf: &mut [u8],
        observation: &crate::transport::observation::Observation,
    ) -> io::Result<ReceivedDatagram> {
        recv_with_control::<CONTROL_LEN>(socket, buf, observation)
    }

    #[allow(unsafe_code)]
    fn recv_with_control<const N: usize>(
        socket: &UdpSocket,
        buf: &mut [u8],
        observation: &crate::transport::observation::Observation,
    ) -> io::Result<ReceivedDatagram> {
        let recv_msg = RECV_MSG
            .as_ref()
            .map_err(|error| winsock_error(*error))?
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "WSARecvMsg is unavailable")
            })?;
        let mut control = Aligned([0_u8; N]);
        // SAFETY: `SOCKADDR_INET` is a C address union for which zero is a
        // valid initial state before WSARecvMsg fills it.
        let mut source: WinSock::SOCKADDR_INET = unsafe { mem::zeroed() };
        let mut data = WinSock::WSABUF {
            buf: buf.as_mut_ptr(),
            len: buf.len().try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP receive buffer is too large",
                )
            })?,
        };
        let mut message = WinSock::WSAMSG {
            name: (&mut source as *mut WinSock::SOCKADDR_INET).cast(),
            namelen: mem::size_of_val(&source) as i32,
            lpBuffers: &mut data,
            dwBufferCount: 1,
            Control: WinSock::WSABUF {
                buf: control.0.as_mut_ptr(),
                len: N as u32,
            },
            dwFlags: 0,
        };
        let mut len = 0_u32;
        // SAFETY: the provider-supplied function pointer is present, and every
        // pointer in `message` and `len` refers to live writable storage with
        // the corresponding Winsock length for the duration of the call.
        let result = unsafe {
            recv_msg(
                socket.as_raw_socket() as usize,
                &mut message,
                &mut len,
                ptr::null_mut(),
                None,
            )
        };
        if result == WinSock::SOCKET_ERROR {
            // WSAGetLastError must immediately follow the failing Winsock call;
            // GetLastError/last_os_error uses a different thread-local slot.
            let error = unsafe { WinSock::WSAGetLastError() };
            // WSAEMSGSIZE also reports ancillary-only truncation. Winsock has
            // completed this receive and the payload and peer are available.
            if error != WinSock::WSAEMSGSIZE
                || message.dwFlags & (WinSock::MSG_CTRUNC | WinSock::MSG_TRUNC)
                    != WinSock::MSG_CTRUNC
            {
                return Err(winsock_error(error));
            }
        }
        observation.read(len as usize);
        if message.dwFlags & WinSock::MSG_TRUNC != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UDP datagram exceeded its receive buffer",
            ));
        }

        // SAFETY: WSARecvMsg initialized `source` and bounded `namelen` by the
        // supplied `SOCKADDR_INET`; the destination does not overlap it.
        let source = unsafe {
            let (_, address) = socket2::SockAddr::try_init(|storage, storage_len| {
                *storage_len = message.namelen as _;
                ptr::copy_nonoverlapping(
                    (&source as *const WinSock::SOCKADDR_INET).cast::<u8>(),
                    storage.cast::<u8>(),
                    message.namelen as usize,
                );
                Ok(())
            })?;
            address.as_socket()
        }
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "received a non-IP UDP address")
        })?;

        message.Control.len = message.Control.len.min(N as u32);
        let mut metadata = decode_destination(&message).unwrap_or_default();
        metadata.received_as_group =
            message.dwFlags & (WinSock::MSG_BCAST | WinSock::MSG_MCAST) != 0;
        Ok(ReceivedDatagram {
            len: len as usize,
            source,
            metadata,
        })
    }

    #[cfg(test)]
    #[tokio::test]
    async fn ancillary_truncation_delivers_the_complete_payload_and_peer() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        enable_packet_info(&server).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender
            .send_to(b"trap", server.local_addr().unwrap())
            .await
            .unwrap();
        let mut payload = [0; 4];
        // A control header alone cannot hold the IPv4 packet-info record.
        let received = server
            .async_io(tokio::io::Interest::READABLE, || {
                recv_with_control::<{ size_of::<WinSock::CMSGHDR>() }>(
                    &server,
                    &mut payload,
                    &Default::default(),
                )
            })
            .await
            .unwrap();
        assert_eq!(&payload[..received.len], b"trap");
        assert_eq!(received.source, sender.local_addr().unwrap());
        assert_eq!(received.metadata.destination, None);
    }

    #[allow(unsafe_code)]
    pub(super) fn send_with_source(
        socket: &UdpSocket,
        data: &[u8],
        destination: SocketAddr,
        source: PacketSource,
        observation: &crate::transport::observation::Observation,
    ) -> io::Result<()> {
        let destination = socket2::SockAddr::from(destination);
        let mut control = Aligned([0_u8; CONTROL_LEN]);
        let control_len = match source.ip {
            IpAddr::V4(ip) => {
                let source_address = socket2::SockAddr::from(SocketAddr::new(IpAddr::V4(ip), 0));
                // SAFETY: socket2 constructed an AF_INET address at least as
                // large and aligned as `SOCKADDR_IN`; the value is copied.
                let source_address =
                    unsafe { ptr::read(source_address.as_ptr().cast::<WinSock::SOCKADDR_IN>()) };
                encode_control(
                    &mut control.0,
                    WinSock::IPPROTO_IP,
                    WinSock::IP_PKTINFO,
                    WinSock::IN_PKTINFO {
                        ipi_addr: source_address.sin_addr,
                        ipi_ifindex: 0,
                    },
                )
            }
            IpAddr::V6(ip) => {
                let source_address = socket2::SockAddr::from(SocketAddr::new(IpAddr::V6(ip), 0));
                // SAFETY: socket2 constructed an AF_INET6 address at least as
                // large and aligned as `SOCKADDR_IN6`; the value is copied.
                let source_address =
                    unsafe { ptr::read(source_address.as_ptr().cast::<WinSock::SOCKADDR_IN6>()) };
                encode_control(
                    &mut control.0,
                    WinSock::IPPROTO_IPV6,
                    WinSock::IPV6_PKTINFO,
                    WinSock::IN6_PKTINFO {
                        ipi6_addr: source_address.sin6_addr,
                        ipi6_ifindex: source.interface_index,
                    },
                )
            }
        }?;
        let mut buffer = WinSock::WSABUF {
            buf: data.as_ptr().cast_mut(),
            len: data.len().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "UDP datagram is too large")
            })?,
        };
        let message = WinSock::WSAMSG {
            name: destination.as_ptr().cast_mut().cast(),
            namelen: destination.len(),
            lpBuffers: &mut buffer,
            dwBufferCount: 1,
            Control: WinSock::WSABUF {
                buf: control.0.as_mut_ptr(),
                len: control_len as u32,
            },
            dwFlags: 0,
        };
        let mut sent = 0_u32;
        // SAFETY: the message address, data buffer, control buffer, and sent
        // count all refer to live storage with their exact Winsock lengths.
        let result = unsafe {
            WinSock::WSASendMsg(
                socket.as_raw_socket() as usize,
                &message,
                0,
                &mut sent,
                ptr::null_mut(),
                None,
            )
        };
        if result == WinSock::SOCKET_ERROR {
            // SAFETY: this is the immediate error query for WSASendMsg above.
            return Err(winsock_error(unsafe { WinSock::WSAGetLastError() }));
        }
        observation.written(sent as usize);
        if sent as usize != data.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "UDP send wrote a partial datagram",
            ));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn set_socket_option(socket: &UdpSocket, level: i32, name: i32) -> io::Result<()> {
        // SAFETY: `OPTION_ON` is live for the call and its pointer and length
        // describe the DWORD required by IP_PKTINFO/IPV6_PKTINFO.
        let result = unsafe {
            WinSock::setsockopt(
                socket.as_raw_socket() as usize,
                level,
                name,
                (&OPTION_ON as *const u32).cast(),
                mem::size_of_val(&OPTION_ON) as i32,
            )
        };
        if result == WinSock::SOCKET_ERROR {
            // SAFETY: this is the immediate error query for setsockopt above.
            Err(winsock_error(unsafe { WinSock::WSAGetLastError() }))
        } else {
            Ok(())
        }
    }

    #[allow(unsafe_code)]
    fn decode_destination(message: &WinSock::WSAMSG) -> Option<ReceiveMetadata> {
        let header_size = data_align(mem::size_of::<WinSock::CMSGHDR>());
        let mut offset = 0_usize;
        while offset.checked_add(header_size)? <= message.Control.len as usize {
            // SAFETY: the checked offset leaves a complete CMSGHDR in the live
            // control buffer; an unaligned read avoids an alignment assumption.
            let header = unsafe {
                ptr::read_unaligned(message.Control.buf.add(offset).cast::<WinSock::CMSGHDR>())
            };
            let message_len = header.cmsg_len as usize;
            if message_len < header_size
                || offset.checked_add(message_len)? > message.Control.len as usize
            {
                return None;
            }
            // SAFETY: the bounds check above proves this payload pointer lies
            // within the live control buffer.
            let payload = unsafe { message.Control.buf.add(offset + header_size) };
            match (header.cmsg_level, header.cmsg_type) {
                (WinSock::IPPROTO_IP, WinSock::IP_PKTINFO)
                    if message_len >= header_size + mem::size_of::<WinSock::IN_PKTINFO>() =>
                {
                    // SAFETY: the checked message length contains IN_PKTINFO;
                    // ancillary payload is not assumed to be aligned.
                    let info =
                        unsafe { ptr::read_unaligned(payload.cast::<WinSock::IN_PKTINFO>()) };
                    // SAFETY: the active union representation is the IPv4
                    // address written by Winsock for an IP_PKTINFO message.
                    let octets = unsafe { info.ipi_addr.S_un.S_addr }.to_ne_bytes();
                    return Some(ReceiveMetadata::new(
                        IpAddr::V4(Ipv4Addr::from(octets)),
                        info.ipi_ifindex,
                    ));
                }
                (WinSock::IPPROTO_IPV6, WinSock::IPV6_PKTINFO)
                    if message_len >= header_size + mem::size_of::<WinSock::IN6_PKTINFO>() =>
                {
                    // SAFETY: the checked message length contains IN6_PKTINFO;
                    // ancillary payload is not assumed to be aligned.
                    let info =
                        unsafe { ptr::read_unaligned(payload.cast::<WinSock::IN6_PKTINFO>()) };
                    // SAFETY: the active union representation is the byte array
                    // written by Winsock for an IPV6_PKTINFO message.
                    let address = unsafe { info.ipi6_addr.u.Byte };
                    return Some(ReceiveMetadata::new(
                        IpAddr::V6(std::net::Ipv6Addr::from(address)),
                        info.ipi6_ifindex,
                    ));
                }
                _ => {}
            }
            offset = offset.checked_add(header_align(message_len))?;
        }
        None
    }

    fn winsock_error(code: i32) -> io::Error {
        io::Error::from_raw_os_error(code)
    }

    #[allow(unsafe_code)]
    fn encode_control<T: Copy>(
        buffer: &mut [u8],
        level: i32,
        kind: i32,
        value: T,
    ) -> io::Result<usize> {
        let header_size = data_align(mem::size_of::<WinSock::CMSGHDR>());
        let message_len = header_size + mem::size_of::<T>();
        let space =
            data_align(mem::size_of::<WinSock::CMSGHDR>() + header_align(mem::size_of::<T>()));
        if buffer.len() < space {
            return Err(io::Error::other("packet-info control buffer is too small"));
        }
        let header = WinSock::CMSGHDR {
            cmsg_len: message_len,
            cmsg_level: level,
            cmsg_type: kind,
        };
        // SAFETY: the capacity check guarantees space for the CMSGHDR and `T`;
        // unaligned writes account for the byte buffer's represented alignment.
        unsafe {
            ptr::write_unaligned(buffer.as_mut_ptr().cast::<WinSock::CMSGHDR>(), header);
            ptr::write_unaligned(buffer.as_mut_ptr().add(header_size).cast::<T>(), value);
        }
        Ok(space)
    }

    const fn header_align(length: usize) -> usize {
        (length + mem::align_of::<WinSock::CMSGHDR>() - 1)
            & !(mem::align_of::<WinSock::CMSGHDR>() - 1)
    }

    const fn data_align(length: usize) -> usize {
        (length + mem::align_of::<usize>() - 1) & !(mem::align_of::<usize>() - 1)
    }

    #[allow(unsafe_code)]
    static RECV_MSG: LazyLock<Result<WinSock::LPFN_WSARECVMSG, i32>> = LazyLock::new(|| {
        // SAFETY: the arguments request an ordinary IPv4 datagram socket and
        // the returned handle is checked before use.
        let socket = unsafe { WinSock::socket(WinSock::AF_INET as i32, WinSock::SOCK_DGRAM, 0) };
        if socket == WinSock::INVALID_SOCKET {
            // SAFETY: this is the immediate error query for socket above.
            return Err(unsafe { WinSock::WSAGetLastError() });
        }
        let guid = WinSock::WSAID_WSARECVMSG;
        let mut function: WinSock::LPFN_WSARECVMSG = None;
        let mut returned = 0_u32;
        // SAFETY: all pointers reference live objects of the exact sizes passed;
        // Winsock writes only the extension function pointer and byte count.
        let result = unsafe {
            WinSock::WSAIoctl(
                socket,
                WinSock::SIO_GET_EXTENSION_FUNCTION_POINTER,
                (&guid as *const windows_sys::core::GUID).cast(),
                mem::size_of_val(&guid) as u32,
                (&mut function as *mut WinSock::LPFN_WSARECVMSG).cast(),
                mem::size_of_val(&function) as u32,
                &mut returned,
                ptr::null_mut(),
                None,
            )
        };
        let ioctl_error = if result == WinSock::SOCKET_ERROR {
            // SAFETY: this is the immediate error query for WSAIoctl above.
            Some(unsafe { WinSock::WSAGetLastError() })
        } else {
            None
        };
        // SAFETY: `socket` is a valid owned Winsock handle and is closed once
        // after the extension-function query completes.
        let close_result = unsafe { WinSock::closesocket(socket) };
        let close_error = if close_result == WinSock::SOCKET_ERROR {
            // SAFETY: this is the immediate error query for closesocket above.
            Some(unsafe { WinSock::WSAGetLastError() })
        } else {
            None
        };
        if let Some(error) = ioctl_error.or(close_error) {
            Err(error)
        } else if returned as usize != mem::size_of::<WinSock::LPFN_WSARECVMSG>() {
            Ok(None)
        } else {
            Ok(function)
        }
    });
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
)))]
mod platform {
    use super::*;

    pub(super) fn enable_packet_info(_socket: &UdpSocket) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "packet info is unavailable on this platform",
        ))
    }

    pub(super) fn recv_with_packet_info(
        _socket: &UdpSocket,
        _buf: &mut [u8],
        _observation: &crate::transport::observation::Observation,
    ) -> io::Result<ReceivedDatagram> {
        unreachable!("packet info cannot be enabled on this platform")
    }

    pub(super) fn send_with_source(
        _socket: &UdpSocket,
        _data: &[u8],
        _destination: SocketAddr,
        _source: PacketSource,
        _observation: &crate::transport::observation::Observation,
    ) -> io::Result<()> {
        unreachable!("packet info cannot be enabled on this platform")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone)]
    struct TraceBuffer(Arc<Mutex<Vec<u8>>>);

    impl io::Write for TraceBuffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn setup_failure_selects_fallback_and_emits_warning() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let output = Arc::new(Mutex::new(Vec::new()));
        let make_writer = {
            let output = Arc::clone(&output);
            move || TraceBuffer(Arc::clone(&output))
        };
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(make_writer)
            .finish();

        let responder = tracing::subscriber::with_default(subscriber, || {
            UdpResponder::from_setup_result(
                socket,
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected packet-info setup failure",
                )),
            )
        });

        assert_eq!(responder.packet_info, cfg!(target_os = "openbsd"));
        let output = output.lock().unwrap();
        let output = String::from_utf8_lossy(&output);
        assert!(output.contains("UDP destination metadata unavailable"));
        assert!(output.contains("injected packet-info setup failure"));
    }

    #[tokio::test]
    async fn setup_success_selects_destination_metadata() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let responder = UdpResponder::from_setup_result(socket, Ok(()));
        assert!(responder.packet_info);
    }

    #[tokio::test]
    async fn ordinary_udp_fallback_receives_and_sends() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (observer, _events) = crate::TransportObserver::channel(8).unwrap();
        let responder = UdpResponder::with_socket(Some(server), false).with_observation(
            crate::transport::observation::Observation(Some(observer.clone())),
        );
        client.send_to(b"request", local).await.unwrap();

        let mut request = [0_u8; 64];
        let received = responder.recv(&mut request).await.unwrap();
        assert_eq!(&request[..received.len], b"request");
        assert_eq!(received.metadata, ReceiveMetadata::default());

        responder
            .reply_to(b"response", local, received)
            .await
            .unwrap();
        let mut response = [0_u8; 64];
        let (len, source) = client.recv_from(&mut response).await.unwrap();
        assert_eq!(&response[..len], b"response");
        assert_eq!(source, local);
        assert_eq!(observer.stats().socket_read_bytes, 7);
        assert_eq!(observer.stats().socket_written_bytes, 8);
        assert_eq!(observer.stats().sent_messages, 0);
    }

    #[tokio::test]
    async fn close_releases_port_with_waiting_writer() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        let responder = UdpResponder::new(socket);
        let writer = responder.writer.lock().await;
        let mut pending = std::pin::pin!(responder.send_to(b"queued", local, local));
        assert!(futures::poll!(&mut pending).is_pending());

        responder.close();
        let _rebound = UdpSocket::bind(local).await.unwrap();
        assert_eq!(pending.await.unwrap_err().kind(), crate::ErrorKind::Closed);
        drop(writer);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn truncated_datagram_counts_reported_bytes_before_metadata_rejection() {
        let (observer, _events) = crate::TransportObserver::channel(8).unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let responder = UdpResponder::new(server).with_observation(
            crate::transport::observation::Observation(Some(observer.clone())),
        );
        assert!(responder.packet_info);
        client.send_to(b"too long", local).await.unwrap();
        let error = responder.recv(&mut [0; 2]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        // recvmsg without MSG_TRUNC input flags reports copied bytes on Linux.
        assert_eq!(observer.stats().socket_read_bytes, 2);
        assert_eq!(observer.stats().received_messages, 0);
    }

    #[tokio::test]
    async fn large_response_is_sent_as_an_ordinary_udp_datagram() {
        let server = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let local = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = SocketAddr::from(([127, 0, 0, 1], local.port()));
        let responder = UdpResponder::new(server);
        let payload = vec![0x5a; 8 * 1024];
        client.send_to(b"q", destination).await.unwrap();
        let request = responder.recv(&mut [0; 1]).await.unwrap();
        responder.reply_to(&payload, local, request).await.unwrap();

        let mut received = vec![0_u8; payload.len()];
        let (len, source) = client.recv_from(&mut received).await.unwrap();
        assert_eq!(len, payload.len());
        assert_eq!(received, payload);
        assert_eq!(source.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn wildcard_replies_use_the_address_and_only_scope_link_local_ipv6() {
        for (destination, index) in [("192.0.2.3", 0), ("2001:db8::3", 0), ("fe80::3", 11)] {
            let ip: IpAddr = destination.parse().unwrap();
            let bound = if ip.is_ipv4() { "0.0.0.0" } else { "::" }.parse().unwrap();
            let metadata = ReceiveMetadata::new(ip, 11);
            assert_eq!(
                metadata.reply_source(bound).unwrap(),
                Some(PacketSource {
                    ip,
                    interface_index: index
                })
            );
        }
    }

    #[test]
    fn group_bound_reply_without_a_unicast_source_returns_an_error() {
        for bound in ["239.1.2.3", "ff02::1", "255.255.255.255"] {
            let error = ReceiveMetadata::default()
                .reply_source(bound.parse().unwrap())
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
        }
        let group = ReceiveMetadata {
            received_as_group: true,
            ..Default::default()
        };
        assert_eq!(
            group
                .reply_source("192.0.2.255".parse().unwrap())
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrNotAvailable
        );
    }

    #[cfg(target_os = "openbsd")]
    #[tokio::test]
    async fn adopted_ipv4_socket_receives_its_advertised_payload_with_extra_metadata() {
        use crate::transport::{
            TcpServiceSettings, framing::BufferBudget, listener::PreparedListener,
        };
        const PAYLOAD: usize = 8192;
        // OpenBSD netinet/in.h. libc does not expose these two options.
        const IP_RECVTTL: i32 = 31;
        const IP_RECVDSTPORT: i32 = 33;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let adopt = || UdpSocket::from_std(socket.try_clone().unwrap()).unwrap();
        let inherited = adopt();
        for (level, option) in [
            (libc::IPPROTO_IP, libc::IP_RECVIF),
            (libc::IPPROTO_IP, IP_RECVTTL),
            (libc::IPPROTO_IP, IP_RECVDSTPORT),
            (libc::SOL_SOCKET, libc::SO_TIMESTAMP),
        ] {
            platform::set_socket_option(&inherited, level, option).unwrap();
        }
        let builder = |socket| {
            crate::ListenerSource::Udp(
                crate::UdpEndpoint::builder()
                    .from_socket(socket)
                    .receive_capacity(PAYLOAD)
                    .send_capacity(1472),
            )
            .prepare(TcpServiceSettings {
                budget: Arc::new(BufferBudget::new(4 * 1024 * 1024)),
                overload_timeout: std::time::Duration::from_secs(1),
            })
        };
        let options = socket2::SockRef::from(&socket);
        let address_len = std::mem::size_of::<libc::sockaddr_in>();
        options
            .set_recv_buffer_size(PAYLOAD + address_len + 128)
            .unwrap();
        let error = builder(inherited).await.err().unwrap();
        assert!(error.to_string().contains("receive capacity 8192"));
        options
            .set_recv_buffer_size(
                PAYLOAD + address_len + crate::transport::udp_buffer::IPV4_RECEIVE_CONTROL,
            )
            .unwrap();
        let PreparedListener::Udp {
            endpoint,
            runner: _runner,
            ..
        } = builder(adopt()).await.unwrap()
        else {
            unreachable!()
        };
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = vec![0x5a; PAYLOAD];
        client
            .send_to(&payload, endpoint.local_addr())
            .await
            .unwrap();
        let mut buffer = vec![0; PAYLOAD];
        let received = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            endpoint.test_responder().recv(&mut buffer),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received.len, PAYLOAD);
        assert_eq!(buffer, payload);
        let destination = received.metadata;
        assert_eq!(destination.destination, Some(endpoint.local_addr().ip()));
        assert_ne!(destination.interface_index, 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn ipv6_receive_retains_interface_scope() {
        let server = UdpSocket::bind("[::]:0").await.unwrap();
        let destination = SocketAddr::new(
            std::net::Ipv6Addr::LOCALHOST.into(),
            server.local_addr().unwrap().port(),
        );
        let responder = UdpResponder::new(server);
        let client = UdpSocket::bind("[::1]:0").await.unwrap();

        client.send_to(b"request", destination).await.unwrap();
        let mut request = [0_u8; 64];
        let received = responder.recv(&mut request).await.unwrap();
        let metadata = received.metadata;
        assert_eq!(metadata.destination, Some(destination.ip()));
        assert_ne!(metadata.interface_index, 0);
        assert_eq!(
            metadata
                .reply_source("::".parse().unwrap())
                .unwrap()
                .unwrap()
                .interface_index,
            0
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn packet_info_does_not_enable_udp_gro() {
        use nix::sys::socket::{getsockopt, sockopt::UdpGroSegment};

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let responder = UdpResponder::new(socket);
        assert!(!responder.test_socket(|socket| getsockopt(socket, UdpGroSegment).unwrap()));
    }
}
