//! Receive complete UDP payloads and any complete routing records returned by recvmsg.
use super::{ReceiveMetadata, ReceivedDatagram};
use std::{io, mem, net::IpAddr, os::fd::AsRawFd};
use tokio::net::UdpSocket;

#[repr(C, align(8))]
pub(super) struct Aligned<T>(pub(super) T);
const _: () = assert!(align_of::<Aligned<()>>() >= align_of::<libc::cmsghdr>());

#[allow(unsafe_code)]
pub(super) fn recv_with_control<const N: usize>(
    socket: &UdpSocket,
    buf: &mut [u8],
    observation: &crate::transport::observation::Observation,
) -> io::Result<ReceivedDatagram> {
    let mut control = Aligned([0_u8; N]);
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: an all-zero `msghdr` is valid before its pointer/length
    // fields are initialized below.
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.0.as_mut_ptr().cast();
    message.msg_controllen = control.0.len() as _;

    // SAFETY: try_init supplies writable peer address storage. The iovec and
    // aligned control buffer stay live through recvmsg and metadata decoding.
    let (len, peer) = unsafe {
        socket2::SockAddr::try_init(|storage, length| {
            message.msg_name = storage.cast();
            message.msg_namelen = *length;
            let len = libc::recvmsg(socket.as_raw_fd(), &mut message, 0);
            if len < 0 {
                return Err(io::Error::last_os_error());
            }
            *length = message.msg_namelen;
            Ok(len as usize)
        })
    }?;
    observation.read(len);
    // A truncated payload cannot be processed. Ancillary truncation can
    // still leave complete destination and interface records.
    if message.msg_flags & libc::MSG_TRUNC != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UDP datagram exceeded its receive buffer",
        ));
    }

    let source = peer.as_socket().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "received a non-IP UDP address")
    })?;

    Ok(ReceivedDatagram {
        len,
        source,
        metadata: decode_metadata(
            &control.0[..message.msg_controllen as usize],
            message.msg_flags,
        ),
    })
}

/// Inspect only whole routing records. recvmsg can return a complete IP_PKTINFO
/// followed by a partial unrelated record when an inherited option adds data.
#[allow(unsafe_code)]
pub(super) fn decode_metadata(mut control: &[u8], _flags: libc::c_int) -> ReceiveMetadata {
    let mut metadata = ReceiveMetadata {
        #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
        received_as_group: _flags & (libc::MSG_BCAST | libc::MSG_MCAST) != 0,
        ..ReceiveMetadata::default()
    };
    // SAFETY: CMSG_LEN and CMSG_SPACE perform only ABI alignment calculations.
    let data_offset = unsafe { libc::CMSG_LEN(0) as usize };
    while control.len() >= size_of::<libc::cmsghdr>() {
        // SAFETY: the slice contains a whole header. All its fields are integers.
        let header = unsafe { control.as_ptr().cast::<libc::cmsghdr>().read_unaligned() };
        // cmsg_len is socklen_t on BSD and size_t on Linux.
        #[allow(clippy::unnecessary_cast)]
        let record_len = header.cmsg_len as usize;
        let Some(payload) = control.get(data_offset..record_len) else {
            break;
        };
        match (header.cmsg_level, header.cmsg_type) {
            #[cfg(any(
                target_os = "netbsd",
                target_os = "linux",
                target_os = "android",
                target_vendor = "apple"
            ))]
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
                if payload.len() >= size_of::<libc::in_pktinfo>() =>
            {
                // SAFETY: a complete packet-info payload contains only integer fields.
                let info = unsafe { payload.as_ptr().cast::<libc::in_pktinfo>().read_unaligned() };
                metadata.destination = Some(IpAddr::V4(info.ipi_addr.s_addr.to_ne_bytes().into()));
                metadata.interface_index = interface_index(info.ipi_ifindex);
                #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
                {
                    // XNU leaves ipi_spec_dst unset on receive.
                    let ordinary = std::net::Ipv4Addr::from(info.ipi_spec_dst.s_addr.to_ne_bytes());
                    metadata.received_as_group = !ordinary.is_unspecified()
                        && metadata.destination != Some(IpAddr::V4(ordinary));
                }
            }
            #[cfg(any(
                target_os = "dragonfly",
                target_os = "openbsd",
                target_os = "freebsd",
                target_vendor = "apple"
            ))]
            (libc::IPPROTO_IP, libc::IP_RECVDSTADDR)
                if payload.len() >= size_of::<libc::in_addr>() =>
            {
                // SAFETY: the checked in_addr payload contains one integer.
                let addr = unsafe { payload.as_ptr().cast::<libc::in_addr>().read_unaligned() };
                metadata.destination = Some(IpAddr::V4(addr.s_addr.to_ne_bytes().into()));
            }
            #[cfg(any(
                target_os = "dragonfly",
                target_os = "openbsd",
                target_os = "freebsd",
                target_vendor = "apple"
            ))]
            (libc::IPPROTO_IP, libc::IP_RECVIF) => {
                // BSDs can return just the fixed sockaddr_dl prefix.
                let index = mem::offset_of!(libc::sockaddr_dl, sdl_index);
                if let Some(bytes) = payload
                    .get(index..)
                    .and_then(|tail| tail.first_chunk::<2>())
                {
                    metadata.interface_index = u32::from(u16::from_ne_bytes(*bytes));
                }
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                if payload.len() >= size_of::<libc::in6_pktinfo>() =>
            {
                // SAFETY: a complete in6_pktinfo contains only integer fields.
                let info = unsafe {
                    payload
                        .as_ptr()
                        .cast::<libc::in6_pktinfo>()
                        .read_unaligned()
                };
                metadata.destination = Some(IpAddr::V6(info.ipi6_addr.s6_addr.into()));
                metadata.interface_index = interface_index(info.ipi6_ifindex);
            }
            _ => {}
        }
        // SAFETY: payload length is bounded by the local receive buffer.
        let space = unsafe { libc::CMSG_SPACE(payload.len() as _) as usize };
        let Some(rest) = control.get(space..) else {
            break;
        };
        control = rest;
    }
    metadata
}

fn interface_index<T>(value: T) -> u32
where
    u32: TryFrom<T>,
{
    u32::try_from(value).unwrap_or(0)
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
#[test]
#[allow(unsafe_code)]
fn zero_spec_dst_keeps_the_addressed_unicast_available_for_exact_reply() {
    let destination = std::net::Ipv4Addr::new(192, 0, 2, 10);
    let info = libc::in_pktinfo {
        ipi_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(destination.octets()),
        },
        ipi_ifindex: 7,
        ipi_spec_dst: libc::in_addr { s_addr: 0 },
    };
    // SAFETY: the aligned buffer holds the complete header and packet-info payload.
    let mut control = Aligned([0u8; nix::sys::socket::cmsg_space::<libc::in_pktinfo>()]);
    unsafe {
        let header = control.0.as_mut_ptr().cast::<libc::cmsghdr>();
        (*header).cmsg_level = libc::IPPROTO_IP;
        (*header).cmsg_type = libc::IP_PKTINFO;
        (*header).cmsg_len = libc::CMSG_LEN(size_of::<libc::in_pktinfo>() as _) as _;
        libc::CMSG_DATA(header)
            .cast::<libc::in_pktinfo>()
            .write_unaligned(info);
    }
    let metadata = decode_metadata(&control.0, 0);
    assert_eq!(metadata.destination, Some(destination.into()));
    assert_eq!(metadata.interface_index, 7);
    assert_eq!(
        metadata
            .reply_source(std::net::Ipv4Addr::UNSPECIFIED.into())
            .unwrap()
            .unwrap()
            .ip,
        IpAddr::V4(destination)
    );
}
