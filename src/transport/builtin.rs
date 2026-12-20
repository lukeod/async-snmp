use super::{Candidate, RequestRegistration, RequestTransport, TcpTransport, UdpHandle};
use crate::error::Result;
use crate::message_size::ReceiveLimits;
#[cfg(test)]
use bytes::Bytes;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

/// A runtime-selected library-maintained transport.
///
/// This enum lets an application choose between the built-in UDP and TCP
/// transports at runtime while retaining the generic [`Client`](crate::Client)
/// API. Configure and construct the concrete transport first, convert it with
/// [`From`], and pass it to
/// [`ClientBuilder::with_peer`](crate::ClientBuilder::with_peer).
/// Use [`MessageManager`](crate::MessageManager) for application-owned I/O.
///
/// ```rust,no_run
/// use async_snmp::{Auth, BuiltinTransport, ClientBuilder, RuntimeClient, TcpTransport};
///
/// # async fn example() -> async_snmp::Result<()> {
/// let target = "192.0.2.1:161".parse().unwrap();
/// let transport = TcpTransport::builder()
///     .receive_capacity(256 * 1024)
///     .connect(target)
///     .await?;
/// let client: RuntimeClient = ClientBuilder::new(Auth::v2c("public"))
///     .with_peer(BuiltinTransport::from(transport))?;
/// # let _ = client;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub enum BuiltinTransport {
    /// A target handle on a shared or dedicated UDP endpoint.
    Udp(UdpHandle),
    /// A TCP connection to one target.
    Tcp(TcpTransport),
}

impl BuiltinTransport {
    #[cfg(feature = "agent")]
    pub(crate) fn closed_token(&self) -> tokio_util::sync::CancellationToken {
        match self {
            Self::Udp(peer) => peer.closed_token(),
            Self::Tcp(peer) => peer.closed_token(),
        }
    }

    /// Address of the prepared peer.
    pub fn peer_addr(&self) -> SocketAddr {
        RequestTransport::peer_addr(self)
    }

    /// Bound local address of this peer's endpoint.
    pub fn local_addr(&self) -> SocketAddr {
        RequestTransport::local_addr(self)
    }

    /// Advertised and accepted input sizes for this peer.
    pub fn receive_limits(&self) -> ReceiveLimits {
        RequestTransport::receive_limits(self)
    }

    /// Exact encoded-send limit for this peer.
    pub fn send_capacity(&self) -> usize {
        RequestTransport::send_capacity(self)
    }

    /// Selected transport protocol.
    pub fn transport_kind(&self) -> super::TransportKind {
        match self {
            Self::Udp(_) => super::TransportKind::Udp,
            Self::Tcp(_) => super::TransportKind::Tcp,
        }
    }
    /// Identity of the selected endpoint.
    pub fn endpoint_id(&self) -> crate::EndpointId {
        match self {
            Self::Udp(peer) => peer.endpoint_id(),
            Self::Tcp(peer) => peer.endpoint_id(),
        }
    }
    /// Identity of the exact TCP session, absent for UDP.
    pub fn session_id(&self) -> Option<crate::SessionId> {
        match self {
            Self::Udp(_) => None,
            Self::Tcp(peer) => Some(peer.session_id()),
        }
    }
}

impl From<UdpHandle> for BuiltinTransport {
    fn from(transport: UdpHandle) -> Self {
        Self::Udp(transport)
    }
}

impl From<TcpTransport> for BuiltinTransport {
    fn from(transport: TcpTransport) -> Self {
        Self::Tcp(transport)
    }
}

impl RequestTransport for BuiltinTransport {
    fn needs_classification_usm(&self) -> bool {
        match self {
            Self::Udp(peer) => peer.needs_classification_usm(),
            Self::Tcp(peer) => peer.needs_classification_usm(),
        }
    }

    fn allows_off_target_responses(&self) -> bool {
        match self {
            Self::Udp(peer) => peer.allows_off_target_responses(),
            Self::Tcp(peer) => peer.allows_off_target_responses(),
        }
    }

    async fn closed(&self) -> Box<crate::Error> {
        match self {
            Self::Udp(transport) => transport.closed().await,
            Self::Tcp(transport) => transport.closed().await,
        }
    }

    async fn send(&self, data: bytes::Bytes) -> Result<()> {
        match self {
            Self::Udp(transport) => transport.send(data).await,
            Self::Tcp(transport) => transport.send(data).await,
        }
    }

    async fn send_with_timeout(&self, data: bytes::Bytes, timeout: Duration) -> Result<()> {
        match self {
            Self::Udp(transport) => transport.send_with_timeout(data, timeout).await,
            Self::Tcp(transport) => transport.send_with_timeout(data, timeout).await,
        }
    }

    async fn request_with<T, F>(
        &self,
        data: bytes::Bytes,
        registration: RequestRegistration,
        validate: F,
    ) -> Result<T>
    where
        T: Send,
        F: FnMut(crate::ReceivedPacket) -> Result<Candidate<T>> + Send,
    {
        match self {
            Self::Udp(transport) => transport.request_with(data, registration, validate).await,
            Self::Tcp(transport) => transport.request_with(data, registration, validate).await,
        }
    }

    fn peer_addr(&self) -> SocketAddr {
        match self {
            Self::Udp(transport) => transport.peer_addr(),
            Self::Tcp(transport) => transport.peer_addr(),
        }
    }

    fn local_addr(&self) -> SocketAddr {
        match self {
            Self::Udp(transport) => transport.local_addr(),
            Self::Tcp(transport) => transport.local_addr(),
        }
    }

    fn notification_source_ipv4(&self) -> Result<Ipv4Addr> {
        match self {
            Self::Udp(transport) => transport.notification_source_ipv4(),
            Self::Tcp(transport) => transport.notification_source_ipv4(),
        }
    }

    fn alloc_request_id(&self) -> i32 {
        match self {
            Self::Udp(transport) => transport.alloc_request_id(),
            Self::Tcp(transport) => transport.alloc_request_id(),
        }
    }

    fn is_reliable(&self) -> bool {
        match self {
            Self::Udp(transport) => transport.is_reliable(),
            Self::Tcp(transport) => transport.is_reliable(),
        }
    }

    fn receive_limits(&self) -> ReceiveLimits {
        match self {
            Self::Udp(transport) => transport.receive_limits(),
            Self::Tcp(transport) => transport.receive_limits(),
        }
    }

    fn send_capacity(&self) -> usize {
        match self {
            Self::Udp(transport) => transport.send_capacity(),
            Self::Tcp(transport) => transport.send_capacity(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{TcpOptions, UdpEndpoint};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    const TEST_TIMEOUT: Duration = Duration::from_secs(2);

    #[tokio::test]
    async fn udp_delegates_every_transport_method() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let endpoint = UdpEndpoint::builder()
            .bind("127.0.0.1:0")
            .receive_capacity(4096)
            .send_capacity(4096)
            .spawn()
            .await
            .unwrap();
        let handle = endpoint.handle(server_addr).unwrap();
        let expected_local = handle.local_addr();
        let transport = BuiltinTransport::from(handle);

        assert_eq!(transport.peer_addr(), server_addr);
        assert_eq!(transport.local_addr(), expected_local);
        assert!(!transport.is_reliable());
        assert!(!transport.needs_classification_usm());
        assert_eq!(transport.receive_limits().advertised().as_usize(), 4096);
        assert!(transport.alloc_request_id() > 0);

        let sent = request(1);
        transport.send(sent.clone().into()).await.unwrap();
        let mut buffer = [0; 64];
        let (length, source) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], sent);
        assert_eq!(source, expected_local);

        let server_exchange = async {
            let (length, source) = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], request(4));
            server.send_to(&response(4), source).await.unwrap();
        };
        let request_data = request(4);
        let client_exchange =
            transport.request_with(request_data.clone().into(), registration(4), |packet| {
                let (data, source) = packet.into_parts();
                Ok(Candidate::Accept((data, source)))
            });
        let ((), result) = tokio::join!(server_exchange, client_exchange);
        let (data, info) = result.unwrap();
        assert_eq!(data.as_ref(), response(4));
        assert_eq!(info.received_len(), data.len());
        assert_eq!(info.local_addr(), expected_local);
        assert_eq!(info.peer_addr(), server_addr);
        assert_eq!(info.session_id().is_some(), transport.is_reliable());

        let server_exchange = async {
            let (length, source) = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], request(5));
            server.send_to(&response(5), source).await.unwrap();
            server
                .send_to(&alternate_response(5), source)
                .await
                .unwrap();
        };
        let request_data = request(5);
        let client_exchange =
            transport.request_with(request_data.clone().into(), registration(5), reject_first());
        let ((), result) = tokio::join!(server_exchange, client_exchange);
        assert_eq!(result.unwrap().as_ref(), alternate_response(5));
    }

    #[tokio::test]
    async fn tcp_delegates_every_transport_method() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let tcp = TcpTransport::builder()
            .receive_capacity(8192)
            .connect(server_addr)
            .await
            .unwrap();
        let expected_local = tcp.local_addr();
        let transport = BuiltinTransport::from(tcp);
        let (mut server, _) = listener.accept().await.unwrap();

        assert_eq!(transport.peer_addr(), server_addr);
        assert_eq!(transport.local_addr(), expected_local);
        assert!(transport.is_reliable());
        assert!(!transport.needs_classification_usm());
        assert_eq!(transport.receive_limits().advertised().as_usize(), 8192);
        assert!(transport.alloc_request_id() > 0);

        transport.send((request(1)).into()).await.unwrap();
        assert_eq!(read_frame(&mut server).await, request(1));

        let server_exchange = async {
            assert_eq!(read_frame(&mut server).await, request(4));
            server.write_all(&response(4)).await.unwrap();
        };
        let request_data = request(4);
        let client_exchange =
            transport.request_with(request_data.clone().into(), registration(4), |packet| {
                let (data, source) = packet.into_parts();
                Ok(Candidate::Accept((data, source)))
            });
        let ((), result) = tokio::join!(server_exchange, client_exchange);
        let (data, info) = result.unwrap();
        assert_eq!(data.as_ref(), response(4));
        assert_eq!(info.received_len(), data.len());
        assert_eq!(info.local_addr(), expected_local);
        assert_eq!(info.peer_addr(), server_addr);
        assert_eq!(info.session_id().is_some(), transport.is_reliable());

        let server_exchange = async {
            assert_eq!(read_frame(&mut server).await, request(5));
            server.write_all(&response(5)).await.unwrap();
            server.write_all(&alternate_response(5)).await.unwrap();
        };
        let request_data = request(5);
        let client_exchange =
            transport.request_with(request_data.clone().into(), registration(5), reject_first());
        let ((), result) = tokio::join!(server_exchange, client_exchange);
        assert_eq!(result.unwrap().as_ref(), alternate_response(5));
    }

    #[tokio::test]
    async fn tcp_request_with_preserves_frame_boundaries_and_concurrent_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_send_buffer_size(1024).unwrap();
        let tcp = TcpTransport::from_socket(socket, server_addr, TcpOptions::default())
            .await
            .unwrap();
        let first = BuiltinTransport::from(tcp.clone());
        let second = BuiltinTransport::from(tcp);
        let (mut server, _) = listener.accept().await.unwrap();

        let first_task = tokio::spawn(async move {
            let request = large_frame(11);
            first
                .request_with(
                    request.clone().into(),
                    registration(11),
                    reject_first_matching(11),
                )
                .await
        });
        tokio::task::yield_now().await;
        let second_task = tokio::spawn(async move {
            let request = large_frame(12);
            second
                .request_with(
                    request.clone().into(),
                    registration(12),
                    reject_first_matching(12),
                )
                .await
        });

        // Both complete writes must arrive before either response. Large
        // frames exercise writer serialization without serializing exchanges.
        let mut markers = Vec::new();
        for _ in 0..2 {
            let request = read_frame(&mut server).await;
            let marker = *request.last().unwrap();
            assert!(request[5..request.len() - 1].iter().all(|byte| *byte == 0));
            markers.push(marker);
        }
        for marker in markers.into_iter().rev() {
            server
                .write_all(&response(i32::from(marker)))
                .await
                .unwrap();
            server
                .write_all(&alternate_response(i32::from(marker)))
                .await
                .unwrap();
        }

        assert_eq!(first_task.await.unwrap().unwrap(), 11);
        assert_eq!(second_task.await.unwrap().unwrap(), 12);
    }

    fn registration(request_id: i32) -> RequestRegistration {
        RequestRegistration::test_unchecked(request_id, TEST_TIMEOUT)
    }

    fn reject_first() -> impl FnMut(crate::ReceivedPacket) -> Result<Candidate<Bytes>> + Send {
        let mut candidates = 0;
        move |packet| {
            let (data, _) = packet.into_parts();
            candidates += 1;
            if candidates == 1 {
                Ok(Candidate::Reject)
            } else {
                Ok(Candidate::Accept(data))
            }
        }
    }

    fn reject_first_matching(
        expected: u8,
    ) -> impl FnMut(crate::ReceivedPacket) -> Result<Candidate<u8>> + Send {
        let mut candidates = 0;
        move |packet| {
            let (_data, _) = packet.into_parts();
            candidates += 1;
            if candidates == 1 {
                Ok(Candidate::Reject)
            } else {
                Ok(Candidate::Accept(expected))
            }
        }
    }

    async fn read_frame(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut header = [0_u8; 2];
        stream.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 0x30);

        let (mut frame, length) = if header[1] & 0x80 == 0 {
            (header.to_vec(), usize::from(header[1]))
        } else {
            let length_octets = usize::from(header[1] & 0x7f);
            let mut encoded_length = vec![0; length_octets];
            stream.read_exact(&mut encoded_length).await.unwrap();
            let length = encoded_length
                .iter()
                .fold(0_usize, |length, octet| (length << 8) | usize::from(*octet));
            let mut frame = header.to_vec();
            frame.extend_from_slice(&encoded_length);
            (frame, length)
        };
        let header_length = frame.len();
        frame.resize(header_length + length, 0);
        stream
            .read_exact(&mut frame[header_length..])
            .await
            .unwrap();
        frame
    }

    fn large_frame(marker: u8) -> Vec<u8> {
        const CONTENT_LENGTH: usize = 512 * 1024;
        let mut frame = vec![0x30, 0x83, 0x08, 0x00, 0x00];
        frame.resize(frame.len() + CONTENT_LENGTH, 0);
        *frame.last_mut().unwrap() = marker;
        frame
    }

    fn request(request_id: i32) -> Vec<u8> {
        message(0xa0, request_id)
    }

    fn response(request_id: i32) -> Vec<u8> {
        message(0xa2, request_id)
    }

    fn alternate_response(request_id: i32) -> Vec<u8> {
        let mut response = response(request_id);
        let value_tag = response.len() - 2;
        response[value_tag] = 0x05;
        response
    }

    fn message(pdu_tag: u8, request_id: i32) -> Vec<u8> {
        let id = request_id.to_be_bytes();
        vec![
            0x30, 0x1d, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', pdu_tag,
            0x10, 0x02, 0x04, id[0], id[1], id[2], id[3], 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30,
            0x02, 0x30, 0x00,
        ]
    }
}
