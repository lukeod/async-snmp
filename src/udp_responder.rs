//! Managed UDP I/O with kernel-selected routing.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::task::{Poll, ready};

use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

#[derive(Debug)]
pub(crate) struct UdpResponder {
    socket: Mutex<Option<UdpSocket>>,
    writer: tokio::sync::Mutex<()>,
    shutdown: CancellationToken,
    observation: crate::transport::observation::Observation,
}

impl UdpResponder {
    pub(crate) fn new(socket: UdpSocket) -> Self {
        Self {
            socket: Mutex::new(Some(socket)),
            writer: tokio::sync::Mutex::new(()),
            shutdown: CancellationToken::new(),
            observation: Default::default(),
        }
    }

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

    pub(crate) async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        poll_fn(|cx| {
            let socket = self.socket.lock().unwrap();
            let socket = socket
                .as_ref()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
            let mut buf = ReadBuf::new(buf);
            let peer = ready!(socket.poll_recv_from(cx, &mut buf))?;
            Poll::Ready(Ok((buf.filled().len(), peer)))
        })
        .await
    }

    pub(crate) async fn send_to(&self, data: &[u8], peer: SocketAddr) -> crate::Result<()> {
        let closed = || crate::Error::Closed { target: peer }.boxed();
        let send = async {
            // Tokio retains a single write waker. Serialize concurrent sends and
            // release the socket lock between polls so shutdown can close it.
            let _writer = self.writer.lock().await;
            poll_fn(|cx| {
                let socket = self.socket.lock().unwrap();
                if self.shutdown.is_cancelled() {
                    return Poll::Ready(Err(closed()));
                }
                let socket = socket.as_ref().ok_or_else(closed)?;
                let written = ready!(socket.poll_send_to(cx, data, peer)).map_err(|source| {
                    crate::Error::Network {
                        target: peer,
                        source,
                    }
                    .boxed()
                })?;
                if written != data.len() {
                    return Poll::Ready(Err(crate::Error::Network {
                        target: peer,
                        source: io::Error::new(
                            io::ErrorKind::WriteZero,
                            "UDP send wrote a partial datagram",
                        ),
                    }
                    .boxed()));
                }
                Poll::Ready(Ok(()))
            })
            .await
        };
        tokio::select! {
            biased;
            () = self.shutdown.cancelled() => Err(closed()),
            result = send => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ordinary_udp_receives_and_sends() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let responder = UdpResponder::new(server);
        client.send_to(b"request", local).await.unwrap();

        let mut request = [0_u8; 64];
        let (len, peer) = responder.recv(&mut request).await.unwrap();
        assert_eq!(&request[..len], b"request");

        responder.send_to(b"response", peer).await.unwrap();
        let mut response = [0_u8; 64];
        let (len, source) = client.recv_from(&mut response).await.unwrap();
        assert_eq!(&response[..len], b"response");
        assert_eq!(source, local);
    }

    #[tokio::test(start_paused = true)]
    async fn queued_udp_reply_rechecks_deadline_when_writer_becomes_available() {
        use crate::transport::{
            EndpointId, ProcessingLimits, ReceivedMessage, ReceivedMessageInfo,
        };
        use std::sync::Arc;
        use tokio::time::{Duration, Instant, advance, timeout};

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = client.local_addr().unwrap();
        let responder = Arc::new(UdpResponder::new(server));
        let info =
            ReceivedMessageInfo::udp(EndpointId::new(), local, peer, None, Instant::now(), 0);
        let reply = ReceivedMessage::udp(
            bytes::Bytes::new(),
            info,
            responder.clone(),
            ProcessingLimits::UDP,
        )
        .reply;

        // Prime writable readiness so unlocking the writer can immediately send.
        let mut buf = [0; 16];
        responder.send_to(b"warmup", peer).await.unwrap();
        client.recv(&mut buf).await.unwrap();
        for delay in [100, 500] {
            let writer = responder.writer.lock().await;
            let deadline = Instant::now() + Duration::from_micros(200);
            let mut send =
                std::pin::pin!(reply.send_before(bytes::Bytes::from_static(b"reply"), deadline));
            assert!(futures::poll!(&mut send).is_pending());
            advance(Duration::from_micros(delay)).await;
            drop(writer);
            if delay == 100 {
                send.await.unwrap();
                let len = client.recv(&mut buf).await.unwrap();
                assert_eq!(&buf[..len], b"reply");
            } else {
                assert_eq!(send.await.unwrap_err().kind(), crate::ErrorKind::Timeout);
                assert!(
                    timeout(Duration::from_millis(10), client.recv(&mut buf))
                        .await
                        .is_err()
                );
            }
        }
    }

    #[tokio::test]
    async fn close_releases_port_with_waiting_writer() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        let responder = UdpResponder::new(socket);
        let writer = responder.writer.lock().await;
        let mut pending = std::pin::pin!(responder.send_to(b"queued", local));
        assert!(futures::poll!(&mut pending).is_pending());

        responder.close();
        let _rebound = UdpSocket::bind(local).await.unwrap();
        assert_eq!(pending.await.unwrap_err().kind(), crate::ErrorKind::Closed);
        drop(writer);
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
        let (_, peer) = responder.recv(&mut [0; 1]).await.unwrap();
        responder.send_to(&payload, peer).await.unwrap();

        let mut received = vec![0_u8; payload.len()];
        let (len, source) = client.recv_from(&mut received).await.unwrap();
        assert_eq!(len, payload.len());
        assert_eq!(received, payload);
        assert_eq!(source.port(), local.port());
    }
}
