//! Run a manager over application-owned UDP I/O.
//!
//! Run `cargo run --example message_io` against the README fixture.
//! Use `UdpEndpoint` for ordinary UDP polling. Implement `MessageIo` when
//! your application needs to move or observe complete messages itself.

use async_snmp::{
    Auth, ClientBuilder, Error, MessageIo, MessageManager, ProcessingLimits, ReceiveLimits,
    ResponseShapePolicy, oid,
};
use bytes::{Bytes, BytesMut};
use std::net::SocketAddr;
use tokio::net::UdpSocket;

struct DatagramIo {
    socket: UdpSocket,
    local: SocketAddr,
    receive: ReceiveLimits,
}

impl MessageIo for DatagramIo {
    async fn send(&self, peer: SocketAddr, bytes: Bytes) -> async_snmp::Result<()> {
        // Independent sends can overlap. Tokio sends one whole datagram per call.
        let len = self.socket.send_to(&bytes, peer).await.map_err(|source| {
            Error::Network {
                target: peer,
                source,
            }
            .boxed()
        })?;
        println!("Sent {len} bytes to {peer}");
        Ok(())
    }

    async fn receive(&self) -> async_snmp::Result<(Bytes, SocketAddr)> {
        // Allow a complete datagram even when it exceeds our advertisement.
        let mut buffer = BytesMut::with_capacity(self.receive.accepted());
        let (len, peer) = self
            .socket
            .recv_buf_from(&mut buffer)
            .await
            .map_err(|source| {
                Error::Network {
                    target: self.local,
                    source,
                }
                .boxed()
            })?;
        println!("Received {len} bytes from {peer}");
        // Return the actual sender. The manager correlates and validates replies.
        Ok((buffer.freeze(), peer))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let local = socket.local_addr()?;
    let receive = ReceiveLimits::udp(1472)?;
    let limits = ProcessingLimits::new(receive, 1472)?;
    let io = DatagramIo {
        socket,
        local,
        receive,
    };
    let (manager, reader) = MessageManager::datagrams(io, local, limits, 16)?;
    let peer = manager
        .peer("127.0.0.1:11161".parse()?)?
        .strict_source(true);
    let client = ClientBuilder::new(Auth::v2c("public"))
        .response_shape_policy(ResponseShapePolicy::Strict)
        .with_peer(peer)?;

    // Drive the sole reader alongside the request. Close it on both success
    // and failure, then check for a reader error before reporting the result.
    let poll = async {
        let result = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 3, 0)).await;
        manager.close();
        result
    };
    let (reader_result, response) = tokio::join!(reader.run(), poll);
    reader_result?;
    println!("{}", response?.single().expect("strict singleton GET"));
    Ok(())
}
