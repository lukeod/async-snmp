use super::ChannelIo;
use async_snmp::{
    Auth, ClientBuilder, Error, ErrorKind, MessageIo, MessageManager, ProcessingLimits,
    ReceiveLimits, Value, oid,
};
use bytes::Bytes;
use std::{net::SocketAddr, time::Duration};
use tokio::sync::{Mutex, mpsc, oneshot};

fn get_response(bytes: Bytes) -> Bytes {
    use async_snmp::message::CommunityMessage;
    use async_snmp::{DecodeConfig, ResponsePdu, VarBind, Version};

    let request = CommunityMessage::decode(bytes, DecodeConfig::STRICT)
        .unwrap()
        .value;
    let pdu = request.pdu().standard().unwrap();
    let binding = VarBind::new(pdu.varbinds()[0].oid.clone(), Value::Integer(7));
    let response = ResponsePdu::success(Version::V2c, pdu.request_id(), vec![binding]).unwrap();
    CommunityMessage::v2c(request.community().clone(), response)
        .unwrap()
        .encode()
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn session_matches_ipv6_peers_across_flow_changes() {
    use std::net::SocketAddrV6;

    let ip = "fe80::1".parse().unwrap();
    let address = |port, flow, zone| SocketAddr::from(SocketAddrV6::new(ip, port, flow, zone));
    let connected = address(161, 7, 3);
    let target = address(161, 17, 3);
    let received = address(161, 1, 3);
    let (outbound, mut writes) = mpsc::channel(1);
    let (replies, inbound) = mpsc::channel(1);
    let (manager, driver) = MessageManager::session(
        ChannelIo {
            outbound,
            inbound: Mutex::new(inbound),
            blocked_peer: None,
        },
        "[fe80::2%3]:55161".parse().unwrap(),
        connected,
        ProcessingLimits::new(ReceiveLimits::tcp(4096).unwrap(), 4096).unwrap(),
        1,
    )
    .unwrap();
    assert!(manager.peer(address(161, 0, 4)).is_err());
    assert!(manager.peer(address(162, 0, 3)).is_err());

    let client = ClientBuilder::new(Auth::v2c("public"))
        .with_peer(manager.peer(target).unwrap())
        .unwrap();
    let reader = tokio::spawn(driver.run());
    let query = tokio::spawn(async move { client.get(&oid!(1, 3, 6)).await });
    let (sent_to, request) = writes.recv().await.unwrap();
    assert_eq!(sent_to, target);
    let response = get_response(request);
    replies.send((response.clone(), received)).await.unwrap();
    let result = query.await.unwrap().unwrap();
    let info = result.metadata.received_messages[0].info;
    assert_eq!(info.peer_addr(), received);
    assert!(info.session_id().is_some());

    replies.send((response, address(161, 0, 4))).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(1), reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::Config);
}

struct SessionIo {
    peer: SocketAddr,
    writes: mpsc::UnboundedSender<(Bytes, oneshot::Sender<()>)>,
    frames: Mutex<mpsc::UnboundedReceiver<Bytes>>,
}

impl MessageIo for SessionIo {
    async fn send(&self, _peer: SocketAddr, bytes: Bytes) -> async_snmp::Result<()> {
        let (complete, written) = oneshot::channel();
        self.writes.send((bytes, complete)).unwrap();
        written.await.unwrap();
        Ok(())
    }

    async fn receive(&self) -> async_snmp::Result<(Bytes, SocketAddr)> {
        self.frames
            .lock()
            .await
            .recv()
            .await
            .map(|bytes| (bytes, self.peer))
            .ok_or_else(|| Error::Closed { target: self.peer }.boxed())
    }
}

#[tokio::test(start_paused = true)]
async fn final_response_at_eof_requires_a_completed_write() {
    for write_completed in [true, false] {
        let peer = "127.0.0.1:161".parse().unwrap();
        let (writes, mut written) = mpsc::unbounded_channel();
        let (inbound, frames) = mpsc::unbounded_channel();
        let (manager, driver) = MessageManager::session(
            SessionIo {
                peer,
                writes,
                frames: Mutex::new(frames),
            },
            "127.0.0.1:1161".parse().unwrap(),
            peer,
            ProcessingLimits::new(ReceiveLimits::tcp(4096).unwrap(), 4096).unwrap(),
            1,
        )
        .unwrap();
        let client = ClientBuilder::new(Auth::v2c("public"))
            .with_peer(manager.peer(peer).unwrap())
            .unwrap();
        let oid = oid!(1, 3, 6);
        let get = client.get(&oid);
        tokio::pin!(get);
        assert!(futures::poll!(get.as_mut()).is_pending());
        let (request, complete) = written.try_recv().unwrap();

        // Drive the reader through the response and EOF before the GET resumes.
        if write_completed {
            complete.send(()).unwrap();
        }
        inbound.send(get_response(request)).unwrap();
        drop(inbound);
        assert_eq!(driver.run().await.unwrap_err().kind(), ErrorKind::Closed);
        let result = get.await;
        if write_completed {
            assert_eq!(result.unwrap().single().unwrap().value, Value::Integer(7));
        } else {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::Closed);
        }
    }
}
