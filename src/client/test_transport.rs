//! Single-response community peer for client and walk tests.

use crate::message::CommunityMessage;
use crate::pdu::Pdu;
use crate::transport::{Candidate, RequestRegistration, RequestTransport, request_with_scripted};
use crate::{ReceivedPacket, Result};
use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Clone)]
pub(super) struct CommunityTransport {
    respond: Arc<dyn Fn(Pdu) -> Result<Bytes> + Send + Sync>,
}

impl CommunityTransport {
    pub(super) fn new(respond: impl Fn(Pdu) -> Result<Bytes> + Send + Sync + 'static) -> Self {
        Self {
            respond: Arc::new(respond),
        }
    }

    pub(super) fn v2c(respond: impl Fn(Pdu) -> Pdu + Send + Sync + 'static) -> Self {
        Self::new(move |request| CommunityMessage::v2c("public", respond(request))?.encode())
    }
}

impl RequestTransport for CommunityTransport {
    async fn send(&self, _data: Bytes) -> Result<()> {
        Ok(())
    }

    fn request_with<T, F>(
        &self,
        data: Bytes,
        registration: RequestRegistration,
        validate: F,
    ) -> impl Future<Output = Result<T>> + Send
    where
        T: Send,
        F: FnMut(ReceivedPacket) -> Result<Candidate<T>> + Send,
    {
        request_with_scripted(
            self,
            data.clone(),
            registration,
            move |_| {
                // Keep the request with its own candidate, even for concurrent exchanges.
                futures_util::stream::once(async move {
                    let request = CommunityMessage::decode(data, crate::DecodeConfig::DEFAULT)?
                        .value
                        .into_pdu()
                        .expect("standard community request");
                    Ok(((self.respond)(request)?, self.peer_addr()))
                })
            },
            validate,
        )
    }

    fn peer_addr(&self) -> SocketAddr {
        "127.0.0.1:161".parse().unwrap()
    }

    fn local_addr(&self) -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    fn is_reliable(&self) -> bool {
        true
    }

    fn receive_limits(&self) -> crate::ReceiveLimits {
        crate::UDP_RECEIVE_LIMITS
    }

    fn send_capacity(&self) -> usize {
        usize::MAX
    }
}
