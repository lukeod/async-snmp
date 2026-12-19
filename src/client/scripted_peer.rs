use crate::transport::RequestTransport;
use crate::{ReceiveLimits, UDP_RECEIVE_LIMITS};
use std::sync::atomic::{AtomicI32, Ordering};

struct ScriptedTransportInner {
    engine: TestV3Engine,
    state: PeerState,
    peer: SocketAddr,
    local: SocketAddr,
    next_id: AtomicI32,
    reliable: bool,
    receive_limits: ReceiveLimits,
    wait_after_rejection: bool,
}

/// A custom transport that deliberately returns the next scripted bytes
/// without filtering them by the `request_id` argument.
#[derive(Clone)]
pub struct ScriptedTransport(Arc<ScriptedTransportInner>);

impl ScriptedTransport {
    pub fn new(
        engine: TestV3Engine,
        steps: Vec<ScriptStep>,
        first_request_id: i32,
        reliable: bool,
    ) -> Self {
        Self::new_with_receive_limits(
            engine,
            steps,
            first_request_id,
            reliable,
            UDP_RECEIVE_LIMITS,
        )
    }

    pub fn new_with_receive_limits(
        engine: TestV3Engine,
        steps: Vec<ScriptStep>,
        first_request_id: i32,
        reliable: bool,
        receive_limits: ReceiveLimits,
    ) -> Self {
        Self(Arc::new(ScriptedTransportInner {
            engine,
            state: PeerState::new(steps),
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, 161)),
            local: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            next_id: AtomicI32::new(first_request_id),
            reliable,
            receive_limits,
            wait_after_rejection: false,
        }))
    }

    /// Leave an exhausted reply sequence pending for the client's own deadline.
    pub fn wait_after_rejection(mut self) -> Self {
        Arc::get_mut(&mut self.0).unwrap().wait_after_rejection = true;
        self
    }

    pub fn log(&self) -> V3RequestLog {
        self.0.state.log.clone()
    }

    pub fn remaining_steps(&self) -> usize {
        self.0.state.steps.lock().unwrap().len()
    }
}

impl RequestTransport for ScriptedTransport {
    async fn send(&self, _data: bytes::Bytes) -> async_snmp::Result<()> {
        Ok(())
    }

    async fn request_with<T, F>(
        &self,
        data: bytes::Bytes,
        registration: crate::transport::RequestRegistration,
        mut validate: F,
    ) -> async_snmp::Result<T>
    where
        T: Send,
        F: FnMut(async_snmp::ReceivedPacket) -> async_snmp::Result<crate::transport::Candidate<T>> + Send,
    {
        registration.register_scripted();
        let request_id = registration.request_id();
        let (request, step) = self
            .0
            .state
            .handle_request(
                Bytes::copy_from_slice(&data),
                self.0.local,
                Some(request_id),
                &self.0.engine,
            )
            .map_err(|error| Error::Config(error.into()).boxed())?;
        let step =
            step.ok_or_else(|| Error::Config("scripted transport exhausted".into()).boxed())?;
        match step
            .run(&request)
            .map_err(|error| Error::Config(error.into()).boxed())?
        {
            ScriptOutput::Replies(replies) => {
                for reply in replies {
                    let info = async_snmp::ReceivedMessageInfo::udp(
                        async_snmp::EndpointId::new(),
                        self.local_addr(),
                        self.0.peer,
                        None,
                        tokio::time::Instant::now(),
                        reply.len(),
                    );
                    if let crate::transport::Candidate::Accept(value) =
                        validate(async_snmp::ReceivedPacket::new(reply, info))?
                    {
                        return Ok(value);
                    }
                }
                if self.0.wait_after_rejection {
                    return std::future::pending().await;
                }
                Err(
                    Error::Timeout(async_snmp::Timeout::new(self.0.peer, Duration::ZERO, 0))
                        .boxed(),
                )
            }
            ScriptOutput::DelayedReply(delay, reply) => {
                tokio::time::sleep(delay).await;
                let info = async_snmp::ReceivedMessageInfo::udp(
                    async_snmp::EndpointId::new(),
                    self.local_addr(),
                    self.0.peer,
                    None,
                    tokio::time::Instant::now(),
                    reply.len(),
                );
                match validate(async_snmp::ReceivedPacket::new(reply, info))? {
                    crate::transport::Candidate::Accept(value) => Ok(value),
                    crate::transport::Candidate::Reject => {
                        Err(Error::Timeout(async_snmp::Timeout::new(self.0.peer, delay, 0)).boxed())
                    }
                }
            }
            ScriptOutput::RepliesFromOtherSource(_) => Err(Error::Config(
                "alternate-source script output is only supported by UDP peers".into(),
            )
            .boxed()),
            ScriptOutput::Silence => {
                Err(
                    Error::Timeout(async_snmp::Timeout::new(self.0.peer, Duration::ZERO, 0))
                        .boxed(),
                )
            }
            ScriptOutput::TransportError(error) => Err(error),
        }
    }

    fn peer_addr(&self) -> SocketAddr {
        self.0.peer
    }

    fn local_addr(&self) -> SocketAddr {
        self.0.local
    }

    fn alloc_request_id(&self) -> i32 {
        self.0.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn is_reliable(&self) -> bool {
        self.0.reliable
    }

    fn receive_limits(&self) -> ReceiveLimits {
        self.0.receive_limits
    }

    fn send_capacity(&self) -> usize {
        usize::MAX
    }
}
