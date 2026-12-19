//! Bounded application admission shared by concrete endpoint readers.
use super::{MessageDisposition, ReceivedMessage, TcpSessionSettings, framing::BufferPermits};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

pub(crate) struct InboundWork {
    #[cfg_attr(not(feature = "agent"), allow(dead_code))]
    pub(crate) message: ReceivedMessage,
    pub(crate) _admission: OwnedSemaphorePermit,
    pub(crate) _session: Option<OwnedSemaphorePermit>,
    pub(crate) _buffers: Option<BufferPermits>,
}
#[derive(Clone)]
pub(crate) struct ApplicationIngress {
    pub(crate) sender: mpsc::Sender<InboundWork>,
    pub(crate) disabled: tokio_util::sync::CancellationToken,
    pub(crate) capacity: Arc<Semaphore>,
    pub(crate) budget: Arc<super::framing::BufferBudget>,
    pub(crate) drops: Arc<std::sync::atomic::AtomicU64>,
}
impl std::fmt::Debug for ApplicationIngress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplicationIngress").finish_non_exhaustive()
    }
}
impl ApplicationIngress {
    pub(crate) fn is_enabled(&self) -> bool {
        !self.disabled.is_cancelled() && !self.sender.is_closed()
    }
    pub(crate) fn deliver_udp(&self, mut message: ReceivedMessage) -> MessageDisposition {
        if !self.is_enabled() {
            message.observe(MessageDisposition::Disabled);
            return MessageDisposition::Disabled;
        }
        let Ok(admission) = self.capacity.clone().try_acquire_owned() else {
            message.observe(MessageDisposition::Overloaded);
            self.drops
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return MessageDisposition::Overloaded;
        };
        let buffer = self
            .budget
            .inbound
            .clone()
            .try_acquire_many_owned(message.buffered_len() as u32)
            .or_else(|_| {
                message.discard_cached_plaintext();
                self.budget
                    .inbound
                    .clone()
                    .try_acquire_many_owned(message.bytes.len() as u32)
            });
        let Ok(buffer) = buffer else {
            message.observe(MessageDisposition::Overloaded);
            self.drops
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return MessageDisposition::Overloaded;
        };
        let observation = message.reply.observation().clone();
        let info = message.info;
        let result = self.sender.try_send(InboundWork {
            message,
            _admission: admission,
            _session: None,
            _buffers: Some(buffer.into()),
        });
        let disposition = match result {
            Ok(()) => MessageDisposition::ApplicationQueued,
            Err(mpsc::error::TrySendError::Closed(_)) => MessageDisposition::Disabled,
            Err(_) => MessageDisposition::Overloaded,
        };
        observation.disposition(info, disposition);
        disposition
    }
    pub(crate) async fn deliver_tcp(
        &self,
        message: ReceivedMessage,
        buffers: BufferPermits,
        session: &TcpSessionSettings,
    ) -> MessageDisposition {
        let admit = async {
            let session_slot = session.application.clone().acquire_owned().await.ok()?;
            let admission = self.capacity.clone().acquire_owned().await.ok()?;
            self.sender
                .send(InboundWork {
                    message,
                    _admission: admission,
                    _session: Some(session_slot),
                    _buffers: Some(buffers),
                })
                .await
                .ok()
        };
        tokio::select! {
            biased;
            () = self.disabled.cancelled() => MessageDisposition::Disabled,
            () = self.sender.closed() => MessageDisposition::Disabled,
            result = admit => match result {
                Some(()) => MessageDisposition::ApplicationQueued,
                None => MessageDisposition::Disabled,
            }
        }
    }
}
