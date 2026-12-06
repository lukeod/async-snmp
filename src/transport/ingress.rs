//! Bounded application admission shared by concrete endpoint readers.
use super::{ReceivedMessage, TcpSessionSettings, framing::BufferPermits};
use crate::{Error, Result};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

pub(crate) struct InboundWork {
    #[cfg_attr(not(feature = "agent"), allow(dead_code))]
    pub(crate) message: ReceivedMessage,
    pub(crate) _admission: OwnedSemaphorePermit,
    pub(crate) _session: Option<OwnedSemaphorePermit>,
    pub(crate) _buffers: Option<BufferPermits>,
}
#[cfg(test)]
type AdmissionHook = Arc<dyn Fn(&Semaphore, bool) + Send + Sync>;

#[derive(Clone)]
pub(crate) struct ApplicationIngress {
    #[cfg(test)]
    pub(crate) admission_hook: Option<AdmissionHook>,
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
    pub(crate) fn deliver_udp(&self, mut message: ReceivedMessage) -> super::MessageDisposition {
        if !self.is_enabled() {
            message.observe(super::MessageDisposition::Disabled);
            return super::MessageDisposition::Disabled;
        }
        let Ok(admission) = self.capacity.clone().try_acquire_owned() else {
            message.observe(super::MessageDisposition::Overloaded);
            self.drops
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return super::MessageDisposition::Overloaded;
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
            message.observe(super::MessageDisposition::Overloaded);
            self.drops
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return super::MessageDisposition::Overloaded;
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
            Ok(()) => super::MessageDisposition::ApplicationQueued,
            Err(mpsc::error::TrySendError::Closed(_)) => super::MessageDisposition::Disabled,
            Err(_) => super::MessageDisposition::Overloaded,
        };
        observation.disposition(info, disposition);
        disposition
    }
    pub(crate) async fn deliver_tcp(
        &self,
        message: ReceivedMessage,
        buffers: BufferPermits,
        session: &TcpSessionSettings,
        fail_fast: bool,
    ) -> Result<super::MessageDisposition> {
        let observation = message.reply.observation().clone();
        let info = message.info;
        let result = self
            .deliver_tcp_inner(message, buffers, session, fail_fast)
            .await;
        let result = if result.is_err() && !self.is_enabled() {
            // Decide overload only while the role is still enabled. Closing a
            // role can race with semaphore/channel admission on a mixed session.
            // That closure must not terminate the other roles or exchanges.
            Ok(super::MessageDisposition::Disabled)
        } else {
            result
        };
        observation.disposition(
            info,
            result
                .as_ref()
                .copied()
                .unwrap_or(super::MessageDisposition::Overloaded),
        );
        result
    }
    async fn deliver_tcp_inner(
        &self,
        message: ReceivedMessage,
        buffers: BufferPermits,
        session: &TcpSessionSettings,
        fail_fast: bool,
    ) -> Result<super::MessageDisposition> {
        if !self.is_enabled() {
            return Ok(super::MessageDisposition::Disabled);
        }
        #[cfg(test)]
        if let Some(hook) = &self.admission_hook {
            hook(&session.application, false);
        }
        let target = message.info.peer_addr();
        if fail_fast {
            let overload = || {
                Error::Network {
                    target,
                    source: std::io::Error::other(format!(
                        "TCP session {:?} application admission overload",
                        message.info.session_id()
                    )),
                }
                .boxed()
            };
            let session_slot = session
                .application
                .clone()
                .try_acquire_owned()
                .map_err(|_| overload())?;
            let admission = self
                .capacity
                .clone()
                .try_acquire_owned()
                .map_err(|_| overload())?;
            if !self.is_enabled() {
                return Ok(super::MessageDisposition::Disabled);
            }
            #[cfg(test)]
            if let Some(hook) = &self.admission_hook {
                hook(&session.application, true);
            }
            let work = InboundWork {
                message,
                _admission: admission,
                _session: Some(session_slot),
                _buffers: Some(buffers),
            };
            return self
                .sender
                .try_send(work)
                .map(|()| super::MessageDisposition::ApplicationQueued)
                .map_err(|error| {
                    Error::Network {
                        target,
                        source: std::io::Error::other(format!(
                            "TCP application admission overload: {error}"
                        )),
                    }
                    .boxed()
                });
        }
        tokio::select! { biased;
        () = self.disabled.cancelled() => Ok(super::MessageDisposition::Disabled),
        result = tokio::time::timeout(session.service.overload_timeout, async {
            let session_slot = tokio::select! { biased;
                () = self.sender.closed() => return Ok(super::MessageDisposition::Disabled),
                permit = session.application.clone().acquire_owned() => permit.map_err(|_| Error::Closed { target }.boxed())?,
            };
            let admission = tokio::select! { biased;
                () = self.sender.closed() => return Ok(super::MessageDisposition::Disabled),
                permit = self.capacity.clone().acquire_owned() => permit.map_err(|_| Error::Closed { target }.boxed())?,
            };
            let result = self.sender.send(InboundWork { message, _admission: admission, _session: Some(session_slot), _buffers: Some(buffers) }).await;
            Ok(if result.is_ok() { super::MessageDisposition::ApplicationQueued } else { super::MessageDisposition::Disabled })
        }) => result.map_err(|_| Error::Network { target, source: std::io::Error::new(std::io::ErrorKind::TimedOut, "TCP application admission overload") }.boxed())?,
        }
    }
}
