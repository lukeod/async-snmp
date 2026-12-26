//! Bounded incremental BER framing shared by connected and accepted sessions.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::ber::length::{MAX_BER_LENGTH_OCTETS, decode_length, length_octet_count};
use crate::{DecodeError, DecodeErrorKind, Error, Result};

/// Partition a fixed total during preparation. Input retention must never consume
/// the space needed to send a reply. The service reserves the largest configured
/// TCP send capacity, shared by all writers, rather than one reserve per session.
#[derive(Debug)]
pub(crate) struct BufferBudget {
    pub(crate) inbound: Arc<Semaphore>,
    pub(crate) outbound: Arc<Semaphore>,
    total: usize,
    capacities: Mutex<(usize, usize)>, // minimum inbound, reserved outbound
}
impl BufferBudget {
    pub(crate) fn new(total: usize) -> Self {
        Self {
            inbound: Arc::new(Semaphore::new(total)),
            outbound: Arc::new(Semaphore::new(0)),
            total,
            capacities: Mutex::new((0, 0)),
        }
    }

    /// Called for every configured listener before execution. Accepted sessions
    /// repeat the same reservation without changing the partition.
    pub(crate) fn reserve(&self, inbound: usize, outbound: usize) -> Result<()> {
        let mut capacities = self.capacities.lock().unwrap();
        let required = (capacities.0.max(inbound), capacities.1.max(outbound));
        if required
            .0
            .checked_add(required.1)
            .is_none_or(|sum| sum > self.total)
        {
            return Err(Error::Config(
                "buffer budget must accommodate inbound capacity and reserved TCP output".into(),
            )
            .boxed());
        }
        let extra = required.1 - capacities.1;
        if extra != 0 {
            self.inbound
                .clone()
                .try_acquire_many_owned(extra as u32)
                .map_err(|_| {
                    Error::Config("buffer reservation must precede execution".into()).boxed()
                })?
                .forget();
            self.outbound.add_permits(extra);
        }
        *capacities = required;
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct BufferPermits {
    pub(crate) _local: OwnedSemaphorePermit,
    pub(crate) _shared: Option<OwnedSemaphorePermit>,
}
impl BufferPermits {
    /// Best-effort retention never waits for a second input-sized reservation.
    pub(crate) fn try_extend(&mut self, bytes: usize) -> bool {
        let Ok(local) = self
            ._local
            .semaphore()
            .clone()
            .try_acquire_many_owned(bytes as u32)
        else {
            return false;
        };
        let shared = if let Some(current) = &self._shared {
            let Ok(extra) = current
                .semaphore()
                .clone()
                .try_acquire_many_owned(bytes as u32)
            else {
                return false;
            };
            Some(extra)
        } else {
            None
        };
        self._local.merge(local);
        if let Some(extra) = shared {
            self._shared.as_mut().unwrap().merge(extra);
        }
        true
    }
}
impl From<OwnedSemaphorePermit> for BufferPermits {
    fn from(permit: OwnedSemaphorePermit) -> Self {
        Self {
            _local: permit,
            _shared: None,
        }
    }
}

/// Inbound budget transfers to the dispatcher/candidate queue and lasts through
/// protocol validation. Successful application values may borrow `bytes` after
/// admission accounting ends; caller-retained results are not transport buffers.
#[derive(Debug)]
pub(super) struct ReceivedFrame {
    pub(super) bytes: Bytes,
    pub(super) permit: BufferPermits,
}

pub(super) struct BerFramer {
    maximum: usize,
    header_timeout: Duration,
    body_timeout: Duration,
    budget: Arc<Semaphore>,
    shared: Option<(Arc<Semaphore>, Duration)>,
}

impl BerFramer {
    pub(super) fn new(
        maximum: usize,
        header_timeout: Duration,
        body_timeout: Duration,
        budget: Arc<Semaphore>,
    ) -> Self {
        Self {
            maximum,
            header_timeout,
            body_timeout,
            budget,
            shared: None,
        }
    }

    pub(super) fn with_shared_budget(mut self, budget: Arc<Semaphore>, overload: Duration) -> Self {
        self.shared = Some((budget, overload));
        self
    }
    /// Read exactly one frame without consuming bytes from the following frame.
    /// Idle connections have no read deadline. Once the first byte arrives the
    /// header must complete within `header_timeout`, and then the body within
    /// `body_timeout`. All declared sizes are checked before body allocation.
    /// A cancelled call ends its owning session; caller cancellation never drops
    /// this future because requests do not own the reader.
    pub(super) async fn next<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        peer: SocketAddr,
    ) -> Result<Option<ReceivedFrame>> {
        let mut header = [0u8; 2 + MAX_BER_LENGTH_OCTETS];
        // Take both header bytes when available. A partial read starts the
        // progress deadline even if the peer has only sent the tag.
        let received = reader
            .read(&mut header[..2])
            .await
            .map_err(|source| network(peer, source))?;
        if received == 0 {
            return Ok(None);
        }
        if header[0] & 0x1f == 0x1f {
            return Err(decode(
                peer,
                0,
                DecodeErrorKind::UnsupportedMultiOctetTag {
                    first_octet: header[0],
                },
            ));
        }
        if header[0] != 0x30 {
            return Err(decode(
                peer,
                0,
                DecodeErrorKind::UnexpectedTag {
                    expected: 0x30,
                    actual: header[0],
                },
            ));
        }
        let header_deadline = Instant::now() + self.header_timeout;
        read_until(reader, &mut header[received..2], peer, header_deadline).await?;
        let octets = length_octet_count(header[1]).map_err(|kind| decode(peer, 1, kind))?;
        let header_len = 2 + octets;
        read_until(reader, &mut header[2..header_len], peer, header_deadline).await?;
        let (content_len, _) = decode_length(&header[1..header_len], 1, Some(peer))?;
        let total = header_len
            .checked_add(content_len)
            .ok_or_else(|| decode(peer, 1, DecodeErrorKind::IntegerOverflow))?;
        if total > self.maximum {
            return Err(decode(
                peer,
                0,
                DecodeErrorKind::MessageTooLarge {
                    size: total,
                    maximum: self.maximum,
                },
            ));
        }
        // Inbound-only sessions may pause at a validated frame boundary. This
        // bounded admission wait is separate from the body progress deadline.
        let admission_deadline = self
            .shared
            .as_ref()
            .map(|(_, overload)| Instant::now() + *overload);
        let permit = if let Some(deadline) = admission_deadline {
            tokio::time::timeout_at(
                deadline,
                self.budget.clone().acquire_many_owned(total as u32),
            )
            .await
            .map_err(|_| {
                network(
                    peer,
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "TCP session buffer overload",
                    ),
                )
            })?
            .map_err(|_| network(peer, std::io::Error::other("TCP session buffer closed")))?
        } else {
            self.budget
                .clone()
                .try_acquire_many_owned(total as u32)
                .map_err(|_| {
                    network(
                        peer,
                        std::io::Error::other("TCP buffered-byte limit exhausted"),
                    )
                })?
        };
        let shared = if let Some((budget, _)) = &self.shared {
            Some(
                tokio::time::timeout_at(
                    admission_deadline.expect("shared budget deadline"),
                    budget.clone().acquire_many_owned(total as u32),
                )
                .await
                .map_err(|_| {
                    network(
                        peer,
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "TCP aggregate buffer overload",
                        ),
                    )
                })?
                .map_err(|_| network(peer, std::io::Error::other("TCP aggregate buffer closed")))?,
            )
        } else {
            None
        };
        let permit = BufferPermits {
            _local: permit,
            _shared: shared,
        };
        let mut bytes = vec![0; total];
        bytes[..header_len].copy_from_slice(&header[..header_len]);
        let body_deadline = Instant::now() + self.body_timeout;
        read_until(reader, &mut bytes[header_len..], peer, body_deadline).await?;
        Ok(Some(ReceivedFrame {
            bytes: Bytes::from(bytes),
            permit,
        }))
    }
}

async fn read_until<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut remaining: &mut [u8],
    peer: SocketAddr,
    deadline: Instant,
) -> Result<()> {
    while !remaining.is_empty() {
        if Instant::now() >= deadline {
            return Err(progress_timeout(peer));
        }
        let length = tokio::time::timeout_at(deadline, reader.read(remaining))
            .await
            .map_err(|_| progress_timeout(peer))?
            .map_err(|source| network(peer, source))?;
        if length == 0 {
            return Err(network(
                peer,
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "partial TCP BER frame"),
            ));
        }
        remaining = &mut remaining[length..];
    }
    Ok(())
}
fn progress_timeout(peer: SocketAddr) -> Box<Error> {
    network(
        peer,
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "TCP BER frame progress deadline expired",
        ),
    )
}
fn network(target: SocketAddr, source: std::io::Error) -> Box<Error> {
    Error::Network { target, source }.boxed()
}
fn decode(peer: SocketAddr, offset: usize, kind: DecodeErrorKind) -> Box<Error> {
    Error::Decode(DecodeError::new(offset, kind).with_peer(peer)).boxed()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn split_and_coalesced_headers_preserve_frame_boundaries() {
        let peer = "127.0.0.1:161".parse().unwrap();
        let wire = [0x30, 2, 5, 0, 0x30, 0x81, 2, 5, 0];
        for split in 0..=wire.len() {
            let mut reader = wire[..split].chain(&wire[split..]);
            let mut framer = BerFramer::new(
                1024,
                Duration::from_secs(1),
                Duration::from_secs(1),
                Arc::new(Semaphore::new(1024)),
            );
            for expected in [&wire[..4], &wire[4..]] {
                let frame = framer.next(&mut reader, peer).await.unwrap().unwrap();
                assert_eq!(frame.bytes.as_ref(), expected, "split at {split}");
            }
            assert!(framer.next(&mut reader, peer).await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn maximum_frame_size_includes_all_encoded_length_octets() {
        let mut frame = vec![0; 2 + MAX_BER_LENGTH_OCTETS];
        frame[0] = 0x30;
        frame[1] = 0xfe;
        *frame.last_mut().unwrap() = 2;
        frame.extend_from_slice(&[5, 0]);
        let total = frame.len();
        let peer = "127.0.0.1:161".parse().unwrap();
        for maximum in [total, total - 1] {
            let mut input = frame.as_slice();
            let budget = Arc::new(Semaphore::new(maximum));
            let mut framer = BerFramer::new(
                maximum,
                Duration::from_secs(1),
                Duration::from_secs(1),
                budget.clone(),
            );
            let result = framer.next(&mut input, peer).await;
            if maximum == total {
                let received = result.unwrap().unwrap();
                assert_eq!(received.bytes.as_ref(), frame);
                assert_eq!(budget.available_permits(), 0);
                assert!(input.is_empty());
            } else {
                assert_matches!(
                    *result.unwrap_err(),
                    Error::Decode(error)
                        if error.kind == DecodeErrorKind::MessageTooLarge { size: total, maximum },
                    "frame size {total} exceeds maximum {maximum}"
                );
                assert_eq!(budget.available_permits(), maximum);
                assert_eq!(input, &[5, 0]);
            }
        }
    }

    #[tokio::test]
    async fn total_frame_size_overflow_is_rejected_before_allocation() {
        let mut header = [u8::MAX; 2 + size_of::<usize>()];
        header[0] = 0x30;
        header[1] = 0x80 | size_of::<usize>() as u8;
        let mut input = header.as_slice();
        let budget = Arc::new(Semaphore::new(1024));
        let error = BerFramer::new(
            1024,
            Duration::from_secs(1),
            Duration::from_secs(1),
            budget.clone(),
        )
        .next(&mut input, "127.0.0.1:161".parse().unwrap())
        .await
        .unwrap_err();
        assert_matches!(
            *error,
            Error::Decode(error) if error.kind == DecodeErrorKind::IntegerOverflow
        );
        assert_eq!(budget.available_permits(), 1024);
    }

    #[tokio::test(start_paused = true)]
    async fn trickled_long_header_has_one_absolute_deadline() {
        let (mut reader, mut writer) = tokio::io::duplex(128);
        let budget = Arc::new(Semaphore::new(1024));
        let task = tokio::spawn(async move {
            BerFramer::new(1024, Duration::from_secs(1), Duration::from_secs(1), budget)
                .next(&mut reader, "127.0.0.1:161".parse().unwrap())
                .await
        });

        writer.write_all(&[0x30]).await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(600)).await;
        writer.write_all(&[0xfe, 0x00]).await.unwrap();
        tokio::task::yield_now().await;
        assert!(!task.is_finished());

        tokio::time::advance(Duration::from_millis(600)).await;
        tokio::task::yield_now().await;
        assert!(task.is_finished());
        let error = task.await.unwrap().unwrap_err();
        assert_matches!(
            *error,
            Error::Network { source, .. } if source.kind() == std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test(start_paused = true)]
    async fn inbound_budget_pause_does_not_consume_body_progress_deadline() {
        let local = Arc::new(Semaphore::new(4));
        let busy = local.clone().acquire_many_owned(4).await.unwrap();
        let shared = Arc::new(Semaphore::new(4));
        let (mut reader, mut writer) = tokio::io::duplex(16);
        let task = tokio::spawn(async move {
            BerFramer::new(4, Duration::from_secs(1), Duration::from_secs(1), local)
                .with_shared_budget(shared, Duration::from_secs(5))
                .next(&mut reader, "127.0.0.1:161".parse().unwrap())
                .await
        });
        writer.write_all(&[0x30, 2, 5, 0]).await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!task.is_finished());
        drop(busy);
        assert_eq!(
            task.await.unwrap().unwrap().unwrap().bytes.as_ref(),
            &[0x30, 2, 5, 0]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn session_and_aggregate_admission_share_one_overload_deadline() {
        let local = Arc::new(Semaphore::new(4));
        let local_busy = local.clone().acquire_many_owned(4).await.unwrap();
        let shared = Arc::new(Semaphore::new(4));
        let _shared_busy = shared.clone().acquire_many_owned(4).await.unwrap();
        let (mut reader, mut writer) = tokio::io::duplex(16);
        let task = tokio::spawn(async move {
            BerFramer::new(4, Duration::from_secs(1), Duration::from_secs(1), local)
                .with_shared_budget(shared, Duration::from_secs(5))
                .next(&mut reader, "127.0.0.1:161".parse().unwrap())
                .await
        });
        writer.write_all(&[0x30, 2, 5, 0]).await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(3)).await;
        drop(local_busy);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(task.is_finished());
        assert!(task.await.unwrap().is_err());
    }
}
