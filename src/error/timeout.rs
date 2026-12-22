//! Request timeout and bounded validation evidence.

use super::DecodeError;
use crate::TransportKind;
use crate::v3::ReportStatus;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

/// A request, send or acknowledgement deadline, with any retained client evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeout {
    target: SocketAddr,
    elapsed: Duration,
    retries: u32,
    rejections: Option<Box<RejectionSummary>>,
}

impl Timeout {
    /// Construct a plain timeout, such as one reported by a request transport.
    #[must_use]
    pub const fn new(target: SocketAddr, elapsed: Duration, retries: u32) -> Self {
        Self {
            target,
            elapsed,
            retries,
            rejections: None,
        }
    }

    /// The destination of the operation.
    #[must_use]
    pub const fn target(&self) -> SocketAddr {
        self.target
    }

    /// Elapsed time reported for the operation.
    #[must_use]
    pub const fn elapsed(&self) -> Duration {
        self.elapsed
    }

    /// Number of retry attempts started. A custom transport may return an
    /// error during an attempt before sending a packet.
    #[must_use]
    pub const fn retries(&self) -> u32 {
        self.retries
    }

    /// Rejections seen by the client validator. Silence and pre-validation
    /// drops leave this absent. This evidence is separate from the error source.
    #[must_use]
    pub fn rejections(&self) -> Option<&RejectionSummary> {
        self.rejections.as_deref()
    }

    pub(crate) fn set_rejections(&mut self, rejections: Option<RejectionSummary>) {
        self.rejections = rejections.map(Box::new);
    }
}

impl fmt::Display for Timeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "timeout after {:?} waiting for {} ({} retries)",
            self.elapsed, self.target, self.retries
        )?;
        if let Some(summary) = self.rejections() {
            write!(
                f,
                "; {} candidate rejection(s), representative: {}",
                summary.count, summary.representative
            )?;
        }
        Ok(())
    }
}

/// A saturating rejection count and one representative observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectionSummary {
    count: u32,
    representative: Rejection,
}

impl RejectionSummary {
    /// Number of recorded validation failures, saturated at `u32::MAX`.
    /// An SNMPv3 context or request-id mismatch counts once. Later packets
    /// for the retired msgID cannot add to or replace the evidence.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// The latest rejection in the highest available class. Prefers a verified
    /// HMAC, then an unverified credential Report, then any other rejection.
    #[must_use]
    pub const fn representative(&self) -> &Rejection {
        &self.representative
    }

    pub(crate) fn record(summary: &mut Option<Self>, rejection: Rejection) {
        if let Some(summary) = summary {
            summary.count = summary.count.saturating_add(1);
            if rejection.priority() >= summary.representative.priority() {
                summary.representative = rejection;
            }
        } else {
            *summary = Some(Self {
                count: 1,
                representative: rejection,
            });
        }
    }
}

/// One candidate rejected by a client validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub(crate) stage: RejectionStage,
    pub(crate) peer: SocketAddr,
    pub(crate) transport: TransportKind,
    pub(crate) hmac_verified: bool,
    pub(crate) reason: RejectionReason,
    pub(crate) request_id: Option<i32>,
    pub(crate) message_id: Option<i32>,
}

impl Rejection {
    fn priority(&self) -> (bool, bool) {
        (
            self.hmac_verified,
            matches!(
                self.reason,
                RejectionReason::UnverifiedUnknownUserName { .. }
                    | RejectionReason::UnverifiedWrongDigest { .. }
            ),
        )
    }

    /// The stage at which the client decided to reject the candidate.
    #[must_use]
    pub const fn stage(&self) -> RejectionStage {
        self.stage
    }

    /// The candidate's actual sending peer.
    #[must_use]
    pub const fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// The transport on which the candidate arrived.
    #[must_use]
    pub const fn transport(&self) -> TransportKind {
        self.transport
    }

    /// Whether the client established an HMAC for this candidate and its selected keys.
    #[must_use]
    pub const fn hmac_verified(&self) -> bool {
        self.hmac_verified
    }

    /// The reason the client rejected the candidate.
    #[must_use]
    pub const fn reason(&self) -> &RejectionReason {
        &self.reason
    }

    /// The active PDU request identifier, when known.
    #[must_use]
    pub const fn request_id(&self) -> Option<i32> {
        self.request_id
    }

    /// The candidate's SNMPv3 message identifier, if the header decoded.
    #[must_use]
    pub const fn message_id(&self) -> Option<i32> {
        self.message_id
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} from {} over {:?}",
            self.stage, self.peer, self.transport
        )?;
        if self.hmac_verified {
            f.write_str(" (verified HMAC)")?;
        }
        write!(f, ": {}", self.reason)
    }
}

/// Where client candidate validation stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RejectionStage {
    /// Decoding or evaluating the outer SNMP message.
    Envelope,
    /// Decoding the USM security parameters.
    UsmParameters,
    /// Checking USM identity, security level or the HMAC.
    Authentication,
    /// Checking the authoritative engine generation or clock.
    Timeliness,
    /// Decrypting an SNMPv3 scoped PDU.
    Decryption,
    /// Decoding a plaintext or decrypted scoped PDU.
    ScopedPdu,
    /// Matching a decoded candidate to an outstanding request.
    Correlation,
    /// Checking the response requirements of engine discovery.
    Discovery,
}

/// Why the client validator rejected a response candidate.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RejectionReason {
    /// Structured decoding error, retained with its original detail.
    Decode(DecodeError),
    /// The received SNMP version differs from the active request.
    VersionMismatch,
    /// The community does not satisfy the response policy.
    CommunityMismatch,
    /// The candidate's USM engine ID is invalid.
    InvalidEngineId,
    /// The candidate's USM authoritative engine differs from the expected engine.
    AuthoritativeEngineMismatch,
    /// The candidate's USM username differs from the configured security name.
    SecurityNameMismatch,
    /// The candidate's security level is unacceptable for this exchange.
    SecurityLevelMismatch,
    /// The candidate's security fields are invalid for its security level.
    InvalidSecurityParameters,
    /// Authentication keys are unavailable for the candidate.
    MissingAuthenticationKey,
    /// Privacy keys are unavailable for the candidate.
    MissingPrivacyKey,
    /// The candidate's HMAC does not verify.
    HmacMismatch,
    /// The authenticated clock tuple is outside the time window.
    StaleEngineTime,
    /// The verified key generation is no longer installed, or the live or
    /// shared target mapping identifies a different authoritative engine.
    EngineIdentityConflict,
    /// Scoped-PDU decryption failed.
    DecryptionFailed,
    /// The message ID is outside the current exchange window.
    UnexpectedMessageId,
    /// The PDU request ID differs from the active request.
    UnexpectedRequestId,
    /// The received PDU type cannot complete this exchange.
    UnexpectedPduType,
    /// The scoped context engine differs from the active request.
    ContextEngineMismatch,
    /// The scoped context name differs from the active request.
    ContextNameMismatch,
    /// The Report did not have the required shape or status.
    InvalidReport,
    /// A correlated unknown-user Report without a verified HMAC, retained as
    /// timeout evidence while the request stays open.
    UnverifiedUnknownUserName { counter: u32 },
    /// A correlated wrong-digest Report without a verified HMAC, retained as
    /// timeout evidence while the request stays open.
    UnverifiedWrongDigest { counter: u32 },
}

impl fmt::Display for RejectionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            Self::Decode(error) => return error.fmt_detail(f),
            Self::VersionMismatch => "SNMP version mismatch",
            Self::CommunityMismatch => "community policy mismatch",
            Self::InvalidEngineId => "invalid USM engine ID",
            Self::AuthoritativeEngineMismatch => "USM authoritative engine mismatch",
            Self::SecurityNameMismatch => "USM security name mismatch",
            Self::SecurityLevelMismatch => "security level mismatch",
            Self::InvalidSecurityParameters => "invalid USM security parameters",
            Self::MissingAuthenticationKey => "authentication key unavailable",
            Self::MissingPrivacyKey => "privacy key unavailable",
            Self::HmacMismatch => "HMAC verification failed",
            Self::StaleEngineTime => "stale USM engine time",
            Self::EngineIdentityConflict => "USM engine identity or generation no longer matches",
            Self::DecryptionFailed => "scoped-PDU decryption failed",
            Self::UnexpectedMessageId => "message ID outside the exchange window",
            Self::UnexpectedRequestId => "unexpected PDU request ID",
            Self::UnexpectedPduType => "unexpected PDU type",
            Self::ContextEngineMismatch => "scoped context engine mismatch",
            Self::ContextNameMismatch => "scoped context name mismatch",
            Self::InvalidReport => "invalid Report for this exchange",
            Self::UnverifiedUnknownUserName { counter } => {
                let status = ReportStatus::UnknownUserName { counter: *counter };
                return write!(f, "unverified Report: {status}");
            }
            Self::UnverifiedWrongDigest { counter } => {
                let status = ReportStatus::WrongDigest { counter: *counter };
                return write!(f, "unverified Report: {status}");
            }
        };
        f.write_str(reason)
    }
}

impl fmt::Debug for RejectionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DecodeErrorKind, DecodeErrorOrigin, Error, ErrorKind};

    fn rejection(hmac_verified: bool, offset: usize) -> Rejection {
        let peer = "127.0.0.1:161".parse().unwrap();
        Rejection {
            stage: RejectionStage::ScopedPdu,
            peer,
            transport: TransportKind::Udp,
            hmac_verified,
            reason: RejectionReason::Decode(
                DecodeError::with_origin(
                    DecodeErrorOrigin::DecryptedScopedPdu,
                    offset,
                    DecodeErrorKind::IntegerOutOfRange {
                        value: 9_876_543_210,
                        minimum: 0,
                        maximum: 2,
                    },
                )
                .with_peer(peer),
            ),
            request_id: Some(71),
            message_id: Some(81),
        }
    }

    #[test]
    fn representative_prefers_verified_then_latest_and_saturates_count() {
        let mut summary = None;
        RejectionSummary::record(&mut summary, rejection(false, 37));
        RejectionSummary::record(&mut summary, rejection(false, 38));
        assert_eq!(
            summary.as_ref().unwrap().representative(),
            &rejection(false, 38)
        );
        RejectionSummary::record(&mut summary, rejection(true, 39));
        assert_eq!(summary.as_ref().unwrap().count(), 3);
        summary.as_mut().unwrap().count = u32::MAX;
        RejectionSummary::record(&mut summary, rejection(false, 40));
        assert_eq!(
            summary.as_ref().unwrap().representative(),
            &rejection(true, 39)
        );
        RejectionSummary::record(&mut summary, rejection(true, 41));
        let summary = summary.unwrap();
        assert_eq!(summary.count(), u32::MAX);
        assert_eq!(summary.representative(), &rejection(true, 41));
    }

    #[test]
    fn representative_preserves_latest_credential_hint_ahead_of_other_unverified_rejections() {
        let mut unknown_user = rejection(false, 37);
        unknown_user.reason = RejectionReason::UnverifiedUnknownUserName { counter: 7 };
        let mut wrong_digest = rejection(false, 38);
        wrong_digest.reason = RejectionReason::UnverifiedWrongDigest { counter: 8 };
        let mut summary = None;
        for observation in [unknown_user, wrong_digest.clone(), rejection(false, 39)] {
            RejectionSummary::record(&mut summary, observation);
        }
        assert_eq!(summary.as_ref().unwrap().representative(), &wrong_digest);

        let verified = rejection(true, 40);
        RejectionSummary::record(&mut summary, verified.clone());
        RejectionSummary::record(&mut summary, wrong_digest);
        let summary = summary.unwrap();
        assert_eq!(summary.count(), 5);
        assert_eq!(summary.representative(), &verified);
    }

    #[test]
    fn timeout_observation_retains_decode_detail_and_formats_safely() {
        let observation = rejection(true, 61);
        let peer = observation.peer();
        let mut timeout = Timeout::new(peer, Duration::from_secs(1), 3);
        assert_eq!(timeout.target(), peer);
        assert_eq!(timeout.elapsed(), Duration::from_secs(1));
        assert_eq!(timeout.retries(), 3);
        assert!(timeout.rejections().is_none());
        let mut summary = None;
        RejectionSummary::record(&mut summary, observation.clone());
        timeout.set_rejections(summary);
        let error = Error::Timeout(timeout);
        assert_eq!(error.kind(), ErrorKind::Timeout);
        assert!(std::error::Error::source(&error).is_none());
        for output in [format!("{error}"), format!("{error:?}")] {
            assert!(output.contains("decrypted scoped-PDU plaintext offset 61"));
            assert!(!output.contains("9876543210"));
        }
        assert!(error.to_string().contains("verified HMAC"));
        let Error::Timeout(timeout) = error else {
            unreachable!("constructed timeout");
        };
        assert_eq!(timeout.rejections().unwrap().representative(), &observation);
        assert!(matches!(
            observation.reason(),
            RejectionReason::Decode(DecodeError {
                kind: DecodeErrorKind::IntegerOutOfRange {
                    value: 9_876_543_210,
                    ..
                },
                ..
            })
        ));
    }
}
