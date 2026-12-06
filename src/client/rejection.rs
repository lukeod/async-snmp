//! Bounded client validation evidence across transport attempts.

use crate::{
    Error, ReceivedMessageInfo, Rejection, RejectionReason, RejectionStage, RejectionSummary,
    Result, Timeout, transport::Candidate,
};
use std::net::SocketAddr;
use std::time::Duration;

pub(super) type ValidationResult<T> = std::result::Result<T, ValidationFailure>;

#[derive(Debug)]
pub(super) enum ValidationFailure {
    Reject(RejectionStage, RejectionReason),
    Fatal(Box<Error>),
}

impl ValidationFailure {
    pub(super) fn decode(stage: RejectionStage, error: Box<Error>) -> Self {
        match *error {
            Error::Decode(error) => Self::Reject(stage, RejectionReason::Decode(error)),
            _ => Self::Fatal(error),
        }
    }
}

impl From<Box<Error>> for ValidationFailure {
    fn from(error: Box<Error>) -> Self {
        Self::Fatal(error)
    }
}

pub(super) struct CandidateContext {
    info: ReceivedMessageInfo,
    request_id: Option<i32>,
    pub(super) message_id: Option<i32>,
    pub(super) hmac_verified: bool,
}

impl CandidateContext {
    pub(super) fn new(info: ReceivedMessageInfo, request_id: Option<i32>) -> Self {
        Self {
            info,
            request_id,
            message_id: None,
            hmac_verified: false,
        }
    }
}

#[derive(Default)]
pub(super) struct Rejections(Option<RejectionSummary>);

impl Rejections {
    pub(super) fn evaluate<T>(
        &mut self,
        context: CandidateContext,
        result: ValidationResult<T>,
    ) -> Result<Candidate<T>> {
        let (stage, reason) = match result {
            Ok(value) => return Ok(Candidate::Accept(value)),
            Err(ValidationFailure::Fatal(error)) => return Err(error),
            Err(ValidationFailure::Reject(stage, reason)) => (stage, reason),
        };
        let observation = Rejection {
            stage,
            peer: context.info.peer_addr(),
            transport: context.info.transport(),
            hmac_verified: context.hmac_verified,
            reason,
            request_id: context.request_id,
            message_id: context.message_id,
        };
        tracing::debug!(
            target: "async_snmp::client",
            stage = ?observation.stage(),
            reason = %observation.reason(),
            peer = %observation.peer(),
            transport = ?observation.transport(),
            hmac_verified = observation.hmac_verified(),
            request_id = observation.request_id(),
            message_id = observation.message_id(),
            "response candidate rejected"
        );
        RejectionSummary::record(&mut self.0, observation);
        Ok(Candidate::Reject)
    }

    pub(super) fn clear(&mut self) {
        self.0 = None;
    }

    pub(super) fn timeout(
        &mut self,
        target: SocketAddr,
        elapsed: Duration,
        retries: u32,
    ) -> Box<Error> {
        self.attach(Error::Timeout(Timeout::new(target, elapsed, retries)).boxed())
    }

    pub(super) fn attach(&mut self, mut error: Box<Error>) -> Box<Error> {
        if let Error::Timeout(timeout) = error.as_mut()
            && self.0.is_some()
        {
            timeout.set_rejections(self.0.take());
        }
        error
    }
}
