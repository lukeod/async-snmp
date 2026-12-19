//! Managed notification admission, automatic response sending and delivery.

use super::{
    EncodedInformResponse, InformAckOutcome, InformResponse, NotificationAcknowledgement,
    NotificationProcessResult, NotificationReply, NotificationRole, ReceivedNotification,
    lifecycle::NotificationAdmission,
};
use crate::error::{Error, Result, SafeError};
use crate::transport::ReplyRoute;
use crate::v3::UsmFailure;

impl NotificationRole {
    pub(super) async fn respond(
        &self,
        result: NotificationProcessResult,
        route: ReplyRoute,
        info: crate::ReceivedMessageInfo,
        admission: &mut NotificationAdmission,
    ) -> Result<Option<ReceivedNotification>> {
        match result {
            NotificationProcessResult::Rejected(_) => Ok(None),
            NotificationProcessResult::InformTooBig { response }
            | NotificationProcessResult::UnknownPduHandler { report: response } => {
                self.send_protocol_reply(response, &route, info).await;
                Ok(None)
            }
            NotificationProcessResult::UsmFailed { failure, report } => {
                self.send_protocol_reply(report, &route, info).await;
                match failure {
                    UsmFailure::WrongDigests
                    | UsmFailure::NotInTimeWindows
                    | UsmFailure::DecryptionErrors => Err(Error::Auth {
                        target: info.peer_addr(),
                    }
                    .boxed()),
                    UsmFailure::UnknownEngineIds
                    | UsmFailure::UnknownUserNames
                    | UsmFailure::UnsupportedSecLevels => Ok(None),
                }
            }
            NotificationProcessResult::RemoteNotInTimeWindow => Err(Error::Auth {
                target: info.peer_addr(),
            }
            .boxed()),
            NotificationProcessResult::Trap(event) => {
                if !admission.reserve(&self.inner.delivery) {
                    return Ok(None);
                }
                Ok(Some(ReceivedNotification::new(
                    *event,
                    NotificationAcknowledgement::NotRequired,
                )))
            }
            NotificationProcessResult::Inform(inform) => {
                if !admission.reserve(&self.inner.delivery) {
                    return Ok(None);
                }
                let outcome = self.complete_response(inform.response, &route).await;
                Ok(Some(ReceivedNotification::new(
                    inform.event,
                    NotificationAcknowledgement::Completed(outcome),
                )))
            }
        }
    }

    async fn send_protocol_reply(
        &self,
        response: Option<NotificationReply>,
        route: &ReplyRoute,
        info: crate::ReceivedMessageInfo,
    ) {
        if let Some(NotificationReply {
            bytes,
            request_id,
            message_id,
        }) = response
            && let Err(error) = self.send_response(bytes, route).await
        {
            tracing::debug!(target: "async_snmp::notification", stage = "reply_send", reason = %SafeError(&error), peer = %info.peer_addr(), transport = ?info.transport(), request_id, message_id, "notification reply failed");
        }
    }

    #[cfg(test)]
    async fn parse_and_respond(
        &self,
        message: crate::transport::ReceivedMessage,
    ) -> Result<Option<ReceivedNotification>> {
        let (input, route) = message.into_processing()?;
        let info = input.info();
        let result = self.inner.protocol.process(input)?;
        self.respond(result, route, info, &mut NotificationAdmission::default())
            .await
    }

    async fn complete_response(
        &self,
        response: InformResponse,
        route: &ReplyRoute,
    ) -> InformAckOutcome {
        #[cfg(test)]
        let injected = self
            .inner
            .response_construction_errors
            .lock()
            .unwrap()
            .pop_front();
        #[cfg(not(test))]
        let injected: Option<Box<Error>> = None;
        let encoded = match injected {
            Some(error) => Err(error),
            None => response.encode(),
        };
        let (bytes, outcome) = match encoded {
            Ok(EncodedInformResponse::Response(bytes)) => (bytes, InformAckOutcome::Sent),
            Ok(EncodedInformResponse::TooBig(bytes)) => (bytes, InformAckOutcome::SentTooBig),
            Ok(EncodedInformResponse::Suppressed) => return InformAckOutcome::SuppressedBySize,
            Err(error) => return InformAckOutcome::Failed(error),
        };
        match self.send_response(bytes, route).await {
            Ok(()) => outcome,
            Err(error) => InformAckOutcome::Failed(error),
        }
    }

    #[cfg(test)]
    pub(super) async fn handle_v1(
        &self,
        data: bytes::Bytes,
        source: std::net::SocketAddr,
    ) -> Result<Option<ReceivedNotification>> {
        self.parse_and_respond(self.test_message(data, source))
            .await
    }

    #[cfg(test)]
    pub(super) async fn handle_v2c(
        &self,
        data: bytes::Bytes,
        source: std::net::SocketAddr,
    ) -> Result<Option<ReceivedNotification>> {
        self.parse_and_respond(self.test_message(data, source))
            .await
    }

    #[cfg(test)]
    pub(super) async fn handle_v3(
        &self,
        data: bytes::Bytes,
        source: std::net::SocketAddr,
    ) -> Result<Option<ReceivedNotification>> {
        self.parse_and_respond(self.test_message(data, source))
            .await
    }
}
