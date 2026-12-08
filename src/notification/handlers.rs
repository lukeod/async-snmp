//! Managed notification admission, automatic response sending and delivery.

use super::{
    EncodedInformResponse, InformAckOutcome, InformAcknowledgementMode, InformResponse,
    NotificationAcknowledgement, NotificationProcessResult, NotificationReply, NotificationRole,
    ProcessedNotification, ReceivedNotification, lifecycle::NotificationAdmission,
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
                if !admission.reserve_delivery(&self.inner, false) {
                    return Ok(None);
                }
                Ok(Some(ReceivedNotification::trap(
                    event.notification,
                    event.receive_info,
                    event.wire_identity,
                )))
            }
            NotificationProcessResult::Inform(inform) => {
                if !admission.reserve_delivery(&self.inner, true) {
                    return Ok(None);
                }
                let ProcessedNotification {
                    notification,
                    receive_info,
                    wire_identity,
                } = inform.event;
                let response = inform.response;
                if self.inner.acknowledgement_mode
                    == InformAcknowledgementMode::ApplicationControlled
                {
                    let permit = admission
                        .pending_permit
                        .take()
                        .expect("manual Inform admission reserved outstanding work");
                    let inform_ack = match self.inner.pending.install(
                        response,
                        route,
                        permit,
                        self.inner.pending_inform_timeout,
                    ) {
                        Ok(pending) => NotificationAcknowledgement::Pending(pending),
                        Err(outcome) => NotificationAcknowledgement::Completed(outcome),
                    };
                    return Ok(Some(ReceivedNotification {
                        notification,
                        receive_info,
                        wire_identity,
                        inform_ack,
                    }));
                }
                let outcome = self.complete_response(response, &route, None, None).await;
                Ok(Some(ReceivedNotification::inform(
                    notification,
                    receive_info,
                    wire_identity,
                    outcome,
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

    pub(super) async fn complete_response(
        &self,
        response: InformResponse,
        route: &crate::transport::ReplyRoute,
        deadline: Option<tokio::time::Instant>,
        cancel: Option<tokio_util::sync::CancellationToken>,
    ) -> InformAckOutcome {
        let started = tokio::time::Instant::now();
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
        if cancel.as_ref().is_some_and(|cancel| cancel.is_cancelled()) {
            return InformAckOutcome::Failed(
                Error::Closed {
                    target: route.peer_addr(),
                }
                .boxed(),
            );
        }
        if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            return InformAckOutcome::Failed(route.timeout_error(started));
        }
        let (bytes, outcome) = match encoded {
            Ok(EncodedInformResponse::Response(bytes)) => (bytes, InformAckOutcome::Sent),
            Ok(EncodedInformResponse::TooBig(bytes)) => (bytes, InformAckOutcome::SentTooBig),
            Ok(EncodedInformResponse::Suppressed) => return InformAckOutcome::SuppressedBySize,
            Err(error) => return InformAckOutcome::Failed(error),
        };
        let sent = match deadline {
            Some(deadline) => self.send_response_before(bytes, route, deadline).await,
            None => self.send_response(bytes, route).await,
        };
        match sent {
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
        self.parse_and_respond(self.test_message(data, source, Default::default()))
            .await
    }

    #[cfg(test)]
    pub(super) async fn handle_v2c(
        &self,
        data: bytes::Bytes,
        source: std::net::SocketAddr,
    ) -> Result<Option<ReceivedNotification>> {
        self.handle_v2c_at(data, source, Default::default()).await
    }

    #[cfg(test)]
    pub(super) async fn handle_v2c_at(
        &self,
        data: bytes::Bytes,
        source: std::net::SocketAddr,
        metadata: crate::udp_responder::ReceiveMetadata,
    ) -> Result<Option<ReceivedNotification>> {
        self.parse_and_respond(self.test_message(data, source, metadata))
            .await
    }

    #[cfg(test)]
    pub(super) async fn handle_v3(
        &self,
        data: bytes::Bytes,
        source: std::net::SocketAddr,
    ) -> Result<Option<ReceivedNotification>> {
        self.handle_v3_at(data, source, Default::default()).await
    }

    #[cfg(test)]
    pub(super) async fn handle_v3_at(
        &self,
        data: bytes::Bytes,
        source: std::net::SocketAddr,
        metadata: crate::udp_responder::ReceiveMetadata,
    ) -> Result<Option<ReceivedNotification>> {
        self.parse_and_respond(self.test_message(data, source, metadata))
            .await
    }
}
