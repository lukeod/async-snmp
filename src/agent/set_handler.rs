//! Shared SET admission and response mapping.

use crate::error::{Error, ErrorStatus, Result};
use crate::handler::{RequestContext, SetFailure, SetOutcome, SetReplyError, SetRequest};
use crate::pdu::Pdu;
use crate::version::Version;

use super::AgentProcessor;

pub(super) struct CommandResult {
    pub(super) pdu: Pdu,
    pub(super) set_outcome: Option<SetOutcome>,
}

impl CommandResult {
    pub(super) fn plain(pdu: Pdu) -> Self {
        Self {
            pdu,
            set_outcome: None,
        }
    }
}

impl AgentProcessor {
    /// Invite the application writer after complete SET preflight and write checks.
    pub(super) async fn handle_set(
        &self,
        ctx: &RequestContext,
        pdu: &Pdu,
        message_id: Option<i32>,
    ) -> Result<Option<CommandResult>> {
        let version = ctx.version();

        if pdu.varbinds.is_empty() {
            return pdu.to_response(version).map(CommandResult::plain).map(Some);
        }

        let writer = self.inner.set_handler.as_ref();
        // A read-only processor can fail at binding 1 as soon as its access
        // is known. With a writer, authorize every binding before calling it.
        let bindings = if writer.is_some() {
            pdu.varbinds.as_slice()
        } else {
            &pdu.varbinds[..1]
        };
        if let Some(vacm) = self.inner.authorization.vacm()
            && let Some(index) = bindings
                .iter()
                .position(|binding| !vacm.check_access(ctx.write_view(), &binding.oid))
        {
            return set_error_response(pdu, version, ErrorStatus::NoAccess, index + 1)
                .map(CommandResult::plain)
                .map(Some);
        }

        let Some(writer) = writer else {
            return set_error_response(pdu, version, ErrorStatus::NotWritable, 1)
                .map(CommandResult::plain)
                .map(Some);
        };

        let request = SetRequest::new(ctx, &pdu.varbinds)?;
        let result = {
            let _guard = tokio::select! {
                biased;
                () = ctx.cancelled() => return Ok(None),
                guard = self.inner.command_gate.write() => guard,
            };
            if ctx.is_cancelled()
                || ctx
                    .deadline()
                    .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
            {
                return Ok(None);
            }

            // The owned command task is retained across caller cancellation and shutdown.
            // The callback completes rollback and cleanup before releasing the gate.
            writer.set(request).await
        };

        let (response, outcome) = match result {
            Ok(()) => (pdu.to_response(version), SetOutcome::Committed),
            Err(failure @ SetFailure::CommitOutcomeUnknown { .. }) => {
                return Err(Error::SetFailed {
                    failure,
                    request_id: pdu.request_id,
                    message_id,
                }
                .boxed());
            }
            Err(failure) => {
                let response = set_failure_response(pdu, version, &failure);
                (response, SetOutcome::Failed(failure))
            }
        };
        match response {
            Ok(pdu) => Ok(Some(CommandResult {
                pdu,
                set_outcome: Some(outcome),
            })),
            Err(cause) => Err(set_reply_error(outcome, cause, pdu.request_id, message_id)),
        }
    }
}

fn set_error_response(
    pdu: &Pdu,
    version: Version,
    status: ErrorStatus,
    index: usize,
) -> Result<Pdu> {
    let status = if version == Version::V1 {
        status.to_v1()
    } else {
        status
    };
    pdu.to_error_response(version, status, index)
}

fn set_failure_response(pdu: &Pdu, version: Version, failure: &SetFailure) -> Result<Pdu> {
    let (status, index) = match failure {
        SetFailure::Rejected { index, reason } => (reason.status(), Some(*index)),
        SetFailure::RolledBack { index, .. } => (ErrorStatus::CommitFailed, *index),
        SetFailure::IncompleteRollback { index, .. } => (ErrorStatus::UndoFailed, *index),
        SetFailure::CommitOutcomeUnknown { .. } => {
            unreachable!("unknown SET outcomes suppress replies")
        }
    };
    let index = index.map_or(0, |index| index.get() as usize);
    if index > pdu.varbinds.len() {
        return Err(Error::InvalidMessage(
            "SET handler returned a binding position outside the request".into(),
        )
        .boxed());
    }
    let wire_index = if status == ErrorStatus::UndoFailed && version != Version::V1 {
        0
    } else {
        index
    };
    set_error_response(pdu, version, status, wire_index)
}

pub(super) fn set_reply_error(
    outcome: SetOutcome,
    cause: Box<Error>,
    request_id: i32,
    message_id: Option<i32>,
) -> Box<Error> {
    Error::SetReply(Box::new(SetReplyError {
        outcome,
        cause,
        request_id,
        message_id,
    }))
    .boxed()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Agent, BoxFuture, Community, CommunityVersion, GetNextResult, GetResult, HandlerResult,
        MibHandler, Oid, PduType, SetHandler, Value, VarBind, oid,
    };
    use std::sync::{Arc, Mutex};
    use std::task::Poll;
    use tokio::sync::Semaphore;

    fn object(index: u32) -> Oid {
        oid!(1, 3, 6, 1, 4, 1, 99999, index, 0)
    }

    fn context(request_id: i32, pdu_type: PduType) -> RequestContext {
        crate::test_support::community_request_context_with(
            CommunityVersion::V2c,
            Community::from("public"),
            "127.0.0.1:12345".parse().unwrap(),
            request_id,
            pdu_type,
        )
    }

    struct GateState {
        values: Mutex<[i32; 2]>,
        release_reader: Semaphore,
        release_assignment: Semaphore,
        release_cleanup: Semaphore,
    }

    struct Reader {
        state: Arc<GateState>,
        slot: usize,
    }

    impl MibHandler for Reader {
        fn get<'a>(
            &'a self,
            ctx: &'a RequestContext,
            _: &'a Oid,
        ) -> BoxFuture<'a, HandlerResult<GetResult>> {
            Box::pin(async move {
                if ctx.request_id() == 6 && self.slot == 0 {
                    self.state.release_reader.acquire().await.unwrap().forget();
                }
                Ok(GetResult::Value(Value::Integer(
                    self.state.values.lock().unwrap()[self.slot],
                )))
            })
        }

        fn get_next<'a>(
            &'a self,
            _: &'a RequestContext,
            _prefix: &'a Oid,
            oid: &'a Oid,
            _before: Option<&'a Oid>,
        ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
            Box::pin(async move {
                let candidate = object(self.slot as u32 + 1);
                if &candidate <= oid {
                    return Ok(GetNextResult::EndOfMibView);
                }
                let value = self.state.values.lock().unwrap()[self.slot];
                Ok(GetNextResult::Value(VarBind::new(
                    candidate,
                    Value::Integer(value),
                )))
            })
        }
    }

    struct Writer {
        state: Arc<GateState>,
        fail_assignment: bool,
    }

    impl SetHandler for Writer {
        fn set<'a>(&'a self, request: SetRequest<'a>) -> BoxFuture<'a, crate::SetResult> {
            Box::pin(async move {
                let mut bindings = request.bindings();
                let before = *self.state.values.lock().unwrap();
                let first = bindings.next().unwrap();
                self.state.values.lock().unwrap()[0] = first.value().as_i32().unwrap();
                if request.context().request_id() != 1 {
                    return Ok(());
                }

                let last = bindings.next().unwrap();
                self.state
                    .release_assignment
                    .acquire()
                    .await
                    .unwrap()
                    .forget();
                if !self.fail_assignment {
                    self.state.values.lock().unwrap()[1] = last.value().as_i32().unwrap();
                }
                self.state.release_cleanup.acquire().await.unwrap().forget();
                if self.fail_assignment {
                    *self.state.values.lock().unwrap() = before;
                    Err(SetFailure::RolledBack {
                        index: Some(last.index()),
                        cause: Box::new(std::io::Error::other("second assignment failed")),
                    })
                } else {
                    Ok(())
                }
            })
        }
    }

    #[tokio::test]
    async fn command_gate_isolates_whole_retrievals_through_commit_and_rollback() {
        for fail_assignment in [false, true] {
            let state = Arc::new(GateState {
                values: Mutex::new([0, 0]),
                release_reader: Semaphore::new(0),
                release_assignment: Semaphore::new(0),
                release_cleanup: Semaphore::new(0),
            });
            let (agent, _runner, _) = Agent::builder()
                .listener(crate::ListenerSource::udp("127.0.0.1:0"))
                .community("public")
                .without_builtin_handlers()
                .allow_all_access()
                .read_handler(
                    object(1),
                    Arc::new(Reader {
                        state: state.clone(),
                        slot: 0,
                    }),
                )
                .read_handler(
                    object(2),
                    Arc::new(Reader {
                        state: state.clone(),
                        slot: 1,
                    }),
                )
                .set_handler(Arc::new(Writer {
                    state: state.clone(),
                    fail_assignment,
                }))
                .prepare()
                .await
                .unwrap()
                .into_parts();
            let core = agent.processor();
            let get_pdu = Pdu::get_request(3, &[object(1), object(2)]);
            let get_ctx = context(3, PduType::GetRequest);
            let active_ctx = context(6, PduType::GetRequest);
            let mut active = std::pin::pin!(core.dispatch_request(&active_ctx, &get_pdu));
            assert!(futures_util::poll!(&mut active).is_pending());
            let mut concurrent = std::pin::pin!(core.dispatch_request(&get_ctx, &get_pdu));
            assert!(matches!(
                futures_util::poll!(&mut concurrent),
                Poll::Ready(Ok(Some(_)))
            ));

            let first_pdu = Pdu::set_request(
                1,
                vec![
                    VarBind::new(object(1), Value::Integer(10)),
                    VarBind::new(object(2), Value::Integer(11)),
                ],
            );
            let first_ctx = context(1, PduType::SetRequest);
            let mut first = std::pin::pin!(core.handle_set(&first_ctx, &first_pdu, None));
            assert!(futures_util::poll!(&mut first).is_pending());
            assert_eq!(*state.values.lock().unwrap(), [0, 0]);
            state.release_reader.add_permits(1);
            active.await.unwrap().unwrap();
            assert!(futures_util::poll!(&mut first).is_pending());
            assert_eq!(*state.values.lock().unwrap(), [10, 0]);

            let next_pdu = Pdu::get_next_request(4, &[object(0), object(1)]);
            let bulk_pdu = Pdu::get_bulk(5, 0, 2, vec![VarBind::null(object(0))]).unwrap();
            let next_ctx = context(4, PduType::GetNextRequest);
            let bulk_ctx = context(5, PduType::GetBulkRequest);
            let mut get = std::pin::pin!(core.dispatch_request(&get_ctx, &get_pdu));
            let mut next = std::pin::pin!(core.dispatch_request(&next_ctx, &next_pdu));
            let mut bulk = std::pin::pin!(core.dispatch_request(&bulk_ctx, &bulk_pdu));
            assert!(futures_util::poll!(&mut get).is_pending());
            assert!(futures_util::poll!(&mut next).is_pending());
            assert!(futures_util::poll!(&mut bulk).is_pending());

            let cancelled_get_ctx = context(7, PduType::GetRequest);
            let mut cancelled_get =
                std::pin::pin!(core.dispatch_request(&cancelled_get_ctx, &get_pdu));
            assert!(futures_util::poll!(&mut cancelled_get).is_pending());
            cancelled_get_ctx.cancellation_token().cancel();
            assert!(matches!(
                futures_util::poll!(&mut cancelled_get),
                Poll::Ready(Ok(None))
            ));

            let second_pdu = Pdu::set_request(2, vec![VarBind::new(object(1), Value::Integer(20))]);
            let cancelled_set_ctx = context(2, PduType::SetRequest);
            let mut cancelled_set =
                std::pin::pin!(core.handle_set(&cancelled_set_ctx, &second_pdu, None));
            assert!(futures_util::poll!(&mut cancelled_set).is_pending());
            cancelled_set_ctx.cancellation_token().cancel();
            assert!(matches!(
                futures_util::poll!(&mut cancelled_set),
                Poll::Ready(Ok(None))
            ));

            let second_ctx = context(2, PduType::SetRequest);
            let mut second = std::pin::pin!(core.handle_set(&second_ctx, &second_pdu, None));
            assert!(futures_util::poll!(&mut second).is_pending());
            state.release_assignment.add_permits(1);
            assert!(futures_util::poll!(&mut first).is_pending());
            assert!(futures_util::poll!(&mut get).is_pending());
            assert!(futures_util::poll!(&mut next).is_pending());
            assert!(futures_util::poll!(&mut bulk).is_pending());
            assert!(futures_util::poll!(&mut second).is_pending());

            state.release_cleanup.add_permits(1);
            let reply = first.await.unwrap().unwrap();
            let (fields, values) = if fail_assignment {
                ((ErrorStatus::CommitFailed.as_i32(), 2), [0, 0])
            } else {
                ((0, 0), [10, 11])
            };
            assert_eq!(reply.pdu.error_fields(), Some(fields));
            for response in [get.await, next.await, bulk.await] {
                assert_eq!(
                    response.unwrap().unwrap().varbinds,
                    vec![
                        VarBind::new(object(1), Value::Integer(values[0])),
                        VarBind::new(object(2), Value::Integer(values[1])),
                    ],
                );
            }
            assert_eq!(
                second.await.unwrap().unwrap().pdu.error_fields(),
                Some((0, 0))
            );
            assert_eq!(*state.values.lock().unwrap(), [20, values[1]]);
        }
    }
}
