//! Agent execution and network ownership, separate from retained mutation work.
use super::*;
use crate::error::SafeError;
use crate::transport::ingress::InboundWork;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::DropGuard;

/// Observable root execution state. Interrupted execution does not imply that
/// admitted mutation cleanup has finished; observe/drain it through control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentStatus {
    Prepared,
    Running,
    Stopped,
    Interrupted,
    Failed(Arc<str>),
}

pub(crate) struct AgentNetwork {
    pub(crate) io: Arc<crate::transport::network::NetworkState>,
    drops: Arc<AtomicU64>,
    status: std::sync::Mutex<AgentStatus>,
    command_admission_stopped: CancellationToken,
    complete: CancellationToken,
}
impl AgentNetwork {
    pub(super) fn new(
        listeners: &[PreparedListener],
        max_connections: usize,
        drops: Arc<AtomicU64>,
    ) -> Result<Self> {
        Ok(Self {
            io: Arc::new(crate::transport::network::NetworkState::new(
                listeners,
                max_connections,
            )?),
            drops,
            status: std::sync::Mutex::new(AgentStatus::Prepared),
            command_admission_stopped: CancellationToken::new(),
            complete: CancellationToken::new(),
        })
    }
    fn close_endpoints(&self) {
        self.io.close_endpoints();
    }
}

impl std::ops::Deref for AgentNetwork {
    type Target = crate::transport::network::NetworkState;
    fn deref(&self) -> &Self::Target {
        &self.io
    }
}

pub(super) struct AgentLease {
    _guard: DropGuard,
}
impl AgentLease {
    pub(super) fn new(cancel: CancellationToken) -> Self {
        Self {
            _guard: cancel.drop_guard(),
        }
    }
}

/// Cloneable service control; it retains public network lifetime independently
/// of application-owned mutation tasks.
#[derive(Clone)]
pub struct AgentControl {
    pub(super) agent: Agent,
}
impl AgentControl {
    /// Disable only the command role, leaving notifications and exchanges active.
    pub fn close_commands(&self) {
        self.agent.close_commands();
    }
    pub fn request_shutdown(&self) {
        self.agent.inner.cancel.cancel();
    }
    pub fn status(&self) -> AgentStatus {
        self.agent.network.status.lock().unwrap().clone()
    }
    /// UDP overload drops charged to command application admission or shared
    /// dispatch while the command role is active.
    pub fn overload_drops(&self) -> u64 {
        self.agent.network.drops.load(Ordering::Relaxed)
    }
    pub fn is_shutdown(&self) -> bool {
        self.agent.inner.cancel.is_cancelled()
    }
    /// Wait for the network runner. An unstarted runner must be driven or dropped.
    /// Forced network termination does not establish mutation cleanup completion.
    pub async fn wait_closed(&self) {
        self.agent.network.complete.cancelled().await;
    }
    pub async fn shutdown(&self) {
        self.request_shutdown();
        self.wait_closed().await;
    }
    /// Number of positively classified mutation tasks still retained by the application.
    pub fn outstanding_mutations(&self) -> usize {
        command::outstanding_mutations(&self.agent.inner)
    }
    /// After requesting agent shutdown, wait for command admission to stop and
    /// for outstanding mutation and unclassified tasks. Already classified
    /// retrievals can continue while this method runs. An unstarted runner must
    /// be driven or dropped. Timeout leaves cleanup running. A classified
    /// mutation task that panics or is interrupted causes the drain to return
    /// an error.
    pub async fn drain_mutations(&self, timeout: Duration) -> Result<()> {
        if !self.is_shutdown() {
            return Err(
                Error::Config("request agent shutdown before draining mutations".into()).boxed(),
            );
        }
        let deadline = crate::transport::checked_deadline(timeout, "mutation drain timeout")?;
        tokio::time::timeout_at(
            deadline.into(),
            self.agent.network.command_admission_stopped.cancelled(),
        )
        .await
        .map_err(|_| {
            Error::Config("command admission has not stopped before mutation drain deadline".into())
                .boxed()
        })?;
        command::drain_retained(&self.agent.inner, deadline, false).await
    }
}

/// Prepared public handle, unstarted runner, and optional attached notification
/// receiver. No task is spawned by preparation.
#[must_use = "drive or drop the agent runner"]
pub struct PreparedAgent {
    pub(super) agent: Agent,
    pub(super) runner: AgentRunner,
    pub(super) notifications: Option<crate::NotificationReceiver>,
}
impl PreparedAgent {
    /// Split into the public handle, the runner, and the unique notification
    /// receiver if configured. Keep the receiver alive to admit notifications.
    pub fn into_parts(self) -> (Agent, AgentRunner, Option<crate::NotificationReceiver>) {
        (self.agent, self.runner, self.notifications)
    }
    pub fn spawn(self) -> RunningAgent {
        self.spawn_on(&tokio::runtime::Handle::current())
    }
    /// Existing listener/socket registrations remain on their original runtime.
    pub fn spawn_on(self, runtime: &tokio::runtime::Handle) -> RunningAgent {
        let (agent, runner, notifications) = self.into_parts();
        RunningAgent {
            agent,
            notifications,
            task: Some(runtime.spawn(runner.run())),
        }
    }
}
/// Owner of a spawned service. Drop requests shutdown; retain it to observe the result.
#[must_use = "dropping the running owner requests shutdown"]
pub struct RunningAgent {
    agent: Agent,
    notifications: Option<crate::NotificationReceiver>,
    task: Option<JoinHandle<Result<()>>>,
}
impl std::ops::Deref for RunningAgent {
    type Target = Agent;
    fn deref(&self) -> &Agent {
        &self.agent
    }
}
impl Drop for RunningAgent {
    fn drop(&mut self) {
        if self.task.is_some() {
            self.agent.control().request_shutdown();
        }
    }
}
impl RunningAgent {
    /// Take the one attached notification consumer.
    pub fn take_notifications(&mut self) -> Option<crate::NotificationReceiver> {
        self.notifications.take()
    }
    pub fn agent(&self) -> Agent {
        self.agent.clone()
    }
    pub fn task(&self) -> &JoinHandle<Result<()>> {
        self.task.as_ref().expect("running task retained")
    }
    pub async fn join(mut self) -> Result<()> {
        let result = self.task.as_mut().expect("running task retained").await;
        self.task.take();
        result.map_err(|error| {
            Error::Config(format!("agent runner failed: {error}").into()).boxed()
        })?
    }
    pub async fn shutdown(self) -> Result<()> {
        self.control().request_shutdown();
        self.join().await
    }
}

struct AgentRunCleanup {
    inner: Arc<AgentInner>,
    network: Arc<AgentNetwork>,
    capacity_registration: Option<crate::ReceiveCapacityRegistration>,
    terminal_status: Option<AgentStatus>,
}
impl Drop for AgentRunCleanup {
    fn drop(&mut self) {
        self.inner.cancel.cancel();
        self.network.command_admission_stopped.cancel();
        self.network.close_endpoints();
        drop(self.capacity_registration.take());
        let completed = self.terminal_status.is_some();
        self.inner.run_orphaned.store(!completed, Ordering::Release);
        if completed || self.inner.active_request_tasks.load(Ordering::Acquire) == 0 {
            self.inner.run_active.store(false, Ordering::Release);
        }
        *self.network.status.lock().unwrap() = self
            .terminal_status
            .take()
            .unwrap_or(AgentStatus::Interrupted);
        self.network.complete.cancel();
        self.inner.task_changed.notify_waiters();
    }
}

/// Owned root runner. Network children abort with it; admitted mutation tasks
/// stay in the independently retained application registry through completion.
#[must_use = "drive or drop the agent runner"]
pub struct AgentRunner {
    processor: AgentProcessor,
    listeners: Vec<PreparedListener>,
    // The receiver drops before cleanup publishes the admission barrier.
    incoming: mpsc::Receiver<InboundWork>,
    cleanup: AgentRunCleanup,
    pub(super) notification_role: Option<(
        crate::notification::NotificationRole,
        crate::notification::RunnerCleanup,
    )>,
}
impl AgentRunner {
    pub(super) fn new(
        inner: Arc<AgentInner>,
        network: Arc<AgentNetwork>,
        listeners: Vec<PreparedListener>,
        incoming: mpsc::Receiver<InboundWork>,
        capacity_registration: Option<crate::ReceiveCapacityRegistration>,
    ) -> Self {
        Self {
            notification_role: None,
            processor: AgentProcessor {
                inner: inner.clone(),
            },
            listeners,
            incoming,
            cleanup: AgentRunCleanup {
                inner,
                network,
                capacity_registration,
                terminal_status: None,
            },
        }
    }
    /// Drive the agent until service shutdown or a fatal listener failure.
    /// Individual endpoints can stop while the service remains active.
    pub async fn run(mut self) -> Result<()> {
        self.processor
            .inner
            .run_active
            .store(true, Ordering::Release);
        *self.cleanup.network.status.lock().unwrap() = AgentStatus::Running;
        if let Some((_, role)) = &self.notification_role {
            role.started();
        }
        let mut children: JoinSet<Result<()>> = JoinSet::new();
        if let Some((processor, role)) = &self.notification_role
            && processor.has_pending_worker()
        {
            children.spawn(processor.clone().run_pending(role.shutdown_token().clone()));
        }
        let (failures, mut failure_rx) = mpsc::channel(self.listeners.len());
        let mut requests = RequestTasks::new(
            self.processor.inner.cancel.child_token(),
            self.processor.inner.clone(),
        );
        for listener in self.listeners.drain(..) {
            let network = self.cleanup.network.clone();
            let cancel = self.processor.inner.cancel.clone();
            let failures = failures.clone();
            #[cfg(test)]
            let test_inner = self.processor.inner.clone();
            #[allow(unused_mut)]
            let mut listener = listener;
            #[cfg(test)]
            if let PreparedListener::Udp { runner, .. } = &mut listener {
                runner.test_receive_state(
                    test_inner.receive_errors.clone(),
                    test_inner.receive_attempts.clone(),
                );
            }
            children.spawn(network.io.clone().run_source(listener, cancel, failures));
        }
        let result = loop {
            tokio::select! {
                biased;
                () = self.processor.inner.cancel.cancelled() => break Ok(()),
                Some(error) = failure_rx.recv() => break Err(error),
                () = async {
                    let Some((processor, role)) = &self.notification_role else {
                        return std::future::pending().await;
                    };
                    role.shutdown_token().cancelled().await;
                    processor.drain().await;
                } => {
                    if let Some((_, role)) = self.notification_role.take() {
                        role.finished(&Ok(()));
                    }
                }
                joined = children.join_next(), if !children.is_empty() => match joined {
                    Some(Ok(Err(error))) => break Err(error),
                    Some(Err(error)) => break Err(Error::Config(format!("agent listener task failed: {error}").into()).boxed()),
                    Some(Ok(Ok(()))) | None => {},
                },
                joined = requests.join_next(), if !requests.is_empty() => { log_request_result(joined); },
                Some(work) = self.incoming.recv() => self.dispatch(&mut requests, work),
            }
        };
        if let Some((_, role)) = &self.notification_role {
            role.request_shutdown();
        }
        self.incoming.close();
        self.processor.inner.cancel.cancel();
        requests.cancel();
        self.cleanup.network.command_admission_stopped.cancel();
        // Keep endpoints writable until both roles finish. Publish notification
        // completion independently of command handlers still draining.
        let drain_commands = async {
            if let AgentShutdownPolicy::AbortCancellationSafeRetrievalsAfter(grace) =
                self.processor.inner.shutdown_policy
            {
                let drain = async {
                    while let Some(joined) = requests.join_next().await {
                        log_request_result(Some(joined));
                    }
                };
                if tokio::time::timeout(grace, drain).await.is_err() {
                    requests.abort_retrievals();
                }
            }
            while let Some(joined) = requests.join_next().await {
                log_request_result(Some(joined));
            }
        };
        let drain_notifications = async {
            if let Some((processor, _)) = &self.notification_role {
                processor.drain().await;
            }
            if let Some((_, role)) = self.notification_role.take() {
                role.finished(&result);
            }
        };
        tokio::join!(drain_commands, drain_notifications);
        self.cleanup.network.close_endpoints();
        while children.join_next().await.is_some() {}
        self.cleanup.terminal_status = Some(match &result {
            Ok(()) => AgentStatus::Stopped,
            Err(error) => AgentStatus::Failed(error.to_string().into()),
        });
        result
    }
    fn dispatch(&self, requests: &mut RequestTasks, work: InboundWork) {
        if self.processor.inner.command_stop.is_cancelled() {
            return;
        }
        let received_at = work.message.info.received_at();
        let deadline = self
            .processor
            .inner
            .request_deadline
            .map(|timeout| received_at + timeout);
        let cancel = requests.cancellation_token().child_token();
        let phase = Arc::new(AtomicU8::new(RequestTaskPhase::Unclassified as u8));
        let lifecycle = RequestLifecycle::new(
            received_at,
            tokio::time::Instant::now(),
            deadline,
            cancel.clone(),
            phase.clone(),
        );
        let processor = self.processor.clone();
        #[cfg(test)]
        self.processor
            .inner
            .received_datagrams
            .fetch_add(1, Ordering::Relaxed);
        requests.spawn(phase, async move {
            let InboundWork { message, _admission, _session, _buffers } = work;
            let request = async {
                let info = message.info;
                let trace_data = tracing::enabled!(target: "async_snmp::agent", tracing::Level::DEBUG)
                    .then(|| message.bytes.clone());
                let (input, reply) = match message.into_processing() {
                    Ok(parts) => parts,
                    Err(error) => {
                        log_command_failure(info, trace_data, &error);
                        return;
                    }
                };
                match processor.handle_processing_input_with_lifecycle(input, lifecycle).await {
                    Ok(Some(response)) => match response.encoded {
                        Ok((bytes, outcome)) => {
                            if let Err(error) = processor.send_response(bytes, &reply).await {
                                log_reply_failure(info, "send", response.request_id, response.message_id, outcome.as_ref(), &error);
                            }
                        }
                        Err(error) => log_reply_failure(info, "construction", response.request_id, response.message_id, None, &error),
                    },
                    Ok(None) => {},
                    Err(error) => log_command_failure(info, trace_data, &error),
                }
            };
            tokio::pin!(request);
            if let Some(deadline) = deadline {
                tokio::select! { biased; () = tokio::time::sleep_until(deadline) => { cancel.cancel(); request.await; }, () = &mut request => {} }
            } else { request.await; }
        });
    }
}

fn log_reply_failure(
    info: crate::ReceivedMessageInfo,
    stage: &'static str,
    request_id: Option<i32>,
    message_id: Option<i32>,
    outcome: Option<&crate::SetOutcome>,
    error: &Error,
) {
    let (request_id, message_id, outcome, cause) = match error.exchange_source() {
        Error::SetReply(reply) => (
            Some(reply.request_id()),
            reply.message_id(),
            Some(reply.outcome()),
            reply.cause(),
        ),
        _ => (request_id, message_id, outcome, error),
    };
    tracing::debug!(target: "async_snmp::agent", stage, cause = %SafeError(cause), set_outcome = outcome.map(tracing::field::display), peer = %info.peer_addr(), transport = ?info.transport(), request_id, message_id, "command reply failed");
}

fn log_command_failure(info: crate::ReceivedMessageInfo, data: Option<Bytes>, error: &Error) {
    if let Error::SetReply(_) = error.exchange_source() {
        log_reply_failure(info, "construction", None, None, None, error);
    } else if let Some(data) = data {
        let (request_id, message_id) = match error {
            Error::SetFailed {
                request_id,
                message_id,
                ..
            } => (Some(*request_id), *message_id),
            _ => crate::transport::diagnostic_ids(&data),
        };
        tracing::debug!(target: "async_snmp::agent", stage = "processing", reason = %SafeError(error), peer = %info.peer_addr(), transport = ?info.transport(), request_id, message_id, "agent request rejected");
    }
}

fn log_request_result(result: Option<std::result::Result<(), JoinError>>) {
    if let Some(Err(error)) = result {
        if error.is_panic() {
            tracing::error!(target: "async_snmp::agent", "agent request task panicked");
        } else {
            tracing::trace!(target: "async_snmp::agent", "agent request task cancelled");
        }
    }
}
