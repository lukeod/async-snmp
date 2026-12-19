//! Concrete listener sources, with preparation independent of execution.
use super::framing::BufferBudget;
use super::{
    TcpOptions, TcpServiceSettings, TransportKind, UdpEndpoint, UdpEndpointBuilder, UdpRunner,
};
use crate::{EndpointId, Error, Result};
use std::net::SocketAddr;
use tokio::net::{TcpListener, UdpSocket};

/// Identified bound endpoint address, including a configured connection. Accepted sessions retain the listener identity while
/// receiving distinct session identities and connected local addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundListener {
    pub endpoint_id: EndpointId,
    pub transport: TransportKind,
    pub local_addr: SocketAddr,
}

/// A UDP endpoint, TCP listener, or connected session for a managed service.
///
/// Supply a [`ListenerSource`] to [`crate::NotificationReceiverBuilder::listener`]
/// or, with the `agent` feature, to `AgentBuilder::listener`. Use
/// [`Self::udp_socket`] or [`Self::tcp_listener`] to hand off sockets that a
/// service manager opened or that you configured before startup. For one
/// connected TCP stream, use [`Self::Session`] with
/// [`super::TcpTransportBuilder::from_stream`].
///
/// # Example
///
/// Give a notification receiver a prebound UDP socket and TCP listener. The
/// receiver serves both addresses with one event queue.
///
/// ```rust
/// use async_snmp::{ListenerSource, NotificationReceiver, NotificationRoleConfig, TransportKind};
/// use tokio::net::{TcpListener, UdpSocket};
///
/// #[tokio::main(flavor = "current_thread")]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     let udp = UdpSocket::bind("127.0.0.1:0").await?;
///     let udp_addr = udp.local_addr()?;
///     let tcp = TcpListener::bind("127.0.0.1:0").await?;
///     let tcp_addr = tcp.local_addr()?;
///
///     let mut receiver = NotificationReceiver::builder()
///         .listener(ListenerSource::udp_socket(udp, 1472, 1472))
///         .listener(ListenerSource::tcp_listener(tcp))
///         .role(NotificationRoleConfig::new().community("public"))
///         .spawn()
///         .await?;
///     let addresses = receiver.bound_addresses();
///     assert!(addresses.iter().any(|listener| {
///         listener.transport == TransportKind::Udp && listener.local_addr == udp_addr
///     }));
///     assert!(addresses.iter().any(|listener| {
///         listener.transport == TransportKind::Tcp && listener.local_addr == tcp_addr
///     }));
///
///     receiver.shutdown().await?;
///     Ok(())
/// }
/// ```
pub enum ListenerSource {
    Udp(UdpListenerSource),
    Tcp(TcpListenerSource),
    /// Connect or adopt a stream before execution to serve inbound transactions.
    /// As with accepted sessions, the service can only send replies on this stream.
    /// Use a separate [`super::TcpTransport`] to initiate transactions.
    Session(super::TcpTransportBuilder),
}
impl ListenerSource {
    /// Bind a UDP listener advertising 1472 bytes.
    pub fn udp(address: impl AsRef<str>) -> Self {
        Self::Udp(UdpListenerSource::bind(address))
    }

    /// Adopt a bound UDP socket with explicit advertised receive and send limits.
    pub fn udp_socket(socket: UdpSocket, receive_capacity: usize, send_capacity: usize) -> Self {
        Self::Udp(UdpListenerSource::from_socket(
            socket,
            receive_capacity,
            send_capacity,
        ))
    }

    /// Configure a TCP listener with default session limits.
    pub fn tcp(address: impl AsRef<str>) -> Self {
        Self::Tcp(TcpListenerSource::bind(address))
    }
    /// Adopt a bound Tokio TCP listener with default session limits.
    ///
    /// The service takes over accepting connections. Keep the listener's original
    /// Tokio I/O runtime running. For custom session limits, use [`Self::Tcp`]
    /// with [`TcpListenerSource::from_listener`].
    pub fn tcp_listener(listener: TcpListener) -> Self {
        Self::Tcp(TcpListenerSource::from_listener(listener))
    }

    /// Validate authored settings and return the UDP bind address when one was configured.
    #[cfg(feature = "agent")]
    pub(crate) fn validate_config(&self, budget: &BufferBudget) -> Result<Option<SocketAddr>> {
        match self {
            Self::Udp(builder) => Ok(builder.endpoint.validate_config()?.1),
            Self::Tcp(source) => {
                source.validate_config(budget)?;
                Ok(None)
            }
            Self::Session(builder) => {
                builder.validate_config(Some(budget))?;
                Ok(None)
            }
        }
    }

    pub(crate) async fn prepare(self, tcp: TcpServiceSettings) -> Result<PreparedListener> {
        match self {
            Self::Udp(builder) => {
                let (endpoint, runner) = builder
                    .endpoint
                    .prepare_socket(super::udp::UdpUse::Listening)
                    .await?
                    .into_parts();
                let bound = BoundListener {
                    endpoint_id: endpoint.endpoint_id(),
                    transport: TransportKind::Udp,
                    local_addr: endpoint.local_addr(),
                };
                Ok(PreparedListener::Udp {
                    bound,
                    endpoint,
                    runner,
                })
            }
            Self::Session(builder) => {
                let id = EndpointId::new();
                let (transport, runner) = builder.managed(tcp, id).prepare().await?.into_parts();
                let bound = BoundListener {
                    endpoint_id: id,
                    transport: TransportKind::Tcp,
                    local_addr: transport.local_addr(),
                };
                Ok(PreparedListener::Session {
                    bound,
                    transport,
                    runner,
                })
            }
            Self::Tcp(source) => {
                let address = source.validate_config(&tcp.budget)?;
                let listener = match source.listener {
                    Some(listener) => listener,
                    None => {
                        let address = address.expect("validated TCP listener address");
                        TcpListener::bind(address).await.map_err(|source| {
                            Error::Network {
                                target: address,
                                source,
                            }
                            .boxed()
                        })?
                    }
                };
                let local_addr = listener.local_addr().map_err(|source| {
                    Error::Network {
                        target: "0.0.0.0:0".parse().unwrap(),
                        source,
                    }
                    .boxed()
                })?;
                if local_addr.port() == 0 {
                    return Err(Error::Config("supplied TCP listener must be bound".into()).boxed());
                }
                let bound = BoundListener {
                    endpoint_id: EndpointId::new(),
                    transport: TransportKind::Tcp,
                    local_addr,
                };
                Ok(PreparedListener::Tcp {
                    bound,
                    listener,
                    #[cfg(test)]
                    accept_hook: source.accept_hook,
                    options: source.options,
                    observation: source.observation,
                    tcp,
                    roles: None,
                })
            }
        }
    }
}

/// UDP listener configuration. Replies use the receiving socket. Bind to a
/// specific unicast IP when peers require that address as the reply source.
pub struct UdpListenerSource {
    endpoint: UdpEndpointBuilder,
}

impl UdpListenerSource {
    /// Bind without address reuse. Advertise 1472 receive bytes and allow outgoing
    /// datagrams through the IPv4 UDP payload maximum. Decoding tolerates a
    /// complete larger datagram.
    pub fn bind(address: impl AsRef<str>) -> Self {
        Self {
            endpoint: UdpEndpoint::builder()
                .bind(address)
                .send_capacity(crate::MAX_UDP_PAYLOAD),
        }
    }
    /// Take over a bound, unconnected socket on its original Tokio runtime.
    /// Supply the receive size advertised to v3 peers and the encoded send limit.
    /// The caller provisions the kernel queues for those capacities, including
    /// socket metadata. Adoption preserves both queue sizes.
    pub fn from_socket(socket: UdpSocket, receive_capacity: usize, send_capacity: usize) -> Self {
        Self {
            endpoint: UdpEndpointBuilder::from_socket(socket, receive_capacity, send_capacity),
        }
    }
    /// Set the single-message receive capability advertised to SNMPv3 peers.
    #[must_use]
    pub fn receive_capacity(mut self, bytes: usize) -> Self {
        self.endpoint = self.endpoint.receive_capacity(bytes);
        self
    }
    /// Limit the size of an encoded outgoing datagram.
    #[must_use]
    pub fn send_capacity(mut self, bytes: usize) -> Self {
        self.endpoint = self.endpoint.send_capacity(bytes);
        self
    }
    /// Bound concurrent exchanges originated on this shared UDP port (default 1,024).
    /// Waiting for admission counts toward the request deadline.
    #[must_use]
    pub fn max_inflight_requests(mut self, limit: usize) -> Self {
        self.endpoint = self.endpoint.max_inflight_requests(limit);
        self
    }
    /// Warn when a response candidate comes from an address other than the
    /// configured peer (enabled by default). Use the peer handle's strict
    /// source policy to reject off-target responses.
    #[must_use]
    pub fn warn_on_source_mismatch(mut self, warn: bool) -> Self {
        self.endpoint = self.endpoint.warn_on_source_mismatch(warn);
        self
    }
    /// Request a receive queue size for a library-bound socket.
    #[must_use]
    pub fn recv_buffer_size(mut self, bytes: usize) -> Self {
        self.endpoint = self.endpoint.recv_buffer_size(bytes);
        self
    }
    /// Request a send queue size for a library-bound socket.
    #[must_use]
    pub fn send_buffer_size(mut self, bytes: usize) -> Self {
        self.endpoint = self.endpoint.send_buffer_size(bytes);
        self
    }
    /// Observe messages and reply writes for this endpoint.
    #[must_use]
    pub fn observer(mut self, observer: super::TransportObserver) -> Self {
        self.endpoint = self.endpoint.observer(observer);
        self
    }
}

#[cfg(test)]
pub(crate) type TcpAcceptHook = Box<dyn Fn() -> std::io::Result<()> + Send + Sync>;

/// TCP acceptor source and limits applied independently to each accepted session.
pub struct TcpListenerSource {
    observation: super::observation::Observation,
    address: Option<String>,
    listener: Option<TcpListener>,
    #[cfg(test)]
    accept_hook: Option<TcpAcceptHook>,
    options: TcpOptions,
}
impl TcpListenerSource {
    /// Observe every accepted session; events retain listener and session identities.
    #[must_use]
    pub fn observer(mut self, observer: super::TransportObserver) -> Self {
        self.observation = super::observation::Observation(Some(observer));
        self
    }

    pub fn bind(address: impl AsRef<str>) -> Self {
        Self {
            observation: Default::default(),
            address: Some(address.as_ref().into()),
            listener: None,
            #[cfg(test)]
            accept_hook: None,
            options: TcpOptions::default(),
        }
    }
    /// Adopt a bound Tokio TCP listener. Use [`Self::session_options`] to tune
    /// the limits for each accepted connection.
    pub fn from_listener(listener: TcpListener) -> Self {
        Self {
            observation: Default::default(),
            address: None,
            listener: Some(listener),
            #[cfg(test)]
            accept_hook: None,
            options: TcpOptions::default(),
        }
    }
    /// Set the transport limits for each accepted connection.
    #[must_use]
    pub fn session_options(mut self, options: TcpOptions) -> Self {
        self.options = options;
        self
    }

    fn validate_config(&self, budget: &BufferBudget) -> Result<Option<SocketAddr>> {
        self.options.validate()?;
        self.options.reserve_buffer_budget(budget)?;
        match (self.address.as_deref(), self.listener.as_ref()) {
            (Some(address), None) => address
                .parse()
                .map(Some)
                .map_err(|_| Error::Config("invalid TCP listener address".into()).boxed()),
            (None, Some(_)) => Ok(None),
            (Some(_), Some(_)) => Err(Error::Config(
                "TCP bind address conflicts with supplied listener".into(),
            )
            .boxed()),
            (None, None) => Err(Error::Config("TCP listener source is required".into()).boxed()),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_accept_hook(
        mut self,
        hook: impl Fn() -> std::io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.accept_hook = Some(Box::new(hook));
        self
    }
}

pub(crate) enum PreparedListener {
    Session {
        bound: BoundListener,
        transport: super::TcpTransport,
        runner: super::TcpRunner,
    },
    Udp {
        bound: BoundListener,
        endpoint: UdpEndpoint,
        runner: UdpRunner,
    },
    Tcp {
        observation: super::observation::Observation,
        bound: BoundListener,
        listener: TcpListener,
        #[cfg(test)]
        accept_hook: Option<TcpAcceptHook>,
        options: TcpOptions,
        tcp: TcpServiceSettings,
        roles: Option<std::sync::Arc<super::dispatch::ListenerDispatch>>,
    },
}
impl PreparedListener {
    pub(crate) fn configure_dispatch(
        &mut self,
        dispatch: std::sync::Arc<super::dispatch::ListenerDispatch>,
    ) {
        match self {
            Self::Udp { endpoint, .. } => endpoint.configure_dispatch(dispatch),
            Self::Session { runner, .. } => runner.dispatch = Some(dispatch),
            Self::Tcp { roles, .. } => *roles = Some(dispatch),
        }
    }

    pub(crate) fn bound(&self) -> BoundListener {
        match self {
            Self::Udp { bound, .. } | Self::Tcp { bound, .. } | Self::Session { bound, .. } => {
                *bound
            }
        }
    }
    /// UDP endpoints and configured TCP sessions unregister when they close.
    /// The root runner retains the TCP listener minimum through service drain.
    pub(crate) fn register_receive_capacities(
        listeners: &mut [Self],
        engine: &crate::LocalEngine,
    ) -> Option<crate::ReceiveCapacityRegistration> {
        listeners
            .iter_mut()
            .filter_map(|listener| match listener {
                Self::Udp { runner, .. } => {
                    runner.register_receive_capacity(engine);
                    None
                }
                Self::Tcp { options, .. } => Some(
                    crate::ReceiveLimits::tcp(options.receive_capacity)
                        .expect("validated")
                        .advertised(),
                ),
                Self::Session { runner, .. } => {
                    runner.register_receive_capacity(engine);
                    None
                }
            })
            .min()
            .map(|capacity| engine.register_receive_capacity(capacity))
    }
}
