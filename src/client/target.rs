//! Targets shared by client transports and UDP notification sinks.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::str::FromStr;
use std::time::Duration;

use crate::{ConstructionStage, Error, Result, UdpEndpoint, UdpHandle};
use tokio::time::Instant;

/// A resolved socket address or a host and port for later resolution.
/// Parsing a `Target` requires an explicit port. Client builders supply port
/// 161 for strings without one. Typed addresses retain IPv6 scope and flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target(Address);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Address {
    Socket(SocketAddr),
    Host(String, u16),
    NamedZone {
        ip: Ipv6Addr,
        zone: String,
        port: u16,
    },
}

/// The supplied value could not be parsed as a target for this operation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid SNMP target '{0}'")]
pub struct TargetParseError(String);

impl From<TargetParseError> for Box<Error> {
    fn from(error: TargetParseError) -> Self {
        Error::Config(error.to_string().into()).boxed()
    }
}

/// Convert a socket address, host/port tuple or string into an SNMP target.
pub trait IntoTarget {
    /// Use the supplied port only when a string omits its port.
    /// With `None`, the input must provide a port.
    fn into_target(
        self,
        default_port: Option<u16>,
    ) -> std::result::Result<Target, TargetParseError>;
}

impl From<SocketAddr> for Target {
    fn from(addr: SocketAddr) -> Self {
        Self(Address::Socket(addr))
    }
}

impl FromStr for Target {
    type Err = TargetParseError;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        text.into_target(None)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Address::Socket(addr) => addr.fmt(f),
            Address::Host(host, port) => write!(f, "{host}:{port}"),
            Address::NamedZone { ip, zone, port } => write!(f, "[{ip}%{zone}]:{port}"),
        }
    }
}

impl IntoTarget for Target {
    fn into_target(self, _: Option<u16>) -> std::result::Result<Target, TargetParseError> {
        Ok(self)
    }
}

impl IntoTarget for SocketAddr {
    fn into_target(self, _: Option<u16>) -> std::result::Result<Target, TargetParseError> {
        Ok(self.into())
    }
}

impl IntoTarget for &str {
    fn into_target(
        self,
        default_port: Option<u16>,
    ) -> std::result::Result<Target, TargetParseError> {
        let invalid = || TargetParseError(self.to_owned());
        let (host, port) = if let Some(bracketed) = self.strip_prefix('[') {
            let (host, suffix) = bracketed.split_once(']').ok_or_else(invalid)?;
            if !host.contains(':') {
                return Err(invalid());
            }
            let port = if suffix.is_empty() {
                default_port.ok_or_else(invalid)?
            } else {
                suffix
                    .strip_prefix(':')
                    .and_then(|port| port.parse().ok())
                    .ok_or_else(invalid)?
            };
            (host, port)
        } else if let Some((host, port)) = self.split_once(':')
            && !port.contains(':')
        {
            (host, port.parse().map_err(|_| invalid())?)
        } else {
            (self, default_port.ok_or_else(invalid)?)
        };
        Target::host_port(host, port).ok_or_else(invalid)
    }
}

impl IntoTarget for String {
    fn into_target(
        self,
        default_port: Option<u16>,
    ) -> std::result::Result<Target, TargetParseError> {
        self.as_str().into_target(default_port)
    }
}

impl IntoTarget for &String {
    fn into_target(
        self,
        default_port: Option<u16>,
    ) -> std::result::Result<Target, TargetParseError> {
        self.as_str().into_target(default_port)
    }
}

impl<H: AsRef<str>> IntoTarget for (H, u16) {
    fn into_target(self, _: Option<u16>) -> std::result::Result<Target, TargetParseError> {
        let (host, port) = (self.0.as_ref(), self.1);
        Target::host_port(host, port).ok_or_else(|| TargetParseError(format!("{host}:{port}")))
    }
}

impl Target {
    fn host_port(host: &str, port: u16) -> Option<Self> {
        if host.is_empty() || host.contains(['[', ']']) || host.chars().any(char::is_whitespace) {
            return None;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(SocketAddr::new(ip, port).into());
        }
        if host.contains(':') {
            let (ip, zone) = host.split_once('%')?;
            let ip = ip.parse::<Ipv6Addr>().ok()?;
            if zone.is_empty() || zone.contains(['%', ':']) {
                return None;
            }
            if let Ok(index) = zone.parse() {
                return Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, index)).into());
            }
            return Some(Self(Address::NamedZone {
                ip,
                zone: zone.to_owned(),
                port,
            }));
        }
        Some(Self(Address::Host(host.to_owned(), port)))
    }

    /// Resolve the target in resolver order under an absolute Tokio deadline.
    ///
    /// The iterator has at least one address and owns its results. Socket
    /// addresses bypass DNS and retain IPv6 scope and flow information.
    /// Expiry or cancellation stops waiting. A system lookup submitted to
    /// Tokio's blocking pool may still start or finish afterward.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Resolution`] if the lookup fails or yields no addresses,
    /// [`Error::Config`] for an invalid local interface on OpenBSD, and
    /// [`Error::ConstructionTimeout`] if the deadline has elapsed, including
    /// when polling starts or resolution completes at the deadline.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use async_snmp::Target;
    /// use tokio::time::{Duration, Instant};
    ///
    /// # async fn example() -> async_snmp::Result<()> {
    /// let target: Target = "router.example:161".parse()?;
    /// let deadline = Instant::now() + Duration::from_secs(2);
    /// let mut addresses = target.resolve_until(deadline).await?;
    /// let ipv4 = addresses.find(std::net::SocketAddr::is_ipv4);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn resolve_until(
        &self,
        deadline: Instant,
    ) -> Result<impl Iterator<Item = SocketAddr> + use<>> {
        ConstructionDeadline::at(self, deadline)
            .resolve_targets_with(Self::lookup_host)
            .await
    }

    pub(crate) fn is_resolved(&self) -> bool {
        matches!(self.0, Address::Socket(_))
    }

    pub(crate) async fn lookup_host(
        host: String,
        port: u16,
    ) -> std::io::Result<impl Iterator<Item = SocketAddr>> {
        tokio::net::lookup_host((host, port)).await
    }

    #[cfg(target_os = "openbsd")]
    async fn resolve_zone(ip: Ipv6Addr, zone: &str, port: u16) -> Result<SocketAddr> {
        // OpenBSD's getaddrinfo requires the dns pledge even for a literal
        // with a named zone. Resolve just the local interface under inet.
        let name = std::ffi::CString::new(zone)
            .map_err(|_| Error::Config(format!("invalid IPv6 zone in '{ip}%{zone}'").into()))?;
        let index = tokio::task::spawn_blocking(move || {
            // SAFETY: name owns a NUL-terminated string throughout the call.
            #[allow(unsafe_code)]
            unsafe {
                libc::if_nametoindex(name.as_ptr())
            }
        })
        .await
        .map_err(|error| {
            Error::Config(format!("could not resolve IPv6 zone '{zone}': {error}").into())
        })?;
        if index == 0 {
            return Err(Error::Config(format!("unknown IPv6 zone '{zone}'").into()).boxed());
        }
        Ok(SocketAddrV6::new(ip, port, 0, index).into())
    }

    pub(crate) fn udp_handle(
        &self,
        endpoint: &UdpEndpoint,
        candidates: impl IntoIterator<Item = SocketAddr>,
    ) -> Result<UdpHandle> {
        candidates
            .into_iter()
            .find_map(|address| endpoint.handle(address).ok())
            .ok_or_else(|| {
                Error::Config(
                    format!(
                        "no resolved address for '{self}' is compatible with UDP socket {}",
                        endpoint.local_addr()
                    )
                    .into(),
                )
                .boxed()
            })
    }
}

// Check for an empty answer without collecting the rest of the resolver's iterator.
fn candidates(
    first: SocketAddr,
    rest: Option<impl Iterator<Item = SocketAddr>>,
) -> impl Iterator<Item = SocketAddr> {
    std::iter::once(first).chain(rest.into_iter().flatten())
}

pub(crate) struct ConstructionDeadline<'a> {
    target: &'a Target,
    started: Instant,
    deadline: Instant,
}

impl<'a> ConstructionDeadline<'a> {
    pub(crate) fn at(target: &'a Target, deadline: Instant) -> Self {
        Self::from_times(target, Instant::now(), deadline)
    }

    pub(crate) fn from_times(target: &'a Target, started: Instant, deadline: Instant) -> Self {
        Self {
            target,
            started,
            deadline,
        }
    }

    pub(crate) fn new(target: &'a Target, timeout: Duration) -> Result<Self> {
        let started = Instant::now();
        let deadline = started.checked_add(timeout).ok_or_else(|| {
            Error::Config("construction timeout exceeds the representable deadline".into()).boxed()
        })?;
        Ok(Self::from_times(target, started, deadline))
    }

    pub(crate) async fn resolve_targets_with<F, Fut, A>(
        &self,
        resolver: F,
    ) -> Result<impl Iterator<Item = SocketAddr> + use<F, Fut, A>>
    where
        F: FnOnce(String, u16) -> Fut,
        Fut: Future<Output = std::io::Result<A>>,
        A: IntoIterator<Item = SocketAddr>,
    {
        self.run(ConstructionStage::Resolve, async {
            let (host, port) = match &self.target.0 {
                Address::Socket(addr) => {
                    return Ok(candidates(*addr, None));
                }
                Address::Host(host, port) => (host.clone(), *port),
                #[cfg(not(target_os = "openbsd"))]
                Address::NamedZone { ip, zone, port } => (format!("{ip}%{zone}"), *port),
                #[cfg(target_os = "openbsd")]
                Address::NamedZone { ip, zone, port } => {
                    let addr = Target::resolve_zone(*ip, zone, *port).await?;
                    return Ok(candidates(addr, None));
                }
            };
            let failure = |source| {
                Error::Resolution {
                    target: self.target.clone(),
                    source,
                }
                .boxed()
            };
            let mut addresses = resolver(host, port).await.map_err(failure)?.into_iter();
            let first = addresses.next().ok_or_else(|| {
                failure(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no addresses returned",
                ))
            })?;
            Ok(candidates(first, Some(addresses)))
        })
        .await
    }

    pub(crate) async fn connect_tcp_with<R, RFut, A, C, CFut, T>(
        &self,
        resolver: R,
        connector: C,
    ) -> Result<T>
    where
        R: FnOnce(String, u16) -> RFut,
        RFut: Future<Output = std::io::Result<A>>,
        A: IntoIterator<Item = SocketAddr>,
        C: FnMut(SocketAddr) -> CFut,
        CFut: Future<Output = Result<T>>,
    {
        let candidates = self.resolve_targets_with(resolver).await?;
        self.connect_candidates(candidates, connector).await
    }

    pub(crate) async fn connect_candidates<T, F>(
        &self,
        candidates: impl IntoIterator<Item = SocketAddr>,
        mut connector: impl FnMut(SocketAddr) -> F,
    ) -> Result<T>
    where
        F: Future<Output = Result<T>>,
    {
        let mut last_error = None;
        let mut attempted_peer = None;
        for address in candidates {
            let result = self
                .within_deadline(async {
                    // Selecting a candidate does not mean we polled its connect.
                    attempted_peer = Some(address);
                    connector(address).await
                })
                .await;
            match result {
                Some(Ok(session)) => return Ok(session),
                Some(Err(error)) if matches!(*error, Error::ConstructionTimeout { .. }) => {
                    return Err(error);
                }
                Some(Err(error)) => last_error = Some(error),
                None => return Err(self.timeout_error(ConstructionStage::Connect, attempted_peer)),
            }
        }
        Err(last_error.expect("at least one TCP candidate"))
    }

    pub(crate) async fn run<T, F>(&self, stage: ConstructionStage, future: F) -> Result<T>
    where
        F: Future<Output = Result<T>>,
    {
        self.within_deadline(future)
            .await
            .unwrap_or_else(|| Err(self.timeout_error(stage, None)))
    }

    async fn within_deadline<F: Future>(&self, future: F) -> Option<F::Output> {
        if Instant::now() >= self.deadline {
            return None;
        }

        // Tokio can poll a ready stage to completion after its deadline.
        match tokio::time::timeout_at(self.deadline, future).await {
            Ok(result) if Instant::now() < self.deadline => Some(result),
            _ => None,
        }
    }

    fn timeout_error(
        &self,
        stage: ConstructionStage,
        attempted_peer: Option<SocketAddr>,
    ) -> Box<Error> {
        Error::ConstructionTimeout {
            target: self.target.clone(),
            stage,
            attempted_peer,
            elapsed: self.started.elapsed(),
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn tcp_fallback_uses_the_absolute_deadline_across_lookup_and_attempts() {
        let target: Target = "router.example:1161".parse().unwrap();
        let first: SocketAddr = "[::1]:1161".parse().unwrap();
        let second = "127.0.0.1:1161".parse().unwrap();
        let budget = Duration::from_secs(5);
        let deadline = ConstructionDeadline::at(&target, Instant::now() + budget);
        let mut attempts = Vec::new();
        let error = deadline
            .connect_tcp_with(
                |_, _| async {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    Ok([first, second])
                },
                |address| {
                    attempts.push(address);
                    async move {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        Err::<(), _>(
                            Error::Network {
                                target: address,
                                source: std::io::ErrorKind::ConnectionRefused.into(),
                            }
                            .boxed(),
                        )
                    }
                },
            )
            .await
            .unwrap_err();
        assert_eq!(attempts, [first, second]);
        assert!(matches!(*error, Error::ConstructionTimeout {
            target: original, stage: ConstructionStage::Connect, attempted_peer: Some(peer), elapsed
        } if original == target && peer == second && elapsed == budget));
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_between_attempts_keeps_the_refused_peer() {
        let target: Target = "router.example:161".parse().unwrap();
        let first: SocketAddr = "[::1]:161".parse().unwrap();
        let second = "127.0.0.1:161".parse().unwrap();
        let budget = Duration::from_millis(1);
        let deadline = ConstructionDeadline::new(&target, budget).unwrap();
        let addresses = [first, second].into_iter().inspect(|address| {
            if *address == second {
                // Expire synchronously while selecting the next candidate.
                tokio::time::resume();
                std::thread::sleep(budget);
            }
        });
        let error = deadline
            .connect_tcp_with(
                |_, _| async { Ok(addresses) },
                |address| async move {
                    assert_eq!(address, first);
                    Err::<(), _>(
                        Error::Network {
                            target: address,
                            source: std::io::ErrorKind::ConnectionRefused.into(),
                        }
                        .boxed(),
                    )
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(*error, Error::ConstructionTimeout {
            target: original, stage: ConstructionStage::Connect, attempted_peer: Some(peer), elapsed
        } if original == target && peer == first && elapsed >= budget));
    }

    #[tokio::test]
    async fn resolution_preserves_order_and_consumes_only_requested_addresses() {
        let target: Target = "router.example:162".parse().unwrap();
        let deadline = ConstructionDeadline::new(&target, Duration::from_secs(5)).unwrap();
        let first = "[2001:db8::1]:162".parse().unwrap();
        let second = "192.0.2.1:162".parse().unwrap();
        let mut addresses = deadline
            .resolve_targets_with(|host, port| async move {
                assert_eq!((host.as_str(), port), ("router.example", 162));
                Ok([first, second].into_iter().chain(std::iter::from_fn(|| {
                    panic!("unexpected third address lookup")
                })))
            })
            .await
            .unwrap();
        assert_eq!(addresses.next(), Some(first));
        assert_eq!(addresses.next(), Some(second));
    }

    #[tokio::test]
    async fn empty_answer_reports_resolution_failure_with_original_target() {
        let target: Target = "router.example:162".parse().unwrap();
        let deadline = ConstructionDeadline::new(&target, Duration::from_secs(5)).unwrap();
        let error = deadline
            .resolve_targets_with(|_, _| async { Ok([]) })
            .await
            .err()
            .expect("lookup must return at least one candidate");
        assert!(
            matches!(*error, Error::Resolution { target: original, source }
            if original == target && source.kind() == std::io::ErrorKind::NotFound)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ready_lookup_at_deadline_times_out_for_both_success_and_failure() {
        let target: Target = "router.example:162".parse().unwrap();
        let budget = Duration::from_secs(2);
        for succeeds in [true, false] {
            let deadline = ConstructionDeadline::new(&target, budget).unwrap();
            let lookup = deadline.resolve_targets_with(|_, _| async {
                tokio::task::yield_now().await;
                if succeeds {
                    Ok(["192.0.2.1:162".parse().unwrap()])
                } else {
                    Err(std::io::Error::other("failed lookup"))
                }
            });
            tokio::pin!(lookup);
            assert!(futures::poll!(lookup.as_mut()).is_pending());
            tokio::time::advance(budget).await;
            let error = lookup.await.err().expect("deadline must win");
            assert!(matches!(*error, Error::ConstructionTimeout {
                target: original, stage: ConstructionStage::Resolve, attempted_peer: None, elapsed
            } if original == target && elapsed == budget));
        }
    }
}
