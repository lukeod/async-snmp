//! Targets shared by client transports and UDP notification sinks.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::str::FromStr;

use crate::{Error, Result, UdpEndpoint, UdpHandle};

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

    pub(crate) async fn lookup_host(host: String, port: u16) -> Result<Vec<SocketAddr>> {
        #[cfg(target_os = "openbsd")]
        if let Some((ip, zone)) = host.split_once('%')
            && let Ok(ip) = ip.parse::<Ipv6Addr>()
        {
            // OpenBSD's getaddrinfo requires the dns pledge even for a literal
            // with a named zone. Resolve just the local interface under inet.
            let name = std::ffi::CString::new(zone)
                .map_err(|_| Error::Config(format!("invalid IPv6 zone in '{host}'").into()))?;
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
            return Ok(vec![SocketAddrV6::new(ip, port, 0, index).into()]);
        }
        tokio::net::lookup_host((host.as_str(), port))
            .await
            .map(|addresses| addresses.collect())
            .map_err(|error| {
                Error::Config(format!("could not resolve address '{host}': {error}").into()).boxed()
            })
    }

    pub(crate) async fn resolve_with<F, Fut>(&self, resolve: F) -> Result<Vec<SocketAddr>>
    where
        F: FnOnce(String, u16) -> Fut,
        Fut: Future<Output = Result<Vec<SocketAddr>>>,
    {
        let (host, port) = match &self.0 {
            Address::Socket(addr) => return Ok(vec![*addr]),
            Address::Host(host, port) => (host.clone(), *port),
            Address::NamedZone { ip, zone, port } => (format!("{ip}%{zone}"), *port),
        };
        let addresses = resolve(host, port).await?;
        if addresses.is_empty() {
            return Err(
                Error::Config(format!("could not resolve address '{self}'").into()).boxed(),
            );
        }
        Ok(addresses)
    }

    pub(crate) fn udp_handle(
        &self,
        endpoint: &UdpEndpoint,
        candidates: &[SocketAddr],
    ) -> Result<UdpHandle> {
        candidates
            .iter()
            .find_map(|address| endpoint.handle(*address).ok())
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
