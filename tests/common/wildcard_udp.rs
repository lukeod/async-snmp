use std::net::SocketAddr;

pub(crate) fn wildcard_udp_destination(port: u16) -> SocketAddr {
    // Linux routes the alternate loopback address without an interface alias.
    let ip = if cfg!(target_os = "linux") {
        [127, 0, 0, 2]
    } else {
        [127, 0, 0, 1]
    };
    // An assigned interface address also reaches this host through loopback.
    // Asking the listener to reply from it exercises Apple's exact-source path.
    #[cfg(target_os = "macos")]
    if let Some(alternate) = nix::ifaddrs::getifaddrs().unwrap().find_map(|interface| {
        if !interface
            .flags
            .contains(nix::net::if_::InterfaceFlags::IFF_UP)
        {
            return None;
        }
        interface
            .address
            .and_then(|address| address.as_sockaddr_in().map(|addr| addr.ip()))
            .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
    }) {
        return SocketAddr::from((alternate, port));
    }
    SocketAddr::from((ip, port))
}
