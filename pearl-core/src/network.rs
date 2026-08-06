use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

#[derive(Debug)]
pub struct SocketSet {
    ipv4: UdpSocket,
    ipv6: Option<UdpSocket>,
    /// The port that was asked for and could not be had.
    ///
    /// Falling back to an ephemeral port keeps Pearl running, which is the
    /// right call, but it quietly voids any router forward or firewall rule
    /// the player set up for the port they asked for. They would go on
    /// believing the rule applies and blame the hole punching. Whoever binds
    /// the socket is the only one who knows, so it has to be recorded here
    /// rather than inferred later.
    taken: Option<u16>,
}

impl SocketSet {
    pub fn from_parts(ipv4: UdpSocket, ipv6: Option<UdpSocket>) -> Self {
        Self {
            ipv4,
            ipv6,
            taken: None,
        }
    }

    /// Binds both address families to one port.
    pub async fn bind(preferred_port: u16) -> io::Result<Self> {
        Self::bind_with(preferred_port, true).await
    }

    /// Binds IPv4 only, leaving any IPv6 route on the machine unused.
    ///
    /// This exists for field testing. Where both peers have working IPv6 the
    /// direct v6 path always wins, so the hole punching that most players
    /// actually depend on never runs and never gets measured. Taking IPv6
    /// away from a single process from the outside is not portable — the
    /// firewall rule that does it on Linux has no equivalent on Windows — so
    /// Pearl has to be able to do it to itself.
    pub async fn bind_ipv4_only(preferred_port: u16) -> io::Result<Self> {
        Self::bind_with(preferred_port, false).await
    }

    async fn bind_with(preferred_port: u16, ipv6: bool) -> io::Result<Self> {
        let mut taken = None;
        let ipv4 = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, preferred_port)).await {
            Ok(socket) => socket,
            Err(error) if preferred_port != 0 && error.kind() == io::ErrorKind::AddrInUse => {
                taken = Some(preferred_port);
                UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?
            }
            Err(error) => return Err(error),
        };
        let port = ipv4.local_addr()?.port();
        let ipv6 = match ipv6.then(|| bind_ipv6(port)) {
            Some(Ok(socket)) => Some(socket),
            // Losing IPv6 is not a reason to fail, but it is a reason to say
            // so. Where both peers have working IPv6 the direct v6 path wins
            // outright, so a machine that quietly comes up without one goes on
            // to punch NATs it never needed to touch — and nothing anywhere
            // says why. A daemon holding the same port on UDP6 is enough to
            // cause it.
            Some(Err(error)) => {
                tracing::warn!(port, "no IPv6 socket; this session is IPv4 only: {error}");
                None
            }
            None => None,
        };
        Ok(Self { ipv4, ipv6, taken })
    }

    /// The preferred port, when it was occupied and an ephemeral one was used.
    pub fn port_taken(&self) -> Option<u16> {
        self.taken
    }

    pub fn ipv4(&self) -> &UdpSocket {
        &self.ipv4
    }

    pub fn ipv6(&self) -> Option<&UdpSocket> {
        self.ipv6.as_ref()
    }

    pub fn local_port(&self) -> io::Result<u16> {
        Ok(self.ipv4.local_addr()?.port())
    }

    pub fn supports_ipv6(&self) -> bool {
        self.ipv6.is_some()
    }

    pub fn socket_for(&self, address: SocketAddr) -> Option<&UdpSocket> {
        match address {
            SocketAddr::V4(_) => Some(&self.ipv4),
            SocketAddr::V6(_) => self.ipv6.as_ref(),
        }
    }

    pub fn into_parts(self) -> (UdpSocket, Option<UdpSocket>) {
        (self.ipv4, self.ipv6)
    }
}

fn bind_ipv6(port: u16) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port).into())?;
    UdpSocket::from_std(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn binds_ipv4_and_ipv6_to_the_same_port() {
        let sockets = SocketSet::bind(0).await.unwrap();
        assert_ne!(sockets.local_port().unwrap(), 0);
        assert_eq!(sockets.port_taken(), None);
        if let Some(ipv6) = sockets.ipv6() {
            assert_eq!(
                sockets.local_port().unwrap(),
                ipv6.local_addr().unwrap().port()
            );
        }
    }

    #[tokio::test]
    async fn leaves_ipv6_alone_when_asked_to() {
        let sockets = SocketSet::bind_ipv4_only(0).await.unwrap();
        assert!(sockets.ipv6().is_none());
        assert!(!sockets.supports_ipv6());
    }

    #[tokio::test]
    async fn names_the_port_it_wanted_after_falling_back() {
        let holder = SocketSet::bind(0).await.unwrap();
        let occupied = holder.local_port().unwrap();

        let sockets = SocketSet::bind(occupied).await.unwrap();
        assert_ne!(sockets.local_port().unwrap(), occupied);
        assert_eq!(sockets.port_taken(), Some(occupied));
    }
}
