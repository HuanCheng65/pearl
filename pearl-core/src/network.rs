use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

#[derive(Debug)]
pub struct SocketSet {
    ipv4: UdpSocket,
    ipv6: Option<UdpSocket>,
}

impl SocketSet {
    pub fn from_parts(ipv4: UdpSocket, ipv6: Option<UdpSocket>) -> Self {
        Self { ipv4, ipv6 }
    }

    pub async fn bind(preferred_port: u16) -> io::Result<Self> {
        let ipv4 = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, preferred_port)).await {
            Ok(socket) => socket,
            Err(error) if preferred_port != 0 && error.kind() == io::ErrorKind::AddrInUse => {
                UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?
            }
            Err(error) => return Err(error),
        };
        let port = ipv4.local_addr()?.port();
        let ipv6 = bind_ipv6(port).ok();
        Ok(Self { ipv4, ipv6 })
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
        if let Some(ipv6) = sockets.ipv6() {
            assert_eq!(
                sockets.local_port().unwrap(),
                ipv6.local_addr().unwrap().port()
            );
        }
    }
}
