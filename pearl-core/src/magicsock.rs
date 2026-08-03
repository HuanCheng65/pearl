//! The minimal magic socket from DESIGN §5.0.
//!
//! Hole punching selects one peer address per side, and each side selects
//! independently. Handing quinn the single socket that matched the local
//! selection therefore breaks whenever the two sides disagree on address
//! family: the peer sends to an address whose socket was already dropped and
//! the handshake times out with no diagnosable cause.
//!
//! [`MagicSocket`] instead presents both sockets to quinn as one endpoint, so
//! the family a peer picks is the family that answers. Addresses are
//! normalized to IPv6 whenever a v6 socket exists, matching what quinn expects
//! from a dual-stack socket, and unmapped again on the way to the v4 socket.
//!
//! This is also the seam M2b needs: additional paths become extra sockets or
//! virtual addresses behind the same trait implementation.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller};
use tokio::net::UdpSocket;

use crate::network::SocketSet;

#[derive(Debug)]
pub struct MagicSocket {
    ipv4: Arc<dyn AsyncUdpSocket>,
    ipv6: Option<Arc<dyn AsyncUdpSocket>>,
    local_addr: SocketAddr,
    prefer_ipv6: AtomicBool,
}

impl MagicSocket {
    pub fn new(sockets: SocketSet) -> io::Result<Arc<Self>> {
        let (ipv4, ipv6) = sockets.into_parts();
        let ipv4 = wrap(ipv4)?;
        let ipv6 = ipv6.map(wrap).transpose()?;

        // quinn derives its own IPv6 mode from this address: reporting the v6
        // socket keeps `Endpoint::connect` from rejecting v6 peers.
        let local_addr = match &ipv6 {
            Some(socket) => socket.local_addr()?,
            None => ipv4.local_addr()?,
        };
        tracing::debug!(
            %local_addr,
            dual_stack = ipv6.is_some(),
            "magic socket ready"
        );
        Ok(Arc::new(Self {
            ipv4,
            ipv6,
            local_addr,
            prefer_ipv6: AtomicBool::new(false),
        }))
    }
}

fn wrap(socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let socket = socket.into_std()?;
    socket.set_nonblocking(true)?;
    TokioRuntime.wrap_udp_socket(socket)
}

/// Returns the IPv4 form of an address quinn routed through its IPv6 view.
fn unmap(address: SocketAddr) -> Option<SocketAddr> {
    unmap_ip(address.ip()).map(|ip| SocketAddr::new(ip, address.port()))
}

fn unmap_ip(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(_) => Some(ip),
        IpAddr::V6(address) => address.to_ipv4_mapped().map(IpAddr::V4),
    }
}

fn map_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(address) => IpAddr::V6(address.to_ipv6_mapped()),
        IpAddr::V6(_) => ip,
    }
}

/// Rewrites datagrams received on the v4 socket into the IPv6 form quinn
/// stored for the connection, so they match rather than look like migration.
fn map_ipv4_metadata(meta: &mut [RecvMeta]) {
    for entry in meta {
        entry.addr = SocketAddr::new(map_ip(entry.addr.ip()), entry.addr.port());
        entry.dst_ip = entry.dst_ip.map(map_ip);
    }
}

impl AsyncUdpSocket for MagicSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let ipv4 = self.ipv4.clone().create_io_poller();
        match self.ipv6.as_ref() {
            Some(ipv6) => Box::pin(DualStackPoller {
                ipv4,
                ipv6: ipv6.clone().create_io_poller(),
                ipv4_ready: false,
                ipv6_ready: false,
            }),
            None => ipv4,
        }
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let Some(ipv6) = self.ipv6.as_ref() else {
            return self.ipv4.try_send(transmit);
        };
        match unmap(transmit.destination) {
            Some(destination) => self.ipv4.try_send(&Transmit {
                destination,
                ecn: transmit.ecn,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip.and_then(unmap_ip),
            }),
            None => ipv6.try_send(transmit),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(ipv6) = self.ipv6.as_ref() else {
            return self.ipv4.poll_recv(cx, bufs, meta);
        };

        // Alternate which family gets the first look so a busy path cannot
        // starve the other one.
        if self.prefer_ipv6.load(Ordering::Relaxed) {
            if let Poll::Ready(result) = ipv6.poll_recv(cx, bufs, meta) {
                self.prefer_ipv6.store(false, Ordering::Relaxed);
                return Poll::Ready(result);
            }
            let count = ready!(self.ipv4.poll_recv(cx, bufs, meta))?;
            map_ipv4_metadata(&mut meta[..count]);
            Poll::Ready(Ok(count))
        } else {
            if let Poll::Ready(result) = self.ipv4.poll_recv(cx, bufs, meta) {
                let count = result?;
                map_ipv4_metadata(&mut meta[..count]);
                self.prefer_ipv6.store(true, Ordering::Relaxed);
                return Poll::Ready(Ok(count));
            }
            ipv6.poll_recv(cx, bufs, meta)
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn max_transmit_segments(&self) -> usize {
        match self.ipv6.as_ref() {
            Some(ipv6) => self
                .ipv4
                .max_transmit_segments()
                .min(ipv6.max_transmit_segments()),
            None => self.ipv4.max_transmit_segments(),
        }
    }

    fn max_receive_segments(&self) -> usize {
        match self.ipv6.as_ref() {
            Some(ipv6) => self
                .ipv4
                .max_receive_segments()
                .min(ipv6.max_receive_segments()),
            None => self.ipv4.max_receive_segments(),
        }
    }

    fn may_fragment(&self) -> bool {
        match self.ipv6.as_ref() {
            Some(ipv6) => self.ipv4.may_fragment() || ipv6.may_fragment(),
            None => self.ipv4.may_fragment(),
        }
    }
}

/// Reports writability only once both sockets are writable.
///
/// Signalling on either socket alone would spin: quinn retries the same
/// buffered transmit, and a transmit for the still-blocked family returns
/// `WouldBlock` again immediately.
#[derive(Debug)]
struct DualStackPoller {
    ipv4: Pin<Box<dyn UdpPoller>>,
    ipv6: Pin<Box<dyn UdpPoller>>,
    ipv4_ready: bool,
    ipv6_ready: bool,
}

impl UdpPoller for DualStackPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let poller = self.get_mut();
        if !poller.ipv4_ready {
            match poller.ipv4.as_mut().poll_writable(cx) {
                Poll::Ready(Ok(())) => poller.ipv4_ready = true,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
        }
        if !poller.ipv6_ready {
            match poller.ipv6.as_mut().poll_writable(cx) {
                Poll::Ready(Ok(())) => poller.ipv6_ready = true,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
        }
        if poller.ipv4_ready && poller.ipv6_ready {
            poller.ipv4_ready = false;
            poller.ipv6_ready = false;
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn unmaps_the_ipv6_view_of_an_ipv4_peer() {
        let mapped: SocketAddr = "[::ffff:203.0.113.8]:41641".parse().unwrap();
        assert_eq!(
            unmap(mapped),
            Some(SocketAddr::from(([203, 0, 113, 8], 41_641)))
        );
        let native: SocketAddr = "[2408:8207::1]:41641".parse().unwrap();
        assert_eq!(unmap(native), None);
    }

    #[test]
    fn maps_ipv4_receive_metadata_into_the_ipv6_view() {
        let mut meta = [RecvMeta {
            addr: SocketAddr::from(([203, 0, 113, 8], 41_641)),
            len: 1,
            stride: 1,
            ecn: None,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        }];
        map_ipv4_metadata(&mut meta);
        assert_eq!(
            meta[0].addr,
            SocketAddr::new(
                IpAddr::V6(Ipv4Addr::new(203, 0, 113, 8).to_ipv6_mapped()),
                41_641
            )
        );
        assert_eq!(
            meta[0].dst_ip,
            Some(IpAddr::V6(Ipv4Addr::new(10, 0, 0, 2).to_ipv6_mapped()))
        );
    }

    #[test]
    fn leaves_native_ipv6_metadata_untouched() {
        let address: Ipv6Addr = "2408:8207::1".parse().unwrap();
        assert_eq!(map_ip(IpAddr::V6(address)), IpAddr::V6(address));
    }

    #[tokio::test]
    async fn reports_the_ipv6_address_when_both_families_bind() {
        let sockets = SocketSet::bind(0).await.unwrap();
        let dual_stack = sockets.supports_ipv6();
        let socket = MagicSocket::new(sockets).unwrap();
        assert_eq!(socket.local_addr().unwrap().is_ipv6(), dual_stack);
    }
}
