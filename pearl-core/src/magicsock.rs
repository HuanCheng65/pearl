//! The magic socket from DESIGN §5.0.
//!
//! One socket set backs the whole session for its entire lifetime. Everything
//! that needs the UDP port — hole punching, QUIC, and later the path
//! scheduler — goes through this one object, which solves three problems at
//! once:
//!
//! * **Address families.** Hole punching selects one peer address per side,
//!   and each side selects independently. Handing quinn only the socket that
//!   matched the local selection breaks whenever the two sides disagree on
//!   family. Presenting both sockets as one endpoint means the family a peer
//!   picks is the family that answers.
//! * **Concurrency.** Punching used to consume the socket set, so a session
//!   could punch exactly once and then never again. Probe frames are now
//!   demultiplexed out of the receive path and routed to a per-peer stream, so
//!   any number of punches can run while QUIC traffic flows.
//! * **Path selection.** A datagram for a peer leaves through whichever socket
//!   that peer was reached on, tracked in a route table. That is the seam
//!   multi-path switching needs: a new path is a new entry, not a new endpoint.
//!
//! Addresses are normalized to IPv6 whenever a v6 socket exists, matching what
//! quinn expects from a dual-stack socket, and unmapped again on the way out to
//! an IPv4 socket. Probe frames keep their native form, because the path layer
//! compares them against candidate addresses as announced.
//!
//! The split happens inside [`AsyncUdpSocket::poll_recv`], so the QUIC endpoint
//! built on this socket is what drives it: probe routing starts when that
//! endpoint is created and stops when it closes. A session therefore builds its
//! endpoint before it punches, not after.

use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::frame::{FRAME_LEN, MAGIC, ProbeFrame};
use crate::identity::NodeId;
use crate::network::SocketSet;

/// Probe frames are tiny and drained immediately by the punching task. The
/// bound exists so a peer that floods the port cannot grow the queue without
/// limit; overflow drops frames, which the punch protocol already tolerates.
const PROBE_QUEUE_DEPTH: usize = 256;

/// STUN's magic cookie (RFC 5389 §6). Together with the two zero high bits
/// that begin every STUN message it separates responses from QUIC cleanly:
/// a QUIC packet always has one of those bits set.
const STUN_COOKIE: [u8; 4] = 0x2112_A442_u32.to_be_bytes();
const STUN_HEADER_LEN: usize = 20;
const STUN_QUEUE_DEPTH: usize = 16;

/// A probe frame that arrived for a subscribed peer.
#[derive(Debug, Clone, Copy)]
pub struct InboundProbe {
    /// Where it came from, in the address family it actually used.
    pub source: SocketAddr,
    pub frame: ProbeFrame,
}

/// A STUN response that arrived on the session socket.
#[derive(Debug, Clone)]
pub struct InboundStun {
    pub source: SocketAddr,
    pub packet: Vec<u8>,
}

#[derive(Debug)]
struct Bound {
    socket: Arc<dyn AsyncUdpSocket>,
    ipv6: bool,
}

#[derive(Debug)]
struct SocketTable {
    /// Index 0 is always the primary IPv4 socket.
    sockets: Vec<Bound>,
    ipv6_primary: Option<usize>,
    /// Peer address (native form) to the socket that reaches it. Only peers
    /// reached through an adopted socket need an entry; everything else
    /// follows the family default.
    routes: HashMap<SocketAddr, usize>,
}

impl SocketTable {
    fn index_for(&self, destination: SocketAddr) -> Option<usize> {
        if let Some(index) = self.routes.get(&destination) {
            return Some(*index);
        }
        if destination.is_ipv6() {
            self.ipv6_primary
        } else {
            Some(0)
        }
    }
}

#[derive(Debug)]
pub struct MagicSocket {
    table: RwLock<SocketTable>,
    subscriptions: Mutex<HashMap<NodeId, Subscription>>,
    /// At most one STUN reader: only the periodic re-probe uses it.
    stun: Mutex<Option<mpsc::Sender<InboundStun>>>,
    local_addr: SocketAddr,
    next_receive: AtomicUsize,
    next_subscription: AtomicU64,
    driven: AtomicBool,
}

#[derive(Debug)]
struct Subscription {
    id: u64,
    sender: mpsc::Sender<InboundProbe>,
}

impl MagicSocket {
    pub fn new(sockets: SocketSet) -> io::Result<Arc<Self>> {
        let (ipv4, ipv6) = sockets.into_parts();
        let mut bound = vec![Bound {
            socket: wrap(ipv4)?,
            ipv6: false,
        }];
        let ipv6_primary = match ipv6 {
            Some(socket) => {
                bound.push(Bound {
                    socket: wrap(socket)?,
                    ipv6: true,
                });
                Some(bound.len() - 1)
            }
            None => None,
        };

        // quinn derives its own IPv6 mode from this address: reporting the v6
        // socket keeps `Endpoint::connect` from rejecting v6 peers.
        let local_addr = match ipv6_primary {
            Some(index) => bound[index].socket.local_addr()?,
            None => bound[0].socket.local_addr()?,
        };
        tracing::debug!(
            %local_addr,
            dual_stack = ipv6_primary.is_some(),
            "magic socket ready"
        );
        Ok(Arc::new(Self {
            table: RwLock::new(SocketTable {
                sockets: bound,
                ipv6_primary,
                routes: HashMap::new(),
            }),
            subscriptions: Mutex::new(HashMap::new()),
            stun: Mutex::new(None),
            local_addr,
            next_receive: AtomicUsize::new(0),
            next_subscription: AtomicU64::new(0),
            driven: AtomicBool::new(false),
        }))
    }

    /// Routes probe frames from `peer` to the returned stream until it drops.
    ///
    /// A guest that reconnects gets a second punch for the same node, so
    /// subscribing again supersedes the earlier stream: that one stops
    /// receiving and its punch ends. Streams carry an identity so the loser
    /// releasing itself cannot take the winner's subscription with it.
    pub fn subscribe(self: &Arc<Self>, peer: NodeId) -> ProbeStream {
        let (sender, receiver) = mpsc::channel(PROBE_QUEUE_DEPTH);
        let id = self.next_subscription.fetch_add(1, Ordering::Relaxed);
        self.subscriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer, Subscription { id, sender });
        ProbeStream {
            socket: self.clone(),
            peer,
            id,
            receiver,
        }
    }

    /// Routes STUN responses to the returned stream until it drops.
    ///
    /// Re-probing has to use this socket rather than a scratch one: a mapping
    /// observed from a different port says nothing about the port peers
    /// actually reach.
    pub fn subscribe_stun(self: &Arc<Self>) -> StunStream {
        let (sender, receiver) = mpsc::channel(STUN_QUEUE_DEPTH);
        *self.stun.lock().unwrap_or_else(PoisonError::into_inner) = Some(sender);
        StunStream {
            socket: self.clone(),
            receiver,
        }
    }

    /// Sends a datagram to `destination` in its native address family.
    ///
    /// A socket reports `WouldBlock` until the runtime has actually observed it
    /// as writable, which is the normal state for the first moments after
    /// binding — so a plain `try_send` here would silently drop the opening
    /// probes of a punch and every packet of a re-probe. Waiting for
    /// writability costs nothing once the socket is warm, because the poller is
    /// only built when a send is refused.
    pub async fn send_to(&self, destination: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let (socket, destination) = self.route(destination)?;
        let mut poller: Option<Pin<Box<dyn UdpPoller>>> = None;
        loop {
            let result = socket.try_send(&Transmit {
                destination,
                ecn: None,
                contents: payload,
                segment_size: None,
                src_ip: None,
            });
            match result {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let poller = poller.get_or_insert_with(|| socket.clone().create_io_poller());
                    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
                }
                result => return result,
            }
        }
    }

    /// Picks the socket that reaches `destination`, without holding the table
    /// lock across the send.
    fn route(&self, destination: SocketAddr) -> io::Result<(Arc<dyn AsyncUdpSocket>, SocketAddr)> {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        let destination = to_native(destination);
        let index = table.index_for(destination).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no socket can reach {destination}"),
            )
        })?;
        Ok((table.sockets[index].socket.clone(), destination))
    }

    /// Takes over a socket that punching opened outside the table and pins
    /// `peer_addr` to it.
    ///
    /// The birthday-paradox mode reaches a symmetric-NAT peer through one of
    /// several hundred throwaway sockets. That socket carries the only NAT
    /// mapping the peer can reach, so QUIC has to use it too.
    pub fn adopt(&self, socket: UdpSocket, peer_addr: SocketAddr) -> io::Result<()> {
        let ipv6 = socket.local_addr()?.is_ipv6();
        let socket = wrap(socket)?;
        let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
        table.sockets.push(Bound { socket, ipv6 });
        let index = table.sockets.len() - 1;
        table.routes.insert(to_native(peer_addr), index);
        tracing::debug!(%peer_addr, index, "adopted a punched socket");
        Ok(())
    }

    /// Records that a QUIC endpoint now drives this socket's receive path.
    pub(crate) fn mark_driven(&self) {
        self.driven.store(true, Ordering::Release);
    }

    /// Whether anything is polling this socket.
    ///
    /// Nothing is received until an endpoint exists, and a session that punches
    /// first and builds its endpoint afterwards therefore hears nothing at all
    /// while looking perfectly healthy. Punching checks this rather than
    /// waiting out its window against a silent socket.
    pub fn is_driven(&self) -> bool {
        self.driven.load(Ordering::Acquire)
    }

    /// Whether an IPv6 candidate can be probed at all.
    pub fn supports_ipv6(&self) -> bool {
        self.table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .ipv6_primary
            .is_some()
    }

    fn unsubscribe(&self, peer: NodeId, id: u64) {
        let mut subscriptions = self
            .subscriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if subscriptions
            .get(&peer)
            .is_some_and(|subscription| subscription.id == id)
        {
            subscriptions.remove(&peer);
        }
    }

    /// Splits a received batch into probe frames, which are routed to the path
    /// layer, and everything else, which is compacted for quinn.
    fn demultiplex(
        &self,
        ipv6: bool,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        received: usize,
    ) -> usize {
        let mut kept = 0;
        for index in 0..received {
            if self.take_probes(&bufs[index], &meta[index])
                || self.take_stun(&bufs[index], &meta[index])
            {
                continue;
            }
            if !ipv6 {
                map_ipv4_metadata(&mut meta[index]);
            }
            if kept != index {
                meta.swap(kept, index);
                bufs.swap(kept, index);
            }
            kept += 1;
        }
        kept
    }

    /// Reports whether the datagram held probe frames, delivering them if so.
    ///
    /// A GRO batch only ever coalesces same-sized datagrams from one source, so
    /// a batch is either all probes or none.
    fn take_probes(&self, buffer: &IoSliceMut<'_>, meta: &RecvMeta) -> bool {
        let stride = if meta.stride == 0 {
            meta.len
        } else {
            meta.stride
        };
        if meta.len == 0 || stride != FRAME_LEN || meta.len % FRAME_LEN != 0 {
            return false;
        }
        let datagram = &buffer[..meta.len];
        if !datagram
            .chunks(FRAME_LEN)
            .all(|chunk| chunk.starts_with(&MAGIC))
        {
            return false;
        }
        for chunk in datagram.chunks(FRAME_LEN) {
            if let Some(frame) = ProbeFrame::decode(chunk) {
                self.deliver(meta.addr, frame);
            }
        }
        true
    }

    /// Reports whether the datagram was a STUN response, delivering it if so.
    fn take_stun(&self, buffer: &IoSliceMut<'_>, meta: &RecvMeta) -> bool {
        if meta.len < STUN_HEADER_LEN || buffer[0] & 0xC0 != 0 || buffer[4..8] != STUN_COOKIE {
            return false;
        }
        let stun = self.stun.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(sender) = stun.as_ref() else {
            tracing::trace!(source = %meta.addr, "dropped an unexpected STUN response");
            // Consumed either way: quinn has no use for it and would only log
            // it as a malformed packet.
            return true;
        };
        let _ = sender.try_send(InboundStun {
            source: meta.addr,
            packet: buffer[..meta.len].to_vec(),
        });
        true
    }

    fn deliver(&self, source: SocketAddr, frame: ProbeFrame) {
        let subscriptions = self
            .subscriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(subscription) = subscriptions.get(&frame.source) else {
            tracing::trace!(%source, peer = %frame.source, "dropped a probe for an unknown peer");
            return;
        };
        if subscription
            .sender
            .try_send(InboundProbe { source, frame })
            .is_err()
        {
            tracing::debug!(%source, peer = %frame.source, "dropped a probe: the path layer is behind");
        }
    }
}

/// Probe frames from one peer, in arrival order.
#[derive(Debug)]
pub struct ProbeStream {
    socket: Arc<MagicSocket>,
    peer: NodeId,
    id: u64,
    receiver: mpsc::Receiver<InboundProbe>,
}

impl ProbeStream {
    /// Returns `None` once a later subscription has superseded this one.
    pub async fn recv(&mut self) -> Option<InboundProbe> {
        self.receiver.recv().await
    }
}

impl Drop for ProbeStream {
    fn drop(&mut self) {
        self.socket.unsubscribe(self.peer, self.id);
    }
}

/// STUN responses arriving on the session socket.
#[derive(Debug)]
pub struct StunStream {
    socket: Arc<MagicSocket>,
    receiver: mpsc::Receiver<InboundStun>,
}

impl StunStream {
    pub async fn recv(&mut self) -> Option<InboundStun> {
        self.receiver.recv().await
    }
}

impl Drop for StunStream {
    fn drop(&mut self) {
        *self
            .socket
            .stun
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }
}

fn wrap(socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let socket = socket.into_std()?;
    socket.set_nonblocking(true)?;
    TokioRuntime.wrap_udp_socket(socket)
}

/// Returns the address in the family its socket actually speaks, undoing the
/// IPv6 view quinn was given.
fn to_native(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(to_native_ip(address.ip()), address.port())
}

fn to_native_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(address) => address.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn map_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(address) => IpAddr::V6(address.to_ipv6_mapped()),
        IpAddr::V6(_) => ip,
    }
}

/// Rewrites a datagram received on an IPv4 socket into the IPv6 form quinn
/// stored for the connection, so it matches rather than looks like migration.
fn map_ipv4_metadata(meta: &mut RecvMeta) {
    meta.addr = SocketAddr::new(map_ip(meta.addr.ip()), meta.addr.port());
    meta.dst_ip = meta.dst_ip.map(map_ip);
}

impl AsyncUdpSocket for MagicSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TablePoller {
            socket: self,
            pollers: Vec::new(),
            ready: Vec::new(),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        let destination = to_native(transmit.destination);
        let index = table.index_for(destination).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no socket can reach {destination}"),
            )
        })?;
        let bound = &table.sockets[index];
        bound.socket.try_send(&Transmit {
            destination,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip.map(|ip| {
                if bound.ipv6 {
                    map_ip(ip)
                } else {
                    to_native_ip(ip)
                }
            }),
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        let count = table.sockets.len();
        // Rotate which socket gets the first look so a busy path cannot starve
        // the others.
        let start = self.next_receive.fetch_add(1, Ordering::Relaxed) % count;
        for offset in 0..count {
            let index = (start + offset) % count;
            let bound = &table.sockets[index];
            match bound.socket.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(received)) => {
                    return Poll::Ready(Ok(self.demultiplex(bound.ipv6, bufs, meta, received)));
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn max_transmit_segments(&self) -> usize {
        self.fold_sockets(usize::MAX, |bound| bound.socket.max_transmit_segments())
    }

    fn max_receive_segments(&self) -> usize {
        self.fold_sockets(usize::MAX, |bound| bound.socket.max_receive_segments())
    }

    fn may_fragment(&self) -> bool {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        table
            .sockets
            .iter()
            .any(|bound| bound.socket.may_fragment())
    }
}

impl MagicSocket {
    fn fold_sockets(&self, seed: usize, read: impl Fn(&Bound) -> usize) -> usize {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        table.sockets.iter().map(read).fold(seed, usize::min)
    }
}

/// Reports writability only once every socket in the table is writable.
///
/// Signalling on one socket alone would spin: quinn retries the same buffered
/// transmit, and a transmit for a still-blocked socket returns `WouldBlock`
/// again immediately. The poller picks up sockets adopted after it was built,
/// so a punched path is covered from the moment it joins the table.
#[derive(Debug)]
struct TablePoller {
    socket: Arc<MagicSocket>,
    pollers: Vec<Pin<Box<dyn UdpPoller>>>,
    ready: Vec<bool>,
}

impl TablePoller {
    fn sync(&mut self) {
        let table = self
            .socket
            .table
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        for bound in &table.sockets[self.pollers.len()..] {
            self.pollers.push(bound.socket.clone().create_io_poller());
            self.ready.push(false);
        }
    }
}

impl UdpPoller for TablePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let poller = self.get_mut();
        poller.sync();
        let mut all_ready = true;
        for (inner, ready) in poller.pollers.iter_mut().zip(poller.ready.iter_mut()) {
            if *ready {
                continue;
            }
            match inner.as_mut().poll_writable(cx) {
                Poll::Ready(Ok(())) => *ready = true,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => all_ready = false,
            }
        }
        if all_ready {
            poller.ready.fill(false);
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    #[test]
    fn unmaps_the_ipv6_view_of_an_ipv4_peer() {
        let mapped: SocketAddr = "[::ffff:203.0.113.8]:41641".parse().unwrap();
        assert_eq!(
            to_native(mapped),
            SocketAddr::from(([203, 0, 113, 8], 41_641))
        );
        let native: SocketAddr = "[2408:8207::1]:41641".parse().unwrap();
        assert_eq!(to_native(native), native);
    }

    #[test]
    fn maps_ipv4_receive_metadata_into_the_ipv6_view() {
        let mut meta = RecvMeta {
            addr: SocketAddr::from(([203, 0, 113, 8], 41_641)),
            len: 1,
            stride: 1,
            ecn: None,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        };
        map_ipv4_metadata(&mut meta);
        assert_eq!(
            meta.addr,
            SocketAddr::new(
                IpAddr::V6(Ipv4Addr::new(203, 0, 113, 8).to_ipv6_mapped()),
                41_641
            )
        );
        assert_eq!(
            meta.dst_ip,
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

    /// Probe frames must never reach quinn, and QUIC datagrams must never be
    /// swallowed by the path layer, even when they share a port.
    #[tokio::test]
    async fn routes_probe_frames_to_the_path_layer_and_leaves_the_rest_for_quic() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let local = Identity::generate().unwrap().node_id();
        let peer = Identity::generate().unwrap().node_id();
        let mut probes = socket.subscribe(peer);

        let port = socket.table.read().unwrap().sockets[0]
            .socket
            .local_addr()
            .unwrap()
            .port();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let frame = ProbeFrame::ping(peer, local, 5);
        sender.send_to(&frame.encode(), target).await.unwrap();
        sender.send_to(b"a QUIC packet", target).await.unwrap();

        // Receiving is what performs the split, so drive it the way the QUIC
        // endpoint driver does: the probe is filtered out on one pass and the
        // datagram surfaces on the next.
        let mut storage = [0_u8; 2048];
        let mut bufs = [IoSliceMut::new(&mut storage)];
        let mut meta = [RecvMeta::default()];
        let received = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let count = std::future::poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta))
                    .await
                    .unwrap();
                if count > 0 {
                    return count;
                }
            }
        })
        .await
        .expect("the datagram reaches quinn");
        assert_eq!(received, 1);
        assert_eq!(&bufs[0][..meta[0].len], b"a QUIC packet");

        let probe = probes.recv().await.expect("the probe was routed aside");
        assert_eq!(probe.frame, frame);
        assert_eq!(probe.source.port(), sender.local_addr().unwrap().port());
    }

    /// Dropping the stream has to release the peer, or a reconnecting guest
    /// would deliver into a queue nobody reads.
    #[tokio::test]
    async fn dropping_a_probe_stream_unsubscribes_the_peer() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let peer = Identity::generate().unwrap().node_id();
        let stream = socket.subscribe(peer);
        assert!(socket.subscriptions.lock().unwrap().contains_key(&peer));
        drop(stream);
        assert!(socket.subscriptions.lock().unwrap().is_empty());
    }

    /// A guest that punches twice must not have its live subscription torn
    /// down when the superseded one finally drops.
    #[tokio::test]
    async fn resubscribing_supersedes_the_earlier_stream() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let peer = Identity::generate().unwrap().node_id();
        let mut first = socket.subscribe(peer);
        let second = socket.subscribe(peer);

        assert!(first.recv().await.is_none(), "the first stream is retired");
        drop(first);
        assert!(
            socket.subscriptions.lock().unwrap().contains_key(&peer),
            "the live subscription survives"
        );
        drop(second);
        assert!(socket.subscriptions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_adopted_socket_takes_over_its_peer_address() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let adopted = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let adopted_port = adopted.local_addr().unwrap().port();
        let peer_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 34_567));
        socket.adopt(adopted, peer_addr).unwrap();

        let table = socket.table.read().unwrap();
        let index = table.index_for(peer_addr).unwrap();
        assert_eq!(
            table.sockets[index].socket.local_addr().unwrap().port(),
            adopted_port
        );
        // Everything else still follows the family default.
        assert_eq!(
            table.index_for(SocketAddr::from((Ipv4Addr::LOCALHOST, 1))),
            Some(0)
        );
    }
}
