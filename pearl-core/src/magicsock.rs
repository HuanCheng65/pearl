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
//! * **Path selection.** Every peer gets one stable *virtual* address that QUIC
//!   uses forever. Outbound datagrams for it are rewritten to whichever real
//!   address the path layer has chosen, and inbound datagrams from any of that
//!   peer's real addresses are rewritten back. Switching paths is therefore
//!   invisible above this layer: the connection, its streams and the game's TCP
//!   sockets all survive.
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
//!
//! One virtual address per *peer*, not one per path. DESIGN §5.0 proposed the
//! latter, so that a switch would look like ordinary address migration and QUIC
//! would reset the path's congestion state by itself. quinn cannot do that: a
//! QUIC client never migrates its peer (`remote_may_migrate()` is false for the
//! client side), and packets arriving from an address it did not connect to are
//! discarded as coming from an unrecognized peer. Per-path addressing would
//! therefore work host-side and silently break every guest. The cost of the
//! per-peer model is the one DESIGN wanted to avoid — congestion and RTT state
//! carried across a switch — which lands on the guest's send direction, a few
//! kilobytes per second of player input that is never limited by a congestion
//! window. See `path` for how a switch is measured.

use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::{Context, Poll, Waker};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller};
use socket2::SockRef;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::frame::{FRAME_LEN, MAGIC, ProbeFrame, ProbeKey};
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

/// Virtual addresses come out of 240.0.0.0/8, which IANA reserves and no stack
/// routes. They never reach a socket — this layer rewrites them on the way out
/// and back in — so the only thing that matters is that no real peer can ever
/// collide with one.
const VIRTUAL_PREFIX: u8 = 240;
/// Not meaningful, but a recognizable port makes a virtual address obvious in a
/// log line or a packet capture of quinn's own tracing.
const VIRTUAL_PORT: u16 = 41_641;
/// How many real addresses one peer may claim. A peer moving between paths
/// legitimately uses a handful; the bound stops anyone who can forge a probe
/// frame from growing the table without limit.
const MAX_PEER_ADDRESSES: usize = 16;
/// Forwarded paths get addresses too, out of an adjacent reserved block, so
/// that a path carried by a third node is still just an address to everything
/// above this layer.
const RELAY_PREFIX: u8 = 241;
/// Packets waiting to come in through a forwarding link. Overflow drops, which
/// is what a UDP socket would do with the same burst.
const INJECT_QUEUE_DEPTH: usize = 256;

/// Kernel buffering for bursts of QUIC packets. Operating systems may cap the
/// value, so startup logs both the request and the effective sizes.
const UDP_BUFFER_SIZE: usize = 4 * 1024 * 1024;

/// A probe frame that arrived for a subscribed peer.
#[derive(Debug, Clone, Copy)]
pub struct InboundProbe {
    /// Where it came from, in the address family it actually used.
    pub source: SocketAddr,
    pub frame: ProbeFrame,
    /// Whether the frame carried a tag that checked out against the peer's
    /// probe key. False for every frame of a punch, where there is no shared
    /// connection to derive a key from yet, and for anything the socket let
    /// through before that peer was first heard using one.
    pub authenticated: bool,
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
    /// A second handle on the same socket, for the one option quinn's view of
    /// it cannot set. See [`MagicSocket::send_opener`].
    raw: std::net::UdpSocket,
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

/// One peer's stable address and the real addresses it is reached at.
#[derive(Debug)]
struct PeerRoute {
    /// What QUIC sees, for the lifetime of the session.
    virtual_addr: SocketAddr,
    /// Where datagrams for it actually go. `None` while no path is up, which
    /// is a transient state QUIC rides out as packet loss.
    active: Option<SocketAddr>,
    /// Every real address this peer has been seen at, so they can all be
    /// rewritten back to `virtual_addr` on the way in.
    seen: Vec<SocketAddr>,
}

/// Maps between the addresses QUIC uses and the ones the network uses.
#[derive(Debug, Default)]
struct PeerTable {
    peers: HashMap<NodeId, PeerRoute>,
    /// Virtual address to peer, for rewriting outbound datagrams.
    by_virtual: HashMap<SocketAddr, NodeId>,
    /// Real address to virtual, for rewriting inbound ones.
    by_real: HashMap<SocketAddr, SocketAddr>,
    next_index: u32,
}

impl PeerTable {
    fn attach(&mut self, peer: NodeId) -> SocketAddr {
        if let Some(route) = self.peers.get(&peer) {
            return route.virtual_addr;
        }
        self.next_index += 1;
        let index = self.next_index.to_be_bytes();
        let virtual_addr =
            SocketAddr::from(([VIRTUAL_PREFIX, index[1], index[2], index[3]], VIRTUAL_PORT));
        self.peers.insert(
            peer,
            PeerRoute {
                virtual_addr,
                active: None,
                seen: Vec::new(),
            },
        );
        self.by_virtual.insert(virtual_addr, peer);
        virtual_addr
    }

    fn detach(&mut self, peer: NodeId) {
        let Some(route) = self.peers.remove(&peer) else {
            return;
        };
        self.by_virtual.remove(&route.virtual_addr);
        for address in route.seen {
            self.by_real.remove(&address);
        }
    }

    /// Records that `address` reaches `peer`, so packets arriving from it are
    /// attributed to the right connection.
    fn observe(&mut self, peer: NodeId, address: SocketAddr) {
        let Some(route) = self.peers.get_mut(&peer) else {
            return;
        };
        if route.seen.contains(&address) {
            return;
        }
        if route.seen.len() >= MAX_PEER_ADDRESSES {
            // Never the address traffic is actually on. Probe frames are
            // unauthenticated, so anyone who can reach this port and knows a
            // peer's node id can push addresses in here; evicting the live one
            // would stop that peer's inbound datagrams being recognised while
            // every probe still succeeded, which is a one-way stall with
            // nothing anywhere to point at.
            let Some(oldest) = route
                .seen
                .iter()
                .position(|address| Some(*address) != route.active)
            else {
                return;
            };
            let evicted = route.seen.remove(oldest);
            self.by_real.remove(&evicted);
        }
        route.seen.push(address);
        self.by_real.insert(address, route.virtual_addr);
    }
}

/// Somewhere to hand a datagram that is not a UDP socket.
///
/// A forwarding path reaches its peer through a third node's QUIC connection
/// rather than through a socket of ours. Giving it this shape means the rest of
/// Pearl — probing, path ranking, QUIC itself — never has to know the
/// difference: a forwarded path is an address like any other.
pub trait RelayLink: std::fmt::Debug + Send + Sync {
    /// Sends one packet. Non-blocking, and free to drop under backpressure —
    /// exactly what a UDP socket does, and what the layers above already expect.
    fn send(&self, payload: &[u8]) -> io::Result<()>;
}

/// A packet that arrived through something other than a socket.
#[derive(Debug)]
struct Injected {
    source: SocketAddr,
    packet: Vec<u8>,
}

#[derive(Debug)]
pub struct MagicSocket {
    table: RwLock<SocketTable>,
    peers: RwLock<PeerTable>,
    /// Synthetic address to the forwarding link that serves it.
    relays: RwLock<HashMap<SocketAddr, Arc<dyn RelayLink>>>,
    subscriptions: Mutex<HashMap<NodeId, Subscription>>,
    /// Punches that run beside the path layer; see [`MagicSocket::listen_in`].
    listeners: Mutex<HashMap<NodeId, Subscription>>,
    /// What proves a probe frame came from the peer it names, once the two
    /// nodes share an authenticated connection to derive it from.
    ///
    /// It lives here rather than being threaded through the punch and the path
    /// layer because this is where frames enter and leave: validating at the
    /// boundary means nothing above it ever handles a frame whose sender is in
    /// doubt, and no caller can forget to check.
    probe_keys: RwLock<HashMap<NodeId, PeerProbeKey>>,
    /// The current STUN reader. Re-probes can overlap, so the newest wins and
    /// each stream retires only its own; see [`StunStream`].
    stun: Mutex<Option<StunSubscription>>,
    /// Packets arriving through a forwarding link, waiting to be handed to the
    /// same receive path as everything else.
    injected: mpsc::Sender<Injected>,
    inbox: Mutex<mpsc::Receiver<Injected>>,
    local_addr: SocketAddr,
    /// Whether quinn was handed an IPv6 local address, and therefore expects
    /// every address it sees from this socket in IPv6 form.
    ipv6_view: bool,
    next_receive: AtomicUsize,
    next_subscription: AtomicU64,
    next_relay: AtomicU32,
    driven: AtomicBool,
    /// Where the QUIC driver is parked, so a socket adopted later can wake it.
    ///
    /// A poll registers readiness with the sockets that exist at that moment
    /// and nothing else. Adopting one afterwards therefore leaves the driver
    /// asleep on a set that does not include it, and on a path that has just
    /// been punched there is nothing else to wake it — the peer is waiting for
    /// us to answer, which is the very thing we cannot hear it ask for. Sends
    /// work, so the path looks alive from here while going one way only: both
    /// ends agree on a path, then the handshake times out.
    recv_waker: Mutex<Option<Waker>>,
    /// Carried over from the bind so a later re-probe still reports it.
    port_taken: Option<u16>,
}

#[derive(Debug)]
struct Subscription {
    id: u64,
    sender: mpsc::Sender<InboundProbe>,
}

#[derive(Debug)]
struct StunSubscription {
    id: u64,
    sender: mpsc::Sender<InboundStun>,
}

/// A peer's probe key, and whether that peer has ever been heard using it.
#[derive(Debug)]
struct PeerProbeKey {
    key: ProbeKey,
    /// Set by the first frame from this peer whose tag checked out.
    ///
    /// Until then untagged frames are still accepted, because the two ends
    /// derive their keys as their shared connection completes and one of them
    /// gets there first — rejecting the other's last untagged heartbeat would
    /// turn a working path into a miss for no reason. Once a peer has proved it
    /// can tag, an untagged frame claiming to be from it is worthless, and this
    /// never goes back: there is no window to reopen by waiting.
    heard_authenticated: bool,
}

impl MagicSocket {
    pub fn new(sockets: SocketSet) -> io::Result<Arc<Self>> {
        let port_taken = sockets.port_taken();
        let (ipv4, ipv6) = sockets.into_parts();
        let (socket, raw) = wrap(ipv4)?;
        let mut bound = vec![Bound {
            socket,
            raw,
            ipv6: false,
        }];
        let ipv6_primary = match ipv6 {
            Some(socket) => {
                let (socket, raw) = wrap(socket)?;
                bound.push(Bound {
                    socket,
                    raw,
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
        let (injected, inbox) = mpsc::channel(INJECT_QUEUE_DEPTH);
        Ok(Arc::new(Self {
            table: RwLock::new(SocketTable {
                sockets: bound,
                ipv6_primary,
                routes: HashMap::new(),
            }),
            peers: RwLock::new(PeerTable::default()),
            relays: RwLock::new(HashMap::new()),
            subscriptions: Mutex::new(HashMap::new()),
            listeners: Mutex::new(HashMap::new()),
            probe_keys: RwLock::new(HashMap::new()),
            stun: Mutex::new(None),
            injected,
            inbox: Mutex::new(inbox),
            ipv6_view: local_addr.is_ipv6(),
            local_addr,
            next_receive: AtomicUsize::new(0),
            recv_waker: Mutex::new(None),
            next_subscription: AtomicU64::new(0),
            next_relay: AtomicU32::new(0),
            driven: AtomicBool::new(false),
            port_taken,
        }))
    }

    /// Registers a forwarding link and returns the address that now stands for
    /// it. Probing, ranking and QUIC all address it like any other path.
    pub fn add_relay(&self, link: Arc<dyn RelayLink>) -> SocketAddr {
        let index = self.next_relay.fetch_add(1, Ordering::Relaxed) + 1;
        let octets = index.to_be_bytes();
        let address = SocketAddr::from((
            [RELAY_PREFIX, octets[1], octets[2], octets[3]],
            VIRTUAL_PORT,
        ));
        self.relays
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(address, link);
        address
    }

    /// Retires a forwarding link. Sends to its address are dropped afterwards,
    /// which the path layer sees as a path that stopped answering.
    pub fn remove_relay(&self, address: SocketAddr) {
        self.relays
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&address);
    }

    /// Feeds a packet that arrived through a forwarding link into the ordinary
    /// receive path, so it is demultiplexed exactly like one off a socket.
    pub fn inject(&self, source: SocketAddr, packet: &[u8]) {
        if self
            .injected
            .try_send(Injected {
                source,
                packet: packet.to_vec(),
            })
            .is_err()
        {
            tracing::debug!(%source, "dropped a forwarded packet: the receive path is behind");
        }
    }

    /// The link that serves a forwarding address, and whether the address was
    /// one at all.
    ///
    /// The two answers have to stay apart. Collapsing "not a forwarding
    /// address" and "a forwarding address whose link has been retired" into one
    /// `None` sent the second kind on to the sockets, which handed a datagram
    /// addressed to a reserved, unrouteable block straight to the kernel — and
    /// the kernel usually accepts it, so the send reported success and the loss
    /// looked like an ordinary path going quiet.
    fn relay_link(&self, destination: SocketAddr) -> Option<Option<Arc<dyn RelayLink>>> {
        if !is_relay(destination) {
            return None;
        }
        Some(
            self.relays
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&destination)
                .cloned(),
        )
    }

    /// Hands a datagram to a forwarding link, splitting a batched send back
    /// into the packets it was made of.
    fn send_relayed(
        link: &Arc<dyn RelayLink>,
        contents: &[u8],
        segment_size: Option<usize>,
    ) -> io::Result<()> {
        match segment_size {
            Some(size) if size > 0 && size < contents.len() => {
                for segment in contents.chunks(size) {
                    link.send(segment)?;
                }
                Ok(())
            }
            _ => link.send(contents),
        }
    }

    /// Reserves the address QUIC will use for `peer` for the whole session.
    ///
    /// Calling it again returns the same address, so a guest that punches twice
    /// keeps the connection it already has.
    pub fn attach_peer(&self, peer: NodeId) -> SocketAddr {
        let virtual_addr = self
            .peers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .attach(peer);
        self.quic_view(virtual_addr)
    }

    /// Points a peer's virtual address at the path that should carry its
    /// traffic from now on.
    ///
    /// The switch takes effect on the next datagram. Nothing above this layer
    /// observes it: same connection, same streams, same local TCP sockets.
    pub fn set_path(&self, peer: NodeId, real: SocketAddr) {
        let real = to_native(real);
        let mut peers = self.peers.write().unwrap_or_else(PoisonError::into_inner);
        peers.observe(peer, real);
        if let Some(route) = peers.peers.get_mut(&peer)
            && route.active != Some(real)
        {
            tracing::info!(%peer, %real, "peer traffic now leaves through a new path");
            route.active = Some(real);
        }
    }

    /// Records an address as belonging to `peer` without sending anything
    /// there, so datagrams arriving from it are attributed to the peer's
    /// connection.
    ///
    /// Each end of a session chooses its own outbound path, and nothing makes
    /// the two choices agree: after a network change one side may be sending
    /// over the LAN while the other has settled on IPv6. QUIC datagrams arrive
    /// from whatever path the *peer* chose — an address this side may never
    /// have sent to — and an inbound source [`Self::set_path`] never saw fails
    /// the rewrite, which turns two working one-way paths into a dead
    /// connection. The path layer calls this for every authenticated probe,
    /// because the peer's probes travel the same routes its datagrams do.
    pub fn observe_path(&self, peer: NodeId, real: SocketAddr) {
        self.peers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(peer, to_native(real));
    }

    /// Whether a datagram from this address would be attributed to a peer.
    #[cfg(test)]
    pub(crate) fn recognizes(&self, real: SocketAddr) -> bool {
        self.peers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .by_real
            .contains_key(&to_native(real))
    }

    /// Gives a peer's probe frames something to be proved by.
    ///
    /// Called once the two nodes share an authenticated connection, which is
    /// the first moment either end has anything the other cannot forge. From
    /// here on a frame claiming to be from this peer has to carry a tag that
    /// checks out — an address learned from one is proven rather than guessed,
    /// and an answer credited to a path really came from it.
    pub fn set_probe_key(&self, peer: NodeId, key: ProbeKey) {
        self.probe_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                peer,
                PeerProbeKey {
                    key,
                    heard_authenticated: false,
                },
            );
    }

    /// The key a peer's frames are sent with, if there is one yet.
    pub fn probe_key(&self, peer: NodeId) -> Option<ProbeKey> {
        self.probe_keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&peer)
            .map(|held| held.key.clone())
    }

    /// Whether a frame that arrived from `peer` may be acted on.
    ///
    /// Returns false only for a frame that failed to prove itself where proof
    /// was available and expected. Public because the punch reads some of its
    /// frames off throwaway sockets of its own rather than through here, and
    /// one rule about what counts as proof is worth more than the shortcut.
    pub fn accepts_probe(&self, peer: NodeId, authenticated: bool) -> bool {
        let mut keys = self
            .probe_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(held) = keys.get_mut(&peer) else {
            // No shared connection yet, so no frame from this peer can be
            // tagged. This is the punch, where an untagged frame is all there
            // is and the worst it can do is spoil an attempt that retries.
            return true;
        };
        if authenticated {
            held.heard_authenticated = true;
            return true;
        }
        !held.heard_authenticated
    }

    /// Stops sending to a peer without forgetting where it has been seen, so a
    /// path that comes back is still recognised.
    pub fn clear_path(&self, peer: NodeId) {
        if let Some(route) = self
            .peers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .peers
            .get_mut(&peer)
        {
            route.active = None;
        }
    }

    /// Releases a peer's virtual address and every address mapped to it.
    pub fn detach_peer(&self, peer: NodeId) {
        self.peers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .detach(peer);
    }

    /// The real address a peer's traffic currently leaves through.
    pub fn active_path(&self, peer: NodeId) -> Option<SocketAddr> {
        self.peers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .peers
            .get(&peer)
            .and_then(|route| route.active)
    }

    /// Rewrites an address into the form quinn expects from this socket.
    fn quic_view(&self, address: SocketAddr) -> SocketAddr {
        let ip = if self.ipv6_view {
            map_ip(address.ip())
        } else {
            to_native_ip(address.ip())
        };
        SocketAddr::new(ip, address.port())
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
            listening_in: false,
            receiver,
        }
    }

    /// Copies probe frames from `peer` to the returned stream, leaving the one
    /// from [`MagicSocket::subscribe`] as it is.
    ///
    /// Looking for a better path while one is in use must not take the peer's
    /// probes from the layer that keeps the one in use alive.
    pub fn listen_in(self: &Arc<Self>, peer: NodeId) -> ProbeStream {
        let (sender, receiver) = mpsc::channel(PROBE_QUEUE_DEPTH);
        let id = self.next_subscription.fetch_add(1, Ordering::Relaxed);
        self.listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer, Subscription { id, sender });
        ProbeStream {
            socket: self.clone(),
            peer,
            id,
            listening_in: true,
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
        let id = self.next_subscription.fetch_add(1, Ordering::Relaxed);
        *self.stun.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(StunSubscription { id, sender });
        StunStream {
            socket: self.clone(),
            id,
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
        if let Some(link) = self.relay_link(to_native(destination)) {
            let Some(link) = link else {
                tracing::debug!(%destination, "dropped a probe: the forwarding link is gone");
                return Ok(());
            };
            return link.send(payload);
        }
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

    /// Opens this side's own NAT for `destination` without reaching the peer's.
    ///
    /// The packet is sent with a hop limit that gets it past the NATs near this
    /// machine and expires long before the other end. Some routers record an
    /// unsolicited packet instead of dropping it, and the record holds the very
    /// port their own client is about to send from, so the client's traffic is
    /// moved to another port and never matches what the peer expects. Whoever
    /// sends second loses, and which side that is depends on signaling delay.
    /// With both NATs opened first, neither sees the other as unsolicited.
    ///
    /// Best effort: the ordinary probes that follow do not depend on it. The
    /// limit applies to the whole socket for the length of one send, so another
    /// peer's datagram leaving in that instant can be lost, which QUIC repairs.
    pub fn send_opener(&self, destination: SocketAddr, payload: &[u8]) {
        let destination = to_native(destination);
        if destination.is_ipv6() || is_relay(destination) {
            return;
        }
        // Held for writing so that two punches cannot interleave and leave the
        // short limit behind.
        let table = self.table.write().unwrap_or_else(PoisonError::into_inner);
        let Some(index) = table.index_for(destination) else {
            return;
        };
        if let Err(error) = send_with_opener_ttl(&table.sockets[index].raw, destination, payload) {
            tracing::debug!(%destination, %error, "could not open the local NAT ahead of the punch");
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
    ///
    /// The address is attributed to the peer before the socket joins the table.
    /// Its probes were answered outside this layer, so nothing here has seen
    /// the address yet, while the peer may have started its QUIC handshake
    /// already: that datagram is sitting in the socket and is read the moment
    /// the socket is polled. Read unattributed it opens a connection from the
    /// real address, every later one arrives from the virtual address, and QUIC
    /// drops those until the handshake times out.
    pub fn adopt(&self, peer: NodeId, socket: UdpSocket, peer_addr: SocketAddr) -> io::Result<()> {
        let ipv6 = socket.local_addr()?.is_ipv6();
        let (socket, raw) = wrap(socket)?;
        self.observe_path(peer, peer_addr);
        let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
        table.sockets.push(Bound { socket, raw, ipv6 });
        let index = table.sockets.len() - 1;
        table.routes.insert(to_native(peer_addr), index);
        tracing::debug!(%peer_addr, index, "adopted a punched socket");
        drop(table);
        // The driver is asleep on the sockets it last saw, which do not
        // include this one. Nothing else is going to arrive to wake it: the
        // peer is waiting for an answer to a packet only this socket can hear.
        self.wake_receiver();
        Ok(())
    }

    /// Remembers where the QUIC driver is parked.
    fn park(&self, cx: &Context<'_>) {
        let mut parked = self
            .recv_waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match parked.as_ref() {
            Some(waker) if waker.will_wake(cx.waker()) => {}
            _ => *parked = Some(cx.waker().clone()),
        }
    }

    /// Puts the QUIC driver back to work, so it polls the sockets afresh.
    fn wake_receiver(&self) {
        let waker = self
            .recv_waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(waker) = waker {
            waker.wake();
        }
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

    /// The preferred port, when this socket had to settle for another one.
    pub fn port_taken(&self) -> Option<u16> {
        self.port_taken
    }

    /// Whether an IPv6 candidate can be probed at all.
    pub fn supports_ipv6(&self) -> bool {
        self.table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .ipv6_primary
            .is_some()
    }

    fn unsubscribe(&self, peer: NodeId, id: u64, listening_in: bool) {
        let streams = match listening_in {
            true => &self.listeners,
            false => &self.subscriptions,
        };
        let mut subscriptions = streams.lock().unwrap_or_else(PoisonError::into_inner);
        if subscriptions
            .get(&peer)
            .is_some_and(|subscription| subscription.id == id)
        {
            subscriptions.remove(&peer);
        }
    }

    /// Turns a virtual peer address into the real address its traffic goes to.
    ///
    /// Real addresses pass through unchanged, so probing and QUIC can share
    /// this socket without the path layer having to tag every send.
    fn resolve(&self, destination: SocketAddr) -> Option<SocketAddr> {
        if !is_virtual(destination) {
            return Some(destination);
        }
        let peers = self.peers.read().unwrap_or_else(PoisonError::into_inner);
        let peer = peers.by_virtual.get(&destination)?;
        peers.peers.get(peer)?.active
    }

    /// Rewrites where a datagram appears to have come from, so every path to a
    /// peer looks to QUIC like the one address it has always used.
    fn rewrite_source(&self, meta: &mut RecvMeta) {
        let native = to_native(meta.addr);
        let source = self
            .peers
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .by_real
            .get(&native)
            .copied()
            .unwrap_or(native);
        meta.addr = self.quic_view(source);
        meta.dst_ip = meta.dst_ip.map(|ip| {
            if self.ipv6_view {
                map_ip(ip)
            } else {
                to_native_ip(ip)
            }
        });
    }

    /// Takes one packet out of the forwarding inbox, if there is one.
    ///
    /// Pending here has to leave a waker registered, which `poll_recv` does:
    /// the channel registers one before it reports pending, so a forwarded
    /// packet still wakes the endpoint driver even while every socket is quiet.
    fn poll_injected(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<usize> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Pending;
        }
        let mut inbox = self.inbox.lock().unwrap_or_else(PoisonError::into_inner);
        let Poll::Ready(Some(packet)) = inbox.poll_recv(cx) else {
            return Poll::Pending;
        };
        drop(inbox);
        // A datagram too large for the buffer is dropped rather than cut
        // short, which is what a socket would do with one. Handing quinn a
        // truncated packet makes it fail to decrypt, and the failure is counted
        // against the *peer* whose connection it belongs to rather than the
        // carrier that oversized it.
        if packet.packet.len() > bufs[0].len() {
            tracing::debug!(
                source = %packet.source,
                len = packet.packet.len(),
                "dropped a forwarded packet too large to deliver whole",
            );
            return Poll::Ready(0);
        }
        let length = packet.packet.len();
        bufs[0][..length].copy_from_slice(&packet.packet[..length]);
        meta[0] = RecvMeta {
            addr: packet.source,
            len: length,
            stride: length,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(self.demultiplex(bufs, meta, 1))
    }

    /// Splits a received batch into probe frames, which are routed to the path
    /// layer, and everything else, which is compacted for quinn.
    fn demultiplex(
        &self,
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
            self.rewrite_source(&mut meta[index]);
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
        if meta.len == 0 || stride != FRAME_LEN || !meta.len.is_multiple_of(FRAME_LEN) {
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
            let key = ProbeFrame::peek_source(chunk).and_then(|source| self.probe_key(source));
            let Some((frame, authenticated)) = ProbeFrame::decode(chunk, key.as_ref()) else {
                continue;
            };
            if !self.accepts_probe(frame.source, authenticated) {
                tracing::debug!(
                    source = %meta.addr,
                    peer = %frame.source,
                    "dropped a probe frame that could not prove who sent it",
                );
                continue;
            }
            self.deliver(meta.addr, frame, authenticated);
        }
        true
    }

    /// Reports whether the datagram was a STUN response, delivering it if so.
    fn take_stun(&self, buffer: &IoSliceMut<'_>, meta: &RecvMeta) -> bool {
        if meta.len < STUN_HEADER_LEN || buffer[0] & 0xC0 != 0 || buffer[4..8] != STUN_COOKIE {
            return false;
        }
        let stun = self.stun.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(subscription) = stun.as_ref() else {
            tracing::trace!(source = %meta.addr, "dropped an unexpected STUN response");
            // Consumed either way: quinn has no use for it and would only log
            // it as a malformed packet.
            return true;
        };
        let _ = subscription.sender.try_send(InboundStun {
            source: meta.addr,
            packet: buffer[..meta.len].to_vec(),
        });
        true
    }

    /// Routes a frame that has already proved itself as far as it can.
    fn deliver(&self, source: SocketAddr, frame: ProbeFrame, authenticated: bool) {
        // Learning the address here is what lets the QUIC packets that follow
        // the same path be attributed to this peer. A probe frame always comes
        // first: a peer only sends QUIC once a path answered it, and answering
        // means this side received its ping.
        self.peers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(frame.source, source);

        let inbound = InboundProbe {
            source,
            frame,
            authenticated,
        };
        if let Some(listener) = self
            .listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&frame.source)
        {
            let _ = listener.sender.try_send(inbound);
        }

        let subscriptions = self
            .subscriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(subscription) = subscriptions.get(&frame.source) else {
            tracing::trace!(%source, peer = %frame.source, "dropped a probe for an unknown peer");
            return;
        };
        if subscription.sender.try_send(inbound).is_err() {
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
    listening_in: bool,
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
        self.socket
            .unsubscribe(self.peer, self.id, self.listening_in);
    }
}

/// STUN responses arriving on the session socket.
#[derive(Debug)]
pub struct StunStream {
    socket: Arc<MagicSocket>,
    /// Which subscription this is, so a stream that has already been superseded
    /// does not retire the one that replaced it. Two re-probes can overlap —
    /// one on a timer, one because the machine's addresses changed — and the
    /// first to finish was taking the second's responses down with it, so the
    /// re-probe that was running because something had changed timed out and
    /// the session kept a public address it already knew was stale.
    id: u64,
    receiver: mpsc::Receiver<InboundStun>,
}

impl StunStream {
    pub async fn recv(&mut self) -> Option<InboundStun> {
        self.receiver.recv().await
    }
}

impl Drop for StunStream {
    fn drop(&mut self) {
        let mut stun = self
            .socket
            .stun
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if stun.as_ref().is_some_and(|current| current.id == self.id) {
            *stun = None;
        }
    }
}

fn wrap(socket: UdpSocket) -> io::Result<(Arc<dyn AsyncUdpSocket>, std::net::UdpSocket)> {
    let socket = socket.into_std()?;
    socket.set_nonblocking(true)?;
    tune_udp_buffers(&socket);
    let raw = socket.try_clone()?;
    Ok((TokioRuntime.wrap_udp_socket(socket)?, raw))
}

/// How far an opening packet travels.
///
/// Far enough for a home router and a carrier NAT behind it, which sit within
/// the first few hops; short of the peer's router, which is several hops into
/// another access network.
pub(crate) const OPENER_TTL: u32 = 5;

fn send_with_opener_ttl(
    socket: &std::net::UdpSocket,
    destination: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    let usual = socket.ttl()?;
    socket.set_ttl(OPENER_TTL)?;
    let sent = socket.send_to(payload, destination);
    // Restored before the send is judged: a socket left at the short limit
    // would reach nobody for the rest of the session.
    socket.set_ttl(usual)?;
    sent.map(|_| ())
}

fn tune_udp_buffers(socket: &std::net::UdpSocket) {
    let socket = SockRef::from(socket);
    if let Err(error) = socket.set_recv_buffer_size(UDP_BUFFER_SIZE) {
        tracing::warn!(%error, "could not enlarge the UDP receive buffer");
    }
    if let Err(error) = socket.set_send_buffer_size(UDP_BUFFER_SIZE) {
        tracing::warn!(%error, "could not enlarge the UDP send buffer");
    }
    tracing::debug!(
        requested = UDP_BUFFER_SIZE,
        receive = ?socket.recv_buffer_size().ok(),
        send = ?socket.send_buffer_size().ok(),
        "configured UDP kernel buffers",
    );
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

/// Whether an address is the stable one this layer gave a peer.
fn is_virtual(address: SocketAddr) -> bool {
    matches!(address.ip(), IpAddr::V4(ip) if ip.octets()[0] == VIRTUAL_PREFIX)
}

/// Whether an address stands for a forwarding link rather than a socket.
pub(crate) fn is_relay(address: SocketAddr) -> bool {
    matches!(address.ip(), IpAddr::V4(ip) if ip.octets()[0] == RELAY_PREFIX)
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
        let Some(destination) = self.resolve(to_native(transmit.destination)) else {
            // No path to this peer at the moment. Dropping is the honest
            // answer: QUIC treats it as loss and retransmits once a path comes
            // back, whereas reporting a would-block would spin the endpoint
            // driver against a socket that is perfectly writable.
            tracing::trace!(destination = %transmit.destination, "dropped a datagram: no path");
            return Ok(());
        };
        if let Some(link) = self.relay_link(destination) {
            let Some(link) = link else {
                // Dropped the way a datagram for a peer with no path is: QUIC
                // treats it as loss, and the path layer sees the forwarded path
                // stop answering, which is what it is.
                tracing::trace!(%destination, "dropped a datagram: the forwarding link is gone");
                return Ok(());
            };
            return Self::send_relayed(&link, transmit.contents, transmit.segment_size);
        }
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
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
        // Forwarded packets first: they are rare, and taking them here means
        // they go through exactly the same demultiplexing as everything else.
        if let Poll::Ready(received) = self.poll_injected(cx, bufs, meta) {
            return Poll::Ready(Ok(received));
        }
        // Parked before the sockets are read, never after. A socket adopted
        // between the read and the park would otherwise wake a waker that is
        // not there yet, and this poll would sleep through the arrival that
        // adopting it was for.
        self.park(cx);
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
                    return Poll::Ready(Ok(self.demultiplex(bufs, meta, received)));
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
    use crate::frame::ProbeKey;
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

    /// The whole point of the virtual address: however many real addresses a
    /// peer moves between, QUIC only ever sees one, so a switch is not a
    /// migration and the connection survives it.
    #[tokio::test]
    async fn a_peer_keeps_one_address_however_its_path_moves() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let peer = Identity::generate().unwrap().node_id();
        let virtual_addr = socket.attach_peer(peer);
        assert!(is_virtual(to_native(virtual_addr)));

        let lan = SocketAddr::from(([192, 168, 1, 20], 41_641));
        let punched = SocketAddr::from(([203, 0, 113, 8], 51_820));
        socket.set_path(peer, lan);
        assert_eq!(socket.resolve(to_native(virtual_addr)), Some(lan));

        // Both paths report themselves as the same peer, so packets in flight
        // over the old one are not mistaken for a different connection.
        for real in [lan, punched] {
            socket.set_path(peer, real);
            let mut meta = RecvMeta {
                addr: real,
                len: 1,
                stride: 1,
                ecn: None,
                dst_ip: None,
            };
            socket.rewrite_source(&mut meta);
            assert_eq!(meta.addr, virtual_addr, "{real} should look like the peer");
            assert_eq!(socket.resolve(to_native(virtual_addr)), Some(real));
        }
    }

    /// Each end chooses its outbound path alone, so the peer's datagrams can
    /// arrive from an address this side never sent to. An observed source has
    /// to be rewritten like a chosen one, or two working one-way paths add up
    /// to a dead connection.
    #[tokio::test]
    async fn a_source_the_peer_was_heard_from_is_recognised_inbound() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let peer = Identity::generate().unwrap().node_id();
        let virtual_addr = socket.attach_peer(peer);
        socket.set_path(peer, SocketAddr::from(([203, 0, 113, 8], 51_820)));

        // The peer settled on a different path than this side did.
        let theirs = SocketAddr::from(([192, 168, 1, 20], 41_641));
        assert!(!socket.recognizes(theirs));
        socket.observe_path(peer, theirs);

        let mut meta = RecvMeta {
            addr: theirs,
            len: 1,
            stride: 1,
            ecn: None,
            dst_ip: None,
        };
        socket.rewrite_source(&mut meta);
        assert_eq!(meta.addr, virtual_addr);
        // Observing must not move any traffic: sending is still this side's
        // choice.
        assert_eq!(
            socket.resolve(to_native(virtual_addr)),
            Some(SocketAddr::from(([203, 0, 113, 8], 51_820))),
        );
    }

    /// The birthday side of a punch wins on one of its scratch sockets and
    /// hands that socket over, because it is the only one carrying a mapping
    /// the peer can reach. Everything arriving on it afterwards is the peer
    /// answering — including the QUIC handshake. A field run had both ends
    /// agree on a path and then time out waiting for each other, because the
    /// driver was still asleep on the sockets it had before.
    #[tokio::test]
    async fn a_socket_adopted_after_the_driver_parked_still_receives() {
        let local = Identity::generate().unwrap();
        let peer = Identity::generate().unwrap();
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let _endpoint = crate::transport::host_endpoint(socket.clone(), &local).unwrap();
        let mut probes = socket.subscribe(peer.node_id());

        // The peer, and the socket that will be handed over to reach it.
        let far = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let far_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, far.local_addr().unwrap().port()));
        let adopted = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let adopted_addr =
            SocketAddr::from((Ipv4Addr::LOCALHOST, adopted.local_addr().unwrap().port()));

        // Let the driver settle on the sockets it already has. Without that
        // there is nothing parked and nothing to miss.
        tokio::time::sleep(Duration::from_millis(100)).await;
        socket.adopt(peer.node_id(), adopted, far_addr).unwrap();

        let frame = ProbeFrame::ping(peer.node_id(), local.node_id(), 7);
        far.send_to(&frame.encode(None), adopted_addr)
            .await
            .unwrap();

        let inbound = tokio::time::timeout(Duration::from_secs(5), probes.recv())
            .await
            .expect("the adopted socket has to be polled without another packet to prompt it")
            .expect("the probe stream stayed open");
        assert_eq!(inbound.source, far_addr);
        assert_eq!(inbound.frame.transaction_id, 7);
    }

    /// The peer proves the path a moment before this side does, and its QUIC
    /// handshake is then already waiting in the socket being handed over. Read
    /// before the address is known to be the peer's, it opens a connection that
    /// no later packet matches.
    #[tokio::test]
    async fn an_adopted_address_belongs_to_the_peer_from_its_first_datagram() {
        let peer = Identity::generate().unwrap().node_id();
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let virtual_addr = socket.attach_peer(peer);
        let far_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 34_568));
        let adopted = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

        socket.adopt(peer, adopted, far_addr).unwrap();

        let mut meta = RecvMeta {
            addr: far_addr,
            len: 1,
            stride: 1,
            ecn: None,
            dst_ip: None,
        };
        socket.rewrite_source(&mut meta);
        assert_eq!(meta.addr, virtual_addr);
    }

    /// The short hop limit is for one packet. Left behind, it would quietly
    /// keep everything after it from arriving.
    #[tokio::test]
    async fn opening_the_local_nat_leaves_the_hop_limit_as_it_was() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let far = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let ttl = || socket.table.read().unwrap().sockets[0].raw.ttl().unwrap();
        let usual = ttl();

        socket.send_opener(far.local_addr().unwrap(), b"open");

        let mut buffer = [0_u8; 8];
        let (length, _) = tokio::time::timeout(Duration::from_secs(5), far.recv_from(&mut buffer))
            .await
            .expect("a hop limit is not spent on the loopback")
            .unwrap();
        assert_eq!(&buffer[..length], b"open");
        assert_eq!(ttl(), usual);
        assert_ne!(usual, OPENER_TTL);
    }

    /// A peer with no usable path must not stall the endpoint driver: quinn
    /// retries a would-block transmit immediately and forever.
    #[tokio::test]
    async fn sending_to_a_peer_with_no_path_is_dropped_rather_than_blocked() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let peer = Identity::generate().unwrap().node_id();
        let virtual_addr = socket.attach_peer(peer);
        assert_eq!(socket.resolve(to_native(virtual_addr)), None);
        socket
            .try_send(&Transmit {
                destination: virtual_addr,
                ecn: None,
                contents: b"a QUIC packet",
                segment_size: None,
                src_ip: None,
            })
            .expect("a pathless peer is not an error");
    }

    /// Anyone who can reach the port can forge a probe frame, so the addresses
    /// a peer is remembered at have to be bounded.
    #[tokio::test]
    async fn a_peer_cannot_claim_unlimited_addresses() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let peer = Identity::generate().unwrap().node_id();
        socket.attach_peer(peer);
        for port in 0..(MAX_PEER_ADDRESSES as u16 * 3) {
            socket.set_path(peer, SocketAddr::from(([203, 0, 113, 8], 1_024 + port)));
        }
        let peers = socket.peers.read().unwrap();
        assert_eq!(peers.peers[&peer].seen.len(), MAX_PEER_ADDRESSES);
        assert_eq!(peers.by_real.len(), MAX_PEER_ADDRESSES);
    }

    /// Detaching has to take the address table with it, or a later session
    /// would keep attributing a recycled address to a peer that has gone.
    #[tokio::test]
    async fn detaching_a_peer_forgets_every_address_it_was_seen_at() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let peer = Identity::generate().unwrap().node_id();
        socket.attach_peer(peer);
        socket.set_path(peer, SocketAddr::from(([203, 0, 113, 8], 41_641)));
        socket.detach_peer(peer);
        let peers = socket.peers.read().unwrap();
        assert!(peers.peers.is_empty());
        assert!(peers.by_real.is_empty());
        assert!(peers.by_virtual.is_empty());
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

    /// A forwarding address whose link is gone must not fall through to the
    /// sockets. Its block is reserved and unrouteable, but the kernel usually
    /// accepts the send anyway, so the packet left the machine, the send
    /// reported success, and the path went quiet with nothing to point at.
    #[tokio::test]
    async fn a_retired_forwarding_address_is_dropped_rather_than_sent() {
        #[derive(Debug)]
        struct Counting(Arc<AtomicUsize>);
        impl RelayLink for Counting {
            fn send(&self, _payload: &[u8]) -> io::Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let sent = Arc::new(AtomicUsize::new(0));
        let address = socket.add_relay(Arc::new(Counting(sent.clone())));

        socket.send_to(address, b"carried").await.unwrap();
        assert_eq!(sent.load(Ordering::SeqCst), 1);

        socket.remove_relay(address);
        socket
            .send_to(address, b"carried")
            .await
            .expect("a retired link is loss, not an error to report upwards");
        assert_eq!(
            sent.load(Ordering::SeqCst),
            1,
            "the link is gone, so nothing should have carried this",
        );
    }

    /// Once a peer has been heard using its key, a frame that cannot produce a
    /// tag is not that peer — and before then, an untagged frame is all a punch
    /// has. Getting the order wrong either lets a stranger keep steering a live
    /// session or stops two nodes ever reaching each other.
    #[tokio::test]
    async fn an_untagged_frame_stops_counting_once_the_peer_has_tagged_one() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let peer = Identity::generate().unwrap().node_id();

        // Punching: no shared connection yet, so nothing can be tagged.
        assert!(
            socket.accepts_probe(peer, false),
            "a punch would never get off the ground",
        );

        socket.set_probe_key(peer, ProbeKey::from_exporter(&[7; 32]));
        assert!(
            socket.accepts_probe(peer, false),
            "the two ends key themselves as their connection completes, and one \
             gets there first; the other's last untagged heartbeat is not a forgery",
        );

        assert!(socket.accepts_probe(peer, true));
        assert!(
            !socket.accepts_probe(peer, false),
            "a peer that has proved it can tag makes every untagged claim worthless",
        );

        // A different peer's state is its own.
        let other = Identity::generate().unwrap().node_id();
        assert!(socket.accepts_probe(other, false));
    }

    /// The acceptance test for the tag: a stranger who knows a peer's node id
    /// and reaches this port must not be able to put an address into the path
    /// layer once that peer is keyed. Before the tag, sixteen such frames could
    /// also push the peer's real address out of the attribution table.
    #[tokio::test]
    async fn a_forged_frame_never_reaches_the_path_layer_of_a_keyed_peer() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let local = Identity::generate().unwrap().node_id();
        let peer = Identity::generate().unwrap().node_id();
        let mut probes = socket.subscribe(peer);
        let key = ProbeKey::from_exporter(&[9; 32]);
        socket.set_probe_key(peer, key.clone());

        let port = socket.table.read().unwrap().sockets[0]
            .socket
            .local_addr()
            .unwrap()
            .port();
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

        // The real peer speaks first, which is what closes the door.
        let genuine = ProbeFrame::ping(peer, local, 1);
        sender
            .send_to(&genuine.encode(Some(&key)), target)
            .await
            .unwrap();
        // Then a stranger, naming the same peer, with no key to tag it with.
        let forged = ProbeFrame::ping(peer, local, 2);
        sender.send_to(&forged.encode(None), target).await.unwrap();

        let mut storage = [0_u8; 2048];
        let mut bufs = [IoSliceMut::new(&mut storage)];
        let mut meta = [RecvMeta::default()];
        for _ in 0..2 {
            let _ = std::future::poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta)).await;
        }

        let delivered = probes.recv().await.expect("the peer's own frame arrives");
        assert_eq!(delivered.frame, genuine);
        assert!(
            delivered.authenticated,
            "the tag has to be reported upwards"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), probes.recv())
                .await
                .is_err(),
            "the forged frame reached the path layer",
        );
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
        sender.send_to(&frame.encode(None), target).await.unwrap();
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

    #[tokio::test]
    async fn listening_in_takes_nothing_from_the_path_layer() {
        let socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let peer = Identity::generate().unwrap().node_id();
        let local = Identity::generate().unwrap().node_id();
        let mut kept = socket.subscribe(peer);
        let mut beside = socket.listen_in(peer);
        let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 34_567));

        socket.deliver(source, ProbeFrame::ping(peer, local, 1), true);
        assert_eq!(kept.recv().await.unwrap().source, source);
        assert_eq!(beside.recv().await.unwrap().source, source);

        drop(beside);
        socket.deliver(source, ProbeFrame::ping(peer, local, 2), true);
        assert_eq!(kept.recv().await.unwrap().frame.transaction_id, 2);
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
        let peer = Identity::generate().unwrap().node_id();
        socket.adopt(peer, adopted, peer_addr).unwrap();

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
