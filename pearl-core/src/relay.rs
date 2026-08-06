//! Node forwarding from DESIGN §5.3.
//!
//! When two players cannot reach each other directly, a third node that can
//! reach both carries their packets. That node is an ordinary Pearl node — a
//! friend already in the room — not a service anyone operates.
//!
//! Forwarding never accepts a bare UDP frame. Everything rides an authenticated
//! QUIC connection that already exists, which is what makes the source
//! unforgeable: only a peer that finished the password exchange can put a
//! packet into a route, and the outer connection's own replay protection covers
//! the data plane. The forwarding node sees ciphertext and nothing else — the
//! inner connection is end-to-end encrypted between the two players.
//!
//! ## The wire
//!
//! Control travels on a bidirectional stream tagged [`STREAM_RELAY`], carrying
//! newline-delimited JSON. One message per route makes a compact encoding
//! pointless.
//!
//! Data travels as QUIC unreliable datagrams (RFC 9221), each carrying one
//! fragment of one inner packet:
//!
//! ```text
//! [ role (1B) | route (4B) | sequence (2B) | index (1B) | count (1B) | payload ]
//! ```
//!
//! `role` says whether the receiver is the forwarding node or an endpoint of
//! the route, which is what lets one connection carry both at once: a node can
//! forward for a peer that is simultaneously forwarding for it.
//!
//! Fragments exist because the outer connection cannot carry the inner packet
//! whole. A QUIC datagram on a 1200-byte path holds about 1162 bytes, and inner
//! packets go up to 1200. A forwarded path is simply a link with a smaller MTU,
//! and fragmentation is what carries a larger packet over one. Losing a
//! fragment drops the packet, which is correct: the inner connection treats it
//! as the loss it is and retransmits.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use quinn::Connection;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::identity::NodeId;
use crate::magicsock::{MagicSocket, RelayLink};

/// A bidirectional stream carrying one Minecraft connection. The byte is the
/// first thing written, so both ends can tell a game stream from a control one.
pub const STREAM_MINECRAFT: u8 = 0x00;
/// A bidirectional stream carrying forwarding control messages.
pub const STREAM_RELAY: u8 = 0x01;

/// The receiver is the forwarding node: pass this on.
const ROLE_FORWARD: u8 = 0;
/// The receiver is an endpoint of the route: this packet is for it.
const ROLE_DELIVER: u8 = 1;
const HEADER_LEN: usize = 9;

/// What one route may carry. Ten megabits is far above anything Minecraft
/// produces and far below anything that would hurt the node doing the
/// forwarding.
pub const ROUTE_BITS_PER_SECOND: u64 = 10_000_000;
/// What a node will carry in total, however many routes it holds.
pub const NODE_BITS_PER_SECOND: u64 = 40_000_000;
/// A route with no traffic is reclaimed. Anything still playing refreshes it
/// far more often than this.
pub const ROUTE_IDLE: Duration = Duration::from_secs(60);
/// How many routes one node will carry. A room is a handful of friends; this
/// is only here so a misbehaving peer cannot allocate without bound.
const MAX_ROUTES: usize = 64;
/// Fragments of one packet are sent back to back on the same connection, so
/// only the packet currently being reassembled is ever held.
const REASSEMBLY_LIFETIME: Duration = Duration::from_millis(250);
/// A packet needing more than this many fragments is not a QUIC packet.
const MAX_FRAGMENTS: u8 = 4;

/// How many packets may be part-way assembled on one route at once.
///
/// Enough to absorb the reordering a queue introduces between neighbours,
/// which is all that was ever losing packets here; a bound this small also
/// keeps what a peer can hold open to a few tens of kilobytes per route.
const MAX_PARTIAL_PACKETS: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayMessage {
    /// Asks a node to carry packets to `dst`.
    Open {
        dst: NodeId,
    },
    /// The route is open. `max_payload` is what one fragment may carry, taken
    /// as the smaller of the two legs so the forwarding node never has to
    /// re-fragment.
    Opened {
        route: u32,
        max_payload: usize,
    },
    Refused {
        reason: String,
    },
    /// Pushed to the far end of a route the forwarding node has just created,
    /// so both endpoints learn about it from the node that allocated it.
    Route {
        route: u32,
        peer: NodeId,
        max_payload: usize,
    },
    /// Pushed to both ends of a route the forwarding node has reclaimed.
    ///
    /// Only the node in the middle knows a route has ended — because one end
    /// left, or because nothing used it. Without being told, the endpoints keep
    /// an address that goes nowhere, keep probing it, and mint another one
    /// every time the pair is re-established.
    Closed {
        route: u32,
    },
}

/// Reads one control message from a stream that has already been tagged.
pub async fn read_message(
    reader: &mut BufReader<quinn::RecvStream>,
) -> Result<Option<RelayMessage>> {
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .await
        .context("read a forwarding control message")?;
    if read == 0 {
        return Ok(None);
    }
    serde_json::from_str(line.trim_end())
        .map(Some)
        .with_context(|| format!("decode a forwarding control message: {line}"))
}

pub async fn write_message(stream: &mut quinn::SendStream, message: &RelayMessage) -> Result<()> {
    let mut line = serde_json::to_string(message).context("encode a forwarding control message")?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .await
        .context("send a forwarding control message")
}

/// Splits a packet into datagrams and hands them to a connection.
fn send_fragments(
    connection: &Connection,
    role: u8,
    route: u32,
    sequence: u16,
    max_payload: usize,
    payload: &[u8],
) -> io::Result<()> {
    let max_payload = max_payload.max(1);
    let count = payload.len().div_ceil(max_payload).max(1);
    if count > usize::from(MAX_FRAGMENTS) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "a {}-byte packet does not fit a forwarded path",
                payload.len()
            ),
        ));
    }
    for (index, chunk) in payload.chunks(max_payload).enumerate() {
        let mut frame = Vec::with_capacity(HEADER_LEN + chunk.len());
        frame.push(role);
        frame.extend_from_slice(&route.to_be_bytes());
        frame.extend_from_slice(&sequence.to_be_bytes());
        frame.push(index as u8);
        frame.push(count as u8);
        frame.extend_from_slice(chunk);
        connection
            .send_datagram(Bytes::from(frame))
            .map_err(|error| io::Error::other(format!("forward a packet: {error}")))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct Header {
    role: u8,
    route: u32,
    sequence: u16,
    index: u8,
    count: u8,
}

fn decode_header(datagram: &[u8]) -> Option<(Header, &[u8])> {
    if datagram.len() < HEADER_LEN {
        return None;
    }
    let header = Header {
        role: datagram[0],
        route: u32::from_be_bytes(datagram[1..5].try_into().ok()?),
        sequence: u16::from_be_bytes(datagram[5..7].try_into().ok()?),
        index: datagram[7],
        count: datagram[8],
    };
    if header.count == 0 || header.count > MAX_FRAGMENTS || header.index >= header.count {
        return None;
    }
    Some((header, &datagram[HEADER_LEN..]))
}

/// Puts packets back together from the fragments they arrived in.
///
/// A few at a time rather than one. Fragments of consecutive packets leave
/// back to back and QUIC datagrams carry no ordering guarantee, so a single
/// slot turned one swapped pair into two lost packets: the newer fragment
/// discarded the older packet's parts, and the older one then discarded the
/// newer's. A join burst is both when every packet fragments and when queues
/// reorder them, so that was the case worth surviving.
#[derive(Debug, Default)]
struct Reassembly {
    /// In arrival order, oldest first, so making room drops the least likely to
    /// still be completed.
    partial: VecDeque<Partial>,
}

#[derive(Debug)]
struct Partial {
    sequence: u16,
    started: Instant,
    parts: Vec<Option<Vec<u8>>>,
}

impl Partial {
    fn new(header: &Header) -> Self {
        Self {
            sequence: header.sequence,
            started: Instant::now(),
            parts: vec![None; usize::from(header.count)],
        }
    }
}

impl Reassembly {
    fn accept(&mut self, header: Header, payload: &[u8]) -> Option<Vec<u8>> {
        if header.count == 1 {
            return Some(payload.to_vec());
        }
        self.partial
            .retain(|partial| partial.started.elapsed() <= REASSEMBLY_LIFETIME);

        let position = match self
            .partial
            .iter()
            .position(|partial| partial.sequence == header.sequence)
        {
            // A sequence that comes back with a different shape is a different
            // packet: the counter wrapped, or a peer sent something it should
            // not have. Either way the parts held under it are not this one's.
            Some(position) if self.partial[position].parts.len() != usize::from(header.count) => {
                self.partial[position] = Partial::new(&header);
                position
            }
            Some(position) => position,
            None => {
                if self.partial.len() >= MAX_PARTIAL_PACKETS {
                    self.partial.pop_front();
                }
                self.partial.push_back(Partial::new(&header));
                self.partial.len() - 1
            }
        };

        self.partial[position].parts[usize::from(header.index)] = Some(payload.to_vec());
        if self.partial[position].parts.iter().any(Option::is_none) {
            return None;
        }
        let complete = self.partial.remove(position).expect("just indexed");
        Some(complete.parts.into_iter().flatten().flatten().collect())
    }
}

/// Spends a fixed rate of bytes and refuses the rest.
#[derive(Debug)]
struct Allowance {
    bytes_per_second: f64,
    available: f64,
    refilled_at: Instant,
}

impl Allowance {
    fn new(bits_per_second: u64) -> Self {
        let bytes_per_second = bits_per_second as f64 / 8.0;
        Self {
            bytes_per_second,
            // Start with a second's worth so a burst at the very beginning of a
            // route is not mistaken for abuse.
            available: bytes_per_second,
            refilled_at: Instant::now(),
        }
    }

    fn spend(&mut self, bytes: usize) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.refilled_at).as_secs_f64();
        self.refilled_at = now;
        self.available =
            (self.available + elapsed * self.bytes_per_second).min(self.bytes_per_second);
        if self.available < bytes as f64 {
            return false;
        }
        self.available -= bytes as f64;
        true
    }
}

#[derive(Debug)]
struct Route {
    ends: [NodeId; 2],
    connections: [Connection; 2],
    last_used: Instant,
    allowance: Allowance,
    forwarded_bytes: u64,
}

impl Route {
    fn other(&self, sender: NodeId) -> Option<&Connection> {
        match sender {
            end if end == self.ends[0] => Some(&self.connections[1]),
            end if end == self.ends[1] => Some(&self.connections[0]),
            _ => None,
        }
    }
}

/// What one node is carrying for others, for the launcher to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forwarding {
    pub between: [NodeId; 2],
    pub bytes: u64,
}

#[derive(Debug)]
struct RelayState {
    /// Peers that finished the password exchange, and can therefore ask for a
    /// route or be the far end of one.
    peers: HashMap<NodeId, Connection>,
    routes: HashMap<u32, Route>,
    node_allowance: Allowance,
    next_route: u32,
}

/// The forwarding a node does on behalf of others.
#[derive(Debug)]
pub struct Relay {
    local: NodeId,
    state: Mutex<RelayState>,
}

impl Relay {
    pub fn new(local: NodeId) -> Arc<Self> {
        Arc::new(Self {
            local,
            state: Mutex::new(RelayState {
                peers: HashMap::new(),
                routes: HashMap::new(),
                node_allowance: Allowance::new(NODE_BITS_PER_SECOND),
                next_route: 0,
            }),
        })
    }

    /// Announces a peer whose connection may be used as one leg of a route.
    pub fn add_peer(&self, peer: NodeId, connection: Connection) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .peers
            .insert(peer, connection);
    }

    /// Drops a peer and every route that depended on it. A player leaving must
    /// not leave a route pointing at a connection that is gone.
    /// Drops a peer and every route through it, returning the ends still
    /// reachable so they can be told the route is gone.
    pub fn remove_peer(&self, peer: NodeId) -> Vec<ClosedRoute> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.peers.remove(&peer);
        let mut closed = Vec::new();
        state.routes.retain(|id, route| {
            if !route.ends.contains(&peer) {
                return true;
            }
            closed.push(ClosedRoute {
                route: *id,
                ends: route.connections.clone(),
            });
            false
        });
        closed
    }

    /// Opens a route between `from` and `dst`, or explains why not.
    ///
    /// Both ends have to be peers this node has already authenticated. That is
    /// the whole admission rule: a stranger cannot make anyone forward for it,
    /// and a room member can only reach other members of the same room.
    pub fn open(&self, from: NodeId, dst: NodeId) -> std::result::Result<(u32, usize), String> {
        if dst == from || dst == self.local {
            return Err("a route needs two different peers".to_owned());
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(from_connection) = state.peers.get(&from).cloned() else {
            return Err("the asking peer is not authenticated here".to_owned());
        };
        let Some(dst_connection) = state.peers.get(&dst).cloned() else {
            return Err("this node has no connection to that peer".to_owned());
        };

        // A fragment has to fit both legs, so the smaller one decides. Sizing
        // it here means the node in the middle only ever copies bytes.
        let max_payload = [&from_connection, &dst_connection]
            .into_iter()
            .filter_map(|connection| connection.max_datagram_size())
            .min()
            .and_then(|limit| limit.checked_sub(HEADER_LEN))
            .filter(|payload| *payload > 0);
        let Some(max_payload) = max_payload else {
            return Err("one of the two connections cannot carry datagrams".to_owned());
        };

        // Reuse an existing route for the same pair rather than stacking them
        // up: a peer that retries after a lost reply should not cost a slot.
        // Checked before the table's limit, or the retry the reuse exists to
        // absorb is the one a full table refuses — while the route it was
        // asking for sits right there, open.
        if let Some((id, route)) = state
            .routes
            .iter_mut()
            .find(|(_, route)| route.ends.contains(&from) && route.ends.contains(&dst))
        {
            route.last_used = Instant::now();
            return Ok((*id, max_payload));
        }
        if state.routes.len() >= MAX_ROUTES {
            return Err("this node is already carrying as much as it will".to_owned());
        }

        state.next_route = state.next_route.wrapping_add(1);
        let id = state.next_route;
        state.routes.insert(
            id,
            Route {
                ends: [from, dst],
                connections: [from_connection, dst_connection],
                last_used: Instant::now(),
                allowance: Allowance::new(ROUTE_BITS_PER_SECOND),
                forwarded_bytes: 0,
            },
        );
        tracing::info!(route = id, %from, %dst, "carrying packets between two peers");
        Ok((id, max_payload))
    }

    /// The connection the far end of a route is reached through, so the caller
    /// can tell it the route exists.
    pub fn far_end(&self, route: u32, from: NodeId) -> Option<(NodeId, Connection)> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let route = state.routes.get(&route)?;
        let peer = *route.ends.iter().find(|end| **end != from)?;
        Some((peer, state.peers.get(&peer)?.clone()))
    }

    /// Passes one datagram on. Returns false when it was dropped, which is a
    /// normal thing to do to a rate-limited or expired route.
    pub fn forward(&self, sender: NodeId, datagram: &[u8]) -> bool {
        let Some((header, _)) = decode_header(datagram) else {
            return false;
        };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *state;
        let Some(route) = state.routes.get_mut(&header.route) else {
            return false;
        };
        // Nothing is charged before the sender is known to be an end of this
        // route. Route ids are small sequential integers, so anyone in the room
        // who guesses one could otherwise spend the node's shared allowance —
        // what every other route on this machine is carried on — with packets
        // they were never authorized to send.
        let Some(connection) = route.other(sender).cloned() else {
            return false;
        };
        if !route.allowance.spend(datagram.len()) {
            tracing::debug!(
                route = header.route,
                "dropped a forwarded packet: route is at its limit"
            );
            return false;
        }
        // The machine's own budget is charged last, so it is only spent on what
        // a route was within its limit to send. Charging the offered load
        // instead would let one route in a join burst consume the whole node's
        // capacity with packets that are about to be dropped anyway, starving
        // the small latency-sensitive routes beside it.
        if !state.node_allowance.spend(datagram.len()) {
            tracing::debug!(%sender, "dropped a forwarded packet: this node is at its limit");
            return false;
        }
        // Only the role byte changes: the fragmentation was sized for both legs
        // when the route opened, so the bytes pass through untouched.
        let mut frame = datagram.to_vec();
        frame[0] = ROLE_DELIVER;
        let sent = connection.send_datagram(Bytes::from(frame)).is_ok();
        if sent {
            route.last_used = Instant::now();
            route.forwarded_bytes += datagram.len() as u64;
        }
        sent
    }

    /// Reclaims routes nobody is using, and returns their ends to be told.
    pub fn sweep(&self) -> Vec<ClosedRoute> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut closed = Vec::new();
        state.routes.retain(|id, route| {
            let keep = route.last_used.elapsed() < ROUTE_IDLE;
            if !keep {
                tracing::info!(route = *id, "reclaimed an idle route");
                closed.push(ClosedRoute {
                    route: *id,
                    ends: route.connections.clone(),
                });
            }
            keep
        });
        closed
    }

    /// Everything this node has carried, across every route.
    pub fn total_forwarded(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .routes
            .values()
            .map(|route| route.forwarded_bytes)
            .sum()
    }

    /// What this node is currently carrying, for the launcher to display.
    pub fn forwarding(&self) -> Vec<Forwarding> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .routes
            .values()
            .map(|route| Forwarding {
                between: route.ends,
                bytes: route.forwarded_bytes,
            })
            .collect()
    }
}

/// One route as seen by an endpoint: somewhere to send, sized for the link.
#[derive(Debug)]
struct RelayRoute {
    connection: Connection,
    route: u32,
    max_payload: usize,
    sequence: AtomicU16,
}

impl RelayLink for RelayRoute {
    fn send(&self, payload: &[u8]) -> io::Result<()> {
        let sequence = self.sequence.fetch_add(1, Ordering::Relaxed);
        send_fragments(
            &self.connection,
            ROLE_FORWARD,
            self.route,
            sequence,
            self.max_payload,
            payload,
        )
    }
}

/// The routes this node is using through one forwarding peer.
#[derive(Debug)]
pub struct RelayClient {
    /// The player doing the carrying, so a path through them can be named
    /// rather than reported as coming from nowhere.
    carrier: NodeId,
    connection: Connection,
    socket: Arc<MagicSocket>,
    routes: Mutex<HashMap<u32, ClientRoute>>,
    /// Announces routes as they appear. A route is often created by the *other*
    /// endpoint, so the first this side hears of a way to reach a peer is the
    /// forwarding node telling it — and the session has to be told in turn, or
    /// nothing would ever probe the new path.
    discovered: mpsc::Sender<CarriedPath>,
}

/// A route this node has stopped carrying, and the ends that were on it.
#[derive(Debug)]
pub struct ClosedRoute {
    route: u32,
    ends: [Connection; 2],
}

/// Tells the ends of reclaimed routes that they are gone.
///
/// Best effort by nature: an end that has already left is the usual reason a
/// route was reclaimed, and one that cannot be reached will find out the way it
/// always did, by the path going quiet.
pub async fn announce_closed(closed: Vec<ClosedRoute>) {
    for gone in closed {
        for connection in &gone.ends {
            let notice = RelayMessage::Closed { route: gone.route };
            if let Err(error) = announce(connection, &notice).await {
                tracing::debug!(
                    route = gone.route,
                    "could not tell an end its route was reclaimed: {error:#}",
                );
            }
        }
    }
}

/// A way to reach one peer through another.
#[derive(Debug, Clone, Copy)]
pub struct CarriedPath {
    /// Who is being reached.
    pub peer: NodeId,
    /// Who is carrying.
    pub carrier: NodeId,
    /// The address that stands for this route.
    pub address: SocketAddr,
}

#[derive(Debug)]
struct ClientRoute {
    /// The address the path layer probes and QUIC sends to.
    address: SocketAddr,
    peer: NodeId,
    inbound: Reassembly,
}

impl RelayClient {
    pub fn new(
        carrier: NodeId,
        connection: Connection,
        socket: Arc<MagicSocket>,
        discovered: mpsc::Sender<CarriedPath>,
    ) -> Arc<Self> {
        Arc::new(Self {
            carrier,
            connection,
            socket,
            routes: Mutex::new(HashMap::new()),
            discovered,
        })
    }

    /// Asks the forwarding node for a route to `peer` and returns the address
    /// that now stands for it.
    pub async fn open(&self, peer: NodeId) -> Result<SocketAddr> {
        let (mut send, recv) = self
            .connection
            .open_bi()
            .await
            .context("open a forwarding control stream")?;
        send.write_all(&[STREAM_RELAY])
            .await
            .context("tag a forwarding control stream")?;
        write_message(&mut send, &RelayMessage::Open { dst: peer }).await?;
        let mut reader = BufReader::new(recv);
        match read_message(&mut reader).await? {
            Some(RelayMessage::Opened { route, max_payload }) => {
                Ok(self.adopt(route, peer, max_payload))
            }
            Some(RelayMessage::Refused { reason }) => {
                bail!("the forwarding node refused a route: {reason}")
            }
            other => bail!("a forwarding node answered a route request with {other:?}"),
        }
    }

    /// Registers a route the forwarding node created, whichever end asked for
    /// it, and returns the address that stands for it.
    pub fn adopt(&self, route: u32, peer: NodeId, max_payload: usize) -> SocketAddr {
        let mut routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = routes.get(&route) {
            return existing.address;
        }
        let address = self.socket.add_relay(Arc::new(RelayRoute {
            connection: self.connection.clone(),
            route,
            max_payload,
            sequence: AtomicU16::new(0),
        }));
        routes.insert(
            route,
            ClientRoute {
                address,
                peer,
                inbound: Reassembly::default(),
            },
        );
        drop(routes);
        tracing::info!(route, %peer, %address, "a forwarded path to a peer is open");
        if self
            .discovered
            .try_send(CarriedPath {
                peer,
                carrier: self.carrier,
                address,
            })
            .is_err()
        {
            // Nothing was told, and adopting again returns early, so nothing
            // ever would be: the route would stay open on the wire and
            // invisible to path selection for the rest of the session. Letting
            // go of it leaves the next attempt able to announce properly.
            tracing::warn!(route, %peer, "could not offer a forwarded path; letting it go");
            self.release(route);
        }
        address
    }

    /// Lets go of a route the forwarding node has reclaimed.
    pub fn release(&self, route: u32) {
        let gone = self
            .routes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&route);
        let Some(gone) = gone else {
            return;
        };
        self.socket.remove_relay(gone.address);
        tracing::info!(
            route,
            peer = %gone.peer,
            "a forwarded path was reclaimed by the node carrying it",
        );
    }

    /// The address standing for a route to `peer`, if one is open.
    pub fn address_for(&self, peer: NodeId) -> Option<SocketAddr> {
        self.routes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .find(|route| route.peer == peer)
            .map(|route| route.address)
    }

    /// Takes a delivered datagram and, once its packet is whole, feeds it into
    /// the receive path as if it had come off a socket.
    pub fn deliver(&self, datagram: &[u8]) {
        let Some((header, payload)) = decode_header(datagram) else {
            return;
        };
        let mut routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(route) = routes.get_mut(&header.route) else {
            return;
        };
        let address = route.address;
        let Some(packet) = route.inbound.accept(header, payload) else {
            return;
        };
        drop(routes);
        self.socket.inject(address, &packet);
    }

    /// Releases every route through this node, so its addresses stop being
    /// somewhere the path layer thinks it can send.
    pub fn close(&self) {
        let mut routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        for route in routes.values() {
            self.socket.remove_relay(route.address);
        }
        routes.clear();
    }
}

/// Everything one peer connection needs to play its part in forwarding.
///
/// A single connection can be all of these at once: this node forwarding for
/// the peer, the peer forwarding for this node, and a plain game tunnel. The
/// role byte on each datagram is what keeps them apart.
#[derive(Clone, Debug)]
pub struct PeerServices {
    pub peer: NodeId,
    pub relay: Arc<Relay>,
    pub client: Arc<RelayClient>,
}

/// Runs a connection that exists only to carry forwarded packets.
///
/// A relay leg has no game traffic on it: the two players it serves are talking
/// to each other, not to the node in the middle. All it does is answer control
/// streams and pass datagrams along.
pub async fn serve_link(connection: Connection, services: PeerServices) -> Result<()> {
    let mut streams = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            stream = connection.accept_bi() => {
                let (send, recv) = stream.context("accept a forwarding stream")?;
                let services = services.clone();
                streams.spawn(async move {
                    let mut recv = recv;
                    let mut tag = [0_u8; 1];
                    recv.read_exact(&mut tag)
                        .await
                        .context("read what a stream is for")?;
                    if tag[0] != STREAM_RELAY {
                        bail!("a peer opened a stream tagged {} on a forwarding link", tag[0]);
                    }
                    handle_control_stream(&services, send, recv).await
                });
            }
            datagram = connection.read_datagram() => {
                let datagram = datagram.context("read a forwarded datagram")?;
                handle_datagram(&services, &datagram);
            }
            Some(joined) = streams.join_next(), if !streams.is_empty() => {
                if let Ok(Err(error)) = joined {
                    tracing::warn!(peer = %services.peer, "a forwarding stream failed: {error:#}");
                }
            }
        }
    }
}

/// Routes one datagram to whichever role it belongs to.
pub fn handle_datagram(services: &PeerServices, datagram: &[u8]) {
    match decode_header(datagram) {
        Some((header, _)) if header.role == ROLE_FORWARD => {
            services.relay.forward(services.peer, datagram);
        }
        Some((header, _)) if header.role == ROLE_DELIVER => services.client.deliver(datagram),
        _ => tracing::trace!(peer = %services.peer, "dropped a malformed forwarded datagram"),
    }
}

/// Serves one forwarding control stream.
///
/// Either a peer asking this node to carry its packets, or the node in the
/// middle telling this one about a route the far end asked for.
pub async fn handle_control_stream(
    services: &PeerServices,
    mut send: quinn::SendStream,
    recv: quinn::RecvStream,
) -> Result<()> {
    let mut reader = BufReader::new(recv);
    let Some(message) = read_message(&mut reader).await? else {
        return Ok(());
    };
    match message {
        RelayMessage::Open { dst } => match services.relay.open(services.peer, dst) {
            Ok((route, max_payload)) => {
                write_message(&mut send, &RelayMessage::Opened { route, max_payload }).await?;
                // The far end has to be told, or it would answer probes for a
                // route it has no address for.
                announce_route(services, route, max_payload).await;
            }
            Err(reason) => {
                tracing::info!(peer = %services.peer, %dst, "refused a route: {reason}");
                write_message(&mut send, &RelayMessage::Refused { reason }).await?;
            }
        },
        RelayMessage::Route {
            route,
            peer,
            max_payload,
        } => {
            services.client.adopt(route, peer, max_payload);
        }
        RelayMessage::Closed { route } => services.client.release(route),
        other => bail!("a peer opened a forwarding stream with {other:?}"),
    }
    let _ = send.finish();
    Ok(())
}

/// Tells the far end of a new route that it exists.
async fn announce_route(services: &PeerServices, route: u32, max_payload: usize) {
    let Some((peer, connection)) = services.relay.far_end(route, services.peer) else {
        return;
    };
    let notice = RelayMessage::Route {
        route,
        peer: services.peer,
        max_payload,
    };
    // A failure here costs this one route, not the connection: the peer that
    // asked simply finds the path never answers, and falls back.
    if let Err(error) = announce(&connection, &notice).await {
        tracing::warn!(%peer, "could not tell a peer about a route: {error:#}");
    }
}

async fn announce(connection: &Connection, notice: &RelayMessage) -> Result<()> {
    let (mut send, _recv) = connection
        .open_bi()
        .await
        .context("open a forwarding control stream")?;
    send.write_all(&[STREAM_RELAY])
        .await
        .context("tag a forwarding control stream")?;
    write_message(&mut send, notice).await?;
    send.finish().context("finish a forwarding control stream")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    fn node() -> NodeId {
        Identity::generate().unwrap().node_id()
    }

    #[test]
    fn a_packet_too_large_for_one_datagram_is_carried_in_fragments() {
        let packet: Vec<u8> = (0..1_200_u16).map(|byte| byte as u8).collect();
        let max_payload = 1_162 - HEADER_LEN;
        let mut reassembly = Reassembly::default();
        let mut restored = None;
        for (index, chunk) in packet.chunks(max_payload).enumerate() {
            let count = packet.len().div_ceil(max_payload);
            assert_eq!(count, 2, "a full-size packet needs exactly two fragments");
            let header = Header {
                role: ROLE_DELIVER,
                route: 7,
                sequence: 3,
                index: index as u8,
                count: count as u8,
            };
            restored = reassembly.accept(header, chunk);
        }
        assert_eq!(restored, Some(packet));
    }

    /// Losing a fragment must drop the packet rather than deliver a mangled
    /// one: the inner connection notices the loss and repairs it, but it has no
    /// way to notice corruption.
    #[test]
    fn a_lost_fragment_drops_the_packet_instead_of_half_delivering_it() {
        let mut reassembly = Reassembly::default();
        let first = Header {
            role: ROLE_DELIVER,
            route: 1,
            sequence: 10,
            index: 0,
            count: 2,
        };
        assert_eq!(reassembly.accept(first, b"first half"), None);
        // The second fragment never arrives; the next packet begins instead.
        let next = Header {
            sequence: 11,
            ..first
        };
        assert_eq!(reassembly.accept(next, b"a new packet"), None);
        let completing = Header { index: 1, ..next };
        assert_eq!(
            reassembly.accept(completing, b" continues"),
            Some(b"a new packet continues".to_vec()),
        );
    }

    /// Fragments of consecutive packets leave back to back and QUIC datagrams
    /// are not ordered, so neighbours arriving swapped is ordinary — and with
    /// one slot it cost both packets rather than neither. A join burst is when
    /// every packet fragments and when queues reorder them, so this is the case
    /// that mattered.
    #[test]
    fn two_packets_interleaved_by_reordering_both_survive() {
        let mut reassembly = Reassembly::default();
        let first = Header {
            role: ROLE_DELIVER,
            route: 1,
            sequence: 10,
            index: 0,
            count: 2,
        };
        let second = Header {
            sequence: 11,
            ..first
        };

        assert_eq!(reassembly.accept(first, b"packet ten"), None);
        // The next packet's opening fragment overtakes the first's tail.
        assert_eq!(reassembly.accept(second, b"packet eleven"), None);
        assert_eq!(
            reassembly.accept(Header { index: 1, ..first }, b" arrives"),
            Some(b"packet ten arrives".to_vec()),
        );
        assert_eq!(
            reassembly.accept(Header { index: 1, ..second }, b" too"),
            Some(b"packet eleven too".to_vec()),
        );
    }

    #[test]
    fn a_single_fragment_packet_passes_straight_through() {
        let mut reassembly = Reassembly::default();
        let header = Header {
            role: ROLE_DELIVER,
            route: 1,
            sequence: 0,
            index: 0,
            count: 1,
        };
        assert_eq!(reassembly.accept(header, b"whole"), Some(b"whole".to_vec()));
    }

    #[test]
    fn rejects_headers_that_could_not_have_been_produced() {
        assert!(decode_header(&[0; HEADER_LEN - 1]).is_none());
        let mut frame = vec![ROLE_FORWARD, 0, 0, 0, 1, 0, 0, 0, 0];
        assert!(
            decode_header(&frame).is_none(),
            "a count of zero is nonsense"
        );
        frame[8] = MAX_FRAGMENTS + 1;
        assert!(decode_header(&frame).is_none(), "no packet needs that many");
        frame[8] = 2;
        frame[7] = 2;
        assert!(
            decode_header(&frame).is_none(),
            "index 2 of 2 does not exist"
        );
        frame[7] = 1;
        assert!(decode_header(&frame).is_some());
    }

    /// A route is only ever between two peers this node has authenticated.
    /// Without that rule, anyone who could open a connection could make a
    /// stranger's machine carry their traffic.
    #[test]
    fn a_route_needs_both_ends_to_be_authenticated_peers() {
        let local = node();
        let relay = Relay::new(local);
        let asker = node();
        let target = node();
        assert!(relay.open(asker, target).is_err(), "neither end is known");
        assert!(
            relay.open(asker, asker).is_err(),
            "a peer cannot route to itself"
        );
        assert!(
            relay.open(asker, local).is_err(),
            "the node is not a destination"
        );
    }

    #[test]
    fn an_allowance_refuses_more_than_its_rate() {
        let mut allowance = Allowance::new(8_000); // 1000 bytes per second
        assert!(
            allowance.spend(1_000),
            "the first second is available at once"
        );
        assert!(!allowance.spend(1_000), "the budget is spent");
    }

    /// Route ids are small sequential integers, so naming one is not evidence
    /// of anything. Until the sender is known to be an end of the route, a
    /// packet must not be able to spend the budget the node's real routes —
    /// other people's games — are carried on.
    #[test]
    fn a_packet_on_a_route_the_sender_is_not_on_costs_the_node_nothing() {
        let relay = Relay::new(node());
        let mut datagram = vec![0_u8; HEADER_LEN + 1_000];
        datagram[0] = ROLE_FORWARD;
        datagram[1..5].copy_from_slice(&1_u32.to_be_bytes());
        datagram[8] = 1; // one fragment of one

        let available = |relay: &Relay| {
            relay
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .node_allowance
                .available
        };

        let before = available(&relay);
        assert!(
            !relay.forward(node(), &datagram),
            "the route does not exist"
        );
        assert_eq!(
            before,
            available(&relay),
            "an unauthorized packet spent the node's allowance",
        );
    }

    #[test]
    fn forwarding_is_reported_per_pair_for_the_launcher_to_show() {
        let relay = Relay::new(node());
        assert!(relay.forwarding().is_empty());
    }

    /// The acceptance test for forwarding: two players with no way to reach
    /// each other hold a real connection, with a real byte stream on it,
    /// carried by a third player who can reach both.
    ///
    /// Neither end is ever told the other's real address, so nothing here can
    /// quietly succeed over a direct path.
    #[tokio::test]
    async fn two_nodes_that_cannot_reach_each_other_talk_through_a_third() {
        use crate::gamelog::MinecraftTarget;
        use crate::network::SocketSet;
        use crate::{transport, tunnel};
        use std::net::Ipv4Addr;
        use tokio::net::TcpListener;

        let alice = Identity::generate().unwrap();
        let bob = Identity::generate().unwrap();
        let carol = Identity::generate().unwrap();

        let alice_socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let bob_socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let carol_socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();

        let alice_endpoint = transport::client_endpoint(alice_socket.clone(), &alice).unwrap();
        // Bob answers the forwarded connection and dials Carol, so he needs
        // both halves of the configuration.
        let mut bob_endpoint = transport::host_endpoint(bob_socket.clone(), &bob).unwrap();
        bob_endpoint.set_default_client_config(transport::client_config(&bob).unwrap());
        let carol_endpoint = transport::host_endpoint(carol_socket.clone(), &carol).unwrap();
        let carol_addr = SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            carol_endpoint.local_addr().unwrap().port(),
        ));

        let (carol_alice, alice_carol) = tokio::join!(
            transport::accept_one(&carol_endpoint),
            transport::connect_one(&alice_endpoint, carol_addr),
        );
        let (carol_alice, alice_carol) = (carol_alice.unwrap(), alice_carol.unwrap());
        let (carol_bob, bob_carol) = tokio::join!(
            transport::accept_one(&carol_endpoint),
            transport::connect_one(&bob_endpoint, carol_addr),
        );
        let (carol_bob, bob_carol) = (carol_bob.unwrap(), bob_carol.unwrap());

        // Carol is willing to carry for both, exactly as she would be after
        // each of them finished the password exchange with her.
        let relay = Relay::new(carol.node_id());
        relay.add_peer(alice.node_id(), carol_alice.clone());
        relay.add_peer(bob.node_id(), carol_bob.clone());

        let (carol_found, _carol_discovered) = mpsc::channel(8);
        let (alice_found, _alice_discovered) = mpsc::channel(8);
        let (bob_found, mut bob_discovered) = mpsc::channel(8);
        let alice_client = RelayClient::new(
            carol.node_id(),
            alice_carol.clone(),
            alice_socket.clone(),
            alice_found,
        );
        let bob_client = RelayClient::new(
            carol.node_id(),
            bob_carol.clone(),
            bob_socket.clone(),
            bob_found,
        );

        let unreachable = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let mut running = Vec::new();
        for (peer, connection) in [
            (alice.node_id(), carol_alice.clone()),
            (bob.node_id(), carol_bob.clone()),
        ] {
            let services = PeerServices {
                peer,
                relay: relay.clone(),
                client: RelayClient::new(
                    peer,
                    connection.clone(),
                    carol_socket.clone(),
                    carol_found.clone(),
                ),
            };
            running.push(tokio::spawn(tunnel::run_host_proxy(
                connection,
                MinecraftTarget::fixed(unreachable),
                Some(services),
            )));
        }
        for (peer, connection, client, socket) in [
            (
                carol.node_id(),
                alice_carol.clone(),
                alice_client.clone(),
                alice_socket.clone(),
            ),
            (
                carol.node_id(),
                bob_carol.clone(),
                bob_client.clone(),
                bob_socket.clone(),
            ),
        ] {
            let _ = socket;
            let services = PeerServices {
                peer,
                relay: Relay::new(peer),
                client,
            };
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            running.push(tokio::spawn(tunnel::run_guest_proxy(
                connection,
                listener,
                Some(services),
            )));
        }

        // Alice asks Carol to carry packets to Bob. Bob hears about the route
        // from Carol, not from Alice — he has no way to reach her.
        let alice_via =
            tokio::time::timeout(Duration::from_secs(5), alice_client.open(bob.node_id()))
                .await
                .expect("the route request is answered")
                .expect("Carol carries for two peers she has authenticated");
        let carried = tokio::time::timeout(Duration::from_secs(5), bob_discovered.recv())
            .await
            .expect("Carol tells Bob about the route")
            .expect("the channel stays open");
        assert_eq!(carried.peer, alice.node_id());
        assert_eq!(
            carried.carrier,
            carol.node_id(),
            "a forwarded path names who is carrying it, not only where it goes",
        );
        let bob_via = carried.address;

        // Each side points the other's address at the forwarded path.
        let bob_addr = alice_socket.attach_peer(bob.node_id());
        alice_socket.set_path(bob.node_id(), alice_via);
        bob_socket.attach_peer(alice.node_id());
        bob_socket.set_path(alice.node_id(), bob_via);

        let listening = tokio::spawn(async move {
            let connection = transport::accept_one(&bob_endpoint).await.unwrap();
            let (mut send, mut receive) = connection.accept_bi().await.unwrap();
            let mut buffer = [0_u8; 4096];
            while let Ok(Some(read)) = receive.read(&mut buffer).await {
                send.write_all(&buffer[..read]).await.unwrap();
            }
            connection
        });

        let connection = tokio::time::timeout(
            Duration::from_secs(10),
            transport::connect_one(&alice_endpoint, bob_addr),
        )
        .await
        .expect("a forwarded path completes a QUIC handshake")
        .expect("the handshake succeeds");
        let (mut send, mut receive) = connection.open_bi().await.unwrap();

        // Larger than one datagram of the forwarding leg, so the fragmentation
        // is exercised rather than skipped.
        let message: Vec<u8> = (0..40_000_u32).map(|byte| byte as u8).collect();
        send.write_all(&message).await.unwrap();
        let mut echoed = vec![0_u8; message.len()];
        tokio::time::timeout(Duration::from_secs(20), receive.read_exact(&mut echoed))
            .await
            .expect("the echo comes back through the forwarding node")
            .unwrap();
        assert_eq!(echoed, message);

        let carried = relay.forwarding();
        assert_eq!(carried.len(), 1, "one route, between the two players");
        assert!(
            carried[0].bytes > message.len() as u64,
            "the forwarding node accounts for what it carried: {carried:?}",
        );

        send.finish().unwrap();
        connection.close(quinn::VarInt::from_u32(0), b"test complete");
        listening.abort();
        for task in running {
            task.abort();
        }
    }
}
