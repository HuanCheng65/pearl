use std::collections::HashSet;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, sleep_until, timeout};

use crate::auth::{AuthenticatedPeer, AuthenticationError, RejectionReason};
use crate::gamelog::{self, MinecraftTarget};
use crate::identity::{Identity, NodeId};
use crate::invite::{Invite, RoomPassword};
use crate::magicsock::{MagicSocket, ProbeStream};
use crate::path::{Discovered, PathConfig, PathNews, PathUpdate};
use crate::portmap;
use crate::ports::{self, Allocation, PortExchange, PortRoom};
use crate::probe::{CandidateKind, NatClass, NatProfile, ProbeOptions, ProbeReport};
use crate::punch::{PathKind, PunchConfig, PunchError, PunchOutcome, SessionId};
use crate::relay::{CarriedPath, PeerServices, Relay, RelayClient};
use crate::signal::{
    Endpoint, Peer, ServerMessage, SignalRole, SignalSession, create_room, signal_error,
};
use crate::{lan, path, probe, punch, relay, transport, tunnel};

const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CHANNEL_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNAL_IDLE_HEARTBEAT: Duration = Duration::from_secs(30);
/// How often the routes this node carries are checked for having gone idle.
///
/// Comfortably inside a route's own idle lifetime, so nothing this node carries
/// outlives its usefulness by more than one pass.
const RELAY_SWEEP_INTERVAL: Duration = Duration::from_secs(20);
const REJECTED_GUEST_CLOSE_CODE: u32 = 1;
/// Closing because every path to the peer is gone, which is not the peer's
/// fault and says nothing about whether it was welcome.
pub(crate) const UNREACHABLE_PEER_CLOSE_CODE: u32 = 2;
/// Closing because the same guest opened a newer connection, so this one is
/// the stale half of a reconnect rather than a guest being turned away.
const REPLACED_GUEST_CLOSE_CODE: u32 = 3;
/// Closing because this node is shutting down on purpose. The peer can say so
/// rather than showing a player the timeout of a session nobody is still in.
pub(crate) const STOPPED_CLOSE_CODE: u32 = 4;
/// How long a stopping session waits for its goodbye to reach the peers.
///
/// One packet each, so this is almost always over in a round trip. The bound
/// exists because a peer that has already vanished must not be able to hold the
/// process open — the point of saying goodbye is to be quicker than the
/// timeout, not to wait out a different one.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(3);

/// Asks a running session to stop.
///
/// Stopping used to mean aborting the task, which drops it wherever it happens
/// to be waiting. Nothing gets closed, so the peers are told nothing at all: a
/// guest whose host quit sits in a world that has stopped responding until
/// QUIC's idle timeout notices, a minute later, and a host keeps showing a
/// guest who left. A session that is *asked* to stop instead returns through
/// its own cleanup, tells its peers why, and waits for that to reach them.
#[derive(Debug, Clone)]
pub struct StopHandle(tokio::sync::watch::Sender<bool>);

/// A session's side of [`StopHandle`].
#[derive(Debug, Clone)]
pub struct StopSignal(tokio::sync::watch::Receiver<bool>);

/// A session that is never asked to stop runs until it ends by itself.
pub fn stop_channel() -> (StopHandle, StopSignal) {
    let (sender, receiver) = tokio::sync::watch::channel(false);
    (StopHandle(sender), StopSignal(receiver))
}

impl StopHandle {
    pub fn stop(&self) {
        let _ = self.0.send(true);
    }
}

impl StopSignal {
    /// Resolves once stopping has been asked for, including when it was asked
    /// for before this was awaited.
    pub async fn requested(&mut self) {
        let _ = self.0.wait_for(|stopping| *stopping).await;
    }
}
/// Wrong-password attempts a room tolerates before it stops admitting guests
/// (DESIGN §3.2). Six digits are only safe because guessing is online and
/// bounded; this is that bound. It is also a denial-of-service surface —
/// anyone who reaches the address can spend the room's budget — so it stops
/// new guests without touching the ones already playing.
const MAX_WRONG_PASSWORDS: u32 = 8;
/// How long a rejected guest gets to read why before its connection goes away.
const REJECTION_GRACE: Duration = Duration::from_secs(1);
/// How often the machine's addresses are compared against what the room was
/// told. Cheap enough to run often, since it is one syscall.
const ADDRESS_CHECK_INTERVAL: Duration = Duration::from_secs(15);
/// How long after a path switch the connection's own loss accounting is read
/// again. Long enough for a few round trips on any path Pearl would pick.
const SWITCH_MEASUREMENT: Duration = Duration::from_secs(2);
/// Room for a path update per peer plus the churn of a network change.
const PATH_UPDATE_QUEUE: usize = 32;
/// A peer learns of a handful of forwarded paths at most.
const PATH_DISCOVERY_QUEUE: usize = 8;
/// How long the direct attempt gets before a carrier is looked for as well.
///
/// Forwarding is an ordinary candidate path rather than a rescue, so it does
/// not wait for the punch to run out — a punch that is going to fail can take
/// the better part of half a minute to say so, and starting from nothing at
/// that point is what a player experiences as the connection hanging. It does
/// wait this long, because a direct path that works settles within about a
/// second of the first reply, and asking a third player to carry costs their
/// bandwidth and a pairing that most joins never need.
const RELAY_HEAD_START: Duration = Duration::from_millis(2_500);
/// The same head start where a direct path is unlikely to exist at all.
const UNLIKELY_HEAD_START: Duration = Duration::from_millis(500);
/// How long such a pair goes on trying directly once somebody carries it.
///
/// Counted from the start of the attempt, on both sides, so that they stop at
/// about the same time. Long enough for most of the guesses that would have
/// landed; everything after it is a player waiting beside a path that works.
const UNLIKELY_DIRECT_GRACE: Duration = Duration::from_secs(6);
/// How long after somebody becomes able to carry before they are asked to.
///
/// They are usually still joining, and have to reach the host themselves before
/// they can carry anyone to it. Builds before this one also give up their own
/// join when a pairing with anybody but the host arrives in its first moments.
const NEW_CARRIER_PATIENCE: Duration = Duration::from_secs(4);
/// How long to leave a carrier alone after it could not help.
const CARRIER_RETRY_DELAY: Duration = Duration::from_secs(10);
/// How long a carrier gets to reach the host before its refusal is final.
const ROUTE_PATIENCE: Duration = Duration::from_secs(8);
const ROUTE_RETRY_DELAY: Duration = Duration::from_secs(1);
/// How often a join tries to reach the host directly before giving up.
const PUNCH_ATTEMPTS: u32 = 3;
/// How long after a failed punch to ask for the next one.
///
/// The host's own attempt has to be over first: it takes a pairing for a player
/// it is still punching as a repeat of that one and ignores it, and it stops as
/// much later than this side as signaling reached it later.
const PUNCH_RETRY_DELAY: Duration = Duration::from_secs(2);
/// How long to wait for the signaling service to pair this node with another
/// player it wants to be carried by.
/// When a guest that is being carried asks to try a direct path again, counted
/// from the last time. The last entry repeats.
///
/// What stood in the way may have been the moment rather than the network, so
/// the first tries come soon. After that only a change would help, and a
/// change is announced by itself.
const IMPROVE_AFTER: [Duration; 3] = [
    Duration::from_secs(30),
    Duration::from_secs(120),
    Duration::from_secs(600),
];
/// The least time between two such attempts for one peer. Longer than an
/// attempt lasts, so they never overlap, however often a peer republishes.
const IMPROVE_GAP: Duration = Duration::from_secs(25);
/// What asking for a pairing and hearing of it may add to the length of a punch.
const CARRIER_PUNCH_MARGIN: Duration = Duration::from_secs(1);
const RELAY_PAIR_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a player gets to answer a request to carry packets.
const RELAY_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a machine that is carrying for others says so. Often enough to
/// read as live in a launcher, rare enough to be free.
const FORWARDING_REPORT_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct SessionOptions {
    pub signal_base: String,
    pub identity_path: Option<PathBuf>,
    pub display_name: String,
    pub probe: ProbeOptions,
    /// Skip direct paths and insist on being carried by another player.
    ///
    /// Nobody wants this for playing — it is slower and spends someone else's
    /// bandwidth. It exists so the forwarding path can be exercised on a
    /// network where the direct one would always win, which is every network a
    /// developer tests on.
    pub relay_only: bool,
}

#[derive(Debug, Clone)]
pub struct HostOptions {
    pub session: SessionOptions,
    /// Where the world is. A fixed port when the player read it off the game's
    /// chat line, or a log to watch when they would rather not.
    pub minecraft: MinecraftSource,
    /// A local port the player names by hand while the session runs, taking
    /// precedence over whatever `minecraft` finds until it is cleared again.
    ///
    /// This is how a room shares something that is not Minecraft: nothing on
    /// the network announces a generic service, so the player has to say where
    /// it is. A channel rather than a value because the whole point is naming
    /// it mid-session — the room, its code and its guests all survive the
    /// change. `None` means no way to do so was offered, which is the command
    /// line, where a fixed port is an argument instead.
    pub shared_port: Option<tokio::sync::watch::Receiver<Option<u16>>>,
}

/// How the host learns which port to forward to.
#[derive(Debug, Clone)]
pub enum MinecraftSource {
    Port(u16),
    /// The game's log file, followed for the line it prints when a world is
    /// opened to LAN.
    Log(PathBuf),
    /// The game's own announcement of the world it opened.
    ///
    /// This is the one that needs to be told nothing at all. A log has to be
    /// found first, and only whoever started the game knows where it is, so
    /// that path belongs to a launcher; the announcement is on the network,
    /// where any launcher's game can be heard the same way.
    Discovered,
}

#[derive(Debug, Clone)]
pub struct JoinOptions {
    pub session: SessionOptions,
    pub invite: Invite,
    pub local_port: u16,
}

#[derive(Debug, Clone)]
pub enum SessionEvent {
    IdentityReady {
        node_id: NodeId,
    },
    NetworkReady {
        listen_addr: SocketAddr,
        nat: NatProfile,
        /// The preferred port, when something else already held it and an
        /// ephemeral one was used instead.
        port_taken: Option<u16>,
        /// What the router agreed to forward, so a player can see whether that
        /// happened at all without turning on debug logging.
        forwarded: probe::Forwarding,
    },
    RoomCreated {
        code: String,
        invite: Invite,
    },
    /// Somebody is in the room, and what they call themselves.
    ///
    /// Every other event names a peer by its node ID, which is fifty-six
    /// characters of base32 and tells a human nothing; this is what lets a
    /// display say who it means. It is also the only word a guest gets about
    /// the players it has no connection of its own to — in a star room, that
    /// is every guest but itself.
    PeerNamed {
        peer: NodeId,
        name: String,
    },
    /// Somebody is no longer in the room.
    ///
    /// This is about the room, not about a connection. P2P outlives signaling,
    /// so a player whose WebSocket dropped is still playing, and one this
    /// machine holds a path to keeps it until the path itself says otherwise.
    PeerLeftRoom {
        peer: NodeId,
    },
    /// How far a punch has got. It runs for the best part of twenty seconds
    /// and until now said nothing at all while it did.
    PunchProgress {
        peer: NodeId,
        stage: crate::punch::PunchStage,
    },
    WaitingForPeer,
    Punching {
        peer: NodeId,
        session: String,
    },
    /// A path to this peer is usable. Reported separately from
    /// [`SessionEvent::Connected`] because with several guests the punch and
    /// the tunnel no longer happen in lockstep.
    PathReady {
        peer: NodeId,
        path: PathKind,
        rtt: Duration,
    },
    PathFailed {
        peer: NodeId,
        detail: String,
    },
    /// Nothing reaches the host and nobody in the room can carry to it, so the
    /// join waits for somebody who can. Follows the [`SessionEvent::PathFailed`]
    /// that says why.
    WaitingForCarrier {
        peer: NodeId,
    },
    /// Traffic for a peer moved to a different path. The connection, its
    /// streams and the game's TCP sockets all survive this: the switch happens
    /// beneath QUIC, which never sees the peer's address change.
    PathChanged {
        peer: NodeId,
        from: PathKind,
        to: PathKind,
        rtt: Duration,
    },
    /// Nothing reaches a peer at the moment. QUIC rides out far more than a
    /// brief outage, so this is a warning rather than a disconnection.
    PathLost {
        peer: NodeId,
    },
    /// What carrying congestion state across a path switch actually cost.
    ///
    /// quinn resets a path's congestion window and RTT estimate only when it
    /// observes the peer migrating, and a QUIC client never migrates its peer —
    /// so after a switch the sender's estimates describe the path it just left.
    /// These are the deltas over the seconds that follow. Small numbers mean
    /// the carried state was harmless, which is the answer this measurement
    /// exists to establish rather than assume.
    ///
    /// The two classes are reported because they would need opposite
    /// treatments. Between paths of the *same* class — one local address to
    /// another, one punched mapping to another — the old estimates still
    /// describe a similar link, and throwing them away would restart from an
    /// initial window for nothing. Only a switch that crosses classes could
    /// ever justify a reset. Averaging the two together would hide whichever
    /// effect is real, so they are kept apart from the start.
    PathSwitchCost {
        peer: NodeId,
        from: PathKind,
        to: PathKind,
        lost_packets: u64,
        congestion_events: u64,
        rtt_before: Duration,
        rtt_after: Duration,
    },
    Connected {
        peer: NodeId,
    },
    Disconnected {
        peer: NodeId,
        detail: Option<String>,
    },
    /// Too many wrong passwords: the room admits nobody else until it is
    /// reopened. Guests already playing are unaffected.
    RoomLocked {
        wrong_passwords: u32,
    },
    /// Signaling is back; the room can take new guests again.
    SignalOnline,
    /// The room can no longer be reached through signaling. Established
    /// tunnels keep working; no new guest can be told where to punch.
    SignalOffline {
        detail: String,
    },
    GuestProxyReady {
        local_addr: SocketAddr,
    },
    /// The host is reading the game's log to learn its LAN port.
    WatchingGameLog {
        path: PathBuf,
    },
    /// The host is waiting to hear the game announce a world, which is what
    /// opening one to LAN does. Nothing is forwarded until it does.
    WatchingForLanWorld,
    /// A world was heard, and this is where guests are now being forwarded.
    /// The name is the game's own, so it is the one the player will recognise.
    FoundLanWorld {
        motd: String,
        address: SocketAddr,
    },
    /// The player named a port by hand, or took the naming back.
    ///
    /// While set it wins over anything the game announces, which is how a room
    /// shares something that is not Minecraft. `None` says forwarding is back
    /// to following the game.
    SharingPort {
        port: Option<u16>,
    },
    /// Another player in the room is carrying this peer's packets, because no
    /// direct path could be found. It works, but it spends that player's
    /// bandwidth and adds their round trip.
    RelayedPath {
        peer: NodeId,
        /// Who is doing the carrying, so it can be named rather than left as
        /// an anonymous slowdown.
        carrier: NodeId,
    },
    /// This machine is carrying packets for others. Pushed while it lasts, so
    /// a launcher can show whose traffic and how much of it.
    Forwarding {
        /// The players whose packets are being carried.
        peers: Vec<NodeId>,
        rate_kbps: u64,
        total_mb: f64,
    },
    /// The guest's tunnel is being announced to the local network, so the
    /// room appears in the game's own multiplayer list.
    AnnouncedToLan {
        motd: String,
    },
}

#[derive(Debug)]
struct PunchCommand {
    session: String,
    peer: NodeId,
    candidates: Vec<crate::probe::Candidate>,
    peer_nat: NatProfile,
    start_at: u64,
}

/// Turns the worlds heard on the network into somewhere to forward.
///
/// The watcher reports a whole world, name and all, because that is what the
/// player is shown; the tunnel only ever wants the address. Reducing one to
/// the other in its own task keeps a single watcher serving both, so a world
/// that is closed and reopened on a new port moves the tunnel and the display
/// together.
fn target_from_worlds(
    mut worlds: tokio::sync::watch::Receiver<Option<lan::LanWorld>>,
) -> (MinecraftTarget, JoinHandle<()>) {
    let (sender, receiver) = tokio::sync::watch::channel(worlds.borrow().as_ref().map(world_addr));
    let forwarder = tokio::spawn(async move {
        while worlds.changed().await.is_ok() {
            let address = worlds.borrow_and_update().as_ref().map(world_addr);
            if sender.send(address).is_err() {
                return;
            }
        }
    });
    (MinecraftTarget::from_watch(receiver), forwarder)
}

fn world_addr(world: &lan::LanWorld) -> SocketAddr {
    world.address
}

/// Lets a port the player typed take precedence over whatever the game says,
/// and hands forwarding back to the game when it is cleared.
///
/// The game's own target moves into the merge task so that a fixed target's
/// sender stays alive for as long as the merge is the one being read.
fn override_target(
    game: MinecraftTarget,
    mut shared: tokio::sync::watch::Receiver<Option<u16>>,
) -> (MinecraftTarget, JoinHandle<()>) {
    let mut announced = game.watch();
    let merge = |port: Option<u16>, announced: Option<SocketAddr>| {
        port.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .or(announced)
    };
    let (sender, receiver) = tokio::sync::watch::channel(merge(*shared.borrow(), game.current()));
    let task = tokio::spawn(async move {
        let _game = game;
        loop {
            tokio::select! {
                changed = shared.changed() => if changed.is_err() { return },
                changed = announced.changed() => if changed.is_err() { return },
            }
            let merged = merge(*shared.borrow(), *announced.borrow());
            if sender.send(merged).is_err() {
                return;
            }
        }
    });
    (MinecraftTarget::from_watch(receiver), task)
}

/// The watchers a session runs, ended when it is.
///
/// Dropping a `JoinHandle` detaches its task rather than stopping it, so these
/// went on reading the network — and holding the discovery port — for the life
/// of the process. They also keep each other alive: the listener stops only
/// when its channel has no receivers, and the forwarder holds one until a world
/// changes, which nothing is left to make happen. A launcher hosting a room,
/// stopping it, and hosting again left a set behind every time.
struct Watchers(Vec<JoinHandle<()>>);

impl Drop for Watchers {
    fn drop(&mut self) {
        for watcher in &self.0 {
            watcher.abort();
        }
    }
}

pub async fn run_host<F>(options: HostOptions, stop: StopSignal, mut emit: F) -> Result<()>
where
    F: FnMut(SessionEvent),
{
    let (identity, report, socket) = prepare(&options.session, &mut emit).await?;
    let endpoint = transport::host_endpoint(socket.clone(), &identity)
        .context("configure host QUIC endpoint")?;
    let (minecraft, worlds, mut watchers) = match &options.minecraft {
        MinecraftSource::Port(port) => (
            MinecraftTarget::fixed(SocketAddr::from((Ipv4Addr::LOCALHOST, *port))),
            None,
            Watchers(Vec::new()),
        ),
        MinecraftSource::Log(path) => {
            let (target, handle) = gamelog::watch_log(path.clone());
            emit(SessionEvent::WatchingGameLog { path: path.clone() });
            (target, None, Watchers(vec![handle]))
        }
        MinecraftSource::Discovered => {
            let (worlds, listener) = lan::discover()?;
            emit(SessionEvent::WatchingForLanWorld);
            let (target, forwarder) = target_from_worlds(worlds.clone());
            (target, Some(worlds), Watchers(vec![listener, forwarder]))
        }
    };
    let minecraft = match options.shared_port.clone() {
        Some(shared) => {
            let (merged, merger) = override_target(minecraft, shared);
            watchers.0.push(merger);
            merged
        }
        None => minecraft,
    };
    let credentials = create_room(&options.session.signal_base, identity.node_id())
        .await
        .context("create signaling room")?;
    let invite = Invite::generate(credentials.code.clone())?;
    let (mut signal, welcome) = SignalSession::connect(
        &options.session.signal_base,
        &credentials.code,
        SignalRole::Host {
            token: credentials.host_token.clone(),
        },
        identity.node_id(),
        &options.session.display_name,
    )
    .await
    .context("open host signaling session")?;
    let (room, self_id, _) = welcome_parts(welcome)?;
    if room != credentials.code || self_id != identity.node_id() {
        bail!("signaling welcome identified a different room or local node");
    }
    signal
        .publish(&report.candidates, &report.nat)
        .await
        .context("publish host endpoint")?;

    emit(SessionEvent::RoomCreated {
        code: credentials.code,
        invite: invite.clone(),
    });
    emit(SessionEvent::WaitingForPeer);

    let result = serve_guests(
        HostSession {
            relay: Relay::new(identity.node_id()),
            identity,
            socket,
            endpoint: &endpoint,
            report,
            probe: options.session.probe.clone(),
            password: invite.password(),
            minecraft,
            worlds,
            shared: options.shared_port,
        },
        signal,
        stop,
        &mut emit,
    )
    .await;
    say_goodbye(&endpoint, b"Pearl host stopped").await;
    result
}

struct HostSession<'a> {
    identity: Identity,
    socket: Arc<MagicSocket>,
    /// The forwarding this node does for others. A room's guests reach each
    /// other through the host, so the host is the node best placed to carry a
    /// path for a guest that cannot punch to another one.
    relay: Arc<Relay>,
    endpoint: &'a quinn::Endpoint,
    report: ProbeReport,
    probe: ProbeOptions,
    password: RoomPassword,
    minecraft: MinecraftTarget,
    /// The worlds heard on the network, when that is how this host is finding
    /// the game. Held here only to tell the player what was found: the tunnel
    /// reads the same watcher through `minecraft`.
    worlds: Option<tokio::sync::watch::Receiver<Option<lan::LanWorld>>>,
    /// The port the player named by hand, watched for the same reason as
    /// `worlds`: the tunnel already follows it through `minecraft`, this is
    /// what tells the player their naming took effect.
    shared: Option<tokio::sync::watch::Receiver<Option<u16>>>,
}

/// Waits for the next world, or forever when nothing is watching for one.
///
/// A host given a port outright has no watcher, and a `select!` branch still
/// needs a future to poll. Pending is the honest answer: that host will never
/// learn a world this way.
async fn next_world(
    worlds: &mut Option<tokio::sync::watch::Receiver<Option<lan::LanWorld>>>,
) -> Option<lan::LanWorld> {
    let Some(worlds) = worlds else {
        std::future::pending::<()>().await;
        unreachable!("pending never resolves");
    };
    // A closed channel means the watcher stopped, and there is nothing further
    // to report; the branch parks rather than spinning on the error.
    if worlds.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
    worlds.borrow_and_update().clone()
}

/// Waits for the player to name a port or take the naming back, or forever
/// when no way to do so was offered — the command line names its port up
/// front, and that host has nothing to hear here.
async fn next_shared(
    shared: &mut Option<tokio::sync::watch::Receiver<Option<u16>>>,
) -> Option<u16> {
    let Some(shared) = shared else {
        std::future::pending::<()>().await;
        unreachable!("pending never resolves");
    };
    // Same shape as `next_world`: a closed channel has nothing further to
    // say, and the branch parks rather than spinning on the error.
    if shared.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
    *shared.borrow_and_update()
}

/// Notices the machine's addresses changing and re-probes when they do.
///
/// Switching networks — Wi-Fi to a hotspot, a VPN coming up, a lease
/// changing — invalidates every candidate the room was told about. Nothing
/// announces that, so it has to be observed, and the fresh probe has to run on
/// the session's own socket: a mapping measured from any other port is a
/// mapping no peer can use.
struct AddressWatch {
    socket: Arc<MagicSocket>,
    options: ProbeOptions,
    known: Vec<IpAddr>,
    next_check: Instant,
    refresh: JoinSet<io::Result<ProbeReport>>,
    /// Fires when the gateway hands back a different forwarded port, or stops
    /// forwarding one. Peers were told the old address and nothing else in the
    /// session would notice it had gone stale.
    mapping: tokio::sync::watch::Receiver<Option<portmap::Grant>>,
    /// The last report the room was told about, so a refresh that measures the
    /// same network again can be dropped rather than republished.
    published: ProbeReport,
}

impl AddressWatch {
    async fn new(socket: Arc<MagicSocket>, options: ProbeOptions, published: ProbeReport) -> Self {
        Self {
            socket,
            options,
            published,
            known: probe::local_addresses().unwrap_or_default(),
            next_check: Instant::now() + ADDRESS_CHECK_INTERVAL,
            refresh: JoinSet::new(),
            mapping: portmap::subscribe().await,
        }
    }

    /// Re-measures the network, whether or not anything looks like it moved.
    ///
    /// The STUN queries are as much the point as their answers. A NAT holds a
    /// mapping only while it keeps seeing traffic on it, and carrier NATs are
    /// where the timers are shortest — thirty to sixty seconds is ordinary. The
    /// only thing that had been keeping this socket's mapping alive was a QUIC
    /// keepalive that does not start until a connection exists, so between the
    /// probe that measured the public port and a peer actually arriving, the
    /// socket went silent. A room code that sits on screen for a minute while
    /// somebody reads it out is longer than that silence can last: peers were
    /// given a port the carrier had already taken back, and endpoint-independent
    /// mapping is no help, because it promises one port for the life of a
    /// mapping and says nothing about what the next one gets.
    ///
    /// So this runs on every tick. A report that describes the same network as
    /// the last one goes no further, which is what keeps a room from being
    /// republished four times a minute.
    ///
    /// Says whether the machine's own addresses moved, because that is the one
    /// change the path layer cannot see for itself until its probes start
    /// dying: every route it holds was measured on a network that is gone.
    fn tick(&mut self) -> bool {
        self.next_check = Instant::now() + ADDRESS_CHECK_INTERVAL;
        let mut changed = false;
        if let Ok(addresses) = probe::local_addresses()
            && addresses != self.known
        {
            tracing::info!(
                before = self.known.len(),
                after = addresses.len(),
                "local addresses changed; re-probing",
            );
            self.known = addresses;
            changed = true;
        }
        self.reprobe();
        changed
    }

    /// Re-measures the network and re-publishes what it finds.
    fn reprobe(&mut self) {
        // A cached probe describes the network that just went away, and an
        // interface that flaps back to its old addresses would otherwise match
        // the cache key while sitting behind a different mapping.
        probe::forget_cached_probe();
        // One at a time: a flapping interface must not stack up STUN queries.
        if self.refresh.is_empty() {
            let socket = self.socket.clone();
            let options = self.options.clone();
            self.refresh
                .spawn(async move { probe::run_on_socket(&socket, &options).await });
        }
    }
}

/// Publishes a refreshed probe and hands it back to the caller.
/// Waits for the forwarded port to change.
///
/// Takes the receiver rather than the whole watch so a `select!` can hold this
/// and the re-probe task set at the same time; they are separate fields, and
/// the borrow checker only sees that when they are named separately.
async fn mapping_changed(mapping: &mut tokio::sync::watch::Receiver<Option<portmap::Grant>>) {
    // A closed channel means nothing is holding a mapping, so there is nothing
    // to wait for. Never resolving is what a `select!` arm wants here;
    // returning would spin it.
    if mapping.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
}

impl AddressWatch {
    /// Publishes a refreshed probe, if it found anything worth saying.
    ///
    /// Hands the report back only when it differs from the one the room already
    /// has, so a caller can treat a return value as news.
    async fn publish(
        &mut self,
        joined: std::result::Result<io::Result<ProbeReport>, tokio::task::JoinError>,
        signal: &mut Option<SignalSession>,
    ) -> Option<ProbeReport> {
        let report = match joined {
            Ok(Ok(report)) => report,
            Ok(Err(error)) => {
                tracing::warn!("could not re-probe: {error}");
                return None;
            }
            Err(error) => {
                tracing::warn!("the re-probe task panicked: {error}");
                return None;
            }
        };
        // Most refreshes measure the network that was already there. Saying so
        // again would republish the room and redraw the panel every fifteen
        // seconds for no news at all.
        if describes_the_same_network(&report, &self.published) {
            return None;
        }
        if let Some(client) = signal.as_mut() {
            let _ = client.publish(&report.candidates, &report.nat).await;
        }
        self.published = report.clone();
        Some(report)
    }
}

/// Whether two reports say the same thing about where this machine is.
///
/// Candidates are compared as a set. Which STUN server answers first varies
/// from probe to probe, and that decides the order they are collected in — a
/// straight comparison would call the same network different every other time.
fn describes_the_same_network(report: &ProbeReport, current: &ProbeReport) -> bool {
    if report.nat != current.nat || report.forwarded != current.forwarded {
        return false;
    }
    let (mut theirs, mut ours) = (report.candidates.clone(), current.candidates.clone());
    if report.nat.class == NatClass::Edm {
        // One server that did not answer this time leaves a port out, which
        // is no news.
        let ports = |candidates: &mut Vec<probe::Candidate>| -> HashSet<SocketAddr> {
            let is_port = |candidate: &probe::Candidate| candidate.kind == CandidateKind::Stun;
            let ports = candidates.iter().filter(|candidate| is_port(candidate));
            let ports = ports.map(|candidate| candidate.addr).collect();
            candidates.retain(|candidate| !is_port(candidate));
            ports
        };
        let (new, known) = (ports(&mut theirs), ports(&mut ours));
        if !new.is_subset(&known) && !known.is_subset(&new) {
            return false;
        }
    }
    theirs.sort();
    ours.sort();
    theirs == ours
}

/// Runs the room until the QUIC endpoint fails.
///
/// Every guest is independent: it gets its own punch, its own authentication
/// and its own tunnel, and none of them can end the session for the others. A
/// guest that fails to punch, presents the wrong secret, or drops out is
/// reported and forgotten while the rest keep playing.
async fn serve_guests<F>(
    mut session: HostSession<'_>,
    signal: SignalSession,
    mut stop: StopSignal,
    emit: &mut F,
) -> Result<()>
where
    F: FnMut(SessionEvent),
{
    // Signaling reconnects on its own. It only becomes `None` when the room is
    // gone for good, which stops new guests from arriving but must not disturb
    // the ones already connected: an established path never depended on it.
    let port_room = signal.port_room();
    let mut improvements = JoinSet::new();
    let mut signal = Some(signal);
    // Who the service says is in the room, which is not the same set as who
    // this machine has a connection to: a guest is a member from the moment it
    // says hello, and stays one through a punch that fails.
    let mut members: HashSet<NodeId> = HashSet::new();
    let mut punches = JoinSet::new();
    let mut handshakes = JoinSet::new();
    let mut tunnels = JoinSet::new();
    // One path task per guest, all reporting into the same channel; and the
    // connections they belong to, so a switch can be measured against the
    // connection that just took it.
    let mut paths = JoinSet::new();
    let (path_updates, mut path_reports) = tokio::sync::mpsc::channel(PATH_UPDATE_QUEUE);
    let (punch_progress, mut punch_reports) =
        tokio::sync::mpsc::channel::<crate::punch::PunchProgress>(PATH_UPDATE_QUEUE);
    let mut connections: std::collections::HashMap<NodeId, quinn::Connection> =
        std::collections::HashMap::new();
    let mut clients: std::collections::HashMap<NodeId, Arc<RelayClient>> =
        std::collections::HashMap::new();
    let (relay_paths, mut relayed) = tokio::sync::mpsc::channel::<CarriedPath>(PATH_UPDATE_QUEUE);
    let discoveries = Discoveries::default();
    // Who carries whom, so a path report can name the player rather than
    // saying only that something in the middle is involved.
    let mut carriers: std::collections::HashMap<NodeId, NodeId> = std::collections::HashMap::new();
    // Which connection each guest is currently on. A guest keeps its node id
    // across a restart, so a second connection can be authenticated while the
    // first one's tunnel task is still winding down — up to a full idle
    // timeout later. Every table here is keyed by node id alone, so without
    // something to tell the two apart the older task's exit would clear the
    // newer connection's state and report a playing guest as gone.
    let mut generations: std::collections::HashMap<NodeId, u64> = std::collections::HashMap::new();
    let mut connected_so_far: u64 = 0;
    let mut carried_traffic = ForwardingReport::default();
    let mut costs = JoinSet::new();
    let mut heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
    let mut housekeeping = Instant::now() + RELAY_SWEEP_INTERVAL;
    let mut addresses = AddressWatch::new(
        session.socket.clone(),
        session.probe.clone(),
        session.report.clone(),
    )
    .await;
    let mut wrong_passwords = 0;
    // Peers with a punch in flight, and the carried paths that turned up while
    // one was. Adopting a carrier takes the peer's probe stream, which is the
    // one thing a running punch cannot lose, so these wait for it to finish.
    let mut punching: std::collections::HashMap<NodeId, Arc<tokio::sync::Notify>> =
        std::collections::HashMap::new();
    let mut deferred_relays: std::collections::HashMap<NodeId, CarriedPath> =
        std::collections::HashMap::new();

    loop {
        tokio::select! {
                   // Returning rather than being aborted is the whole point: the
                   // cleanup after this loop is what tells the guests the room has
                   // closed, instead of leaving each of them to time out alone.
                   _ = stop.requested() => {
                       tracing::info!(guests = connections.len(), "the room was asked to close");
                       // Closed here, while they are still in scope. Dropping a
                       // connection closes it too, but with code zero and no reason —
                       // indistinguishable from an ordinary end — and the map goes out
                       // of scope before the endpoint is closed below, so leaving it
                       // to the drop is leaving the guests without the reason.
                       for connection in connections.values() {
                           connection.close(
                               quinn::VarInt::from_u32(STOPPED_CLOSE_CODE),
                               b"the host closed the room",
                           );
                       }
                       return Ok(());
                   }
                   // The world can be opened long after the room is, and closed and
                   // reopened on a different port while guests are already connected,
                   // so this is watched for the whole session rather than only once
                   // at the start.
                   Some(world) = next_world(&mut session.worlds) => {
                       emit(SessionEvent::FoundLanWorld { motd: world.motd, address: world.address });
                   }
                   // Both directions are news: naming a port moves forwarding at
                   // once, and taking it back hands forwarding to the game again.
                   port = next_shared(&mut session.shared) => {
                       emit(SessionEvent::SharingPort { port });
                   }
                   message = next_signal_message(&mut signal) => {
                       heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
                       match message {
                           Ok(ServerMessage::PunchGo { session: punch_session, peer, peer_endpoint, start_at }) => {
                               members.insert(peer);
                               // Already reachable: this is the peer's new addresses,
                               // not a reason to take apart the path that works.
                               if refresh_paths(&discoveries, peer, &peer_endpoint.candidates) {
                                   tracing::debug!(%peer, "a connected player republished its addresses; handing them to the path layer");
                                   if discoveries.start_improving(peer, Instant::now()) {
                                       improvements.spawn(improve_path(
                                           session.socket.clone(),
                                           session.identity.node_id(),
                                           PortExchange {
        answers: true,
        ..port_exchange(port_room.clone(), &session.report, &session.probe)
        },
                                           PunchCommand {
                                               session: punch_session,
                                               peer,
                                               candidates: peer_endpoint.candidates,
                                               peer_nat: peer_endpoint.nat,
                                               start_at,
                                           },
                                           discoveries.clone(),
                                       ));
                                   }
                                   continue;
                               }
                               // Adopting a peer's probe stream takes it from
                               // whoever holds it, so a second punch to the same peer
                               // starves the first — which then fails, and detaches
                               // the virtual address the second one is still using.
                               // The service re-pairs on every republication, so this
                               // arrives as a matter of course rather than rarely.
                               if punching.contains_key(&peer) {
                                   tracing::debug!(%peer, "a punch is already running for this player");
                                   continue;
                               }
                               let carried = Arc::new(tokio::sync::Notify::new());
                               punching.insert(peer, carried.clone());
                               emit(SessionEvent::Punching { peer, session: punch_session.clone() });
                               punches.spawn(punch_task(
                                   session.socket.clone(),
                                   session.identity.node_id(),
                                   PortExchange {
        answers: true,
        ..port_exchange(port_room.clone(), &session.report, &session.probe)
        },
                                   PunchCommand {
                                       session: punch_session,
                                       peer,
                                       candidates: peer_endpoint.candidates,
                                       peer_nat: peer_endpoint.nat,
                                       start_at,
                                   },
                                   Some(punch_progress.clone()),
                                   carried,
                               ));
                           }
                           Ok(ServerMessage::PeerLeft { node_id }) => {
                               members.remove(&node_id);
                               emit(SessionEvent::PeerLeftRoom { peer: node_id });
                           }
                           // A reconnect starts the room's membership afresh, so the
                           // snapshot replaces what came before rather than adding to it.
                           Ok(ServerMessage::Welcome { peers, .. }) => {
                               // Whoever left while the socket was down was never
                               // announced, and the snapshot is the only word of it.
                               for gone in departed(&mut members, &peers) {
                                   emit(SessionEvent::PeerLeftRoom { peer: gone });
                               }
                               for peer in &peers {
                                   emit(SessionEvent::PeerNamed {
                                       peer: peer.node_id,
                                       name: peer.display_name.clone(),
                                   });
                               }
                               emit(SessionEvent::SignalOnline);
                           }
                           Ok(ServerMessage::PeerJoined { peer }) => {
                               members.insert(peer.node_id);
                               emit(SessionEvent::PeerNamed {
                                   peer: peer.node_id,
                                   name: peer.display_name,
                               });
                           }
                           Ok(_) => {}
                           Err(error) => {
                               let detail = format!("{error:#}");
                               tracing::warn!(
                                   "the room is no longer reachable through signaling; \
                                    connected guests are unaffected: {detail}",
                               );
                               emit(SessionEvent::SignalOffline { detail });
                               signal = None;
                           }
                       }
                   }
                   incoming = session.endpoint.accept() => {
                       let incoming = incoming.context("host QUIC endpoint closed")?;
                       handshakes.spawn(handshake_task(
                           incoming,
                           session.identity.clone(),
                           session.password,
                           wrong_passwords >= MAX_WRONG_PASSWORDS,
                       ));
                   }
                   Some(joined) = punches.join_next() => {
                       let Some(report) = one_guests_problem(joined, "hole punch") else {
                           continue;
                       };
                       punching.remove(&report.peer);
                       match report.outcome {
                           Ok(outcome) => {
                               emit(SessionEvent::PathReady {
                                   peer: report.peer,
                                   path: outcome.path,
                                   rtt: outcome.rtt,
                               });
                               report_path(&mut signal, report.peer, Some(&outcome), carriers.get(&report.peer).copied(), None).await;
                               // The punch found a path; from here the path layer
                               // keeps it, and keeps looking for a better one.
                               let (found, discovered) = tokio::sync::mpsc::channel(PATH_DISCOVERY_QUEUE);
                               discoveries.insert(report.peer, found);
                               paths.spawn(path::maintain(path::PathTask {
                                   socket: session.socket.clone(),
                                   probes: report.probes,
                                   local: session.identity.node_id(),
                                   peer: report.peer,
                                   established: outcome,
                                   config: PathConfig::default(),
                                   updates: path_updates.clone(),
                                   discovered,
                               }));
                           }
                           Err(error) => {
                               let detail = format!("{error:#}");
                               // Not for a guest that is already playing. Detaching
                               // takes away the address its QUIC connection is built
                               // on, so a punch that raced a connection into place
                               // would end it on the spot.
                               if !connections.contains_key(&report.peer) {
                                   session.socket.detach_peer(report.peer);
                               }
                               emit(SessionEvent::PathFailed { peer: report.peer, detail: detail.clone() });
                               report_path(&mut signal, report.peer, None, None, Some(&detail)).await;
                           }
                       }
                       // Anything that arrived while the punch was running is safe to
                       // take now: a punch that found a path left a discovery channel
                       // behind, so this reaches it without touching the probe
                       // stream, and one that did not is no longer listening at all.
                       if let Some(carried) = deferred_relays.remove(&report.peer) {
                           let (peer, carrier) = (carried.peer, carried.carrier);
                           let adopted = adopt_relayed_path(
                               RelayedPath {
                                   socket: &session.socket,
                                   local: session.identity.node_id(),
                                   carried,
                               },
                               &discoveries,
                               &mut paths,
                               &path_updates,
                           )
                           .await;
                           if adopted {
                               carriers.insert(peer, carrier);
                               emit(SessionEvent::RelayedPath { peer, carrier });
                           }
                       }
                   }
                   Some(progress) = punch_reports.recv() => {
                       emit(SessionEvent::PunchProgress {
                           peer: progress.peer,
                           stage: progress.stage,
                       });
                   }
                   Some((peer, update)) = path_reports.recv() => {
                       apply_path_update(
                           &session.socket,
                           &discoveries,
                           &connections,
                           &mut costs,
                           peer,
                           update,
                           emit,
                       );
                   }
                   Some(carried) = relayed.recv() => {
                       // A third node is now carrying packets to a peer this side
                       // could not reach directly. Treat it as any other path: probe
                       // it, and let the path layer decide whether it works.
                       if let Some(punch) = punching.get(&carried.peer) {
                           // Not while the punch is still running. Taking the peer's
                           // probe stream now would end it on the spot, and it does:
                           // field logs have a ten-second window cut to three and a
                           // mapping phase that opened its sockets and sent nothing,
                           // both stopping in the millisecond a carrier appeared.
                           // Whatever the punch settles, this is still here after. A
                           // pair that hardly ever connects directly is told, so that
                           // it does not keep the player waiting to the end.
                           punch.notify_one();
                           tracing::debug!(peer = %carried.peer, "holding a carried path until the punch ends");
                           deferred_relays.insert(carried.peer, carried);
                           continue;
                       }
                       let (peer, carrier) = (carried.peer, carried.carrier);
                       let adopted = adopt_relayed_path(
                           RelayedPath {
                               socket: &session.socket,
                               local: session.identity.node_id(),
                               carried,
                           },
                           &discoveries,
                           &mut paths,
                           &path_updates,
                       )
                       .await;
                       if adopted {
                           carriers.insert(peer, carrier);
                           emit(SessionEvent::RelayedPath { peer, carrier });
                       }
                   }
                   Some(joined) = costs.join_next() => {
                       if let Ok(cost) = joined {
                           emit(cost);
                       }
                   }
                   Some(_) = paths.join_next() => {}
                   Some(_) = improvements.join_next() => {}
                   Some(joined) = handshakes.join_next() => {
                       let Some(handshake) = one_guests_problem(joined, "guest handshake") else {
                           continue;
                       };
                       match handshake.outcome {
                           Ok((connection, authenticated)) => {
                               tracing::info!(
                                   peer = %authenticated.node_id,
                                   remote = %handshake.remote,
                                   "guest authenticated",
                               );
                               emit(SessionEvent::Connected {
                                   peer: authenticated.node_id,
                               });
                               connected_so_far += 1;
                               let generation = connected_so_far;
                               generations.insert(authenticated.node_id, generation);
                               // Replacing rather than joining: one guest is one
                               // connection. Closing the old one now, instead of
                               // leaving it to idle out a minute from here, is what
                               // stops a reconnecting guest from holding two.
                               if let Some(previous) =
                                   connections.insert(authenticated.node_id, connection.clone())
                               {
                                   previous.close(
                                       quinn::VarInt::from_u32(REPLACED_GUEST_CLOSE_CODE),
                                       b"replaced by a newer connection",
                                   );
                               }
                               arm_probe_frames(&session.socket, authenticated.node_id, &connection);
                               // The guest can now be one end of a forwarded path, and
                               // can carry one for someone else.
                               session.relay.add_peer(authenticated.node_id, connection.clone());
                               let services = PeerServices {
                                   peer: authenticated.node_id,
                                   relay: session.relay.clone(),
                                   client: RelayClient::new(
                                       authenticated.node_id,
                                       connection.clone(),
                                       session.socket.clone(),
                                       relay_paths.clone(),
                                   ),
                               };
                               if let Some(previous) =
                                   clients.insert(authenticated.node_id, services.client.clone())
                               {
                                   previous.close();
                               }
                               tunnels.spawn(tunnel_task(
                                   authenticated.node_id,
                                   generation,
                                   connection,
                                   session.minecraft.clone(),
                                   services,
                               ));
                           }
                           Err(error) => {
                               tracing::warn!(
                                   remote = %handshake.remote,
                                   "rejected a guest: {error}",
                               );
                               // Only a wrong password spends the room's budget. A
                               // malformed frame or a dropped connection says nothing
                               // about whether anyone is guessing.
                               if error.reason == RejectionReason::BadPassword {
                                   wrong_passwords += 1;
                                   if wrong_passwords == MAX_WRONG_PASSWORDS {
                                       tracing::warn!(
                                           wrong_passwords,
                                           "the room stopped admitting guests after repeated wrong passwords",
                                       );
                                       emit(SessionEvent::RoomLocked { wrong_passwords });
                                   }
                               }
                           }
                       }
                   }
                   Some(joined) = tunnels.join_next() => {
                       let Some(exit) = one_guests_problem(joined, "guest tunnel") else {
                           continue;
                       };
                       // Only the tunnel a guest is currently on may clear that
                       // guest's state.
                       if !still_current(&generations, &exit) {
                           tracing::debug!(
                               peer = %exit.peer,
                               "a connection that had already been replaced finished",
                           );
                           continue;
                       }
                       generations.remove(&exit.peer);
                       connections.remove(&exit.peer);
                       // Whoever was carrying for this player is not carrying for them
                       // any more; leaving the entry would name them as the carrier of
                       // whatever path the player arrives on next.
                       carriers.remove(&exit.peer);
                       // A route through a peer that has gone is a route to nowhere.
                       relay::announce_closed(session.relay.remove_peer(exit.peer)).await;
                       if let Some(client) = clients.remove(&exit.peer) {
                           client.close();
                       }
                       discoveries.remove(exit.peer);
                       // The peer keeps its virtual address: a guest that comes back
                       // punches again, and holding the address costs nothing.
                       session.socket.clear_path(exit.peer);
                       emit(SessionEvent::Disconnected {
                           peer: exit.peer,
                           detail: exit.result.err().map(|error| format!("{error:#}")),
                       });
                   }
                   _ = sleep_until(heartbeat) => {
                       heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
                       if let Some(client) = signal.as_mut() {
                           let _ = client.ping().await;
                       }
                   }
                   // On its own timer, not the heartbeat's. That one is pushed forward
                   // by every message the room delivers, so in a busy room — the kind
                   // with forwarding to do — reclaiming was postponed for exactly as
                   // long as there was something to reclaim.
                   _ = sleep_until(housekeeping) => {
                       housekeeping = Instant::now() + RELAY_SWEEP_INTERVAL;
                       relay::announce_closed(session.relay.sweep()).await;
                       if let Some(report) = carried_traffic.sample(&session.relay) {
                           emit(report);
                       }
                   }
                   _ = sleep_until(addresses.next_check) => {
                       if addresses.tick() {
                           discoveries.network_changed();
                           // The signaling connection was dialled from the network
                           // that just went away; the republish the re-probe is about
                           // to send must not be written into it. See
                           // `SignalSession::redial`.
                           if let Some(client) = signal.as_mut() {
                               client.redial();
                           }
                       }
                   }
                   // The forwarded port moved or lapsed. Peers hold the old address,
                   // so the room has to be told before anyone tries it.
                   () = mapping_changed(&mut addresses.mapping) => {
                       tracing::info!("the forwarded port changed; re-publishing candidates");
                       addresses.reprobe();
                   }
                   Some(joined) = addresses.refresh.join_next() => {
                       if let Some(report) = addresses.publish(joined, &mut signal).await {
                           emit(SessionEvent::NetworkReady {
                               listen_addr: report.listen_addr,
                               nat: report.nat.clone(),
                               port_taken: report.port_taken,
                               forwarded: report.forwarded,
                           });
                           session.report = report;
                       }
                   }
               }
    }
}

/// Turns the forwarding node's running totals into a rate.
///
/// The launcher shows "carrying for X, Y at Z KB/s", which needs a delta and
/// an interval, not a cumulative byte count. Nothing is reported while this
/// machine is carrying nothing, so a session that never forwards stays quiet.
#[derive(Debug, Default)]
struct ForwardingReport {
    last_total: u64,
    last_sampled: Option<Instant>,
}

impl ForwardingReport {
    fn sample(&mut self, relay: &Arc<Relay>) -> Option<SessionEvent> {
        let carrying = relay.forwarding();
        let total = relay.total_forwarded();
        let now = Instant::now();
        let elapsed = self.last_sampled.replace(now).map(|last| now - last);
        let carried_since = total.saturating_sub(self.last_total);
        self.last_total = total;
        if carrying.is_empty() {
            return None;
        }
        let rate_kbps = match elapsed {
            Some(elapsed) if elapsed > Duration::ZERO => {
                (carried_since as f64 * 8.0 / 1_000.0 / elapsed.as_secs_f64()) as u64
            }
            _ => 0,
        };
        let mut peers: Vec<NodeId> = carrying
            .iter()
            .flat_map(|route| route.between)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        peers.sort_by_key(|peer| peer.to_string());
        Some(SessionEvent::Forwarding {
            peers,
            rate_kbps,
            total_mb: total as f64 / 1_000_000.0,
        })
    }
}

/// A path a third node has offered to carry.
struct RelayedPath<'a> {
    socket: &'a Arc<MagicSocket>,
    local: NodeId,
    carried: CarriedPath,
}

/// Puts a forwarded path into service, and reports whether it was new.
///
/// Two cases, and both matter. A peer that already has paths simply gains one
/// more to rank against the rest — a forwarded path ranks last, so it wins only
/// when nothing direct works. A peer that has *no* paths is one the punch
/// failed for: this is the only way to reach it, and it needs a path layer
/// started from scratch, both to keep the path alive and to answer the probes
/// the other end is already sending.
async fn adopt_relayed_path(
    found: RelayedPath<'_>,
    discoveries: &Discoveries,
    paths: &mut JoinSet<()>,
    updates: &tokio::sync::mpsc::Sender<(NodeId, PathUpdate)>,
) -> bool {
    let discovered = Discovered {
        addr: found.carried.address,
        kind: PathKind::Via,
    };
    // A live path layer takes it; otherwise fall through and start one.
    if discoveries.offer(found.carried.peer, [discovered]) {
        return true;
    }

    found.socket.attach_peer(found.carried.peer);
    let probes = found.socket.subscribe(found.carried.peer);
    let (sender, receiver) = tokio::sync::mpsc::channel(PATH_DISCOVERY_QUEUE);
    discoveries.insert(found.carried.peer, sender);
    paths.spawn(path::maintain(path::PathTask {
        socket: found.socket.clone(),
        probes,
        local: found.local,
        peer: found.carried.peer,
        established: PunchOutcome {
            peer_addr: found.carried.address,
            path: PathKind::Via,
            // Unmeasured: the first heartbeat replaces it, and there is nothing
            // to rank it against anyway.
            rtt: Duration::ZERO,
            candidates: Vec::new(),
        },
        config: PathConfig::default(),
        updates: updates.clone(),
        discovered: receiver,
    }));
    true
}

/// Takes a fresh room snapshot and names whoever is no longer in it.
///
/// A `welcome` is the whole membership, and a reconnect is exactly when a
/// departure went unannounced: the `peer_left` for it was broadcast to a socket
/// that had already gone. Without this the display keeps a row for somebody who
/// left the room minutes ago and is never coming back to it.
fn departed(members: &mut HashSet<NodeId>, snapshot: &[Peer]) -> Vec<NodeId> {
    let present: HashSet<NodeId> = snapshot.iter().map(|peer| peer.node_id).collect();
    let gone = members.difference(&present).copied().collect();
    *members = present;
    gone
}

/// Hands a peer's freshly published addresses to the path layer already
/// keeping it, and says whether one was there to take them.
///
/// The service pairs two members again whenever either republishes its
/// endpoint, which a carrier NAT moving a public port makes routine — every
/// ten minutes, in the field logs this comes from. Punching on that is worse
/// than useless once a path is up: the punch takes the peer's probe stream,
/// which ends the path layer holding the connection together, and if the punch
/// then fails nothing is left. Nobody answers the peer's heartbeats and nobody
/// sends any, so the peer watches every path die and drops the connection —
/// while this side, having been told nothing, goes on showing it as connected.
///
/// New addresses are what the path layer is for. It probes them, keeps what
/// answers, and switches only if one proves better than the path in use.
fn refresh_paths(
    discoveries: &Discoveries,
    peer: NodeId,
    candidates: &[crate::probe::Candidate],
) -> bool {
    discoveries.offer(
        peer,
        candidates.iter().map(|candidate| Discovered {
            addr: candidate.addr,
            kind: punch::path_for_candidate(candidate),
        }),
    )
}

/// The path layers running right now, and the way to reach them.
///
/// A peer with an entry here has something keeping its connection alive:
/// answering its heartbeats, sending its own, and moving its traffic when a
/// path fails. Handing that layer an address is therefore both how a newly
/// found path gets tried and how the rest of the session asks whether the peer
/// is already being kept — the two questions have the same answer.
///
/// Shared, because signaling maintenance runs in its own future and is where a
/// peer's republished addresses arrive, while the session loop is where a
/// carried one does. Both have to see the same set or they undo each other.
#[derive(Clone, Default)]
struct Discoveries(Arc<Mutex<std::collections::HashMap<NodeId, PathLayer>>>);

/// One running path layer, as the rest of the session sees it.
struct PathLayer {
    news: tokio::sync::mpsc::Sender<PathNews>,
    /// Whether its traffic goes through a third player.
    carried: bool,
    /// When a direct path was last looked for beside it.
    improved_at: Option<Instant>,
}

impl Discoveries {
    fn insert(&self, peer: NodeId, sender: tokio::sync::mpsc::Sender<PathNews>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                peer,
                PathLayer {
                    news: sender,
                    carried: false,
                    improved_at: None,
                },
            );
    }

    fn set_carried(&self, peer: NodeId, carried: bool) {
        if let Some(layer) = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&peer)
        {
            layer.carried = carried;
        }
    }

    fn carried(&self) -> Vec<NodeId> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, layer)| layer.carried && !layer.news.is_closed())
            .map(|(peer, _)| *peer)
            .collect()
    }

    /// Whether to look for a direct path to `peer` now, which counts as doing
    /// so.
    fn start_improving(&self, peer: NodeId, now: Instant) -> bool {
        let mut layers = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(layer) = layers.get_mut(&peer).filter(|layer| layer.carried) else {
            return false;
        };
        if layer.improved_at.is_some_and(|at| now < at + IMPROVE_GAP) {
            return false;
        }
        layer.improved_at = Some(now);
        true
    }

    fn remove(&self, peer: NodeId) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&peer);
    }

    /// Offers addresses to the layer keeping `peer`, and says whether there
    /// was one.
    ///
    /// A full queue still counts: the layer is there and reading, and an
    /// address it is a moment late in hearing about is nothing like no layer
    /// at all. Never blocks, so the caller can be a `select!` arm.
    fn offer(&self, peer: NodeId, paths: impl IntoIterator<Item = Discovered>) -> bool {
        use tokio::sync::mpsc::error::TrySendError;

        let mut layers = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(sender) = layers.get(&peer).map(|layer| layer.news.clone()) else {
            return false;
        };
        if sender.is_closed() {
            layers.remove(&peer);
            return false;
        }
        for path in paths {
            if let Err(TrySendError::Closed(_)) = sender.try_send(PathNews::Found(path)) {
                layers.remove(&peer);
                return false;
            }
        }
        true
    }

    /// Tells every running layer that this machine's own addresses changed.
    ///
    /// Best effort: a layer whose queue is full is already busy waking up, and
    /// the probes this would hurry along are on their schedule regardless.
    fn network_changed(&self) {
        use tokio::sync::mpsc::error::TrySendError;

        let mut layers = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        layers.retain(|_, layer| {
            !matches!(
                layer.news.try_send(PathNews::NetworkChanged),
                Err(TrySendError::Closed(_))
            )
        });
    }
}

/// Turns one path-layer update into session events.
///
/// A switch is where the cost of the per-peer virtual address falls due, so
/// this is also where it gets measured: the connection's own loss accounting is
/// read now and again a couple of seconds later, and the difference is
/// reported. Guessing would be cheaper and worth nothing.
fn apply_path_update<F>(
    socket: &Arc<MagicSocket>,
    discoveries: &Discoveries,
    connections: &std::collections::HashMap<NodeId, quinn::Connection>,
    costs: &mut JoinSet<SessionEvent>,
    peer: NodeId,
    update: PathUpdate,
    emit: &mut F,
) where
    F: FnMut(SessionEvent),
{
    if let PathUpdate::Active { kind, .. } = &update {
        discoveries.set_carried(peer, *kind == PathKind::Via);
    }
    match update {
        PathUpdate::Active {
            kind,
            rtt,
            previous: Some(previous),
            ..
        } => {
            emit(SessionEvent::PathChanged {
                peer,
                from: previous,
                to: kind,
                rtt,
            });
            if let Some(connection) = connections.get(&peer) {
                costs.spawn(measure_switch(peer, previous, kind, connection.clone()));
            }
        }
        // The first path of a session was already reported as `PathReady`, but
        // often with no round trip: a path settled on a probe that arrived
        // rather than one that came back has nothing to time. This is the
        // first heartbeat, so it is the first real measurement, and without it
        // a display has to keep saying "measuring" for the whole session.
        PathUpdate::Active { kind, rtt, .. } => {
            emit(SessionEvent::PathReady {
                peer,
                path: kind,
                rtt,
            });
        }
        PathUpdate::Lost => emit(SessionEvent::PathLost { peer }),
        PathUpdate::Unreachable => {
            socket.clear_path(peer);
            // Said here because closing the connection cannot say it: the other
            // side of a local close has no code to read a reason out of, so
            // without this the session simply ended and a player was left to
            // guess whether they had been dropped or had quit.
            emit(SessionEvent::PathFailed {
                peer,
                detail: "every path to this player stopped answering".to_owned(),
            });
            if let Some(connection) = connections.get(&peer) {
                connection.close(
                    quinn::VarInt::from_u32(UNREACHABLE_PEER_CLOSE_CODE),
                    b"no path to peer",
                );
            }
        }
    }
}

/// Reads the connection's loss accounting across a switch and reports the
/// difference.
async fn measure_switch(
    peer: NodeId,
    from: PathKind,
    to: PathKind,
    connection: quinn::Connection,
) -> SessionEvent {
    let before = connection.stats().path;
    tokio::time::sleep(SWITCH_MEASUREMENT).await;
    let after = connection.stats().path;
    SessionEvent::PathSwitchCost {
        peer,
        from,
        to,
        lost_packets: after.lost_packets.saturating_sub(before.lost_packets),
        congestion_events: after
            .congestion_events
            .saturating_sub(before.congestion_events),
        rtt_before: before.rtt,
        rtt_after: after.rtt,
    }
}

/// Waits for the next signaling message, or forever once the room is gone.
async fn next_signal_message(signal: &mut Option<SignalSession>) -> Result<ServerMessage> {
    match signal {
        Some(client) => client.next().await,
        None => std::future::pending().await,
    }
}

async fn report_path(
    signal: &mut Option<SignalSession>,
    peer: NodeId,
    outcome: Option<&PunchOutcome>,
    carrier: Option<NodeId>,
    detail: Option<&str>,
) {
    let Some(client) = signal.as_mut() else {
        return;
    };
    let _ = client
        .path_report(
            peer,
            outcome.map(|outcome| outcome.path.report_name()),
            carrier,
            outcome.map(|outcome| outcome.rtt.as_millis().try_into().unwrap_or(u64::MAX)),
            detail,
        )
        .await;
}

/// Whether a direct IPv4 path between these two is the exception.
///
/// Such a pair does not make the player wait for the attempt to run out once
/// somebody else in the room carries the traffic.
fn direct_is_unlikely(local: &NatProfile, peer: &NatProfile) -> bool {
    local.udp_blocked
        || peer.udp_blocked
        || !(local.ip_stable && peer.ip_stable)
        || (local.class == NatClass::Edm && peer.class == NatClass::Edm)
}

struct PunchReport {
    peer: NodeId,
    outcome: Result<PunchOutcome>,
    /// Handed back so the resident path layer inherits the very stream the
    /// punch used. Re-subscribing instead would supersede it and leave a
    /// window where the peer's probes reach nobody.
    probes: ProbeStream,
}

fn port_exchange(room: PortRoom, report: &ProbeReport, options: &ProbeOptions) -> PortExchange {
    PortExchange {
        room,
        own: Endpoint {
            candidates: report.candidates.clone(),
            nat: report.nat.clone(),
        },
        stun_servers: options.stun_servers.clone(),
        answers: false,
    }
}

/// How both NATs pick their ports, when both are symmetric.
fn symmetric_ports(own: &Endpoint, command: &PunchCommand) -> Option<(Allocation, Allocation)> {
    let symmetric = own.nat.class == NatClass::Edm && command.peer_nat.class == NatClass::Edm;
    symmetric.then(|| {
        (
            ports::allocation(&own.candidates),
            ports::allocation(&command.candidates),
        )
    })
}

/// Looks for a direct path to a peer that somebody else is carrying, while the
/// carried one stays in use.
///
/// What it finds is only handed to the path layer, which moves the traffic once
/// the path has proved itself there, the same as any other.
async fn improve_path(
    socket: Arc<MagicSocket>,
    local: NodeId,
    ports: PortExchange,
    command: PunchCommand,
    discoveries: Discoveries,
) {
    let peer = command.peer;
    tracing::info!(%peer, "looking for a direct path beside the carried one");
    let mut probes = socket.listen_in(peer);
    match punch_peer(&socket, local, &ports, command, &mut probes, None, true).await {
        Ok(found) => {
            discoveries.offer(
                peer,
                [Discovered {
                    addr: found.peer_addr,
                    kind: found.path,
                }],
            );
        }
        Err(error) => tracing::info!(%peer, "still no direct path: {error}"),
    }
}

async fn punch_task(
    socket: Arc<MagicSocket>,
    local: NodeId,
    ports: PortExchange,
    command: PunchCommand,
    progress: Option<tokio::sync::mpsc::Sender<crate::punch::PunchProgress>>,
    carried: Arc<tokio::sync::Notify>,
) -> PunchReport {
    let started = Instant::now();
    let peer = command.peer;
    let unlikely = direct_is_unlikely(&ports.own.nat, &command.peer_nat);
    let reason = no_direct_path_reason(&ports.own.nat, &command.peer_nat);
    let mut probes = socket.subscribe(peer);
    // Reserving the peer's virtual address before any probe flies is what lets
    // the socket recognise the addresses those probes come from, so the QUIC
    // handshake that follows lands on the right connection.
    socket.attach_peer(peer);
    let outcome = tokio::select! {
        outcome = punch_peer(
            &socket, local, &ports, command, &mut probes, progress, false,
        ) => outcome,
        () = async {
            carried.notified().await;
            sleep_until(started + UNLIKELY_DIRECT_GRACE).await;
        }, if unlikely => Err(anyhow!(reason)),
    };
    PunchReport {
        peer,
        outcome,
        probes,
    }
}

struct GuestHandshake {
    remote: SocketAddr,
    outcome: std::result::Result<
        (quinn::Connection, crate::auth::AuthenticatedPeer),
        AuthenticationError,
    >,
}

/// Completes one guest's QUIC handshake and channel authentication.
///
/// Anyone who learns the punched address can open a QUIC connection, so a
/// rejection here is routine and only ever costs the connection it belongs to.
async fn handshake_task(
    incoming: quinn::Incoming,
    identity: Identity,
    password: RoomPassword,
    locked: bool,
) -> GuestHandshake {
    let remote = incoming.remote_address();
    let outcome = handshake(incoming, identity, password, locked).await;
    GuestHandshake { remote, outcome }
}

async fn handshake(
    incoming: quinn::Incoming,
    identity: Identity,
    password: RoomPassword,
    locked: bool,
) -> std::result::Result<(quinn::Connection, crate::auth::AuthenticatedPeer), AuthenticationError> {
    let connecting = incoming.accept().map_err(|error| {
        protocol_rejection(anyhow::Error::new(error).context("accept a guest QUIC connection"))
    })?;
    let (connection, established) = connecting
        .into_0rtt()
        .expect("servers can always enter 0.5-RTT while the handshake completes");
    let _early_data_accepted = timeout(QUIC_HANDSHAKE_TIMEOUT, established)
        .await
        .map_err(|_| protocol_rejection(anyhow!("the guest QUIC handshake timed out")))?;
    let authenticated = timeout(
        CHANNEL_AUTH_TIMEOUT,
        crate::auth::authenticate_host(&connection, &identity, password, locked),
    )
    .await
    .unwrap_or_else(|_| {
        Err(protocol_rejection(anyhow!(
            "the guest did not finish authenticating within {CHANNEL_AUTH_TIMEOUT:?}"
        )))
    });

    match authenticated {
        Ok(authenticated) => Ok((connection, authenticated)),
        Err(error) => {
            // Closing straight away discards the rejection the guest was just
            // sent, leaving it to report "connection closed" instead of why.
            // Give it a moment to read and hang up on its own.
            let _ = timeout(REJECTION_GRACE, connection.closed()).await;
            connection.close(
                quinn::VarInt::from_u32(REJECTED_GUEST_CLOSE_CODE),
                b"authentication rejected",
            );
            Err(error)
        }
    }
}

fn protocol_rejection(detail: anyhow::Error) -> AuthenticationError {
    AuthenticationError {
        reason: RejectionReason::Protocol,
        detail,
    }
}

/// How long a failed handshake waits for the path layer to move the peer's
/// traffic somewhere new before giving up.
///
/// Noticing a dead path takes the layer heartbeat × misses plus a probe
/// timeout — about eighteen seconds — and if nothing is alive to switch to,
/// recovery re-probes everything for ten more. The handshake that just failed
/// already sat through fifteen of those seconds, so this only needs to cover
/// the tail of that schedule, not the whole of it.
const PATH_SWITCH_WINDOW: Duration = Duration::from_secs(15);

/// How often to look in on the path layer while waiting for that switch.
const PATH_SWITCH_POLL: Duration = Duration::from_millis(250);

/// Connects to a peer, giving the path layer one chance to redeem a failure.
///
/// The dial rides whatever real path currently backs the peer's virtual
/// address, retransmissions included. The punch proved that path moments ago,
/// so a handshake that still times out means it died in between — the exact
/// case the path layer notices on its own clock, which runs a few seconds
/// behind the handshake deadline. Redialing before traffic has actually moved
/// would spend another deadline shouting down the same dead route, so the
/// second attempt waits for the switch.
async fn connect_authenticated(
    socket: &Arc<MagicSocket>,
    endpoint: &quinn::Endpoint,
    address: SocketAddr,
    identity: &Identity,
    password: RoomPassword,
    expected_peer: NodeId,
) -> Result<(quinn::Connection, AuthenticatedPeer)> {
    let error = match connect_once(endpoint, address, identity, password, expected_peer).await {
        Ok(connected) => return Ok(connected),
        Err(error) => error,
    };
    // Only silence is worth waiting out. A definite answer — a wrong
    // password, a different member — proves the peer was reached, and no
    // change of path improves on being refused.
    if !error
        .chain()
        .any(|cause| cause.is::<tokio::time::error::Elapsed>())
    {
        return Err(error);
    }

    let stale = socket.active_path(expected_peer);
    let deadline = Instant::now() + PATH_SWITCH_WINDOW;
    while Instant::now() < deadline {
        sleep(PATH_SWITCH_POLL).await;
        let current = socket.active_path(expected_peer);
        if current.is_some() && current != stale {
            tracing::info!(
                peer = %expected_peer,
                "traffic moved off the path the handshake died on; dialing again",
            );
            return connect_once(endpoint, address, identity, password, expected_peer).await;
        }
    }
    Err(error)
}

async fn connect_once(
    endpoint: &quinn::Endpoint,
    address: SocketAddr,
    identity: &Identity,
    password: RoomPassword,
    expected_peer: NodeId,
) -> Result<(quinn::Connection, AuthenticatedPeer)> {
    let connecting = timeout(
        QUIC_HANDSHAKE_TIMEOUT,
        transport::connect_one_0rtt(endpoint, address, expected_peer),
    )
    .await
    .context("wait for the peer QUIC handshake")??;

    let (connection, authenticated) = match connecting {
        transport::ClientConnection::Established(connection) => {
            let authenticated = timeout(
                CHANNEL_AUTH_TIMEOUT,
                crate::auth::authenticate_guest(&connection, identity, password),
            )
            .await
            .context("wait for channel authentication")??;
            (connection, authenticated)
        }
        transport::ClientConnection::ZeroRtt {
            connection,
            accepted,
        } => {
            let authenticated = timeout(
                QUIC_HANDSHAKE_TIMEOUT + CHANNEL_AUTH_TIMEOUT,
                crate::auth::authenticate_guest_0rtt(
                    &connection,
                    identity,
                    password,
                    expected_peer,
                    accepted,
                ),
            )
            .await
            .context("wait for early channel authentication")??;
            (connection, authenticated)
        }
    };

    if authenticated.node_id != expected_peer {
        bail!("the authenticated connection reached a different room member");
    }
    Ok((connection, authenticated))
}

struct TunnelExit {
    peer: NodeId,
    /// Which of the peer's connections this was, so an exit that arrives after
    /// the same guest has reconnected can be told from the current one's.
    generation: u64,
    result: Result<()>,
}

/// Closes an endpoint and waits for the peers to hear about it.
///
/// `close` only queues the frame that says so; whether it reaches anyone
/// depends on the endpoint getting one more turn to run, which a process on its
/// way out does not otherwise give it. Waiting for the connections to drain is
/// the difference between a peer being told and a peer timing out.
async fn say_goodbye(endpoint: &quinn::Endpoint, reason: &[u8]) {
    endpoint.close(quinn::VarInt::from_u32(STOPPED_CLOSE_CODE), reason);
    if timeout(GOODBYE_TIMEOUT, endpoint.wait_idle())
        .await
        .is_err()
    {
        tracing::debug!("stopped without every peer acknowledging the goodbye");
    }
}

/// Gives this peer's probe frames something to be proved by.
///
/// Called wherever a connection finishes authenticating, because that is the
/// first moment the two nodes share anything the rest of the network cannot
/// produce. Before it, a frame naming this peer is only a claim; after it, the
/// path layer can tell the peer's own probes from a stranger's and treat an
/// address learned from one as proven rather than guessed.
fn arm_probe_frames(socket: &MagicSocket, peer: NodeId, connection: &quinn::Connection) {
    match transport::probe_key(connection) {
        Ok(key) => socket.set_probe_key(peer, key),
        // The session is fine without it; only the hardening is lost. Frames
        // stay untagged, and the path layer goes on treating an address it
        // learned from one as the guess it then is.
        Err(error) => {
            tracing::warn!(%peer, "probe frames for this peer stay unauthenticated: {error:#}")
        }
    }
}

/// Unwraps what a per-guest task returned, absorbing a panic in one of them.
///
/// `serve_guests` promises no guest can end the session for the others, and
/// propagating the join error broke exactly that promise: one panicking task —
/// a handshake, a punch, a tunnel — closed the endpoint on everyone in the
/// room. A guest whose own task died is gone either way; the rest are not.
fn one_guests_problem<T>(
    joined: std::result::Result<T, tokio::task::JoinError>,
    what: &str,
) -> Option<T> {
    match joined {
        Ok(value) => Some(value),
        Err(error) => {
            tracing::error!("a {what} task ended abnormally: {error}");
            None
        }
    }
}

/// Whether an ended tunnel is still the one its guest is on.
///
/// Everything a guest owns here is keyed by node id, and a guest keeps its node
/// id across a restart. So an exit can arrive after a newer connection has
/// already replaced all of it, and acting on that exit would take a guest that
/// is playing off the air.
fn still_current(generations: &std::collections::HashMap<NodeId, u64>, exit: &TunnelExit) -> bool {
    generations.get(&exit.peer) == Some(&exit.generation)
}

async fn tunnel_task(
    peer: NodeId,
    generation: u64,
    connection: quinn::Connection,
    minecraft: MinecraftTarget,
    services: PeerServices,
) -> TunnelExit {
    TunnelExit {
        peer,
        generation,
        result: tunnel::run_host_proxy(connection, minecraft, Some(services)).await,
    }
}

/// Closes a join's endpoint however the join ends.
///
/// Dropping a `JoinHandle` detaches its task rather than stopping it, and an
/// endpoint nobody closes goes on answering. A join has several ways to fail
/// after both exist — a wrong password, a local port already taken — and each
/// one used to leave a relay accept loop and a path heartbeat running for the
/// life of the process, one more set for every retry the launcher makes.
/// Tying the cleanup to a scope rather than to one return path is what makes
/// that true of every return path, including the ones added later.
struct EndpointGuard(quinn::Endpoint);

impl Drop for EndpointGuard {
    fn drop(&mut self) {
        self.0
            .close(quinn::VarInt::from_u32(0), b"Pearl guest stopped");
    }
}

pub async fn run_join<F>(options: JoinOptions, mut stop: StopSignal, mut emit: F) -> Result<()>
where
    F: FnMut(SessionEvent),
{
    let (identity, report, socket) = prepare(&options.session, &mut emit).await?;
    let code = options.invite.code().to_owned();
    let (mut signal, welcome) = SignalSession::connect(
        &options.session.signal_base,
        &code,
        SignalRole::Guest,
        identity.node_id(),
        &options.session.display_name,
    )
    .await
    .context("open guest signaling session")?;
    let (room, self_id, peers) = welcome_parts(welcome)?;
    if room != code || self_id != identity.node_id() {
        bail!("signaling welcome identified a different room or local node");
    }
    let host = room_host(&peers)?;
    let host_name = host.display_name.clone();
    // Everyone, not only the host. A guest connects to the host alone, but it
    // is in a room with the rest, and a display that shows one player of five
    // is describing the topology instead of the room.
    let mut members: HashSet<NodeId> = peers.iter().map(|peer| peer.node_id).collect();
    for peer in &peers {
        emit(SessionEvent::PeerNamed {
            peer: peer.node_id,
            name: peer.display_name.clone(),
        });
    }
    // Built before punching, not after: the endpoint is what drives the magic
    // socket's receive path, so without it no probe frame is ever seen.
    // Answers as well as dials: another player may need this machine to carry
    // their packets, and the only way in is a connection they open here.
    let endpoint = transport::peer_endpoint(socket.clone(), &identity)
        .context("configure guest QUIC endpoint")?;
    let _endpoint_guard = EndpointGuard(endpoint.clone());
    // A `JoinSet` aborts what it holds when it is dropped, which is what makes
    // the background tasks below end with the join rather than outlive it.
    let mut background = JoinSet::new();

    signal
        .publish(&report.candidates, &report.nat)
        .await
        .context("publish guest endpoint")?;
    emit(SessionEvent::WaitingForPeer);

    let mut missed = Vec::new();
    let command = wait_for_punch(&mut signal, Some(host.node_id), &mut missed).await?;
    let peer = command.peer;
    let host_nat = command.peer_nat.clone();
    let unlikely = direct_is_unlikely(&report.nat, &host_nat);
    let ports = port_exchange(signal.port_room(), &report, &options.session.probe);
    // Connecting to a carrier opens ports of its own, which would move the
    // counter that the host is aiming at.
    let allocations = symmetric_ports(&ports.own, &command);
    let predictable = allocations == Some((Allocation::Sequential, Allocation::Sequential));
    let head_start = match unlikely && !predictable {
        true => UNLIKELY_HEAD_START,
        false => RELAY_HEAD_START,
    };
    // Nothing to be had from repeating what hardly ever works, but where the
    // odds are fair a player with nobody to carry for them should get more
    // than one throw.
    let (again, mut commands) = tokio::sync::mpsc::channel(1);
    let again = allocations
        .filter(|(own, peer)| unlikely && ports::can_meet(own, peer))
        .map(|_| again);
    let started = Instant::now();
    emit(SessionEvent::Punching {
        peer,
        session: command.session.clone(),
    });
    let mut probes = socket.subscribe(peer);
    // The address QUIC will use for the host for the rest of the session, no
    // matter which path carries it.
    let host_addr = socket.attach_peer(peer);

    let (path_updates, path_reports) = tokio::sync::mpsc::channel(PATH_UPDATE_QUEUE);
    let (punch_progress, mut punch_reports) =
        tokio::sync::mpsc::channel::<crate::punch::PunchProgress>(PATH_UPDATE_QUEUE);
    let (relay_paths, relayed) = tokio::sync::mpsc::channel(PATH_UPDATE_QUEUE);
    let (found, discovered) = tokio::sync::mpsc::channel(PATH_DISCOVERY_QUEUE);
    let relay = Relay::new(identity.node_id());
    let mut links = JoinSet::new();
    let mut legs = JoinSet::new();
    background.spawn(serve_relay_peers(
        endpoint.clone(),
        identity.clone(),
        options.invite.password(),
        relay.clone(),
        socket.clone(),
        relay_paths.clone(),
    ));

    let search = RelaySearch {
        socket: &socket,
        endpoint: &endpoint,
        identity: &identity,
        password: options.invite.password(),
        ports: ports.clone(),
        host: peer,
        relay: &relay,
        discovered: &relay_paths,
        updates: &path_updates,
    };
    let (room_events, mut from_room) =
        tokio::sync::mpsc::channel::<SessionEvent>(PATH_UPDATE_QUEUE);

    // Both ways to reach the host are started here, and the borrows they hold
    // end with this block so the signaling session is usable again after it.
    let settled = 'settled: {
        let mut first = Box::pin(async {
            if options.session.relay_only {
                tracing::warn!(
                    "skipping direct paths: this session was told to insist on being carried"
                );
                return Err(anyhow!("direct paths were skipped"));
            }
            punch_peer(
                &socket,
                identity.node_id(),
                &ports,
                command,
                &mut probes,
                Some(punch_progress.clone()),
                false,
            )
            .await
        });
        let carried = async {
            // A direct path that is going to work has almost always answered
            // by now: the punch returns the moment one of its probes is
            // answered. Asking another player to carry before then would spend
            // their bandwidth and a pairing on every join that never needed
            // one. Past that point the punch is into its slow phase and then
            // its guessing phase, where it may still be minutes from giving
            // up, and waiting all of it out before even looking for a carrier
            // is what made a failure take twenty seconds instead of three.
            if !options.session.relay_only {
                while_listening(&mut signal, &mut missed, sleep(head_start)).await;
            }
            let refused = match search_for_relay(
                &search,
                &mut signal,
                &peers,
                &mut missed,
                &mut links,
                &mut legs,
            )
            .await
            {
                Err(refused) if unlikely => refused,
                settled => return settled,
            };
            // Whoever comes in from here on may be the only way there will be,
            // so they are asked while the ports are still being guessed.
            tracing::info!(%peer, "waiting for somebody who can carry: {refused:#}");
            wait_for_carrier(
                &search,
                &mut signal,
                peers.clone(),
                &mut missed,
                &mut links,
                &mut legs,
                &room_events,
                again.as_ref(),
            )
            .await
        };
        tokio::pin!(carried);

        // A carrier finishing first does not end the wait. Being carried costs
        // a third player's bandwidth and adds their round trip, so it is only
        // ever the answer once the direct attempt has actually given up.
        let mut found: Option<Result<(PunchOutcome, NodeId)>> = None;
        let direct = loop {
            tokio::select! {
                result = &mut first => break result,
                result = &mut carried, if found.is_none() => found = Some(result),
                // Unless a direct path was never likely, and then not for long.
                () = sleep_until(started + UNLIKELY_DIRECT_GRACE),
                    if unlikely && matches!(found, Some(Ok(_))) =>
                {
                    break Err(anyhow!(no_direct_path_reason(&report.nat, &host_nat)));
                }
                // Drained here rather than after, because the whole point of
                // it is to say something during the wait.
                Some(progress) = punch_reports.recv() => {
                    emit(SessionEvent::PunchProgress {
                        peer: progress.peer,
                        stage: progress.stage,
                    });
                }
                Some(event) = from_room.recv() => emit(event),
            }
        };

        // Gives the peer's probes back, for another attempt.
        drop(first);
        match direct {
            Ok(punched) => Settled::Direct(punched),
            Err(error) => {
                let carried = match found {
                    Some(result) => result,
                    None if unlikely => {
                        emit(SessionEvent::PathFailed {
                            peer,
                            detail: format!("{error}"),
                        });
                        emit(SessionEvent::WaitingForCarrier { peer });
                        let waited = loop {
                            let command = tokio::select! {
                                () = stop.requested() => return Ok(()),
                                waited = &mut carried => break waited,
                                Some(event) = from_room.recv() => {
                                    emit(event);
                                    continue;
                                }
                                Some(command) = commands.recv() => command,
                            };
                            tracing::info!(%peer, "trying the host directly once more");
                            emit(SessionEvent::Punching {
                                peer,
                                session: command.session.clone(),
                            });
                            let again = punch_peer(
                                &socket,
                                identity.node_id(),
                                &ports,
                                command,
                                &mut probes,
                                Some(punch_progress.clone()),
                                false,
                            );
                            tokio::pin!(again);
                            let result = loop {
                                tokio::select! {
                                    () = stop.requested() => return Ok(()),
                                    result = &mut again => break Ok(result),
                                    waited = &mut carried => break Err(waited),
                                    Some(event) = from_room.recv() => emit(event),
                                    Some(progress) = punch_reports.recv() => {
                                        emit(SessionEvent::PunchProgress {
                                            peer: progress.peer,
                                            stage: progress.stage,
                                        });
                                    }
                                }
                            };
                            match result {
                                Ok(Ok(punched)) => break 'settled Settled::Direct(punched),
                                Ok(Err(_)) => emit(SessionEvent::WaitingForCarrier { peer }),
                                Err(waited) => break waited,
                            }
                        };
                        match waited {
                            Ok(carried) => break 'settled Settled::Carried(carried),
                            Err(ended) => return Err(ended.context(error)),
                        }
                    }
                    // The punch gave up inside the head start, so the search
                    // has not begun. Let it run.
                    None => (&mut carried).await,
                };
                Settled::NothingDirect {
                    direct: error,
                    carried,
                }
            }
        }
    };

    let settled = match settled {
        Settled::NothingDirect {
            mut direct,
            carried: Err(mut relay),
        } => {
            let mut attempt = 1;
            loop {
                // The punch that was in the way has just ended. Playing through
                // somebody now beats two more attempts first, and a direct path
                // goes on being looked for meanwhile.
                if let Some(CrowdedOut { over }) = relay.downcast_ref().copied() {
                    while_listening(&mut signal, &mut missed, sleep_until(over)).await;
                    match search_for_relay(
                        &search,
                        &mut signal,
                        &peers,
                        &mut missed,
                        &mut links,
                        &mut legs,
                    )
                    .await
                    {
                        Ok(carried) => {
                            break Settled::NothingDirect {
                                direct,
                                carried: Ok(carried),
                            };
                        }
                        Err(refused) => relay = refused,
                    }
                }
                if attempt == PUNCH_ATTEMPTS
                    || !worth_punching_again(&direct, &report.nat, &host_nat)
                {
                    break Settled::NothingDirect {
                        direct,
                        carried: Err(relay),
                    };
                }
                attempt += 1;
                tracing::info!(%peer, attempt, "asking to be paired with the host again");
                sleep(PUNCH_RETRY_DELAY).await;
                let again = async {
                    signal.pair_request(peer).await?;
                    timeout(
                        RELAY_PAIR_TIMEOUT,
                        wait_for_punch(&mut signal, Some(peer), &mut missed),
                    )
                    .await
                    .context("wait to be paired with the host again")?
                };
                // The first failure says why the player cannot join; that the
                // room would not pair them a second time does not.
                let command = match again.await {
                    Ok(command) => command,
                    Err(error) => {
                        tracing::warn!(%peer, "could not be paired with the host again: {error:#}");
                        break Settled::NothingDirect {
                            direct,
                            carried: Err(relay),
                        };
                    }
                };
                emit(SessionEvent::Punching {
                    peer,
                    session: command.session.clone(),
                });
                let punch = punch_peer(
                    &socket,
                    identity.node_id(),
                    &ports,
                    command,
                    &mut probes,
                    Some(punch_progress.clone()),
                    false,
                );
                tokio::pin!(punch);
                let result = loop {
                    tokio::select! {
                        result = &mut punch => break result,
                        Some(progress) = punch_reports.recv() => {
                            emit(SessionEvent::PunchProgress {
                                peer: progress.peer,
                                stage: progress.stage,
                            });
                        }
                    }
                };
                match result {
                    Ok(punched) => break Settled::Direct(punched),
                    Err(error) => direct = error,
                }
            }
        }
        settled => settled,
    };

    let mut signal = Some(signal);
    let punched = match settled {
        Settled::Direct(punched) => {
            emit(SessionEvent::PathReady {
                peer,
                path: punched.path,
                rtt: punched.rtt,
            });
            report_path(&mut signal, peer, Some(&punched), None, None).await;
            punched
        }
        Settled::Carried((carried, carrier)) => {
            emit(SessionEvent::RelayedPath { peer, carrier });
            report_path(&mut signal, peer, Some(&carried), Some(carrier), None).await;
            carried
        }
        Settled::NothingDirect { direct, carried } => {
            // The player gets the reason; the room's diagnostics get the whole
            // chain, mechanism and all.
            let reason = format!("{direct}");
            let chain = format!("{direct:#}");
            emit(SessionEvent::PathFailed {
                peer,
                detail: reason,
            });
            match carried {
                Ok((carried, carrier)) => {
                    emit(SessionEvent::RelayedPath { peer, carrier });
                    report_path(&mut signal, peer, Some(&carried), Some(carrier), None).await;
                    carried
                }
                Err(refusal) => {
                    report_path(&mut signal, peer, None, None, Some(&chain)).await;
                    tracing::info!(%peer, "waiting for somebody who can carry: {refusal:#}");
                    emit(SessionEvent::WaitingForCarrier { peer });
                    let waited = {
                        let room = signal.as_mut().expect("still in the room");
                        let waiting = wait_for_carrier(
                            &search,
                            room,
                            peers,
                            &mut missed,
                            &mut links,
                            &mut legs,
                            &room_events,
                            None,
                        );
                        tokio::pin!(waiting);
                        loop {
                            tokio::select! {
                                () = stop.requested() => return Ok(()),
                                waited = &mut waiting => break waited,
                                Some(event) = from_room.recv() => emit(event),
                            }
                        }
                    };
                    let (carried, carrier) = waited.map_err(|ended| ended.context(direct))?;
                    emit(SessionEvent::RelayedPath { peer, carrier });
                    report_path(&mut signal, peer, Some(&carried), Some(carrier), None).await;
                    carried
                }
            }
        }
    };
    // Said once, while this was waiting for something else.
    for message in missed {
        match message {
            ServerMessage::PeerJoined { peer } => {
                members.insert(peer.node_id);
                emit(SessionEvent::PeerNamed {
                    peer: peer.node_id,
                    name: peer.display_name,
                });
            }
            ServerMessage::PeerLeft { node_id } => {
                members.remove(&node_id);
                emit(SessionEvent::PeerLeftRoom { peer: node_id });
            }
            _ => {}
        }
    }
    // Registered before the layer starts, so a pairing that arrives while the
    // QUIC handshake is still running finds it rather than punching over it.
    let discoveries = Discoveries::default();
    discoveries.insert(peer, found);
    background.spawn(path::maintain(path::PathTask {
        socket: socket.clone(),
        probes,
        local: identity.node_id(),
        peer,
        established: punched,
        config: PathConfig::default(),
        updates: path_updates.clone(),
        discovered,
    }));
    let (connection, authenticated) = connect_authenticated(
        &socket,
        &endpoint,
        host_addr,
        &identity,
        options.invite.password(),
        peer,
    )
    .await
    .context("connect and authenticate with the host")?;

    emit(SessionEvent::Connected {
        peer: authenticated.node_id,
    });

    let listener =
        tunnel::bind_guest_listener(SocketAddr::from((Ipv4Addr::LOCALHOST, options.local_port)))
            .await?;
    let local_addr = listener.local_addr().context("read guest proxy address")?;
    emit(SessionEvent::GuestProxyReady { local_addr });

    // The room now looks like a LAN world to the game, so it shows up in the
    // multiplayer list instead of having to be typed into Direct Connection.
    let motd = lan_room_name(&host_name);
    let announced = motd.clone();
    let announce_port = local_addr.port();
    background.spawn(async move {
        if let Err(error) = lan::announce(announced, announce_port).await {
            tracing::warn!("stopped announcing the room to the local network: {error:#}");
        }
    });
    emit(SessionEvent::AnnouncedToLan { motd });

    // A guest forwards too: another player in the room may have no way to
    // reach the host except through this machine.
    let services = PeerServices {
        peer,
        relay: relay.clone(),
        client: RelayClient::new(peer, connection.clone(), socket.clone(), relay_paths),
    };
    arm_probe_frames(&socket, peer, &connection);
    relay.add_peer(peer, connection.clone());
    let proxy = tunnel::run_guest_proxy(connection.clone(), listener, Some(services.clone()));
    let result = run_established(
        Established {
            signal,
            socket: socket.clone(),
            probe: options.session.probe.clone(),
            local: identity.node_id(),
            report: report.clone(),
            relay: relay.clone(),
            peer,
            connection,
            paths: path_reports,
            path_updates,
            relayed,
            discoveries,
            members,
        },
        proxy,
        stop,
        &mut emit,
    )
    .await;
    // Before `_endpoint_guard`, which closes without waiting: this is what
    // gives the host the chance to hear that the guest left rather than
    // discovering it when the connection times out.
    say_goodbye(&endpoint, b"Pearl guest stopped").await;
    // `background`, `links` and `legs` abort what they hold as they go out of
    // scope, and `_endpoint_guard` closes the endpoint, on this path and on
    // every early return above it.
    result
}

/// Serves the players who need this machine to carry their packets.
///
/// A guest is not only a client. Another player in the room may have no way to
/// reach the host except through this machine, and the only way in is a
/// connection they open here — which is authenticated with the room's own
/// password, so a stranger who finds the address cannot make this machine
/// forward for them.
async fn serve_relay_peers(
    endpoint: quinn::Endpoint,
    identity: Identity,
    password: RoomPassword,
    relay: Arc<Relay>,
    socket: Arc<MagicSocket>,
    discovered: tokio::sync::mpsc::Sender<CarriedPath>,
) {
    let mut handshakes = JoinSet::new();
    let mut links = JoinSet::new();
    loop {
        tokio::select! {
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { return };
                handshakes.spawn(handshake_task(incoming, identity.clone(), password, false));
            }
            Some(joined) = handshakes.join_next() => {
                let Ok(handshake) = joined else { continue };
                match handshake.outcome {
                    Ok((connection, authenticated)) => {
                        tracing::info!(
                            peer = %authenticated.node_id,
                            "carrying packets for another player in the room",
                        );
                        arm_probe_frames(&socket, authenticated.node_id, &connection);
                        relay.add_peer(authenticated.node_id, connection.clone());
                        let services = PeerServices {
                            peer: authenticated.node_id,
                            relay: relay.clone(),
                            client: RelayClient::new(
                                authenticated.node_id,
                                connection.clone(),
                                socket.clone(),
                                discovered.clone(),
                            ),
                        };
                        links.spawn(relay::serve_link(connection, services));
                    }
                    Err(error) => tracing::info!(
                        remote = %handshake.remote,
                        "turned away a peer asking to be carried: {error}",
                    ),
                }
            }
            Some(_) = links.join_next() => {}
        }
    }
}

/// What a guest needs to go looking for someone to carry its packets.
struct RelaySearch<'a> {
    socket: &'a Arc<MagicSocket>,
    endpoint: &'a quinn::Endpoint,
    identity: &'a Identity,
    password: RoomPassword,
    ports: PortExchange,
    /// The peer that could not be reached directly.
    host: NodeId,
    relay: &'a Arc<Relay>,
    discovered: &'a tokio::sync::mpsc::Sender<CarriedPath>,
    /// The relay leg is a path in its own right and is kept alive like any
    /// other, so its news goes to the same place.
    updates: &'a tokio::sync::mpsc::Sender<(NodeId, PathUpdate)>,
}

/// How the guest ended up with a path to the host.
enum Settled {
    Direct(PunchOutcome),
    /// By somebody who came in after the direct attempt was reported lost.
    Carried((PunchOutcome, NodeId)),
    NothingDirect {
        direct: anyhow::Error,
        carried: Result<(PunchOutcome, NodeId)>,
    },
}

/// Finds a player in the room willing and able to carry packets to the host.
///
/// Each candidate costs a pairing, a punch and a handshake, so they are tried
/// one at a time and the first that works wins. Anyone who has announced
/// themselves as able to forward is worth asking; whether they can actually
/// reach the host is settled by them, not guessed here.
async fn search_for_relay(
    search: &RelaySearch<'_>,
    signal: &mut SignalSession,
    members: &[Peer],
    missed: &mut Vec<ServerMessage>,
    links: &mut JoinSet<Result<()>>,
    legs: &mut JoinSet<()>,
) -> Result<(PunchOutcome, NodeId)> {
    let candidates: Vec<&Peer> = members
        .iter()
        .filter(|peer| {
            peer.forward_capable
                && peer.node_id != search.host
                && peer.node_id != search.identity.node_id()
        })
        .collect();
    if candidates.is_empty() {
        bail!("and nobody else is in the room to carry it");
    }

    let mut refusals = Vec::new();
    let mut crowded_out = None;
    for candidate in candidates {
        let started = Instant::now();
        match try_relay_through(search, signal, candidate, missed, links, legs).await {
            Ok(address) => {
                tracing::info!(
                    relay = %candidate.node_id,
                    name = %candidate.display_name,
                    "another player is carrying packets to the host",
                );
                return Ok((carried_outcome(address), candidate.node_id));
            }
            Err(error) => {
                tracing::info!(relay = %candidate.node_id, "could not be carried: {error:#}");
                let busy = |cause: &(dyn std::error::Error + 'static)| {
                    matches!(cause.downcast_ref(), Some(PunchError::Busy(_)))
                };
                if error.chain().any(busy) {
                    crowded_out = Some(CrowdedOut {
                        over: started + carrier_punch_length(),
                    });
                }
                refusals.push(format!("{}: {error:#}", candidate.display_name));
            }
        }
    }
    let refused = anyhow!(
        "nobody in the room could carry packets to the host ({})",
        refusals.join("; ")
    );
    Err(match crowded_out {
        Some(crowded_out) => refused.context(crowded_out),
        None => refused,
    })
}

/// How long a player who was asked to carry goes on punching back, at most.
fn carrier_punch_length() -> Duration {
    let config = PunchConfig::default();
    CARRIER_PUNCH_MARGIN
        + config.start_delay
        + config.birthday_head_start
        + config.birthday_duration
}

/// Marks a search for a carrier that failed only because the punch to the host
/// was in its way.
#[derive(Debug, Clone, Copy)]
struct CrowdedOut {
    /// When the players who were asked have stopped punching back. They take
    /// no notice of being asked again before that.
    over: Instant,
}

impl std::fmt::Display for CrowdedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the punch to the host was still running")
    }
}

/// Stays in the room until somebody turns up who can carry to the host.
///
/// Two players whose networks cannot meet have no way to connect on their own,
/// and the one thing that helps is a third player. Ending the join here made
/// that a matter of timing: a friend who came in a moment later was of no use
/// to a player who had already been told no.
///
/// Ends in an error only when the host leaves or the room is gone.
#[allow(clippy::too_many_arguments)]
async fn wait_for_carrier(
    search: &RelaySearch<'_>,
    signal: &mut SignalSession,
    members: Vec<Peer>,
    missed: &mut Vec<ServerMessage>,
    links: &mut JoinSet<Result<()>>,
    legs: &mut JoinSet<()>,
    events: &tokio::sync::mpsc::Sender<SessionEvent>,
    again: Option<&tokio::sync::mpsc::Sender<PunchCommand>>,
) -> Result<(PunchOutcome, NodeId)> {
    let mut retries = IMPROVE_AFTER.iter().chain(std::iter::repeat(
        IMPROVE_AFTER.last().expect("the schedule has entries"),
    ));
    let mut retry_at = again
        .and_then(|_| retries.next())
        .map(|after| Instant::now() + *after);
    // The room pairs a guest with its host again for reasons of its own, and
    // only the pairing that was asked for is a punch the host will join.
    let mut asked = false;
    // Whoever is here has just been asked.
    let mut carriers = Carriers::new(search.host, members, Instant::now() + CARRIER_RETRY_DELAY);
    let mut heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
    loop {
        for message in missed.drain(..) {
            let message = match (message, again) {
                (
                    ServerMessage::PunchGo {
                        session,
                        peer,
                        peer_endpoint,
                        start_at,
                    },
                    Some(again),
                ) if asked && peer == search.host => {
                    asked = false;
                    let _ = again.try_send(PunchCommand {
                        session,
                        peer,
                        candidates: peer_endpoint.candidates,
                        peer_nat: peer_endpoint.nat,
                        start_at,
                    });
                    continue;
                }
                (message, _) => message,
            };
            if let Some(event) = carriers.hear(message, Instant::now())? {
                let _ = events.send(event).await;
            }
        }
        let next = carriers.next();
        let due = next
            .as_ref()
            .map_or(heartbeat, |(at, _)| (*at).min(heartbeat))
            .min(retry_at.unwrap_or(heartbeat));
        tokio::select! {
            message = signal.next() => {
                heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
                missed.push(message?);
            }
            _ = sleep_until(due) => {
                let now = Instant::now();
                if now >= heartbeat {
                    heartbeat = now + SIGNAL_IDLE_HEARTBEAT;
                    let _ = signal.ping().await;
                }
                if retry_at.is_some_and(|at| now >= at) {
                    retry_at = retries.next().map(|after| now + *after);
                    asked = signal.pair_request(search.host).await.is_ok();
                }
                let Some((_, candidate)) = next.filter(|(at, _)| now >= *at) else {
                    continue;
                };
                match try_relay_through(search, signal, &candidate, missed, links, legs).await {
                    Ok(address) => return Ok((carried_outcome(address), candidate.node_id)),
                    Err(error) => {
                        tracing::info!(
                            relay = %candidate.node_id,
                            "could not be carried: {error:#}",
                        );
                        carriers.ask_again(candidate.node_id, Instant::now() + CARRIER_RETRY_DELAY);
                    }
                }
            }
        }
    }
}

/// Who is in the room while a join waits to be carried, and when to ask them.
struct Carriers {
    host: NodeId,
    members: std::collections::HashMap<NodeId, (Peer, Instant)>,
}

impl Carriers {
    fn new(host: NodeId, members: Vec<Peer>, ask_at: Instant) -> Self {
        Self {
            host,
            members: members
                .into_iter()
                .map(|peer| (peer.node_id, (peer, ask_at)))
                .collect(),
        }
    }

    /// Takes in what the room said, and what is worth telling the player.
    ///
    /// Fails when the host has gone: there is nobody left to be carried to.
    fn hear(&mut self, message: ServerMessage, now: Instant) -> Result<Option<SessionEvent>> {
        let new = now + NEW_CARRIER_PATIENCE;
        match message {
            ServerMessage::Welcome { peers, .. } => {
                if !peers.iter().any(|peer| peer.node_id == self.host) {
                    bail!("the host left the room");
                }
                let known = std::mem::take(&mut self.members);
                for peer in peers {
                    let ask_at = known.get(&peer.node_id).map_or(new, |(_, at)| *at);
                    self.members.insert(peer.node_id, (peer, ask_at));
                }
            }
            ServerMessage::PeerJoined { peer } => {
                let event = SessionEvent::PeerNamed {
                    peer: peer.node_id,
                    name: peer.display_name.clone(),
                };
                self.members.insert(peer.node_id, (peer, new));
                return Ok(Some(event));
            }
            ServerMessage::ForwardCapable { node_id, capable } => {
                if let Some((peer, _)) = self.members.get_mut(&node_id) {
                    peer.forward_capable = capable;
                }
            }
            ServerMessage::PeerLeft { node_id } => {
                if node_id == self.host {
                    bail!("the host left the room");
                }
                self.members.remove(&node_id);
                return Ok(Some(SessionEvent::PeerLeftRoom { peer: node_id }));
            }
            _ => {}
        }
        Ok(None)
    }

    fn next(&self) -> Option<(Instant, Peer)> {
        self.members
            .values()
            .filter(|(peer, _)| peer.forward_capable && peer.node_id != self.host)
            .min_by_key(|(_, at)| *at)
            .map(|(peer, at)| (*at, peer.clone()))
    }

    fn ask_again(&mut self, peer: NodeId, at: Instant) {
        if let Some((_, ask_at)) = self.members.get_mut(&peer) {
            *ask_at = at;
        }
    }
}

fn carried_outcome(address: SocketAddr) -> PunchOutcome {
    PunchOutcome {
        peer_addr: address,
        path: PathKind::Via,
        // Unmeasured; the path layer's first heartbeat replaces it.
        rtt: Duration::ZERO,
        candidates: Vec::new(),
    }
}

/// Keeps reading what the room says while something else is being waited for.
///
/// Port measurements travel through the room, and a punch waiting for one gets
/// it only while somebody is reading.
async fn while_listening<T>(
    signal: &mut SignalSession,
    missed: &mut Vec<ServerMessage>,
    work: impl Future<Output = T>,
) -> T {
    tokio::pin!(work);
    loop {
        tokio::select! {
            done = &mut work => return done,
            message = signal.next() => match message {
                Ok(message) => missed.push(message),
                Err(error) => {
                    // Whoever needs the room next hears the same thing.
                    tracing::debug!("the room went away meanwhile: {error:#}");
                    return work.await;
                }
            },
        }
    }
}

async fn try_relay_through(
    search: &RelaySearch<'_>,
    signal: &mut SignalSession,
    candidate: &Peer,
    missed: &mut Vec<ServerMessage>,
    links: &mut JoinSet<Result<()>>,
    legs: &mut JoinSet<()>,
) -> Result<SocketAddr> {
    let peer = candidate.node_id;
    signal.pair_request(peer).await?;
    let command = timeout(
        RELAY_PAIR_TIMEOUT,
        wait_for_punch(signal, Some(peer), missed),
    )
    .await
    .context("wait to be paired with another player")??;

    let mut probes = search.socket.subscribe(peer);
    let address = search.socket.attach_peer(peer);
    let punch = punch_peer(
        search.socket,
        search.identity.node_id(),
        &search.ports,
        command,
        &mut probes,
        None,
        false,
    );
    let punched = while_listening(signal, missed, punch)
        .await
        .context("reach the player who would carry")?;

    // The leg to the carrying player is a path like any other: it needs
    // pointing at, and it needs keeping alive, or the route it holds dies with
    // the first network change.
    let (_found, discovered) = tokio::sync::mpsc::channel(PATH_DISCOVERY_QUEUE);
    legs.spawn(path::maintain(path::PathTask {
        socket: search.socket.clone(),
        probes,
        local: search.identity.node_id(),
        peer,
        established: punched,
        config: PathConfig::default(),
        updates: search.updates.clone(),
        discovered,
    }));

    // The same room password: a player who cannot prove they belong here is not
    // one this machine will trust to carry, nor one that will carry for it.
    let (connection, _) = connect_authenticated(
        search.socket,
        search.endpoint,
        address,
        search.identity,
        search.password,
        peer,
    )
    .await
    .context("connect and authenticate with the carrying player")?;

    arm_probe_frames(search.socket, peer, &connection);
    search.relay.add_peer(peer, connection.clone());
    let client = RelayClient::new(
        peer,
        connection.clone(),
        search.socket.clone(),
        search.discovered.clone(),
    );
    let services = PeerServices {
        peer,
        relay: search.relay.clone(),
        client: client.clone(),
    };
    // The link has to be running before the route is asked for: the answer and
    // every packet after it arrive on this connection.
    links.spawn(relay::serve_link(connection.clone(), services));
    // Somebody who has just joined may still be connecting to the host. Asking
    // the same link again is far cheaper than building another one later.
    let give_up = Instant::now() + ROUTE_PATIENCE;
    loop {
        let opened = timeout(RELAY_OPEN_TIMEOUT, client.open(search.host))
            .await
            .context("wait for a route to the host")?;
        match opened {
            Err(error) if Instant::now() < give_up && connection.close_reason().is_none() => {
                tracing::debug!(%peer, "no route to the host yet: {error:#}");
                sleep(ROUTE_RETRY_DELAY).await;
            }
            opened => return opened,
        }
    }
}

/// What the room is called in the game's server list.
fn lan_room_name(host_name: &str) -> String {
    let host_name = host_name.trim();
    if host_name.is_empty() {
        "Pearl room".to_owned()
    } else {
        format!("{host_name} · Pearl")
    }
}

/// Binds the session socket and reports what the network looks like from it.
///
/// The socket outlives every punch and every QUIC connection: probing, hole
/// punching and the tunnel all share this one UDP port, which is the only way
/// a NAT mapping opened by punching is still the mapping QUIC arrives on.
async fn prepare<F>(
    options: &SessionOptions,
    emit: &mut F,
) -> Result<(Identity, ProbeReport, Arc<MagicSocket>)>
where
    F: FnMut(SessionEvent),
{
    let identity = Identity::load_or_create(options.identity_path.as_deref())?;
    emit(SessionEvent::IdentityReady {
        node_id: identity.node_id(),
    });

    let bound = probe::run_bound(options.probe.clone())
        .await
        .context("probe local network")?;
    emit(SessionEvent::NetworkReady {
        listen_addr: bound.report.listen_addr,
        nat: bound.report.nat.clone(),
        port_taken: bound.report.port_taken,
        forwarded: bound.report.forwarded,
    });
    let socket = MagicSocket::new(bound.sockets).context("build the session socket")?;
    Ok((identity, bound.report, socket))
}

fn welcome_parts(welcome: ServerMessage) -> Result<(String, NodeId, Vec<Peer>)> {
    match welcome {
        ServerMessage::Welcome {
            room,
            self_id,
            peers,
        } => Ok((room, self_id, peers)),
        other => bail!("signaling answered the join with {other:?} instead of a welcome"),
    }
}

fn room_host(peers: &[Peer]) -> Result<&Peer> {
    let mut hosts = peers.iter().filter(|peer| peer.role == "host");
    let host = hosts.next().context("room welcome contains no host")?;
    if hosts.next().is_some() {
        bail!("room welcome contains multiple hosts");
    }
    Ok(host)
}

/// Waits to be paired, setting aside what the room says about its members.
///
/// Somebody who can carry may arrive while this is waiting for something else,
/// and is announced only once.
async fn wait_for_punch(
    signal: &mut SignalSession,
    expected_peer: Option<NodeId>,
    missed: &mut Vec<ServerMessage>,
) -> Result<PunchCommand> {
    loop {
        match signal.next().await? {
            ServerMessage::PunchGo {
                session,
                peer,
                peer_endpoint,
                start_at,
            } => {
                // Somebody else asking to be carried, before this side is in
                // a position to. They ask again; ending this join over it
                // would leave both of them without a way in.
                if expected_peer.is_some_and(|expected| expected != peer) {
                    tracing::debug!(%peer, "ignoring a pairing that is not the one being waited for");
                    continue;
                }
                return Ok(PunchCommand {
                    session,
                    peer,
                    candidates: peer_endpoint.candidates,
                    peer_nat: peer_endpoint.nat,
                    start_at,
                });
            }
            ServerMessage::PeerLeft { node_id }
                if expected_peer.is_some_and(|expected| expected == node_id) =>
            {
                bail!("peer left before hole punching started");
            }
            ServerMessage::Error { code, msg, diag } => {
                return Err(signal_error(&code, &msg, diag.as_ref()));
            }
            message @ (ServerMessage::Welcome { .. }
            | ServerMessage::PeerJoined { .. }
            | ServerMessage::PeerLeft { .. }
            | ServerMessage::ForwardCapable { .. }) => missed.push(message),
            _ => {}
        }
    }
}

async fn punch_peer(
    socket: &Arc<MagicSocket>,
    local: NodeId,
    ports: &PortExchange,
    command: PunchCommand,
    probes: &mut ProbeStream,
    progress: Option<tokio::sync::mpsc::Sender<crate::punch::PunchProgress>>,
    background: bool,
) -> Result<PunchOutcome> {
    let local_nat = ports.own.nat.clone();
    let _session_id: SessionId = command
        .session
        .parse()
        .context("parse signaling punch session ID")?;
    let peer_nat = command.peer_nat.clone();

    let peer = command.peer;
    punch::punch_with_nat(
        socket.clone(),
        probes,
        local,
        peer,
        &command.candidates,
        command.start_at,
        &local_nat,
        &peer_nat,
        PunchConfig {
            progress,
            ports: Some(ports.clone()),
            background,
            ..PunchConfig::default()
        },
    )
    .await
    .map_err(|error| {
        // Mapping classes and probe counts are for whoever is debugging Pearl,
        // so they go to the log. What comes back to the caller is the reason.
        tracing::warn!(%peer, ?local_nat, ?peer_nat, %error, "no direct path");
        let reason = match &error {
            PunchError::NoCandidates => {
                "the other player published no address this machine can reach".to_owned()
            }
            PunchError::Io(_) => "the local UDP socket failed".to_owned(),
            // Not a network problem and not worth explaining a NAT for: the
            // machine was busy connecting somebody else and will come back to
            // this one. Everything about the pair is still unknown.
            PunchError::Busy(_) => "this machine was still connecting another player, \
                 and only one of those can run at a time. It will try again shortly."
                .to_owned(),
            PunchError::Timeout(_) => no_direct_path_reason(&local_nat, &peer_nat),
        };
        anyhow::Error::from(error).context(reason)
    })
}

/// Whether the same two networks might connect if simply asked again.
///
/// Losing a punch to timing, to a port that was not guessed or to a machine
/// that was busy says nothing about the next one. What a network refuses
/// outright it goes on refusing, and trying again only makes the player wait
/// longer to hear it.
fn worth_punching_again(error: &anyhow::Error, local: &NatProfile, peer: &NatProfile) -> bool {
    let lost = error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<PunchError>(),
            Some(PunchError::Timeout(_) | PunchError::Busy(_))
        )
    });
    lost && !direct_is_unlikely(local, peer)
}

/// Why no direct path could be made, in terms a player can act on.
///
/// The mechanism is of no use to somebody who just wants to play: knowing that
/// 3072 guesses went out and none came back does not tell them whether to
/// change networks, ask a friend to join, or open a firewall. Each branch here
/// ends in the thing that would actually change the outcome.
fn no_direct_path_reason(local: &NatProfile, peer: &NatProfile) -> String {
    let blocked = match (local.udp_blocked, peer.udp_blocked) {
        (true, true) => Some("both networks block UDP"),
        (true, false) => Some("this network blocks UDP"),
        (false, true) => Some("the other player's network blocks UDP"),
        (false, false) => None,
    };
    if let Some(blocked) = blocked {
        return format!(
            "{blocked}, and no amount of hole punching gets around that. \
             Another player in the room can carry the traffic, or try a network \
             that does not filter UDP."
        );
    }

    // Ahead of anything about ports, because it is the one branch where no
    // retry, no third player and no amount of patience changes the answer for
    // a direct IPv4 path.
    let unaddressable = match (local.ip_stable, peer.ip_stable) {
        (false, false) => Some("both networks are"),
        (false, true) => Some("this network is"),
        (true, false) => Some("the other player's network is"),
        (true, true) => None,
    };
    if let Some(which) = unaddressable {
        return format!(
            "{which} behind a carrier NAT that uses a different public address for every \
             destination, so there is no address either of you could publish that the other \
             could reach. Another player in the room can carry the traffic. IPv6, if the \
             network offers it, sidesteps this entirely and is worth turning on."
        );
    }

    match (local.class, peer.class) {
        (NatClass::Edm, NatClass::Edm) => "both sides are behind a symmetric NAT, which gives \
             every connection a different unpredictable port, so neither side can be told where \
             to send. A third player in the room can carry the traffic between you. Otherwise \
             either side moving to another network usually settles it — home broadband and wired \
             connections behave, phone hotspots and campus networks often do not."
            .to_owned(),
        (NatClass::Edm, _) | (_, NatClass::Edm) => "one side is behind a symmetric NAT and \
             guessing which port it opened did not land. Trying again sometimes works, and a \
             third player in the room can carry the traffic in the meantime."
            .to_owned(),
        _ => "no candidate address answered, which usually means a firewall dropped the probes. \
             Allow Pearl through the firewall on both machines, or let a third player in the \
             room carry the traffic."
            .to_owned(),
    }
}

/// Everything a guest keeps running alongside the tunnel.
struct Established {
    signal: Option<SignalSession>,
    socket: Arc<MagicSocket>,
    probe: ProbeOptions,
    local: NodeId,
    report: ProbeReport,
    peer: NodeId,
    connection: quinn::Connection,
    paths: tokio::sync::mpsc::Receiver<(NodeId, PathUpdate)>,
    path_updates: tokio::sync::mpsc::Sender<(NodeId, PathUpdate)>,
    /// This machine's own forwarding, so what it carries for others can be
    /// shown while it carries it.
    relay: Arc<Relay>,
    relayed: tokio::sync::mpsc::Receiver<CarriedPath>,
    discoveries: Discoveries,
    /// Who the welcome said was in the room, so signaling maintenance starts
    /// from the membership the join already knows rather than from nothing.
    members: HashSet<NodeId>,
}

/// Runs the tunnel until it ends, keeping signaling and the path layer alive
/// underneath it.
async fn run_established<T, F>(
    mut established: Established,
    tunnel: T,
    mut stop: StopSignal,
    emit: &mut F,
) -> Result<()>
where
    T: Future<Output = Result<()>>,
    F: FnMut(SessionEvent),
{
    let connections = std::iter::once((established.peer, established.connection.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    let mut costs = JoinSet::new();
    let mut paths = JoinSet::new();
    let mut carried_traffic = ForwardingReport::default();
    let mut carried_tick = Instant::now() + FORWARDING_REPORT_INTERVAL;
    // Signalling maintenance runs in its own future and cannot hold the same
    // `emit` this loop does, so what it learns about the room comes back here.
    let (room_events, mut from_room) =
        tokio::sync::mpsc::channel::<SessionEvent>(PATH_UPDATE_QUEUE);
    // Signaling maintenance runs forever; parking it afterwards keeps `select!`
    // from polling a future that has already finished.
    let maintenance = async {
        if let Some(signal) = established.signal {
            maintain_signal(RoomMaintenance {
                signal,
                socket: established.socket.clone(),
                probe_options: established.probe,
                local: established.local,
                report: established.report,
                updates: established.path_updates.clone(),
                events: room_events,
                discoveries: established.discoveries.clone(),
                members: established.members,
            })
            .await;
        }
        std::future::pending::<()>().await
    };
    tokio::pin!(maintenance);
    tokio::pin!(tunnel);

    loop {
        tokio::select! {
            // Returning rather than being aborted: the cleanup after this is
            // what tells the host the guest is leaving.
            _ = stop.requested() => {
                tracing::info!("the session was asked to stop");
                // Same reason as the host side: a dropped connection closes
                // with no reason attached, and the host would show the guest as
                // having vanished rather than left.
                established.connection.close(
                    quinn::VarInt::from_u32(STOPPED_CLOSE_CODE),
                    b"the guest left the room",
                );
                return Ok(());
            }
            Some(event) = from_room.recv() => emit(event),
            result = &mut tunnel => {
                // The host side says this for every guest that goes. Without
                // it here, a guest whose host quit — or whose paths all died —
                // ended with nothing said at all, which a launcher cannot tell
                // apart from the player having left on purpose.
                emit(SessionEvent::Disconnected {
                    peer: established.peer,
                    detail: match &result {
                        Ok(()) => None,
                        Err(error) => Some(format!("{error:#}")),
                    },
                });
                return result;
            }
            _ = &mut maintenance => {}
            Some((peer, update)) = established.paths.recv() => {
                apply_path_update(
                    &established.socket,
                    &established.discoveries,
                    &connections,
                    &mut costs,
                    peer,
                    update,
                    emit,
                );
            }
            Some(joined) = costs.join_next() => {
                if let Ok(cost) = joined {
                    emit(cost);
                }
            }
            Some(carried) = established.relayed.recv() => {
                let (peer, carrier) = (carried.peer, carried.carrier);
                let adopted = adopt_relayed_path(
                    RelayedPath {
                        socket: &established.socket,
                        local: established.local,
                        carried,
                    },
                    &established.discoveries,
                    &mut paths,
                    &established.path_updates,
                )
                .await;
                if adopted {
                    emit(SessionEvent::RelayedPath { peer, carrier });
                }
            }
            _ = sleep_until(carried_tick) => {
                carried_tick = Instant::now() + FORWARDING_REPORT_INTERVAL;
                if let Some(report) = carried_traffic.sample(&established.relay) {
                    emit(report);
                }
            }
            Some(_) = paths.join_next() => {}
        }
    }
}

/// Everything a guest's room membership outlives its join with.
struct RoomMaintenance {
    signal: SignalSession,
    socket: Arc<MagicSocket>,
    probe_options: ProbeOptions,
    local: NodeId,
    report: ProbeReport,
    updates: tokio::sync::mpsc::Sender<(NodeId, PathUpdate)>,
    events: tokio::sync::mpsc::Sender<SessionEvent>,
    /// The peers already being kept, so a pairing for one of them refreshes
    /// its addresses instead of punching over the path that works.
    discoveries: Discoveries,
    /// Who was in the room at the join, so a reconnect can say who left while
    /// nobody was listening.
    members: HashSet<NodeId>,
}

/// Keeps the guest's room membership alive and its addresses current.
///
/// It also answers pairings. A player who cannot reach the host asks the
/// service to pair them with this machine, and both sides have to punch: one
/// side sending alone opens no mapping the other can use.
async fn maintain_signal(room: RoomMaintenance) {
    let RoomMaintenance {
        signal,
        socket,
        probe_options,
        local,
        mut report,
        updates,
        events,
        discoveries,
        mut members,
    } = room;
    let port_room = signal.port_room();
    let mut signal = Some(signal);
    let mut addresses =
        AddressWatch::new(socket.clone(), probe_options.clone(), report.clone()).await;
    let mut improvements = JoinSet::new();
    let mut improvements_asked = 0;
    let mut improve_at = Instant::now() + IMPROVE_AFTER[0];
    let mut heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
    let mut punches = JoinSet::new();
    // Peers with a punch in flight, for the same reason the host keeps one.
    let mut punching: HashSet<NodeId> = HashSet::new();
    let mut legs = JoinSet::new();
    loop {
        tokio::select! {
            message = next_signal_message(&mut signal) => {
                heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
                match message {
                    Ok(ServerMessage::Welcome { peers, .. }) => {
                        // Whoever left while the socket was down was never
                        // announced, and the snapshot is the only word of it.
                        for gone in departed(&mut members, &peers) {
                            let _ = events.send(SessionEvent::PeerLeftRoom { peer: gone }).await;
                        }
                        for peer in peers {
                            let _ = events
                                .send(SessionEvent::PeerNamed {
                                    peer: peer.node_id,
                                    name: peer.display_name,
                                })
                                .await;
                        }
                    }
                    // Somebody who arrived after this session did. Without
                    // this they stay a node ID on every display in the room.
                    Ok(ServerMessage::PeerJoined { peer }) => {
                        members.insert(peer.node_id);
                        let _ = events
                            .send(SessionEvent::PeerNamed {
                                peer: peer.node_id,
                                name: peer.display_name,
                            })
                            .await;
                    }
                    Ok(ServerMessage::PeerLeft { node_id }) => {
                        members.remove(&node_id);
                        let _ = events.send(SessionEvent::PeerLeftRoom { peer: node_id }).await;
                    }
                    Ok(ServerMessage::PunchGo { session, peer, peer_endpoint, start_at }) => {
                        // The host is paired with this guest again every time
                        // either of them republishes, which behind a carrier
                        // NAT is every few minutes. Punching a peer that is
                        // already reachable ends the path layer holding it.
                        if refresh_paths(&discoveries, peer, &peer_endpoint.candidates) {
                            tracing::debug!(%peer, "a connected player republished its addresses; handing them to the path layer");
                            if discoveries.start_improving(peer, Instant::now()) {
                                improvements.spawn(improve_path(
                                    socket.clone(),
                                    local,
                                    port_exchange(port_room.clone(), &report, &probe_options),
                                    PunchCommand {
                                        session,
                                        peer,
                                        candidates: peer_endpoint.candidates,
                                        peer_nat: peer_endpoint.nat,
                                        start_at,
                                    },
                                    discoveries.clone(),
                                ));
                            }
                            continue;
                        }
                        // Same reason the host loop keeps one: adopting a
                        // peer's probe stream takes it from whoever holds it,
                        // so punching over a punch already in flight starves
                        // the first and detaches what the second is using.
                        if !punching.insert(peer) {
                            tracing::debug!(%peer, "a punch is already running for this player");
                            continue;
                        }
                        tracing::info!(%peer, "another player wants to be carried; punching back");
                        socket.attach_peer(peer);
                        punches.spawn(punch_task(
                            socket.clone(),
                            local,
                            port_exchange(port_room.clone(), &report, &probe_options),
                            PunchCommand {
                                session,
                                peer,
                                candidates: peer_endpoint.candidates,
                                peer_nat: peer_endpoint.nat,
                                start_at,
                            },
                            None,
                            Arc::default(),
                        ));
                    }
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!("the room is no longer reachable through signaling: {error:#}");
                        signal = None;
                    }
                }
            }
            Some(joined) = punches.join_next() => {
                let Ok(report) = joined else { continue };
                punching.remove(&report.peer);
                match report.outcome {
                    // The punch found the way back. Without a path layer on it
                    // nothing would point this side's traffic at the peer, and
                    // the connection it is about to open would go unanswered.
                    Ok(outcome) => {
                        // Kept, not dropped: this is how the peer's later
                        // addresses reach the layer about to keep it, and how
                        // the next pairing knows not to punch again.
                        let (found, discovered) =
                            tokio::sync::mpsc::channel(PATH_DISCOVERY_QUEUE);
                        discoveries.insert(report.peer, found);
                        legs.spawn(path::maintain(path::PathTask {
                            socket: socket.clone(),
                            probes: report.probes,
                            local,
                            peer: report.peer,
                            established: outcome,
                            config: PathConfig::default(),
                            updates: updates.clone(),
                            discovered,
                        }));
                    }
                    Err(error) => {
                        // The address was reserved for a peer that was never
                        // reached, and nothing else will release it — the host
                        // loop does this on the same failure for the same
                        // reason.
                        socket.detach_peer(report.peer);
                        tracing::info!(
                            peer = %report.peer,
                            "could not reach a player asking to be carried: {error:#}",
                        );
                    }
                }
            }
            Some(_) = legs.join_next() => {}
            Some(_) = improvements.join_next() => {}
            _ = sleep_until(improve_at) => {
                let carried = discoveries.carried();
                improvements_asked = match carried.is_empty() {
                    true => 0,
                    false => (improvements_asked + 1).min(IMPROVE_AFTER.len() - 1),
                };
                improve_at = Instant::now() + IMPROVE_AFTER[improvements_asked];
                if let Some(client) = signal.as_mut() {
                    // Both sides have to look at once, and this is how the room
                    // tells them to.
                    for peer in carried {
                        let _ = client.pair_request(peer).await;
                    }
                }
            }
            _ = sleep_until(heartbeat) => {
                heartbeat = Instant::now() + SIGNAL_IDLE_HEARTBEAT;
                if let Some(client) = signal.as_mut() {
                    let _ = client.ping().await;
                }
            }
            _ = sleep_until(addresses.next_check) => {
                if addresses.tick() {
                    discoveries.network_changed();
                    // The signaling connection was dialled from the network
                    // that just went away; the republish the re-probe is about
                    // to send must not be written into it. See
                    // `SignalSession::redial`.
                    if let Some(client) = signal.as_mut() {
                        client.redial();
                    }
                }
            }
            // The forwarded port moved or lapsed. Peers hold the old address,
            // so the room has to be told before anyone tries it.
            () = mapping_changed(&mut addresses.mapping) => {
                tracing::info!("the forwarded port changed; re-publishing candidates");
                addresses.reprobe();
            }
            Some(joined) = addresses.refresh.join_next() => {
                if let Some(fresh) = addresses.publish(joined, &mut signal).await {
                    report = fresh;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(candidates: Vec<probe::Candidate>) -> ProbeReport {
        ProbeReport {
            listen_addr: "0.0.0.0:25585".parse().unwrap(),
            candidates,
            nat: probe::NatProfile {
                class: probe::NatClass::Eim,
                ip6: false,
                udp_blocked: false,
                ip_stable: true,
            },
            observations: Vec::new(),
            port_taken: None,
            forwarded: probe::Forwarding::Declined,
        }
    }

    fn candidate(kind: probe::CandidateKind, addr: &str) -> probe::Candidate {
        probe::Candidate {
            kind,
            addr: addr.parse().unwrap(),
        }
    }

    /// A friend who joins to help is no use until they can carry, is given a
    /// moment to finish joining, and is asked again if it did not work.
    #[test]
    fn somebody_who_arrives_later_is_asked_to_carry() {
        let host = crate::identity::Identity::generate().unwrap().node_id();
        let friend = crate::identity::Identity::generate().unwrap().node_id();
        let now = Instant::now();
        let mut carriers = Carriers::new(host, vec![peer_named(host)], now);
        assert!(carriers.next().is_none(), "the host cannot carry to itself");

        let mut newcomer = peer_named(friend);
        newcomer.forward_capable = false;
        let told = carriers
            .hear(ServerMessage::PeerJoined { peer: newcomer }, now)
            .unwrap();
        assert!(matches!(told, Some(SessionEvent::PeerNamed { peer, .. }) if peer == friend));
        assert!(carriers.next().is_none());

        let capable = ServerMessage::ForwardCapable {
            node_id: friend,
            capable: true,
        };
        carriers.hear(capable, now).unwrap();
        let (at, peer) = carriers.next().expect("somebody can carry now");
        assert_eq!((at, peer.node_id), (now + NEW_CARRIER_PATIENCE, friend));

        let later = now + CARRIER_RETRY_DELAY;
        carriers.ask_again(friend, later);
        assert_eq!(carriers.next().map(|(at, _)| at), Some(later));

        carriers
            .hear(ServerMessage::PeerLeft { node_id: friend }, now)
            .unwrap();
        assert!(carriers.next().is_none());
        assert!(
            carriers
                .hear(ServerMessage::PeerLeft { node_id: host }, now)
                .is_err(),
            "with the host gone there is nobody to be carried to"
        );
    }

    /// Somebody who leaves while this side's socket is down is announced to a
    /// socket that has already gone. The next snapshot is the only word of it,
    /// and without reading it that way a display keeps a row for a player who
    /// is not in the room and never will be again.
    #[test]
    fn a_fresh_snapshot_names_whoever_left_unannounced() {
        let stayed = crate::identity::Identity::generate().unwrap().node_id();
        let left = crate::identity::Identity::generate().unwrap().node_id();
        let arrived = crate::identity::Identity::generate().unwrap().node_id();
        let mut members: HashSet<NodeId> = [stayed, left].into_iter().collect();

        let snapshot = vec![peer_named(stayed), peer_named(arrived)];
        assert_eq!(departed(&mut members, &snapshot), vec![left]);
        assert_eq!(members, [stayed, arrived].into_iter().collect());

        // The snapshot has replaced what came before, so seeing it again says
        // nothing new.
        assert!(departed(&mut members, &snapshot).is_empty());
    }

    /// A peer that republishes is asking to be found at new addresses, not to
    /// have the working path pulled apart. Punching again would take its probe
    /// stream from the layer holding the connection up, and a punch that then
    /// fails leaves nobody answering its heartbeats: the peer drops the
    /// connection while this side still shows it as connected.
    #[tokio::test]
    async fn a_peer_that_is_already_kept_gets_addresses_rather_than_a_punch() {
        let peer = crate::identity::Identity::generate().unwrap().node_id();
        let discoveries = Discoveries::default();
        let candidates = vec![
            candidate(probe::CandidateKind::Stun, "203.0.113.8:41000"),
            candidate(probe::CandidateKind::Lan, "192.168.1.4:25585"),
        ];

        // Nobody is keeping this peer, so the pairing has to be punched.
        assert!(!refresh_paths(&discoveries, peer, &candidates));

        let (found, mut discovered) = tokio::sync::mpsc::channel(PATH_DISCOVERY_QUEUE);
        discoveries.insert(peer, found);
        assert!(refresh_paths(&discoveries, peer, &candidates));
        let offered = std::iter::from_fn(|| discovered.try_recv().ok())
            .filter_map(|news| match news {
                PathNews::Found(path) => Some(path.addr),
                PathNews::NetworkChanged => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            offered,
            candidates.iter().map(|c| c.addr).collect::<Vec<_>>(),
            "the path layer was not told where the peer moved to",
        );

        // The layer ended: whatever kept the peer is gone, and the next
        // pairing is a real one again.
        drop(discovered);
        assert!(!refresh_paths(&discoveries, peer, &candidates));
    }

    /// A port the player names wins over whatever the game announces, and
    /// clearing it hands forwarding back — including whatever the game said
    /// while the naming was in force.
    #[tokio::test]
    async fn a_named_port_overrides_the_game_and_clearing_it_hands_back() {
        let (game, game_watch) = tokio::sync::watch::channel(None);
        let (share, shared) = tokio::sync::watch::channel(None);
        let (target, _merger) = override_target(MinecraftTarget::from_watch(game_watch), shared);
        let mut merged = target.watch();
        assert_eq!(target.current(), None);

        let named: SocketAddr = "127.0.0.1:25565".parse().unwrap();
        share.send(Some(25565)).unwrap();
        merged.changed().await.unwrap();
        assert_eq!(target.current(), Some(named));

        // The game opens a world while the naming is in force: the naming
        // still wins, but it is remembered for the hand-back.
        let announced: SocketAddr = "127.0.0.1:52731".parse().unwrap();
        game.send(Some(announced)).unwrap();
        merged.changed().await.unwrap();
        assert_eq!(target.current(), Some(named));

        share.send(None).unwrap();
        merged.changed().await.unwrap();
        assert_eq!(target.current(), Some(announced));
    }

    /// A change of this machine's own addresses is news for every path layer
    /// at once: each one holds routes measured on a network that is gone.
    #[tokio::test]
    async fn every_running_layer_hears_that_the_network_changed() {
        let peer = crate::identity::Identity::generate().unwrap().node_id();
        let discoveries = Discoveries::default();
        let (found, mut discovered) = tokio::sync::mpsc::channel(PATH_DISCOVERY_QUEUE);
        discoveries.insert(peer, found);

        discoveries.network_changed();
        assert!(matches!(
            discovered.try_recv(),
            Ok(PathNews::NetworkChanged)
        ));

        // A layer that ended is dropped rather than told, same as `offer`.
        drop(discovered);
        discoveries.network_changed();
        assert!(!refresh_paths(&discoveries, peer, &[]));
    }

    #[test]
    fn a_refresh_that_found_the_same_network_is_not_news() {
        // The probe now runs every fifteen seconds whether or not anything
        // moved, because its STUN queries are what keep the NAT mapping alive.
        // Nearly all of them measure the network that was already there, and
        // republishing on each would redraw the room four times a minute.
        let stun = candidate(probe::CandidateKind::Stun, "203.0.113.8:41000");
        let lan = candidate(probe::CandidateKind::Lan, "192.168.1.4:25585");
        assert!(describes_the_same_network(
            &report(vec![lan.clone(), stun.clone()]),
            &report(vec![lan.clone(), stun.clone()]),
        ));

        // Which STUN server answers first decides the order they are collected
        // in, and that varies between probes on an unchanged network.
        assert!(describes_the_same_network(
            &report(vec![stun.clone(), lan.clone()]),
            &report(vec![lan.clone(), stun.clone()]),
        ));
    }

    #[test]
    fn a_public_port_that_moved_is_the_whole_reason_to_keep_looking() {
        // What the carrier took back and reissued. Peers hold the old port, so
        // this is the one refresh that has to reach the room.
        let lan = candidate(probe::CandidateKind::Lan, "192.168.1.4:25585");
        let before = report(vec![
            lan.clone(),
            candidate(probe::CandidateKind::Stun, "203.0.113.8:41000"),
        ]);
        let after = report(vec![
            lan,
            candidate(probe::CandidateKind::Stun, "203.0.113.8:41001"),
        ]);
        assert!(!describes_the_same_network(&after, &before));
    }

    #[test]
    fn a_forwarded_port_appearing_is_news_even_with_the_same_addresses() {
        // A gateway that answers after the first report changes nothing about
        // the addresses and everything about what the panel should say.
        let before = report(Vec::new());
        let mut after = report(Vec::new());
        after.forwarded = probe::Forwarding::Inner {
            protocol: portmap::Protocol::Upnp,
        };
        assert!(!describes_the_same_network(&after, &before));
    }

    /// Four ports are watched where two were, and any one of the servers may
    /// miss a turn. The room should not hear of it.
    #[test]
    fn a_symmetric_port_that_was_not_seen_this_time_is_not_news() {
        let stun = |ports: &[u16]| {
            let candidates = ports
                .iter()
                .map(|port| candidate(probe::CandidateKind::Stun, &format!("203.0.113.7:{port}")))
                .collect();
            let mut report = report(candidates);
            report.nat.class = NatClass::Edm;
            report
        };
        let known = stun(&[1_001, 1_002, 1_003, 1_004]);
        assert!(describes_the_same_network(&stun(&[1_001, 1_003]), &known));
        assert!(!describes_the_same_network(&stun(&[1_001, 2_000]), &known));
    }

    /// Only a carried peer has anything to gain, and a peer that republishes
    /// often must not have attempts piling up.
    #[tokio::test]
    async fn a_better_path_is_looked_for_only_while_carried_and_not_too_often() {
        let peer = Identity::generate().unwrap().node_id();
        let discoveries = Discoveries::default();
        let (sender, _layer) = tokio::sync::mpsc::channel(4);
        discoveries.insert(peer, sender);
        let now = Instant::now();
        assert!(!discoveries.start_improving(peer, now));
        assert!(discoveries.carried().is_empty());

        discoveries.set_carried(peer, true);
        assert_eq!(discoveries.carried(), [peer]);
        assert!(discoveries.start_improving(peer, now));
        assert!(!discoveries.start_improving(peer, now + Duration::from_secs(5)));
        assert!(discoveries.start_improving(peer, now + IMPROVE_GAP));

        discoveries.set_carried(peer, false);
        assert!(!discoveries.start_improving(peer, now + IMPROVE_GAP * 3));
    }

    fn peer_named(node_id: NodeId) -> Peer {
        Peer {
            node_id,
            role: "guest".to_owned(),
            display_name: "CopperVale".to_owned(),
            endpoint: None,
            forward_capable: false,
        }
    }

    fn peer(role: &str) -> Peer {
        Peer {
            node_id: Identity::generate().unwrap().node_id(),
            role: role.to_owned(),
            display_name: role.to_owned(),
            endpoint: None,
            forward_capable: false,
        }
    }

    fn nat(class: NatClass, udp_blocked: bool) -> NatProfile {
        NatProfile {
            class,
            ip6: false,
            udp_blocked,
            ip_stable: true,
        }
    }

    #[test]
    fn a_failed_punch_says_what_the_player_can_do_about_it() {
        let symmetric =
            no_direct_path_reason(&nat(NatClass::Edm, false), &nat(NatClass::Edm, false));
        assert!(
            symmetric.contains("third player"),
            "the one rescue for two symmetric NATs has to be named: {symmetric}"
        );
        assert!(
            symmetric.contains("another network"),
            "changing networks is the other thing that works: {symmetric}"
        );

        let blocked = no_direct_path_reason(&nat(NatClass::Eim, false), &nat(NatClass::Eim, true));
        assert!(
            blocked.contains("other player's network blocks UDP"),
            "a blocked side has to be named, not averaged into a generic failure: {blocked}"
        );

        // Whatever the classes, nothing that reaches a player should read like
        // an internal counter.
        for reason in [symmetric, blocked] {
            assert!(!reason.contains("Edm") && !reason.contains("sent(v4"));
        }
    }

    #[test]
    fn only_a_punch_that_could_have_gone_otherwise_is_tried_again() {
        let lost = || {
            anyhow::Error::from(PunchError::Timeout(Default::default()))
                .context("what the player is told")
        };
        let eim = nat(NatClass::Eim, false);
        let edm = nat(NatClass::Edm, false);
        assert!(worth_punching_again(&lost(), &eim, &eim));
        assert!(worth_punching_again(&lost(), &edm, &eim));
        assert!(!worth_punching_again(&lost(), &edm, &edm));
        assert!(!worth_punching_again(
            &lost(),
            &eim,
            &nat(NatClass::Eim, true)
        ));
        let roaming = NatProfile {
            ip_stable: false,
            ..eim.clone()
        };
        assert!(!worth_punching_again(&lost(), &roaming, &eim));
        assert!(!worth_punching_again(
            &anyhow!("direct paths were skipped"),
            &eim,
            &eim
        ));
    }

    #[test]
    fn selects_the_single_host_from_a_welcome() {
        let peers = [peer("guest"), peer("host")];
        assert_eq!(room_host(&peers).unwrap().role, "host");
    }

    #[test]
    fn rejects_ambiguous_host_snapshots() {
        let peers = [peer("host"), peer("host")];
        assert!(room_host(&peers).is_err());
    }

    /// Stopping has to reach the peers, not just this process.
    ///
    /// `close` only queues the frame that carries it, so a session that exits
    /// without draining leaves every peer to discover the departure through the
    /// idle timeout a minute later — the player sees a world that stopped
    /// responding rather than a room that closed. The peer here has a timeout
    /// far shorter than the connection's own, so it can only pass if the
    /// goodbye actually went out.
    #[tokio::test]
    async fn stopping_tells_the_peers_rather_than_leaving_them_to_time_out() {
        use crate::network::SocketSet;

        let host_identity = Identity::generate().unwrap();
        let guest_identity = Identity::generate().unwrap();
        let host_socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let guest_socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let host = transport::host_endpoint(host_socket, &host_identity).unwrap();
        let guest = transport::client_endpoint(guest_socket, &guest_identity).unwrap();
        let host_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, host.local_addr().unwrap().port()));

        let accepting = host.clone();
        let accepted = tokio::spawn(async move { transport::accept_one(&accepting).await });
        let connection = timeout(
            Duration::from_secs(5),
            transport::connect_one(&guest, host_addr),
        )
        .await
        .expect("the guest connects")
        .unwrap();
        let _served = accepted.await.unwrap().expect("the host accepts");

        say_goodbye(&host, b"Pearl host stopped").await;

        let closed = timeout(Duration::from_secs(5), connection.closed())
            .await
            .expect("the guest is told, rather than waiting out the idle timeout");
        match closed {
            quinn::ConnectionError::ApplicationClosed(ref close) => assert_eq!(
                close.error_code,
                quinn::VarInt::from_u32(STOPPED_CLOSE_CODE),
                "the reason has to survive the trip, or the guest cannot tell \
                 a room that closed from one that broke",
            ),
            other => panic!("the guest saw {other} instead of a stopped host"),
        }
        assert!(
            tunnel_close_is_clean(&closed),
            "a host that stopped on purpose is not a session failure",
        );
    }

    fn tunnel_close_is_clean(error: &quinn::ConnectionError) -> bool {
        matches!(
            error,
            quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == quinn::VarInt::from_u32(STOPPED_CLOSE_CODE)
        )
    }

    /// A guest that restarts its app comes back with the same node id, and the
    /// host's tables are keyed by that alone. The old connection can idle on
    /// for a minute after the new one is already carrying the game, so its
    /// eventual exit must not be allowed to clear the new one's path, relay
    /// registration and client, or report a playing guest as disconnected.
    #[test]
    fn an_old_connection_ending_does_not_disconnect_a_guest_that_came_back() {
        let peer = Identity::generate().unwrap().node_id();
        let other = Identity::generate().unwrap().node_id();
        let mut generations = std::collections::HashMap::from([(peer, 1), (other, 2)]);

        let first = TunnelExit {
            peer,
            generation: 1,
            result: Ok(()),
        };
        assert!(
            still_current(&generations, &first),
            "the only connection a guest has is the current one",
        );

        // The guest restarts and authenticates again while the first tunnel is
        // still winding down.
        generations.insert(peer, 3);
        assert!(
            !still_current(&generations, &first),
            "the superseded tunnel must not clear what replaced it",
        );

        let second = TunnelExit {
            peer,
            generation: 3,
            result: Ok(()),
        };
        assert!(
            still_current(&generations, &second),
            "the connection the guest is actually on still cleans up after itself",
        );
        assert!(
            !still_current(&std::collections::HashMap::new(), &second),
            "a guest with nothing registered has nothing left to clear",
        );
    }

    /// Anyone who learns the punched address can open a QUIC connection, so a
    /// wrong password has to cost that connection and nothing else. The room
    /// stays open and the next guest — the real one — still gets in.
    #[tokio::test]
    async fn a_wrong_password_leaves_the_room_open() {
        use crate::auth::authenticate_guest;
        use crate::network::SocketSet;

        let host_identity = Identity::generate().unwrap();
        let password = RoomPassword::from_u32(517_304).unwrap();
        let host_socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
        let endpoint = transport::host_endpoint(host_socket, &host_identity).unwrap();
        let host_addr =
            SocketAddr::from((Ipv4Addr::LOCALHOST, endpoint.local_addr().unwrap().port()));

        let accepting = endpoint.clone();
        let identity = host_identity.clone();
        let host = tokio::spawn(async move {
            let mut reasons = Vec::new();
            let mut accepted = Vec::new();
            for _ in 0..2 {
                let incoming = accepting.accept().await.expect("the room stays open");
                match handshake(incoming, identity.clone(), password, false).await {
                    Ok(connection) => accepted.push(connection),
                    Err(error) => reasons.push(error.reason),
                }
            }
            (reasons, accepted)
        });

        for (attempt, guest_password) in [RoomPassword::from_u32(111_111).unwrap(), password]
            .into_iter()
            .enumerate()
        {
            let guest_identity = Identity::generate().unwrap();
            let guest_socket = MagicSocket::new(SocketSet::bind(0).await.unwrap()).unwrap();
            let guest = transport::client_endpoint(guest_socket, &guest_identity).unwrap();
            let connection = timeout(
                Duration::from_secs(5),
                transport::connect_one(&guest, host_addr),
            )
            .await
            .expect("the host answers both guests")
            .expect("the QUIC handshake succeeds either way");
            let authenticated = timeout(
                Duration::from_secs(5),
                authenticate_guest(&connection, &guest_identity, guest_password),
            )
            .await
            .expect("authentication does not hang");
            match (attempt, &authenticated) {
                (0, Err(error)) => assert!(
                    error.to_string().contains("password did not match"),
                    "the guest learns why it was turned away: {error:#}",
                ),
                (1, Ok(_)) => {}
                _ => panic!("attempt {attempt} gave the wrong result: {authenticated:?}"),
            }
            guest.close(quinn::VarInt::from_u32(0), b"test complete");
        }

        let (reasons, accepted) = timeout(Duration::from_secs(5), host)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reasons,
            vec![RejectionReason::BadPassword],
            "only the wrong password is counted against the room",
        );
        assert_eq!(accepted.len(), 1, "only the guest with the password got in");
    }
}
